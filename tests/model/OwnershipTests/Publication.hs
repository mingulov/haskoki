{- | OwnershipTests Publication: publish, driver, retention and claims.
-}
{-# LANGUAGE ForeignFunctionInterface #-}
{-# LANGUAGE OverloadedStrings #-}
module OwnershipTests.Publication
  ( caseFaultedPublishDrains
  , caseKeygenDeliveryRetry
  , caseFeedUnitShape
  , caseVerifyVerdict
  , caseDriverErrorCats
  , caseCallCompletionIn
  , caseCallCompletionOut
  , caseReapEligibilityMatrix
  , caseTombstoneCensus
  , caseCancelAfterDetach
  , caseTableIdUnique
  , caseScopedRetireExactlyOnce
  , caseRivalRefusalPreservesOwner
  , caseSessionRetirementAccounting
  , caseRetirementRollback
  ) where

import qualified Data.ByteString as BS
import Control.Exception
  ( SomeException
  , bracket
  , throwIO
  , try
  )
import Data.IORef
  ( modifyIORef'
  , newIORef
  , readIORef
  , writeIORef
  )
import qualified Data.Map.Strict as Map
import qualified Data.Set as Set
import Foreign.C.Types
  ( CULong (..)
  )
import Foreign.Marshal.Alloc (alloca)
import Foreign.Ptr (nullPtr)
import Foreign.StablePtr
  ( StablePtr
  , castStablePtrToPtr
  , deRefStablePtr
  )
import Foreign.Storable (peek)
import Test.Tasty.HUnit
  ( assertBool
  , assertEqual
  , assertFailure
  )

import OwnershipCounters (assertCensusZero)
import Haskoki.FFI.Guards (rvOf)
import Haskoki.Attribute (AttributeType (..), AttributeValue (..))
import qualified Haskoki.Engine.Backend as B
import Haskoki.Engine.Driver (encodeResult, runEffect, toCryptoError)
import Haskoki.Engine.Synthetic (Synthetic (..))
import Haskoki.FFI.Standard
  ( StdInstance (..)
  , haskokiStdClose
  , haskokiStdCloseSession
  , haskokiStdOpenSessionWithAsync
  , openStdInstance
  , openStdInstanceWithSlots
  , setStdTokenPresence
  , stdAcquisition
  )
import Haskoki.Model
  ( Model (..)
  , SessionState (..)
  )
import Haskoki.Operation.KeyManagement
  ( KeyPlan (..)
  , aesKeyGenMech
  , ckkAes
  , ckoSecretKey
  , encodeKeyPair
  , planGenerateKey
  )
import Haskoki.Operation (CryptoEffect (..), CryptoError (..), CryptoResult (..))
import Haskoki.Operation.Codec (encodeInitInput)
import Haskoki.Outcome
  ( DeltaOp (..)
  , EffectRequest (..)
  , EngineResult (..)
  , NativeOutput (..)
  , PlanResult (..)
  , PreparedCommit (..)
  , Reservation (..)
  , ResourceRelease (..)
  , RevisionDep (..)
  , StateDelta (..)
  )
import Haskoki.Registry (MechanismId (..))
import Haskoki.Request
  ( FunctionId (..)
  , OutputIntent (..)
  , OutputRegion (..)
  , Request (..)
  )
import Haskoki.Rules (defaultRules)
import Haskoki.CallWork (checkedCallWork, mkFixtureCallWork)
import Haskoki.Runtime.Async
  ( AsyncWork (..)
  , CancelOutcome (..)
  , CompleteOutcome (..)
  , Completion (..)
  , Delivery (..)
  , JobFunction (..)
  , JobRequest (..)
  , JobState (..)
  , PollOutcome (..)
  , ReapEligibility (..)
  , ReapOutcome (..)
  , StartDeny (..)
  , TerminalState (..)
  , asyncTableId
  , beginDetach
  , callCompletion
  , cancelJob
  , commitDetachRevoke
  , completeJob
  , enableAsyncSession
  , enabledSessionCount
  , isAsyncSession
  , newAsyncTable
  , pollJob
  , reapEligibility
  , reapJob
  , startFixtureJob
  , startJob
  , tableStats
  )
import Haskoki.Runtime.Detached
  ( AttachmentView (..)
  , DetachCtx
  , DetachOutcome (..)
  , JoinOutcome (..)
  , JoinRequest (..)
  , cancelJoined
  , detachJob
  , noDetachEffect
  , inspectAttachment
  , inspectReverse
  , joinJob
  , joinPolicyName
  , openDetached
  , retireLiveTable
  )
import Haskoki.Runtime.Config (Config (..), ControlCfg (..), defaultConfig)
import Haskoki.Runtime.Lifecycle
  ( Env
  , defaultInitArgs
  , initialize
  , newEnv
  , publish
  , seatToken
  , snapshotModel
  )
import Haskoki.Runtime.SlotEvents
  ( NotificationPoint (..)
  , PresenceChange (..)
  , PresenceError (..)
  , SlotDefinition (..)
  , newSlotEventsWith
  )
import Haskoki.Runtime.Storage
  ( CommitResult (..)
  , JobExecState (JobCanceled)
  , JobRecord (..)
  , Store (..)
  , StoreDelta (..)
  , TokenRecord (..)
  , emptyDelta
  )
import Haskoki.Runtime.Storage.Memory (newMemoryWorld, openMemoryStore)
import Haskoki.Session (tokenAuthNew)
import Haskoki.Transition (finishEffect, planCall)
import Haskoki.Types
  ( EngineResourceId (..)
  , ExternalHandle (..)
  , Generation (..)
  , ObjectId (..)
  , Outcome (..)
  , Pkcs11Version (..)
  , ReturnCode (..)
  , SessionId (..)
  , SlotId (..)
  , TokenId (..)
  )
import OwnershipTests.Fixtures

-- | A faulted publish drains the commit's releases exactly
-- once (an orphaned engine resource must not survive the commit),
-- fails the job terminal, and touches neither the sink nor the
-- sizing report.
--
-- Arrival mechanism (documented forgery): the reservation's
-- revision deps are cleared, so the stale-check cannot preempt the
-- publish fault - the real arrival is a concurrent close racing
-- snapshot-then-publish (timing, untestable); the code under test
-- ('commitAndTryDeliver''s fault arm) is identical either way. The
-- session itself is REALLY closed ('DeltaCloseSession'), so the
-- fault is genuine, not forged.
caseFaultedPublishDrains :: IO ()
caseFaultedPublishDrains = do
  (env, _, st) <- openEnvSession
  let sid = ssId st
      rid = EngineResourceId 21
      digest = BS.replicate 32 0xAB
  m2 <- snapshotModel env
  let initReq = Request Pkcs11_3_2 F_DigestInit (Just sid) Nothing
        (encodeInitInput sha256Mech [] False BS.empty) []
  case planCall defaultRules m2 initReq of
    Execute resI (EffectCrypto _) -> do
      m3 <- snapshotModel env
      case finishEffect defaultRules m3 resI (EngineOkResource rid) of
        Left rej -> assertFailure ("init finish rejected: " ++ show rej)
        Right pc -> do
          pr <- publish env (pcDelta pc)
          case pr of
            Right () -> pure ()
            Left f -> assertFailure ("init publish failed: " ++ show f)
    other -> assertFailure ("init did not plan execute: " ++ show other)
  table <- newAsyncTable 8
  enableAsyncSession table sid
  m4 <- snapshotModel env
  let finReq = Request Pkcs11_3_2 F_DigestFinal (Just sid) Nothing BS.empty
        [RegionBytes "digest" (IntentBuffer 64)]
  j0 <- case planCall defaultRules m4 finReq of
    Execute resF eff -> do
      let resD = resF { resDeps = [] }
      cwF <- case checkedCallWork sid resD eff of
        Right c -> pure c
        Left mm -> assertFailure ("final pair must check: " ++ show mm)
      let jr = JobRequest
            { jrSession = sid
            , jrFunction = JobDigest
            , jrWork = WorkCall cwF
            , jrTicks = 1
            , jrCapacity = 64
            }
      started <- startJob table jr
      case started of
        Right jid -> pure jid
        Left deny -> assertFailure ("final start denied: " ++ show deny)
    other -> assertFailure ("final did not plan execute: " ++ show other)
  p <- pollJob (\_fx -> pure (GotBytes digest)) env table JobDigest j0
  assertEqual "drive ready" PollReady p
  -- Really close the session: the completion's finish succeeds
  -- (finishers are session-blind) but its delta faults at publish.
  closed <- publish env (StateDelta [DeltaCloseSession sid])
  case closed of
    Right () -> pure ()
    Left f -> assertFailure ("close failed: " ++ show f)
  (writes, needed) <- newCapture
  drains <- newIORef []
  c <- completeJob env table JobDigest j0 (captureDelivery 64 writes needed)
    (\r -> modifyIORef' drains (++ [r]))
  gotDrains <- readIORef drains
  assertEqual "faulted publish drains exactly once"
    [ReleaseEngineResource rid] gotDrains
  case c of
    CompleteAlready (TermFailed code _) ->
      assertEqual "fault code" CKR_GENERAL_ERROR code
    other -> assertFailure ("expected terminal failure, got " ++ show other)
  gotWrites <- readIORef writes
  assertEqual "sink untouched" [] gotWrites
  gotNeeded <- readIORef needed
  assertEqual "no sizing report" [] gotNeeded

-- | Delivery-failure pin for handle completions: a throwing
-- sink on a keygen job leaves 'Ready'; the retry re-finishes
-- against the fresh model, mints FRESH handles (the finisher
-- allocates from the live counters), and delivers exactly once.
-- The first-published set is orphaned (published, never delivered)
-- - the documented keygen delivery-failure caveat.
caseKeygenDeliveryRetry :: IO ()
caseKeygenDeliveryRetry = do
  (env, m0, st) <- openEnvSession
  table <- newAsyncTable 8
  let sid = ssId st
  enableAsyncSession table sid
  let pre = mNextHandle m0
      privMat = BS.replicate 32 0x4B
  (pw, fx) <- case planGenerateKey defaultRules m0 st aesKeyGenMech BS.empty (aesTmpl 32) of
    KeyEffect pw0 fx0 -> pure (pw0, fx0)
    other -> assertFailure ("genkey is not an effect: " ++ show other)
  let req = JobRequest
        { jrSession = sid
        , jrFunction = JobGenKey
        , jrWork = WorkKey (keyReservation st "async-genkey") pw fx
        , jrTicks = 1
        , jrCapacity = 9
        }
  Right j0 <- startJob table req
  p <- pollJob (\_ -> pure (GotBytes (encodeKeyPair privMat Nothing)))
    env table JobGenKey j0
  assertEqual "genkey ready" PollReady p
  let flaky = Delivery
        { dCapacity = 9
        , dWrite = \_ -> throwIO (userError "sink boom")
        , dReportNeeded = \_ -> pure ()
        }
  r <- try (completeJob env table JobGenKey j0 flaky (\_ -> pure ()))
    :: IO (Either SomeException CompleteOutcome)
  case r of
    Left _ -> pure ()
    Right oc -> assertFailure ("expected sink throw, got " ++ show oc)
  (writes, needed) <- newCapture
  c2 <- completeJob env table JobGenKey j0
    (captureDelivery 9 writes needed) (\_ -> pure ())
  wantH <- case c2 of
    CompleteDelivered (CompOneHandle h) -> pure h
    other -> assertFailure ("retry must deliver, got " ++ show other)
  assertEqual "retry mints fresh handles" (ExternalHandle (pre + 1)) wantH
  got <- readIORef writes
  assertEqual "exactly one delivery write" 1 (length got)
  m1 <- snapshotModel env
  assertEqual "first set orphaned, second delivered"
    2 (length (Map.elems (mObjects m1)))

keyReservation :: SessionState -> String -> Reservation
keyReservation st op = Reservation op
  [DepSession (ssId st) (ssRevision st) (ssGeneration st)] Nothing Nothing

aesTmpl :: Int -> [(AttributeType, AttributeValue)]
aesTmpl n =
  [ (AttrClass, ValULong ckoSecretKey)
  , (AttrKeyType, ValULong ckkAes)
  , (AttrValueLen, ValULong (fromIntegral n))
  , (AttrToken, ValBool False)
  , (AttrPrivate, ValBool True)
  , (AttrSensitive, ValBool True)
  , (AttrExtractable, ValBool True)
  ]

-- | S5a IN-matrix: zero outputs deliver the engine bytes (legacy
-- commits); exactly one 'RegionBytes' output delivers its bytes.
caseCallCompletionIn :: IO ()
caseCallCompletionIn = do
  assertEqual "legacy empty outputs deliver engine bytes"
    (Just (CompBytes "eng")) (callCompletion "eng" [])
  assertEqual "single bytes output delivers its bytes"
    (Just (CompBytes "out"))
    (callCompletion "eng" [NativeOutput (RegionBytes "r" IntentNull) "out"])

-- | S5a OUT-matrix: multi-output, handle, scalar, and nested shapes
-- are rejected (loud 'Nothing' - the caller fails the job, never
-- silently drops or partially delivers).
caseCallCompletionOut :: IO ()
caseCallCompletionOut = do
  let bytesOut = NativeOutput (RegionBytes "r" IntentNull) "out"
      handleOut = NativeOutput (RegionHandle "k") "h"
      scalarOut = NativeOutput (RegionScalar "s") "s"
      nestedOut = NativeOutput (RegionNested "n" []) "n"
  assertEqual "two bytes outputs rejected"
    Nothing (callCompletion "eng" [bytesOut, bytesOut])
  assertEqual "handle output on call path rejected"
    Nothing (callCompletion "eng" [handleOut])
  assertEqual "scalar output rejected"
    Nothing (callCompletion "eng" [scalarOut])
  assertEqual "nested output rejected"
    Nothing (callCompletion "eng" [nestedOut])
  assertEqual "mixed bytes+handle rejected"
    Nothing (callCompletion "eng" [bytesOut, handleOut])

-- | S5b rule matrix: terminal tombstones are reaping-eligible,
-- every live state is blocked.
caseReapEligibilityMatrix :: IO ()
caseReapEligibilityMatrix = do
  assertEqual "terminal eligible"
    EligibleTerminal (reapEligibility (JobTerminal TermCanceled))
  assertEqual "pending blocked"
    BlockedLive (reapEligibility (JobPending 3))
  assertEqual "running blocked"
    BlockedLive (reapEligibility JobRunning)
  assertEqual "ready blocked"
    BlockedLive (reapEligibility (JobReady (GotBytes "x")))

-- | S5b retention pin: tombstones accumulate unbounded until the
-- owner reaps them, and the live cap counts live jobs only - full
-- tombstones never block submits.
caseTombstoneCensus :: IO ()
caseTombstoneCensus = do
  table <- newAsyncTable 2
  _env <- newEnv defaultRules
  enableAsyncSession table sid1
  Right j0 <- startFixtureJob table (signRequest sid1 1)
  Right j1 <- startFixtureJob table (signRequest sid1 1)
  rFull <- startFixtureJob table (signRequest sid1 1)
  case rFull of
    Left StartOverCapacity -> pure ()
    other -> assertFailure ("expected over-capacity, got " ++ show other)
  k0 <- cancelJob table j0
  assertEqual "cancel wins" CancelOk k0
  k1 <- cancelJob table j1
  assertEqual "cancel wins" CancelOk k1
  (live, tomb, _) <- tableStats table
  assertEqual "no live left" 0 live
  assertEqual "two tombstones retained" 2 tomb
  Right j2 <- startFixtureJob table (signRequest sid1 1)
  Right _j3 <- startFixtureJob table (signRequest sid1 1)
  rFull2 <- startFixtureJob table (signRequest sid1 1)
  case rFull2 of
    Left StartOverCapacity -> pure ()
    other -> assertFailure ("expected over-capacity, got " ++ show other)
  (live2, tomb2, _) <- tableStats table
  assertEqual "live at cap" 2 live2
  assertEqual "tombstones unbounded until reaped" 2 tomb2
  rp <- reapJob table j0
  assertEqual "owner reaps terminal" Reaped rp
  rl <- reapJob table j2
  assertEqual "live untouched" ReapLive rl

-- | S5b detach pin: after detach-revoke the source table holds
-- nothing, so cancel (and poll) report unknown - cancel routes to
-- the table that holds the job, which post-revoke is the
-- rejoin-side table, never the source.
caseCancelAfterDetach :: IO ()
caseCancelAfterDetach = do
  (table, env) <- mkTable
  runs <- newIORef 0
  Right j0 <- startFixtureJob table (signRequest sid1 1)
  mLease <- beginDetach table j0
  case mLease of
    Nothing -> assertFailure "detach found no job"
    Just lease -> commitDetachRevoke lease
  k <- cancelJob table j0
  assertEqual "cancel after detach is unknown" CancelUnknown k
  p <- pollJob (countingRunner runs) env table JobSign j0
  assertEqual "poll after detach is unknown" PollUnknown p

openSynthetic :: IO (B.BackendEnv Synthetic)
openSynthetic = do
  eEnv <- B.openBackend "0" :: IO (B.EngineResult (B.BackendEnv Synthetic))
  case eEnv of
    B.EngineOk env -> pure env
    B.EngineFail err -> assertFailure ("synthetic open failed: " ++ show err)

-- | A feed answer must keep its unit shape through the
-- driver helpers - collapsing early to 'GotBytes BS.empty' would
-- be indistinguishable from a genuine empty-bytes answer. The
-- helper-level distinction is preserved while 'encodeResult'
-- collapses byte-identically (the ONLY collapse point).
caseFeedUnitShape :: IO ()
caseFeedUnitShape = do
  be <- openSynthetic
  eRid <- B.digestInit be B.D_SHA256
  rid <- case eRid of
    B.EngineOk r -> pure r
    B.EngineFail err -> assertFailure ("synthetic init failed: " ++ show err)
  feedRes <- runEffect be (const Nothing) (FxDigestFeed rid "hello")
  assertBool ("feed answer keeps unit shape, got " ++ show feedRes)
    (feedRes /= GotBytes BS.empty)
  -- The compat collapse stays byte-identical on both sides.
  assertEqual "collapse is empty bytes"
    (EngineOkBytes BS.empty) (encodeResult feedRes)
  assertEqual "collapse matches genuine empty bytes"
    (encodeResult (GotBytes BS.empty)) (encodeResult feedRes)

-- | Preservation pin: verify answers stay
-- verdict-typed through the driver helpers.
caseVerifyVerdict :: IO ()
caseVerifyVerdict = do
  be <- openSynthetic
  let resolve = const (Just (B.KeyBytes (BS.replicate 32 0xAA)))
  res <- runEffect be resolve
    (FxVerify (MechanismId 0x251) (Just (ObjectId 0)) BS.empty "hello" (BS.replicate 32 0))
  case res of
    GotValid _ -> pure ()
    other -> assertFailure ("verify must stay verdict-typed, got " ++ show other)

-- | Preservation pin: 'toCryptoError' keeps
-- every backend-error category across the typed-driver change.
caseDriverErrorCats :: IO ()
caseDriverErrorCats = do
  let rid = EngineResourceId 9
  assertEqual "unsupported"
    (CryptoUnsupported "o" "w") (toCryptoError (B.BackendUnsupported "o" "w"))
  assertEqual "badparam"
    (CryptoBadParam "o" "w") (toCryptoError (B.BackendBadParam "o" "w"))
  assertEqual "badkey"
    (CryptoBadKey "o" "w") (toCryptoError (B.BackendBadKey "o" "w"))
  assertEqual "authfailed"
    (CryptoAuthFailed "o") (toCryptoError (B.BackendAuthFailed "o"))
  assertEqual "siglenrange"
    (CryptoSigLenRange "o") (toCryptoError (B.BackendSigLenRange "o"))
  assertEqual "invalidstate"
    (CryptoInvalidState "o" "w") (toCryptoError (B.BackendInvalidState "o" "w"))
  assertEqual "native"
    (CryptoNative "o" 3 "w") (toCryptoError (B.BackendNative "o" 3 "w"))
  assertEqual "resourcegone"
    (CryptoResourceGone "o" rid) (toCryptoError (B.BackendResourceGone "o" rid))

-- | A hand-planned digest submit (no model planning): the detach
-- source. Rejoin replays the recipe against the real model, so
-- the world below still carries a digest-initialized session.
digestHandRequest :: SessionId -> Int -> JobRequest
digestHandRequest sid ticks = JobRequest
  { jrSession = sid
  , jrFunction = JobDigest
  , jrWork = WorkCall (mkFixtureCallWork sid
      (Reservation "m5-claim-test" [] Nothing Nothing)
      (EffectCrypto (FxDigest (MechanismId 0x250) "abc")))
  , jrTicks = ticks
  , jrCapacity = 64
  }

-- | One model world for claim-ownership probes: a memory store
-- with the home token, one detach context, one initialized env
-- with a seated token and one digest-initialized session. Tables
-- stay with the caller - several tables share this world.
mkM5World :: IO (Store, DetachCtx, Env, SessionId)
mkM5World = do
  world <- newMemoryWorld
  eStore <- openMemoryStore world
  store <- case eStore of
    Right s -> pure s
    Left err -> assertFailure ("world open failed: " ++ show err)
  let tok = TokenRecord
        { trId = TokenId 1
        , trSlot = SlotId 0
        , trGeneration = Generation 0
        , trLabel = "m5-test"
        , trAuth = tokenAuthNew
        }
  res <- storeCommit store emptyDelta { sdPutTokens = [tok] }
  case res of
    Committed -> pure ()
    other -> assertFailure ("token seat failed: " ++ show other)
  eDc <- openDetached store (TokenId 1)
  dc <- case eDc of
    Right c -> pure c
    Left err -> assertFailure ("openDetached failed: " ++ show err)
  env <- newEnv defaultRules
  ini <- initialize env defaultInitArgs
  case ini of
    OutcomeOk () -> pure ()
    OutcomeErr c -> assertFailure ("init failed: " ++ show c)
  seatToken env (SlotId 0) >>= assertEqual "seat ok" (Right ())
  m0 <- snapshotModel env
  let sid = SessionId (mNextSession m0)
      openReq = Request Pkcs11_3_2 F_OpenSession Nothing Nothing "slot=0,rw" []
  case planCall defaultRules m0 openReq of
    Immediate pc -> do
      pr <- publish env (pcDelta pc)
      case pr of
        Right () -> pure ()
        Left f -> assertFailure ("open publish failed: " ++ show f)
    other -> assertFailure ("open did not plan immediate: " ++ show other)
  m2 <- snapshotModel env
  let initReq = Request Pkcs11_3_2 F_DigestInit (Just sid) Nothing
        (encodeInitInput (MechanismId 0x250) [] False "") []
  case planCall defaultRules m2 initReq of
    Execute eff (EffectCrypto _) -> do
      m3 <- snapshotModel env
      case finishEffect defaultRules m3 eff
          (EngineOkResource (EngineResourceId 51)) of
        Left rej -> assertFailure ("digest-init finish rejected: " ++ show rej)
        Right pc -> do
          pr <- publish env (pcDelta pc)
          case pr of
            Right () -> pure ()
            Left f -> assertFailure ("digest-init publish failed: " ++ show f)
    other -> assertFailure ("digest-init did not plan execute: " ++ show other)
  pure (store, dc, env, sid)

loadJobsM5 :: Store -> IO [JobRecord]
loadJobsM5 store = do
  eJobs <- storeLoadJobs store
  case eJobs of
    Right jobs -> pure jobs
    Left err -> assertFailure ("loadJobs failed: " ++ show err)

-- | Table identities are minted uniquely per table and stable
-- for the table's life.
caseTableIdUnique :: IO ()
caseTableIdUnique = do
  t1 <- newAsyncTable 8
  t2 <- newAsyncTable 8
  assertBool "distinct tables, distinct ids"
    (asyncTableId t1 /= asyncTableId t2)
  assertEqual "identity stable" (asyncTableId t1) (asyncTableId t1)
  many <- mapM (const (newAsyncTable 8)) [1 .. 128 :: Int]
  let ids = map asyncTableId many
  assertEqual "128 fresh tables, 128 identities" 128 (Set.size (Set.fromList ids))

-- | Scoped retirement is exact and idempotent: retiring A twice
-- reports A's attachment once and nothing the second time; the
-- durable records carry exactly one cancel each; B retires
-- separately with its own single entry.
caseScopedRetireExactlyOnce :: IO ()
caseScopedRetireExactlyOnce = do
  (store, dc, env, sid) <- mkM5World
  tableA <- newAsyncTable 8
  tableB <- newAsyncTable 8
  tableS <- newAsyncTable 8
  enableAsyncSession tableA sid
  enableAsyncSession tableB sid
  enableAsyncSession tableS sid
  -- One context per table on the shared store.
  dcA <- otherCtx store
  dcB <- otherCtx store
  let tidA = asyncTableId tableA
      tidB = asyncTableId tableB
  assertBool "table identities distinct" (tidA /= tidB)
  Right s0 <- startFixtureJob tableS (digestHandRequest sid 1)
  DetachOk pid1 <- detachJob dc tableS s0 JobDigest noDetachEffect
  Right s1 <- startFixtureJob tableS (digestHandRequest sid 1)
  DetachOk pid2 <- detachJob dc tableS s1 JobDigest noDetachEffect
  let joinOn dcJ table pid = joinJob dcJ env table JoinRequest
        { jqPid = pid
        , jqFunction = JobDigest
        , jqSession = sid
        , jqCapacity = 64
        }
  JoinOk jA <- joinOn dcA tableA pid1
  JoinOk jB <- joinOn dcB tableB pid2
  revA <- inspectReverse dc tidA jA
  assertEqual "A reverse resolves" (Just pid1) revA
  revB <- inspectReverse dc tidB jB
  assertEqual "B reverse resolves" (Just pid2) revB
  rA1 <- retireLiveTable dcA
  assertEqual "A retires once" [(pid1, Nothing)] rA1
  rA2 <- retireLiveTable dcA
  assertEqual "A retire idempotent" [] rA2
  rB1 <- retireLiveTable dcB
  assertEqual "B retires separately" [(pid2, Nothing)] rB1
  jobs <- loadJobsM5 store
  let stateOf p = [jrState r | r <- jobs, jrPersistentId r == p]
  assertEqual "pid1 canceled" [JobCanceled] (stateOf pid1)
  assertEqual "pid2 canceled" [JobCanceled] (stateOf pid2)
  av1 <- inspectAttachment dc pid1
  assertEqual "pid1 terminal" (Just (AvTerminal JobCanceled)) av1
  av2 <- inspectAttachment dc pid2
  assertEqual "pid2 terminal" (Just (AvTerminal JobCanceled)) av2
  rNone <- retireLiveTable dcB
  assertEqual "B retire idempotent" [] rNone
  storeClose store
  where
    otherCtx store = openDetached store (TokenId 1)
      >>= either (\e -> assertFailure ("openDetached failed: " ++ show e)) pure

-- | A rival-table refusal disturbs nothing: the owner's cancel
-- still wins and resolves the durable record; the rival's table
-- holds no trace of the contested id.
caseRivalRefusalPreservesOwner :: IO ()
caseRivalRefusalPreservesOwner = do
  (store, dc, env, sid) <- mkM5World
  tableA <- newAsyncTable 8
  tableB <- newAsyncTable 8
  tableS <- newAsyncTable 8
  enableAsyncSession tableA sid
  enableAsyncSession tableB sid
  enableAsyncSession tableS sid
  Right s0 <- startFixtureJob tableS (digestHandRequest sid 1)
  DetachOk pid <- detachJob dc tableS s0 JobDigest noDetachEffect
  let joinOn table = joinJob dc env table JoinRequest
        { jqPid = pid
        , jqFunction = JobDigest
        , jqSession = sid
        , jqCapacity = 64
        }
  JoinOk jA <- joinOn tableA
  rival <- joinOn tableB
  assertEqual "rival refused" (JoinAlreadyAttached joinPolicyName) rival
  censusB <- tableStats tableB
  assertCensusZero "rival table untouched" censusB
  (cout, cerr) <- cancelJoined dc tableA jA
  assertEqual "owner cancel wins" CancelOk cout
  assertEqual "owner mark clean" Nothing cerr
  again <- joinOn tableA
  assertEqual "canceled never rejoins" (JoinTerminal JobCanceled) again
  jobs <- loadJobsM5 store
  case [r | r <- jobs, jrPersistentId r == pid] of
    [rec] -> assertEqual "record canceled" JobCanceled (jrState rec)
    other -> assertFailure ("expected one record, got " ++ show other)
  storeClose store

-- ---------------------------------------------------------------------------
-- Session retirement accounting (enablement follows the model)
-- ---------------------------------------------------------------------------

-- | Open one Standard session on slot 0, returning its handle.
openStdSession :: StablePtr StdInstance -> Bool -> IO CULong
openStdSession ctx async = alloca $ \out -> do
  haskokiStdOpenSessionWithAsync ctx 0 0 (if async then 1 else 0) out
    >>= assertEqual "open session" (rvOf CKR_OK)
  peek out

-- | A C session handle as a model session id.
sidOf :: CULong -> SessionId
sidOf (CULong h) = SessionId (fromIntegral h)

-- | Live model sessions, in id order.
liveSessions :: StdInstance -> IO [SessionId]
liveSessions inst = Map.keys . mSessions <$> snapshotModel (siEnv inst)

-- | 'defaultConfig' with removable slots: presence tests need
-- control test commands enabled (the default seats fixed slots,
-- whose removal refuses 'PresenceFixedSlot').
removableConfig :: Config
removableConfig = defaultConfig
  { cfgControl = (cfgControl defaultConfig) { ccFile = Just "/nonexistent/haskoki-live.toml" } }

-- | Open\/close churn plus token removal keep the enabled set equal
-- to the live async sessions: each close disables exactly the
-- retired session, and removal disables every session on the slot.
caseSessionRetirementAccounting :: IO ()
caseSessionRetirementAccounting =
  bracket (openStdInstance removableConfig) haskokiStdClose $ \ctx -> do
    assertBool "instance opened" (castStablePtrToPtr ctx /= nullPtr)
    inst <- deRefStablePtr ctx
    let table = siAsyncTable inst
    h1 <- openStdSession ctx True
    h2 <- openStdSession ctx False
    h3 <- openStdSession ctx True
    let s1 = sidOf h1
        s2 = sidOf h2
        s3 = sidOf h3
    liveSessions inst >>= assertEqual "three live sessions" [s1, s2, s3]
    enabledSessionCount table >>= assertEqual "two enabled" 2
    isAsyncSession table s1 >>= assertEqual "first async" True
    isAsyncSession table s2 >>= assertEqual "second sync" False
    isAsyncSession table s3 >>= assertEqual "third async" True
    -- Churn: closing the first async session disables exactly it.
    haskokiStdCloseSession ctx h1 >>= assertEqual "close ok" (rvOf CKR_OK)
    liveSessions inst >>= assertEqual "close retires one" [s2, s3]
    enabledSessionCount table >>= assertEqual "close disables one" 1
    isAsyncSession table s1 >>= assertEqual "retired reads sync" False
    isAsyncSession table s3 >>= assertEqual "survivor stays async" True
    -- Churn more: open and close another async session.
    h4 <- openStdSession ctx True
    enabledSessionCount table >>= assertEqual "reopen counts" 2
    haskokiStdCloseSession ctx h4 >>= assertEqual "close ok" (rvOf CKR_OK)
    enabledSessionCount table >>= assertEqual "second close disables" 1
    -- Token removal retires every remaining session and disables all.
    setStdTokenPresence inst (SlotId 0) False >>= assertEqual "removal retires"
      (Right (PresenceChanged 1, 0))
    liveSessions inst >>= assertEqual "no live sessions" []
    enabledSessionCount table >>= assertEqual "removal disables all" 0
    isAsyncSession table s3 >>= assertEqual "removed reads sync" False

-- | Failed closes and failed removals retire nothing: unknown
-- handles refuse, unknown slots refuse, a repeated removal is a
-- no-op, and a removal whose publish faults rolls back - the live
-- sessions and the enabled set are unchanged on every path. The
-- late fault is forced deterministically: a presence hook closes
-- one session at the model level between removal preparation and
-- publication, so the prepared delta no longer applies.
caseRetirementRollback :: IO ()
caseRetirementRollback = do
  bracket (openStdInstance removableConfig) haskokiStdClose $ \ctx -> do
    assertBool "instance opened" (castStablePtrToPtr ctx /= nullPtr)
    inst <- deRefStablePtr ctx
    let table = siAsyncTable inst
    h1 <- openStdSession ctx True
    h2 <- openStdSession ctx False
    let s1 = sidOf h1
        s2 = sidOf h2
    -- Failed close: an unknown handle refuses with nothing retired.
    haskokiStdCloseSession ctx 999999 >>= assertEqual "unknown close refuses"
      (rvOf CKR_SESSION_HANDLE_INVALID)
    liveSessions inst >>= assertEqual "failed close retires nothing" [s1, s2]
    enabledSessionCount table >>= assertEqual "failed close disables nothing" 1
    isAsyncSession table s1 >>= assertEqual "live session stays async" True
    -- Failed removal: an unknown slot refuses before any publish.
    setStdTokenPresence inst (SlotId 99) False >>= assertEqual "unknown slot refuses"
      (Left PresenceUnknownSlot)
    liveSessions inst >>= assertEqual "failed removal retires nothing" [s1, s2]
    enabledSessionCount table >>= assertEqual "failed removal disables nothing" 1
    -- Real removal retires everything; repeating it publishes
    -- nothing and disables nothing further.
    setStdTokenPresence inst (SlotId 0) False >>= assertEqual "removal retires"
      (Right (PresenceChanged 1, 0))
    liveSessions inst >>= assertEqual "removal retires all" []
    enabledSessionCount table >>= assertEqual "removal disables all" 0
    setStdTokenPresence inst (SlotId 0) False >>= assertEqual "repeat removal no-ops"
      (Right (PresenceUnchanged 1, 0))
    liveSessions inst >>= assertEqual "repeat retires nothing" []
    enabledSessionCount table >>= assertEqual "repeat disables nothing" 0
  -- Forced late fault: the hook retires one session behind the
  -- removal's back after preparation, so publication faults and
  -- the whole removal rolls back with enablement intact.
  envRef <- newIORef Nothing
  let hook RemovalPrepublication = do
        mEnv <- readIORef envRef
        case mEnv of
          Nothing -> pure ()
          Just env -> do
            m <- snapshotModel env
            case Map.keys (mSessions m) of
              sid : _ -> do
                r <- publish env (StateDelta [DeltaCloseSession sid])
                case r of
                  Right () -> pure ()
                  Left f -> assertFailure ("hook close faulted: " ++ show f)
              [] -> pure ()
      hook _ = pure ()
  eSlots <- newSlotEventsWith hook 0 [SlotDefinition (SlotId 0) True]
  slots <- case eSlots of
    Right s -> pure s
    Left err -> assertFailure ("slot events refused: " ++ show err)
  bracket (openStdInstanceWithSlots stdAcquisition removableConfig slots)
      haskokiStdClose $ \ctx -> do
    assertBool "instance opened" (castStablePtrToPtr ctx /= nullPtr)
    inst <- deRefStablePtr ctx
    writeIORef envRef (Just (siEnv inst))
    let table = siAsyncTable inst
    h1 <- openStdSession ctx True
    h2 <- openStdSession ctx True
    let s1 = sidOf h1
        s2 = sidOf h2
    enabledSessionCount table >>= assertEqual "two enabled" 2
    r <- setStdTokenPresence inst (SlotId 0) False
    case r of
      Left (PresenceModelFault _) -> pure ()
      other -> assertFailure ("expected publish rollback, got " ++ show other)
    liveSessions inst >>= assertEqual "rollback keeps the survivor" [s2]
    enabledSessionCount table >>= assertEqual "rollback disables nothing" 2
    isAsyncSession table s1 >>= assertEqual "hook-closed stays enabled" True
    isAsyncSession table s2 >>= assertEqual "survivor stays enabled" True
    -- The slot is still present: new sessions still open.
    h3 <- openStdSession ctx False
    liveSessions inst >>= assertEqual "slot still serves" [s2, sidOf h3]

-- ---------------------------------------------------------------------------
-- Lease waits (cancellation at the delivery lease)
-- ---------------------------------------------------------------------------
