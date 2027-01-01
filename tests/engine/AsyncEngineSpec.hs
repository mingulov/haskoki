{- | Async jobs over the real OpenSSL4 backend: a planned digest
completes through shaped finisher outputs (exact KAT bytes, slot
terminated), an HMAC sign through the legacy path with RFC 4231
bytes, and the jobs of a session context end exactly once, also
when cancels, completions or joins race.
-}
{-# LANGUAGE OverloadedStrings #-}
module AsyncEngineSpec (spec) where

import Control.Concurrent (forkIO, newEmptyMVar, putMVar, takeMVar)
import Control.Exception (bracket)
import Control.Monad (forM, replicateM_, when)
import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import qualified Data.ByteString.Char8 as BC8
import Data.IORef (IORef, newIORef, readIORef, modifyIORef')
import Data.List (isInfixOf)
import Data.Word (Word64, Word8)
import Foreign.C.Types (CULong (..))
import Foreign.Marshal.Alloc (allocaBytes)
import Foreign.Marshal.Array (peekArray, pokeArray)
import Foreign.Ptr (Ptr, castPtr, nullPtr, plusPtr)
import Foreign.Storable (pokeByteOff)
import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (assertBool, assertEqual, assertFailure, testCase)

import AsyncContexts
import AsyncFixtures
import OwnershipCounters (assertZero, counted)
import HexBytes (hex)
import EngineVectors (sha256Abc)
import Haskoki.Engine.Backend
  ( BackendEnv
  , CryptoBackend (..)
  , EngineResult (..)
  , KeyMaterial (..)
  , closeBackend
  , openBackend
  )
import Haskoki.Engine.Driver (runEffect)
import Haskoki.Engine.OpenSSL4 (OpenSSL4 (..))
import Haskoki.FFI.Async
  ( AsyncCtx (..)
  , AsyncData
  , cancelAsync
  , completeAsync
  , joinAsync
  , pokeCompletion
  , pokeNeed
  , pollAsync
  , submitAsync
  )
import Haskoki.ReturnCode.Generated (returnCodeToRV)
import Haskoki.Model (Model (..), SessionState (..), lookupSession)
import Haskoki.Operation
  ( CryptoCause (..)
  , CryptoEffect (..)
  , CryptoError (..)
  , CryptoResult (..)
  , SlotKind (..)
  , lookupSingle
  )
import Haskoki.Operation.Codec (encodeInitInput)
import Haskoki.Outcome
  ( EffectRequest (..)
  , PlanResult (..)
  , PreparedCommit (..)
  , Rejection (..)
  , Reservation (..)
  , ResourceRelease (..)
  , StateDelta (..)
  )
import qualified Haskoki.Outcome as O
import Haskoki.Output (maxOutputBytes)
import Haskoki.Request
  ( FunctionId (..)
  , OutputIntent (..)
  , OutputRegion (..)
  , Request (..)
  )
import Haskoki.Registry (MechanismId (..))
import Haskoki.Rules (defaultRules)
import Haskoki.CallWork (checkedCallWork, mkFixtureCallWork)
import Haskoki.Runtime.Async
  ( CompleteOutcome (..)
  , Completion (..)
  , Delivery (..)
  , JobFunction (..)
  , JobRequest (..)
  , AsyncWork (..)
  , PollOutcome (..)
  , StartDeny (..)
  , TerminalState (..)
  , completeJob
  , enableAsyncSession
  , newAsyncTable
  , pollJob
  , startFixtureJob
  , startJob
  , tableStats
  , asyncTableId
  )
import Haskoki.Runtime.Detached
  ( AttachmentView (..)
  , inspectAttachment
  , inspectReverse
  )
import Haskoki.Runtime.Storage (Store (..))
import Haskoki.Runtime.Lifecycle
  ( Env
  , defaultInitArgs
  , emitEnvRejectionCause
  , initialize
  , invalidateSession
  , newEnv
  , publish
  , seatToken
  , setEnvTracer
  , snapshotModel
  )
import Haskoki.Runtime.Trace (newTracer)
import Haskoki.Transition (finishEffect, planCall)
import Haskoki.Types
  ( EngineResourceId (..)
  , ExternalHandle (..)
  , JobId
  , SessionId (..)
  , ObjectId (..)
  , Outcome (..)
  , Pkcs11Version (..)
  , ReturnCode (..)
  , SlotId (..)
  )

spec :: TestTree
spec = testGroup "Async engine"
  [ testCase "planned digest completes shaped with KAT bytes" (counted "m3-async-engine" "planned-digest-completes-shaped-with-kat-bytes" caseDigestShaped)
  , testCase "driven kept failure emits one cause row" (counted "m3-async-engine" "driven-kept-failure-emits-one-cause-row" caseDriveEmitsKeptCauseOnce)
  , testCase "a rejection cause is written at once" (counted "m3-async-engine" "a-rejection-cause-is-written-at-once" caseRejectionCauseWritten)
  , testCase "hmac sign completes with RFC 4231 bytes" (counted "m3-async-engine" "hmac-sign-completes-with-rfc-4231-bytes" caseHmacSign)
  , testCase "call mismatch refused before the engine runner" (counted "m3-async-engine" "call-mismatch-refused-before-the-engine-runner" caseCallMismatchEngine)
  , testCase "new return codes pin to header values" (counted "m3-async-engine" "new-return-codes-pin-to-header-values" caseRvPins)
  , testCase "digest: pending canaries, exact delivery" (counted "m3-async-engine" "digest-pending-canaries-exact-delivery" caseJobDigestFlow)
  , testCase "wrong function refused; job intact" (counted "m3-async-engine" "wrong-function-refused-job-intact" caseJobWrongFunction)
  , testCase "cancel retires; late use is refused" (counted "m3-async-engine" "cancel-retires-late-use-is-refused" caseJobCancel)
  , testCase "refusals: typed codes, no job" (counted "m3-async-engine" "refusals-typed-codes-no-job" caseJobRefusals)
  , testCase "null-value probe sizes without consuming" (counted "m3-async-engine" "null-value-probe-sizes-without-consuming" caseJobProbe)
  , testCase "short complete sizes; retry delivers" (counted "m3-async-engine" "short-complete-sizes-retry-delivers" caseJobShort)
  , testCase "drive error retires the job exactly once" (counted "m3-async-engine" "drive-error-retires-the-job-exactly-once" caseJobDriveError)
  , testCase "close drains pending jobs exactly once" (counted "m3-async-engine" "close-drains-pending-jobs-exactly-once" caseJobDrain)
  , testCase "concurrent cancel: exactly one wins" (counted "m3-async-engine" "concurrent-cancel-exactly-one-wins" caseJobCancelRace)
  , testCase "concurrent complete: single delivery" (counted "m3-async-engine" "concurrent-complete-single-delivery" caseJobCompleteRace)
  , testCase "struct sink writes all three shapes exactly" (counted "m3-async-engine" "struct-sink-writes-all-three-shapes-exactly" caseSinkShapes)
  , testCase "close-one keeps other context live" (counted "m3-async-engine" "close-one-keeps-other-context-live" caseJobCloseOneKeepsOther)
  , testCase "simultaneous join: exactly one wins" (counted "m3-async-engine" "simultaneous-join-exactly-one-wins" caseJobJoinRace)
  ]

-- RFC 4231 case 1: key = 0x0b * 20, data = "Hi There".
rfc4231Case1 :: ByteString
rfc4231Case1 = hex "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"

withBackend :: (BackendEnv OpenSSL4 -> IO a) -> IO a
withBackend action = do
  r <- openBackend "provider=default" :: IO (EngineResult (BackendEnv OpenSSL4))
  case r of
    EngineFail err -> assertFailure ("openBackend failed: " ++ show err)
    EngineOk be -> do
      out <- action be
      closeBackend be
      pure out

openSessionEnv :: IO (Env, SessionState)
openSessionEnv = do
  env <- newEnv defaultRules
  ini <- initialize env defaultInitArgs
  case ini of
    OutcomeOk () -> pure ()
    OutcomeErr c -> assertFailure ("init failed: " ++ show c)
  seatToken env (SlotId 0) >>= assertEqual "seat ok" (Right ())
  m0 <- snapshotModel env
  let sid = SessionId (mNextSession m0)
      req = Request Pkcs11_3_2 F_OpenSession Nothing Nothing "slot=0,rw" []
  case planCall defaultRules m0 req of
    Immediate pc -> do
      pr <- publish env (pcDelta pc)
      case pr of
        Right () -> pure ()
        Left f -> assertFailure ("open publish failed: " ++ show f)
    other -> assertFailure ("open did not plan: " ++ show other)
  m1 <- snapshotModel env
  case lookupSession m1 sid of
    Just st -> pure (env, st)
    Nothing -> assertFailure "session missing after open"

initDigest :: Env -> SessionId -> IO ()
initDigest env sid = do
  m <- snapshotModel env
  let req = Request Pkcs11_3_2 F_DigestInit (Just sid) Nothing
        (encodeInitInput (MechanismId 0x250) [] False BS.empty) []
  case planCall defaultRules m req of
    Execute res (EffectCrypto _) -> do
      m2 <- snapshotModel env
      case finishEffect defaultRules m2 res
          (O.EngineOkResource (EngineResourceId 31)) of
        Left rej -> assertFailure ("digest init rejected: " ++ show rej)
        Right pc -> do
          pr <- publish env (pcDelta pc)
          case pr of
            Right () -> pure ()
            Left f -> assertFailure ("digest init publish failed: " ++ show f)
    other -> assertFailure ("digest init did not plan: " ++ show other)

-- | Drain one committed release through a backend.
drainOne :: CryptoBackend b => BackendEnv b -> ResourceRelease -> IO ()
drainOne be (ReleaseEngineResource rid) = releaseResource be rid

newCapture :: IO (Delivery, IORef [ByteString])
newCapture = do
  ref <- newIORef []
  needed <- newIORef ([] :: [Word64])
  let del = Delivery
        { dCapacity = 32
        , dWrite = \bs -> modifyIORef' ref (++ [bs])
        , dReportNeeded = \n -> modifyIORef' needed (++ [n])
        }
  _ <- pure needed
  pure (del, ref)

-- | Plan a real async digest: init published, one-shot planned with
-- the async max-capacity intent (Async sizes at delivery, never the
-- sync finisher).
planDigestJob :: Env -> SessionState -> IO (Reservation, EffectRequest)
planDigestJob env st = do
  initDigest env (ssId st)
  m <- snapshotModel env
  let req = Request Pkcs11_3_2 F_Digest (Just (ssId st)) Nothing "abc"
        [RegionBytes "digest" (IntentBuffer maxOutputBytes)]
  case planCall defaultRules m req of
    Execute res eff -> pure (res, eff)
    other -> assertFailure ("digest did not plan Execute: " ++ show other)

caseDigestShaped :: IO ()
caseDigestShaped = withBackend $ \be -> do
  (env, st) <- openSessionEnv
  table <- newAsyncTable 4
  enableAsyncSession table (ssId st)
  (res, eff) <- planDigestJob env st
  cw <- case checkedCallWork (ssId st) res eff of
    Right c -> pure c
    Left mm -> assertFailure ("digest pair must check: " ++ show mm)
  let req = JobRequest
        { jrSession = ssId st
        , jrFunction = JobDigest
        , jrWork = WorkCall cw
        , jrTicks = 1
        , jrCapacity = 32
        }
  Right j0 <- startJob table req
  runs <- newIORef (0 :: Int)
  let run fx = do
        modifyIORef' runs (+ 1)
        runEffect be (const Nothing) fx
  p <- pollJob run env table JobDigest j0
  assertEqual "digest ready" PollReady p
  (del, ref) <- newCapture
  c <- completeJob env table JobDigest j0 del (drainOne be)
  case c of
    CompleteDelivered (CompBytes bs) ->
      assertEqual "FIPS 180-4 digest of abc" sha256Abc bs
    other -> assertFailure ("expected shaped delivery, got " ++ show other)
  writes <- readIORef ref
  assertEqual "one frame"
    [BS.pack [0x01, 0x00, 0x00, 0x00, 0x20] <> sha256Abc] writes
  nRuns <- readIORef runs
  assertEqual "effect ran once" 1 nRuns
  -- The finisher's commit terminated the digest slot.
  m2 <- snapshotModel env
  case lookupSession m2 (ssId st) of
    Nothing -> assertFailure "session lost"
    Just st2 -> assertEqual "digest slot terminated" Nothing
      (lookupSingle (ssOps st2) SlotDigest)
  _ <- pure (j0, table)
  pure ()

caseDriveEmitsKeptCauseOnce :: IO ()
caseDriveEmitsKeptCauseOnce = withBackend $ \be -> do
  (env, st) <- openSessionEnv
  rows <- newIORef []
  tr <- newTracer 64 (\l -> modifyIORef' rows (BC8.unpack l :) >> pure (Right ())) False
  setEnvTracer env tr
  table <- newAsyncTable 4
  enableAsyncSession table (ssId st)
  (res, eff) <- planDigestJob env st
  cw <- case checkedCallWork (ssId st) res eff of
    Right c -> pure c
    Left mm -> assertFailure ("digest pair must check: " ++ show mm)
  let req = JobRequest
        { jrSession = ssId st
        , jrFunction = JobDigest
        , jrWork = WorkCall cw
        , jrTicks = 1
        , jrCapacity = 32
        }
  Right j0 <- startJob table req
  let run _ = pure (GotCryptoError (CryptoFailed "boom"))
  p <- pollJob run env table JobDigest j0
  case p of
    PollTerminal (TermFailed code _) ->
      assertEqual "terminal code" CKR_GENERAL_ERROR code
    other -> assertFailure ("expected terminal failure, got: " ++ show other)
  -- No drain here: a program that never finalizes must find the row.
  ls <- reverse <$> readIORef rows
  assertEqual "one cause row" 1 (length ls)
  case ls of
    [line] -> do
      assertBool "names the entry" ("C_Digest" `isInfixOf` line)
      assertBool "async mode" ("\"mode\":\"async\"" `isInfixOf` line)
      assertBool "names the ctor" ("CryptoFailed" `isInfixOf` line)
      assertBool "table-qualified job" ("\"job\":\"j0@t" `isInfixOf` line)
    other -> fail ("expected exactly one row, got: " ++ show (length other))
  -- A second observation emits nothing more.
  p2 <- pollJob run env table JobDigest j0
  case p2 of
    PollTerminal (TermFailed _ _) -> pure ()
    other -> assertFailure ("expected terminal again, got: " ++ show other)
  (del, _) <- newCapture
  _ <- completeJob env table JobDigest j0 del (drainOne be)
  ls2 <- reverse <$> readIORef rows
  assertEqual "still one row" 1 (length ls2)

-- The synchronous twin of the row above.
caseRejectionCauseWritten :: IO ()
caseRejectionCauseWritten = do
  (env, _) <- openSessionEnv
  rows <- newIORef (0 :: Int)
  tr <- newTracer 64 (\_ -> modifyIORef' rows (+ 1) >> pure (Right ())) False
  setEnvTracer env tr
  emitEnvRejectionCause env Rejection
    { rejCode = CKR_GENERAL_ERROR
    , rejOutputs = []
    , rejDelta = StateDelta []
    , rejReleases = []
    , rejReasons = []
    , rejCause = Just (CryptoCause F_SignFinal (CryptoFailed "boom"))
    }
  readIORef rows >>= assertEqual "one cause row, without a drain" 1

caseHmacSign :: IO ()
caseHmacSign = withBackend $ \be -> do
  (env, st) <- openSessionEnv
  table <- newAsyncTable 4
  enableAsyncSession table (ssId st)
  let rfcKey = BS.replicate 20 0x0b
      req = JobRequest
        { jrSession = ssId st
        , jrFunction = JobSign
        , jrWork = WorkCall (mkFixtureCallWork (ssId st)
            (Reservation "async-hmac-sign" [] Nothing Nothing)
            (EffectCrypto (FxSign (MechanismId 0x251)
              (Just (ObjectId 7)) BS.empty "Hi There")))
        , jrTicks = 1
        , jrCapacity = 32
        }
  Right j0 <- startFixtureJob table req
  runs <- newIORef (0 :: Int)
  let run fx = do
        modifyIORef' runs (+ 1)
        runEffect be (const (Just (KeyBytes rfcKey))) fx
  p <- pollJob run env table JobSign j0
  assertEqual "sign ready" PollReady p
  (del, ref) <- newCapture
  c <- completeJob env table JobSign j0 del (drainOne be)
  case c of
    CompleteDelivered (CompBytes bs) ->
      assertEqual "RFC 4231 case 1" rfc4231Case1 bs
    other -> assertFailure ("expected sign delivery, got " ++ show other)
  writes <- readIORef ref
  assertEqual "one frame"
    [BS.pack [0x01, 0x00, 0x00, 0x00, 0x20] <> rfc4231Case1] writes
  nRuns <- readIORef runs
  assertEqual "effect ran once" 1 nRuns
  _ <- pure (j0, table)
  pure ()

-- | A real digest reservation re-paired with a foreign effect refuses
-- at submit - before the engine runner could fire. The coherent
-- control drives exactly once first (the counter works), the
-- refusals add no runs and consume no ids, and a second coherent
-- submit lands on the next id.
caseCallMismatchEngine :: IO ()
caseCallMismatchEngine = withBackend $ \be -> do
  (env, st) <- openSessionEnv
  table <- newAsyncTable 4
  enableAsyncSession table (ssId st)
  (res, eff) <- planDigestJob env st
  cwGood <- case checkedCallWork (ssId st) res eff of
    Right c -> pure c
    Left mm -> assertFailure ("digest pair must check: " ++ show mm)
  let submit work = startJob table JobRequest
        { jrSession = ssId st
        , jrFunction = JobDigest
        , jrWork = work
        , jrTicks = 1
        , jrCapacity = 32
        }
  runs <- newIORef (0 :: Int)
  let run fx = do
        modifyIORef' runs (+ 1)
        runEffect be (const Nothing) fx
  control <- submit (WorkCall cwGood)
  j0 <- case control of
    Right j -> pure j
    Left deny -> assertFailure ("coherent submit refused: " ++ show deny)
  p <- pollJob run env table JobDigest j0
  assertEqual "control ready" PollReady p
  nRuns <- readIORef runs
  assertEqual "control ran once" 1 nRuns
  before <- tableStats table
  let bad fx = do
        r <- submit (WorkCall (mkFixtureCallWork (ssId st) res (EffectCrypto fx)))
        assertEqual ("refused: " ++ show fx) (Left StartIncompatibleWork) r
  -- Sign, verdict, message, feed, and allocation shapes against a
  -- digest reservation (the verdict and allocation shapes trip the
  -- holdability gate first, with the identical verdict).
  mapM_ bad
    [ FxSign (MechanismId 0x251) Nothing BS.empty "hello"
    , FxVerify (MechanismId 0x251) Nothing BS.empty "hello" "sig"
    , FxMessageSign (MechanismId 0x251) Nothing BS.empty "hello"
    , FxDigestFeed (EngineResourceId 3) "part"
    , FxDigestInit (MechanismId 0x250)
    ]
  after <- tableStats table
  assertEqual "refusals consume nothing" before after
  nRuns2 <- readIORef runs
  assertEqual "refusals ran nothing" 1 nRuns2
  control2 <- submit (WorkCall cwGood)
  case control2 of
    Right _ -> pure ()
    Left deny -> assertFailure ("second coherent submit refused: " ++ show deny)
  (_, _, nextAfter) <- tableStats table
  let (_, _, nextBefore) = before
  assertEqual "second submit takes the next id" (nextBefore + 1) nextAfter

-- ---------------------------------------------------------------------------
-- S5b: async FFI surface
-- ---------------------------------------------------------------------------

caseRvPins :: IO ()
caseRvPins = do
  assertEqual "PENDING" 0x204 (returnCodeToRV CKR_PENDING)
  assertEqual "ASYNC_NOT_SUPPORTED" 0x205 (returnCodeToRV CKR_SESSION_ASYNC_NOT_SUPPORTED)
  assertEqual "CANCELED" 0x50 (returnCodeToRV CKR_FUNCTION_CANCELED)
  assertEqual "HOST_MEMORY" 0x02 (returnCodeToRV CKR_HOST_MEMORY)

-- ---------------------------------------------------------------------------
-- Jobs of a session context
-- ---------------------------------------------------------------------------

-- | A context without a store, its session digest-initialized.
withDigestCtx :: (AsyncCtx -> IO a) -> IO a
withDigestCtx action = withBareCtx $ \ctx -> initDigestOn ctx >> action ctx

expectKat :: AsyncCtx -> JobId -> IO ()
expectKat ctx jid = withStruct 32 $ \(pS, pV) -> do
  completeAsync ctx JobDigest jid pS >>= assertEqual "complete ok" rvOK
  readField pS offVersion >>= assertEqual "version" 1
  readField pS offValueLen >>= assertEqual "length" 32
  readBytes pV 32 >>= assertEqual "KAT bytes" sha256Abc

-- | A completion that is refused and leaves the caller's struct alone.
expectRefusedComplete :: AsyncCtx -> JobFunction -> JobId -> IO ()
expectRefusedComplete ctx function jid = withStruct 32 $ \(pS, pV) -> do
  completeAsync ctx function jid pS >>= assertEqual "complete refused" rvBad
  assertCanaryStruct "refused struct intact" pS
  assertCanaryBuf "refused buffer intact" pV 32

caseJobDigestFlow :: IO ()
caseJobDigestFlow = withDigestCtx $ \ctx -> do
  jid <- submitDigest ctx "abc" 32 2
  liveCount ctx >>= assertEqual "one live job" 1
  withStruct 32 $ \(pS, pV) -> do
    pollAsync ctx JobDigest jid >>= assertEqual "poll 1 pending" rvPending
    assertCanaryStruct "poll-pending struct intact" pS
    assertCanaryBuf "poll-pending buffer intact" pV 32
    completeAsync ctx JobDigest jid pS >>= assertEqual "complete-while-pending" rvPending
    assertCanaryStruct "pending-complete struct intact" pS
    assertCanaryBuf "pending-complete buffer intact" pV 32
    pollAsync ctx JobDigest jid >>= assertEqual "poll 2 ready" rvOK
    assertCanaryStruct "drive writes nothing" pS
    completeAsync ctx JobDigest jid pS >>= assertEqual "complete ok" rvOK
    readField pS offVersion >>= assertEqual "version" 1
    readField pS offValueLen >>= assertEqual "length" 32
    readField pS offObject >>= assertEqual "hObject zero" 0
    readField pS offObject2 >>= assertEqual "hAdditional zero" 0
    readBytes pV 32 >>= assertEqual "FIPS 180-4 digest of abc" sha256Abc
  liveCount ctx >>= assertZero "live_handles" "job retired on delivery"
  pollAsync ctx JobDigest jid >>= assertEqual "poll-after-deliver refused" rvBad
  completeAsync ctx JobDigest jid nullPtr >>= assertEqual "double complete refused" rvBad

caseJobWrongFunction :: IO ()
caseJobWrongFunction = withDigestCtx $ \ctx -> do
  jid <- submitDigest ctx "abc" 32 1
  pollAsync ctx JobSign jid >>= assertEqual "wrong poller refused" rvBad
  expectRefusedComplete ctx JobSign jid
  -- The job is intact: the correct flow still delivers KAT bytes.
  pollAsync ctx JobDigest jid >>= assertEqual "correct poll ready" rvOK
  expectKat ctx jid

caseJobCancel :: IO ()
caseJobCancel = withDigestCtx $ \ctx -> do
  jid <- submitDigest ctx "abc" 32 5
  cancelAsync ctx jid >>= assertEqual "cancel ok" rvOK
  liveCount ctx >>= assertZero "live_handles" "job retired on cancel"
  expectRefusedComplete ctx JobDigest jid
  pollAsync ctx JobDigest jid >>= assertEqual "poll-after-cancel refused" rvBad
  cancelAsync ctx jid >>= assertEqual "double cancel refused" rvBad

-- | Run two actions at once; both must end within the backstop.
race2 :: String -> IO a -> IO a -> IO (a, a)
race2 what left right = do
  go <- newEmptyMVar
  outs <- forM [left, right] $ \act -> do
    out <- newEmptyMVar
    _ <- forkIO (takeMVar go >> act >>= putMVar out)
    pure out
  replicateM_ 2 (putMVar go ())
  mapM (joinBounded what) outs >>= \case
    [a, b] -> pure (a, b)
    _ -> assertFailure "two racers report"

-- | Two threads cancel the same pending job. Exactly one wins with OK;
-- the loser is typed: refused when the job had already left the
-- context, the cancel code when it meets the canceled job. The second
-- answer exists only in this race.
caseJobCancelRace :: IO ()
caseJobCancelRace = withDigestCtx $ \ctx -> do
  jid <- submitDigest ctx "abc" 32 5
  (rv1, rv2) <- race2 "cancel racer" (cancelAsync ctx jid) (cancelAsync ctx jid)
  assertBool "exactly one winner" ((rv1 == rvOK) /= (rv2 == rvOK))
  let loser = if rv1 == rvOK then rv2 else rv1
  assertBool "loser typed" (loser `elem` [rvBad, CULong 0x50])
  liveCount ctx >>= assertZero "live_handles" "job retired once"

-- | Two threads complete the same ready job into disjoint canary
-- structs. Delivery happens exactly once - one struct lands KAT
-- bytes, the other is untouched - and both return codes are typed
-- (a second OK reports an already-delivered job and writes
-- nothing). The job retires once.
caseJobCompleteRace :: IO ()
caseJobCompleteRace = withDigestCtx $ \ctx -> do
  jid <- submitDigest ctx "abc" 32 1
  pollAsync ctx JobDigest jid >>= assertEqual "ready" rvOK
  withStruct 32 $ \(pS1, pV1) -> withStruct 32 $ \(pS2, pV2) -> do
    (rv1, rv2) <- race2 "complete racer"
      (completeAsync ctx JobDigest jid pS1) (completeAsync ctx JobDigest jid pS2)
    assertBool "codes typed" (all (`elem` [rvOK, rvBad]) [rv1, rv2])
    assertBool "a winner" (rv1 == rvOK || rv2 == rvOK)
    d1 <- delivered pS1 pV1
    d2 <- delivered pS2 pV2
    assertBool "delivery exactly once" (d1 /= d2)
    when (rv1 == rvBad) (intact pS1 pV1)
    when (rv2 == rvBad) (intact pS2 pV2)
  liveCount ctx >>= assertZero "live_handles" "job retired once"
  where
    delivered pS pV = do
      ver <- readField pS offVersion
      len <- readField pS offValueLen
      bytes <- readBytes pV 32
      pure (ver == CULong 1 && len == CULong 32 && bytes == sha256Abc)
    intact pS pV = do
      assertCanaryStruct "refused loser struct intact" pS
      assertCanaryBuf "refused loser buffer intact" pV 32

caseJobRefusals :: IO ()
caseJobRefusals = withBareCtx $ \ctx -> do
  submitAsync ctx JobSign "abc" 64 1 >>= assertEqual "uninit sign refused" (Left rvGeneral)
  initDigestOn ctx
  submitAsync ctx JobDigest "abc" 0 1 >>= assertEqual "zero cap" (Left rvBad)
  liveCount ctx >>= assertZero "live_handles" "refusals admit nothing"
  -- Fill the table (8 live): the 9th refuses with host-memory.
  replicateM_ 8 (submitDigest ctx "abc" 32 5)
  submitAsync ctx JobDigest "abc" 32 1
    >>= assertEqual "9th start host-memory" (Left rvHostMem)
  liveCount ctx >>= assertEqual "8 live" 8

caseJobProbe :: IO ()
caseJobProbe = withDigestCtx $ \ctx -> do
  jid <- submitDigest ctx "abc" 32 2
  allocaBytes structSize $ \(pS :: Ptr AsyncData) -> do
    pokeArray (castPtr pS) (replicate structSize (0xA5 :: Word8))
    pokeByteOff pS offValue (nullPtr :: Ptr Word8)
    pokeByteOff pS offValueLen (CULong 0)
    completeAsync ctx JobDigest jid pS >>= assertEqual "probe while pending" rvPending
    readField pS offValueLen >>= assertEqual "probe-pending length intact" 0
    pollAsync ctx JobDigest jid >>= assertEqual "poll 1 pending" rvPending
    pollAsync ctx JobDigest jid >>= assertEqual "poll 2 ready" rvOK
    completeAsync ctx JobDigest jid pS >>= assertEqual "probe ready sizes" rvOK
    readField pS offValueLen >>= assertEqual "probe reports need" 32
  -- The probe consumed nothing: a real complete still delivers.
  expectKat ctx jid

caseJobShort :: IO ()
caseJobShort = withDigestCtx $ \ctx -> do
  jid <- submitDigest ctx "abc" 32 1
  pollAsync ctx JobDigest jid >>= assertEqual "ready" rvOK
  withStruct 8 $ \(pS, pV) -> do
    completeAsync ctx JobDigest jid pS >>= assertEqual "short sizes" rvShort
    readField pS offValueLen >>= assertEqual "need reported" 32
    assertCanaryBuf "short buffer intact" pV 8
  expectKat ctx jid

caseJobDriveError :: IO ()
caseJobDriveError = withDigestCtx $ \ctx -> do
  jid <- submitDigest ctx "abc" 32 1
  -- Invalidate the planned revision before the drive poll.
  invalidateSession (acEnv ctx) (acSession ctx)
  pollAsync ctx JobDigest jid >>= assertEqual "stale drive fails typed" rvGeneral
  liveCount ctx >>= assertZero "live_handles" "error path retires the job"
  pollAsync ctx JobDigest jid >>= assertEqual "late poll refused" rvBad
  expectRefusedComplete ctx JobDigest jid

caseJobDrain :: IO ()
caseJobDrain = do
  ctx <- openCtx Nothing
  initDigestOn ctx
  mapM_ (submitDigest ctx "abc" 32) [5, 1]
  liveCount ctx >>= assertEqual "2 live" 2
  closeCtx ctx
  liveCount ctx >>= assertZero "live_handles" "drained"
  tableStats (acTable ctx) >>= assertEqual "both jobs canceled" (0, 2, 2)

-- | Two digest-initialized contexts on one store and a job that the
-- first one detached.
withTwoCtx :: (AsyncCtx -> AsyncCtx -> Word64 -> IO ()) -> IO ()
withTwoCtx action = bracket (snd <$> homeStore) storeClose $ \store ->
  withStoreCtx store $ \ctxB -> withStoreCtx store $ \ctxA -> do
    mapM_ initDigestOn [ctxA, ctxB]
    pid <- submitDetached ctxA
    action ctxA ctxB pid

-- | The other context's join survives a close: its attachment, live
-- job, reverse entry and KAT delivery. The closing context retires
-- only its own attachments.
caseJobCloseOneKeepsOther :: IO ()
caseJobCloseOneKeepsOther = bracket (snd <$> homeStore) storeClose $ \store ->
  withStoreCtx store $ \ctxB -> do
    pid <- withStoreCtx store $ \ctxA -> do
      mapM_ initDigestOn [ctxA, ctxB]
      pid <- submitDetached ctxA
      assertEqual "persistent id" 1 pid
      jid <- joinAsync ctxB JobDigest pid 32 >>= either (assertFailure . show) pure
      active ctxB pid jid
      pure pid
    dcB <- ctxDetach ctxB
    jid <- inspectAttachment dcB pid >>= \case
      Just (AvActive j) -> pure j
      other -> assertFailure ("B lost its attachment: " ++ show other)
    active ctxB pid jid
    liveCount ctxB >>= assertEqual "B job survives" 1
    pollAsync ctxB JobDigest jid >>= assertEqual "B ready" rvOK
    expectKat ctxB jid
    liveCount ctxB >>= assertZero "live_handles" "B job retired"
  where
    active ctx pid jid = do
      dc <- ctxDetach ctx
      inspectAttachment dc pid >>= assertEqual "B active" (Just (AvActive jid))
      inspectReverse dc (asyncTableId (acTable ctx)) jid
        >>= assertEqual "B reverse resolves" (Just pid)

-- | Two contexts on one store race the same persistent id: exactly one
-- join goes live, the loser reports OPERATION_ACTIVE, and the winner
-- delivers KAT bytes.
caseJobJoinRace :: IO ()
caseJobJoinRace = withTwoCtx $ \ctxA ctxB pid -> do
  outs <- race2 "join racer"
    (joinAsync ctxA JobDigest pid 32) (joinAsync ctxB JobDigest pid 32)
  (ctxW, jid) <- case outs of
    (Right j, Left rv) | rv == rvActive -> pure (ctxA, j)
    (Left rv, Right j) | rv == rvActive -> pure (ctxB, j)
    other -> assertFailure ("race must split joined/active, got " ++ show other)
  (+) <$> liveCount ctxA <*> liveCount ctxB >>= assertEqual "one live job total" 1
  pollAsync ctxW JobDigest jid >>= assertEqual "winner ready" rvOK
  expectKat ctxW jid


caseSinkShapes :: IO ()
caseSinkShapes = do
  -- Byte completion lands payload + length, zeroing handles.
  withStruct 4 $ \(pS, pV) -> do
    pokeCompletion pS (CompBytes "ab")
    len <- readField pS offValueLen
    ver <- readField pS offVersion
    o1 <- readField pS offObject
    o2 <- readField pS offObject2
    assertEqual "length" (CULong 2) len
    assertEqual "version" (CULong 1) ver
    assertEqual "hObject" (CULong 0) o1
    assertEqual "hAdditional" (CULong 0) o2
    out <- readBytes pV 2
    assertEqual "payload" "ab" out
    rest <- peekArray 2 (pV `plusPtr` 2 :: Ptr Word8)
    assertEqual "tail canary" [0xA5, 0xA5] rest
  -- One-handle completion lands the handle; value bytes stay canary.
  withStruct 4 $ \(pS, pV) -> do
    pokeCompletion pS (CompOneHandle (ExternalHandle 7))
    o1 <- readField pS offObject
    o2 <- readField pS offObject2
    len <- readField pS offValueLen
    assertEqual "hObject" (CULong 7) o1
    assertEqual "hAdditional" (CULong 0) o2
    assertEqual "length zero" (CULong 0) len
    assertCanaryBuf "value canary" pV 4
  -- Two-handle completion lands both handles.
  withStruct 4 $ \(pS, pV) -> do
    pokeCompletion pS (CompTwoHandles (ExternalHandle 3) (ExternalHandle 9))
    o1 <- readField pS offObject
    o2 <- readField pS offObject2
    assertEqual "hObject" (CULong 3) o1
    assertEqual "hAdditional" (CULong 9) o2
    assertCanaryBuf "value canary" pV 4
  -- Sizing poke writes the length only.
  withStruct 4 $ \(pS, pV) -> do
    pokeNeed pS 32
    len <- readField pS offValueLen
    assertEqual "need" (CULong 32) len
    assertCanaryBuf "value canary" pV 4

