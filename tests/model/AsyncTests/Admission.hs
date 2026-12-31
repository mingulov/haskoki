{- | AsyncTests Admission: submit, gate and plan admission.
-}
{-# LANGUAGE OverloadedStrings #-}
module AsyncTests.Admission
  ( caseCompletionKeepsUnrelatedSlot
  , caseCallMismatchRefused
  , caseCallSessionRefused
  , caseLegacyUnsteppedAdmitted
  , caseSubmitUnsteppedRefused
  , caseFixtureAdmitsUnstepped
  , caseOuterSignUnderDigestRefused
  , caseOuterDigestUnderSignRefused
  , caseOuterCallUnderKeyRefused
  , caseOuterKeyUnderCallRefused
  , caseRealPlansSubmitFirstTry
  , caseFirstTest
  , caseCancelWins
  , caseCompleteWins
  , caseSessionGate
  , caseDriveError
  , caseCodecRoundTrip
  , caseCodecAdversarial
  ) where

import qualified Data.ByteString as BS
import Data.IORef
  ( IORef
  , newIORef
  , readIORef
  )
import qualified Data.Map.Strict as Map
import Test.Tasty.HUnit
  ( assertEqual
  , assertFailure
  )

import OwnershipCounters (assertZero)
import Haskoki.Attribute (AttributeType (..), AttributeValue (..))
import Haskoki.CallWork (checkedCallWork, mkFixtureCallWork)
import Haskoki.Model
  ( HandleBinding (..)
  , Model (..)
  , ObjectState (..)
  , SessionState (..)
  , addToken
  , emptyModel
  , lookupSession
  )
import Haskoki.Object (encodeHandle)
import Haskoki.Operation
  ( CryptoEffect (..)
  , CryptoError (..)
  , CryptoResult (..)
  )
import Haskoki.Operation.Codec (encodeInitInput)
import Haskoki.Operation.KeyManagement
  ( KeyPlan (..)
  , aesKeyGenMech
  , planGenerateKey
  , planGenerateKeyPair
  )
import Haskoki.Operation.Kem (mlKemKeyPairGenMech)
import Haskoki.Operation.State
  ( CipherDir (..)
  , OpAuth (..)
  , SlotKind (..)
  , insertOp
  , lookupSingle
  , mkActiveSign
  , mkSlotCommon
  )
import Haskoki.Outcome
  ( CryptoStep (..)
  , DeltaOp (..)
  , EffectRequest (..)
  , EngineResult (..)
  , PlanResult (..)
  , PreparedCommit (..)
  , Reservation (..)
  , StateDelta (..)
  )
import Haskoki.Output (maxOutputBytes)
import Haskoki.Registry (MechanismId (..), Operation (..))
import Haskoki.Request
  ( DecodedRequest (..)
  , FunctionId (..)
  , InitFunction (..)
  , OutputIntent (..)
  , OutputRegion (..)
  , Request (..)
  )
import Haskoki.Rules (defaultRules)
import Haskoki.Runtime.Async
  ( CompleteOutcome (..)
  , Completion (..)
  , Delivery (..)
  , JobFunction (..)
  , JobRequest (..)
  , JobView (..)
  , AsyncWork (..)
  , PollOutcome (..)
  , CancelOutcome (..)
  , StartDeny (..)
  , TerminalState (..)
  , AsyncTable
  , cancelJob
  , completeJob
  , decodeCompletion
  , enableAsyncSession
  , encodeCompletion
  , inspectJob
  , newAsyncTable
  , pollJob
  , startFixtureJob
  , startJob
  , tableStats
  )
import Haskoki.Runtime.Lifecycle (Env)
import Haskoki.Transition (finishEffect, planCall, planDecoded, publishDelta)
import Haskoki.Types
  ( EngineResourceId (..)
  , ExternalHandle (..)
  , JobId (..)
  , ObjectId (..)
  , Pkcs11Version (..)
  , ReturnCode (..)
  , Revision (..)
  , SessionId (..)
  , SlotId (..)
  )
import AsyncTests.Fixtures

-- | Plan a real sign one-shot on a pure model: token, session, a
-- public key, a decoded sign init, and the one-shot over it. The
-- returned reservation is planner-pinned (stepped).
realSignPlan :: IO (SessionId, Reservation, CryptoEffect)
realSignPlan = do
  let m0 = addToken emptyModel (SlotId 0)
      sid = SessionId 1
      h = ExternalHandle 70
      oid = ObjectId 9
  m1 <- case planCall defaultRules m0
      (Request Pkcs11_3_2 F_OpenSession Nothing Nothing "slot=0,rw" []) of
    Immediate pc -> case publishDelta m0 (pcDelta pc) of
      Left fault -> assertFailure ("open delta fault: " ++ show fault)
      Right m' -> pure m'
    other -> assertFailure ("open failed: " ++ show other)
  let ost = ObjectState
        { osId = oid
        , osRevision = Revision 1
        , osAttrs = Map.fromList [(AttrClass, ValULong 4), (AttrPrivate, ValBool False)]
        , osOwner = Nothing
        , osSlot = SlotId 0
        }
      mK = m1
        { mObjects = Map.insert oid ost (mObjects m1)
        , mHandles = Map.insert h (HandleBinding oid) (mHandles m1)
        }
  m2 <- case planDecoded defaultRules mK
      (DRInit sid InitSign (Just h) (MechanismId 0x251) [OpSign] False BS.empty) of
    Immediate pc -> case publishDelta mK (pcDelta pc) of
      Left fault -> assertFailure ("sign init delta fault: " ++ show fault)
      Right m' -> pure m'
    other -> assertFailure ("sign init did not persist: " ++ show other)
  case planCall defaultRules m2
      (Request Pkcs11_3_2 F_Sign (Just sid) Nothing "hello"
        [RegionBytes "sig" (IntentBuffer 64)]) of
    Execute res (EffectCrypto fx) -> pure (sid, res, fx)
    other -> assertFailure ("sign one-shot did not execute: " ++ show other)

realDigestPlan :: IO (SessionId, Reservation, CryptoEffect)
realDigestPlan = do
  let m0 = addToken emptyModel (SlotId 0)
      sid = SessionId 1
      rid = EngineResourceId 41
  m1 <- case planCall defaultRules m0
      (Request Pkcs11_3_2 F_OpenSession Nothing Nothing "slot=0,rw" []) of
    Immediate pc -> case publishDelta m0 (pcDelta pc) of
      Left fault -> assertFailure ("open delta fault: " ++ show fault)
      Right m' -> pure m'
    other -> assertFailure ("open failed: " ++ show other)
  -- A one-shot digest needs an initialized digest slot (without it
  -- the planner rejects with CKR_OPERATION_NOT_INITIALIZED): init
  -- plans Execute, the hand Resource answer records the stream,
  -- publishDelta seats it.
  m2 <- case planCall defaultRules m1
      (Request Pkcs11_3_2 F_DigestInit (Just sid) Nothing
        (encodeInitInput (MechanismId 0x250) [] False BS.empty) []) of
    Execute resI (EffectCrypto _) ->
      case finishEffect defaultRules m1 resI (EngineOkResource rid) of
        Left rej -> assertFailure ("init finish rejected: " ++ show rej)
        Right pc -> case publishDelta m1 (pcDelta pc) of
          Left fault -> assertFailure ("init delta fault: " ++ show fault)
          Right m' -> pure m'
    other -> assertFailure ("init did not plan execute: " ++ show other)
  case planCall defaultRules m2
      (Request Pkcs11_3_2 F_Digest (Just sid) Nothing "abc"
        [RegionBytes "digest" (IntentBuffer 64)]) of
    Execute res (EffectCrypto fx) -> pure (sid, res, fx)
    other -> assertFailure ("digest one-shot did not execute: " ++ show other)

-- | Re-pin a stepped reservation's function/slot pair.
repin :: (CryptoStep -> CryptoStep) -> Reservation -> Reservation
repin f res = res { resStep = fmap f (resStep res) }

-- | A completion publishes only its own slot's change: an
-- unrelated slot installed while the job pended (a sync init
-- racing an async completion) survives the publish.
caseCompletionKeepsUnrelatedSlot :: IO ()
caseCompletionKeepsUnrelatedSlot = do
  let m0 = addToken emptyModel (SlotId 0)
      sid = SessionId 1
      rid = EngineResourceId 41
  m1 <- case planCall defaultRules m0
      (Request Pkcs11_3_2 F_OpenSession Nothing Nothing "slot=0,rw" []) of
    Immediate pc -> case publishDelta m0 (pcDelta pc) of
      Left fault -> assertFailure ("open delta fault: " ++ show fault)
      Right m' -> pure m'
    other -> assertFailure ("open failed: " ++ show other)
  m2 <- case planCall defaultRules m1
      (Request Pkcs11_3_2 F_DigestInit (Just sid) Nothing
        (encodeInitInput (MechanismId 0x250) [] False BS.empty) []) of
    Execute resI (EffectCrypto _) ->
      case finishEffect defaultRules m1 resI (EngineOkResource rid) of
        Left rej -> assertFailure ("init finish rejected: " ++ show rej)
        Right pc -> case publishDelta m1 (pcDelta pc) of
          Left fault -> assertFailure ("init delta fault: " ++ show fault)
          Right m' -> pure m'
    other -> assertFailure ("init did not plan execute: " ++ show other)
  res <- case planCall defaultRules m2
      (Request Pkcs11_3_2 F_Digest (Just sid) Nothing "abc"
        [RegionBytes "digest" (IntentBuffer 64)]) of
    Execute r (EffectCrypto _) -> pure r
    other -> assertFailure ("digest one-shot did not execute: " ++ show other)
  -- Meanwhile the same session installs an unrelated sign slot.
  st2 <- case lookupSession m2 sid of
    Just st -> pure st
    Nothing -> assertFailure "session missing at submit"
  let signOp = mkActiveSign
        (mkSlotCommon (MechanismId 0x108) OpSign Nothing BS.empty AuthNone)
      ops3 = insertOp signOp (ssOps st2)
  m3 <- case publishDelta m2 (StateDelta [DeltaSetSessionOps sid ops3]) of
    Left fault -> assertFailure ("unrelated delta fault: " ++ show fault)
    Right m' -> pure m'
  pc <- case finishEffect defaultRules m3 res (EngineOkBytes "digest-bytes") of
    Left rej -> assertFailure ("digest finish rejected: " ++ show rej)
    Right p -> pure p
  m4 <- case publishDelta m3 (pcDelta pc) of
    Left fault -> assertFailure ("finish delta fault: " ++ show fault)
    Right m' -> pure m'
  case lookupSession m4 sid of
    Nothing -> assertFailure "session missing after finish"
    Just st4 -> case lookupSingle (ssOps st4) SlotSign of
      Nothing -> assertFailure "completion wiped the unrelated sign slot"
      Just _ -> pure ()

-- | A real signing reservation paired with a foreign effect - digest,
-- cipher, verify, message, feed, allocation, consume, or key
-- allocation - refuses at submit with no id consumed and the table
-- untouched (the verdict and allocation shapes trip the holdability
-- gate first, with the identical verdict); so do a re-pinned wrong
-- slot and a function with no finishing leg. The real pair itself
-- still submits (over-refusal guard), taking the unconsumed
-- first id.
caseCallMismatchRefused :: IO ()
caseCallMismatchRefused = do
  (sid, res, fxSign) <- realSignPlan
  table <- newAsyncTable 8
  enableAsyncSession table sid
  before <- tableStats table
  let bad fxs = mapM_ check fxs
        where
          check fx = do
            r <- startJob table JobRequest
              { jrSession = sid
              , jrFunction = JobSign
              , jrWork = WorkCall (mkFixtureCallWork sid res (EffectCrypto fx))
              , jrTicks = 1
              , jrCapacity = 64
              }
            assertEqual ("refused: " ++ show fx) (Left StartIncompatibleWork) r
  bad
    [ FxDigest (MechanismId 0x250) "hello"
    , FxCipher DirDecrypt (MechanismId 0x1082) Nothing BS.empty "0123456789abcdef"
    , FxVerify (MechanismId 0x251) Nothing BS.empty "hello" "sig"
    , FxMessageSign (MechanismId 0x251) Nothing BS.empty "hello"
    , FxDigestFeed (EngineResourceId 3) "part"
    , FxDigestInit (MechanismId 0x250)
    , FxDigestConsume (EngineResourceId 3)
    , FxGenerateKey (MechanismId 0x1082) BS.empty "genargs"
    ]
  let wrongSlot = repin (\s -> s { csKind = SlotDigest }) res
  rSlot <- startJob table JobRequest
    { jrSession = sid
    , jrFunction = JobSign
    , jrWork = WorkCall (mkFixtureCallWork sid wrongSlot (EffectCrypto fxSign))
    , jrTicks = 1
    , jrCapacity = 64
    }
  assertEqual "wrong slot refused" (Left StartIncompatibleWork) rSlot
  let noLeg = repin (\s -> s { csFunction = F_SignInit }) res
  rLeg <- startJob table JobRequest
    { jrSession = sid
    , jrFunction = JobSign
    , jrWork = WorkCall (mkFixtureCallWork sid noLeg (EffectCrypto fxSign))
    , jrTicks = 1
    , jrCapacity = 64
    }
  assertEqual "legless function refused" (Left StartIncompatibleWork) rLeg
  after <- tableStats table
  assertEqual "refusals consume nothing" before after
  let (_, _, next0) = before
  cwGood <- case checkedCallWork sid res (EffectCrypto fxSign) of
    Right c -> pure c
    Left mm -> assertFailure ("real pair must check: " ++ show mm)
  goodReal <- startJob table JobRequest
    { jrSession = sid
    , jrFunction = JobSign
    , jrWork = WorkCall cwGood
    , jrTicks = 1
    , jrCapacity = 64
    }
  assertEqual "real pair takes the first id" (Right (JobId next0)) goodReal

-- | A coherent pair submitted under a session that is async-enabled
-- but NOT the step's session refuses as incompatible work (the
-- enablement gate is not what fires: the other session is enabled).
caseCallSessionRefused :: IO ()
caseCallSessionRefused = do
  (sid, res, fx) <- realSignPlan
  let other = SessionId 2
  table <- newAsyncTable 8
  enableAsyncSession table sid
  enableAsyncSession table other
  before <- tableStats table
  r <- startJob table JobRequest
    { jrSession = other
    , jrFunction = JobSign
    , jrWork = WorkCall (mkFixtureCallWork other res (EffectCrypto fx))
    , jrTicks = 1
    , jrCapacity = 64
    }
  assertEqual "mismatched session refused" (Left StartIncompatibleWork) r
  after <- tableStats table
  assertEqual "refusal consumes nothing" before after

-- | Legacy unstepped fixtures still submit through the named
-- fixture entrypoint (even a key-management effect on call work
-- admits here - holdability is the only content check, and it
-- passes).
caseLegacyUnsteppedAdmitted :: IO ()
caseLegacyUnsteppedAdmitted = do
  table <- newAsyncTable 8
  enableAsyncSession table sid1
  -- Normal submit refuses this triple (see the checked-submission subgroup); only the named fixture entrypoint admits it.
  r <- startFixtureJob table JobRequest
    { jrSession = sid1
    , jrFunction = JobSign
    , jrWork = WorkCall (mkFixtureCallWork sid1
        (Reservation "legacy-blind" [] Nothing Nothing)
        (EffectCrypto (FxGenerateKey (MechanismId 0x1082) BS.empty "genargs")))
    , jrTicks = 1
    , jrCapacity = 64
    }
  case r of
    Right _ -> pure ()
    Left deny -> assertFailure ("legacy submit refused: " ++ show deny)

-- ---------------------------------------------------------------------------
-- Checked submission: sealed executable call work
-- ---------------------------------------------------------------------------

-- | Refusal probe: the would-be first id is unknown to both poll
-- and complete under every refused function, and the probes move
-- neither the runner nor the sink. An admission would table a job
-- at exactly this id, so 'PollUnknown'/'CompleteUnknown' prove the
-- refusal consumed nothing; the zero reads after them confirm the
-- probes themselves are side-effect free.
assertRefusalsUnknown :: AsyncTable -> Env -> [JobFunction] -> Int
  -> IORef Int -> Delivery -> IO ()
assertRefusalsUnknown table env funcs next0 runs del =
  mapM_ probe funcs
  where
    probe func = do
      p <- pollJob (countingRunner runs) env table func (JobId next0)
      assertEqual ("refused id polls unknown: " ++ show func) PollUnknown p
      c <- completeJob env table func (JobId next0) del (\_ -> pure ())
      assertEqual ("refused id completes unknown: " ++ show func)
        CompleteUnknown c

controlFixtureDrives :: AsyncTable -> Env -> SessionId -> IORef Int -> Capture -> IO ()
controlFixtureDrives table env sid runs cap = do
  let del = captureDelivery 64 cap
  Right jid <- startFixtureJob table (signRequest sid 1)
  p <- pollJob (countingRunner runs) env table JobSign jid
  assertEqual "control ready" PollReady p
  c <- completeJob env table JobSign jid del (\_ -> pure ())
  case c of
    CompleteDelivered (CompBytes bs) ->
      assertEqual "control delivers the canned bytes" cannedSig bs
    other -> assertFailure ("expected delivery, got " ++ show other)
  assertEqual "control ran once" 1 =<< readIORef runs
  assertWrites "control wrote one frame" cap [goldenBytes]
  -- Sizing liveness: a short delivery reports its need, proving the
  -- 'capNeeded' counter the refusal cases assert empty actually moves.
  capS <- newCapture
  let delS = captureDelivery 1 capS
  Right jidS <- startFixtureJob table (signRequest sid 1)
  pS <- pollJob (countingRunner runs) env table JobSign jidS
  assertEqual "sizing control ready" PollReady pS
  cS <- completeJob env table JobSign jidS delS (\_ -> pure ())
  case cS of
    CompleteShort need ->
      assertEqual "sizing reports the payload need" 64 need
    other -> assertFailure ("expected short, got " ++ show other)
  assertEqual "sizing counter moves" [64] =<< readIORef (capNeeded capS)
  assertWrites "short delivery writes nothing" capS []
  _ <- cancelJob table jidS
  pure ()

caseSubmitUnsteppedRefused :: IO ()
caseSubmitUnsteppedRefused = do
  (table, env) <- mkTable
  (sid, res, fxSign) <- realSignPlan
  assertEqual "plan session is the table session" sid1 sid
  runs <- newIORef (0 :: Int)
  cap <- newCapture
  let del = captureDelivery 64 cap
  before <- tableStats table
  let bad resBad effBad tag = do
        r <- startJob table JobRequest
          { jrSession = sid
          , jrFunction = JobSign
          , jrWork = WorkCall (mkFixtureCallWork sid resBad effBad)
          , jrTicks = 1
          , jrCapacity = 64
          }
        assertEqual ("refused: " ++ tag) (Left StartIncompatibleWork) r
  bad (Reservation "legacy-blind" [] Nothing Nothing)
    (EffectCrypto (FxGenerateKey (MechanismId 0x1082) BS.empty "genargs"))
    "unstepped key-mgmt effect"
  bad (Reservation "legacy-sign" [] Nothing Nothing)
    (EffectCrypto (FxSign (MechanismId 0x251) Nothing BS.empty "hello"))
    "unstepped sign effect"
  bad (Reservation "legacy-digest" [] Nothing Nothing)
    (EffectCrypto (FxDigest (MechanismId 0x250) "abc"))
    "unstepped digest effect"
  after <- tableStats table
  assertEqual "refusals consume nothing" before after
  let (_, _, next0) = before
  assertRefusalsUnknown table env [JobSign] next0 runs del
  assertEqual "runner never fired" 0 =<< readIORef runs
  assertEqual "sink never written" [] =<< writesOf cap
  assertEqual "sink never sized" [] =<< readIORef (capNeeded cap)
  cwGood <- case checkedCallWork sid res (EffectCrypto fxSign) of
    Right c -> pure c
    Left mm -> assertFailure ("real pair must check: " ++ show mm)
  Right jid <- startJob table JobRequest
    { jrSession = sid
    , jrFunction = JobSign
    , jrWork = WorkCall cwGood
    , jrTicks = 1
    , jrCapacity = 64
    }
  assertEqual "real pair takes the first id" (JobId next0) jid
  _ <- cancelJob table jid
  controlFixtureDrives table env sid runs cap
  (liveEnd, _, _) <- tableStats table
  assertZero "live_jobs" "refusals table no live jobs" liveEnd

caseFixtureAdmitsUnstepped :: IO ()
caseFixtureAdmitsUnstepped = do
  (table, env) <- mkTable
  runs <- newIORef (0 :: Int)
  cap <- newCapture
  let del = captureDelivery 64 cap
      req resBad effBad = JobRequest
        { jrSession = sid1
        , jrFunction = JobSign
        , jrWork = WorkCall (mkFixtureCallWork sid1 resBad effBad)
        , jrTicks = 1
        , jrCapacity = 64
        }
  Right j0 <- startFixtureJob table
    (req (Reservation "legacy-blind" [] Nothing Nothing)
      (EffectCrypto (FxGenerateKey (MechanismId 0x1082) BS.empty "genargs")))
  Right j1 <- startFixtureJob table
    (req (Reservation "legacy-sign" [] Nothing Nothing)
      (EffectCrypto (FxSign (MechanismId 0x251) Nothing BS.empty "hello")))
  assertEqual "fixture ids are consecutive" [JobId 0, JobId 1] [j0, j1]
  p <- pollJob (countingRunner runs) env table JobSign j0
  assertEqual "fixture ready" PollReady p
  c <- completeJob env table JobSign j0 del (\_ -> pure ())
  case c of
    CompleteDelivered (CompBytes bs) ->
      assertEqual "fixture delivers the canned bytes" cannedSig bs
    other -> assertFailure ("expected delivery, got " ++ show other)
  (live, term, next) <- tableStats table
  assertEqual "one driven, one live" (1, 1, 2) (live, term, next)
  _ <- cancelJob table j1
  assertEqual "entrypoint ran once" 1 =<< readIORef runs
  (liveEnd, _, _) <- tableStats table
  assertZero "live_jobs" "admission case leaves no live jobs" liveEnd

caseOuterSignUnderDigestRefused :: IO ()
caseOuterSignUnderDigestRefused = do
  (table, env) <- mkTable
  (sid, res, fxSign) <- realSignPlan
  assertEqual "plan session is the table session" sid1 sid
  runs <- newIORef (0 :: Int)
  cap <- newCapture
  let del = captureDelivery 64 cap
  before <- tableStats table
  cwGood <- case checkedCallWork sid res (EffectCrypto fxSign) of
    Right c -> pure c
    Left mm -> assertFailure ("real pair must check: " ++ show mm)
  r <- startJob table JobRequest
    { jrSession = sid
    , jrFunction = JobDigest
    , jrWork = WorkCall cwGood
    , jrTicks = 1
    , jrCapacity = 64
    }
  assertEqual "sign under digest refused" (Left StartIncompatibleWork) r
  after <- tableStats table
  assertEqual "refusal consumes nothing" before after
  let (_, _, next0) = before
  assertRefusalsUnknown table env [JobDigest] next0 runs del
  assertEqual "runner never fired" 0 =<< readIORef runs
  assertEqual "sink never written" [] =<< writesOf cap
  (dsid, dres, dfx) <- realDigestPlan
  assertEqual "digest plan session" sid1 dsid
  cwD <- case checkedCallWork dsid dres (EffectCrypto dfx) of
    Right c -> pure c
    Left mm -> assertFailure ("digest pair must check: " ++ show mm)
  Right jid <- startJob table JobRequest
    { jrSession = dsid
    , jrFunction = JobDigest
    , jrWork = WorkCall cwD
    , jrTicks = 1
    , jrCapacity = 64
    }
  assertEqual "digest pair takes the first id" (JobId next0) jid
  _ <- cancelJob table jid
  controlFixtureDrives table env sid runs cap
  (liveEnd, _, _) <- tableStats table
  assertZero "live_jobs" "refusals table no live jobs" liveEnd

caseOuterDigestUnderSignRefused :: IO ()
caseOuterDigestUnderSignRefused = do
  (table, env) <- mkTable
  (sid, res, fx) <- realDigestPlan
  assertEqual "plan session is the table session" sid1 sid
  runs <- newIORef (0 :: Int)
  cap <- newCapture
  let del = captureDelivery 64 cap
  before <- tableStats table
  cwGood <- case checkedCallWork sid res (EffectCrypto fx) of
    Right c -> pure c
    Left mm -> assertFailure ("real pair must check: " ++ show mm)
  r <- startJob table JobRequest
    { jrSession = sid
    , jrFunction = JobSign
    , jrWork = WorkCall cwGood
    , jrTicks = 1
    , jrCapacity = 64
    }
  assertEqual "digest under sign refused" (Left StartIncompatibleWork) r
  after <- tableStats table
  assertEqual "refusal consumes nothing" before after
  let (_, _, next0) = before
  assertRefusalsUnknown table env [JobSign] next0 runs del
  assertEqual "runner never fired" 0 =<< readIORef runs
  assertEqual "sink never written" [] =<< writesOf cap
  (ssid, sres, sfx) <- realSignPlan
  assertEqual "sign plan session" sid1 ssid
  cwS <- case checkedCallWork ssid sres (EffectCrypto sfx) of
    Right c -> pure c
    Left mm -> assertFailure ("sign pair must check: " ++ show mm)
  Right jid <- startJob table JobRequest
    { jrSession = ssid
    , jrFunction = JobSign
    , jrWork = WorkCall cwS
    , jrTicks = 1
    , jrCapacity = 64
    }
  assertEqual "sign pair takes the first id" (JobId next0) jid
  _ <- cancelJob table jid
  controlFixtureDrives table env sid runs cap
  (liveEnd, _, _) <- tableStats table
  assertZero "live_jobs" "refusals table no live jobs" liveEnd

caseOuterCallUnderKeyRefused :: IO ()
caseOuterCallUnderKeyRefused = do
  (env, m0, st) <- openEnvSession
  table <- newAsyncTable 8
  let sid = ssId st
  enableAsyncSession table sid
  (psid, res, fxSign) <- realSignPlan
  -- The plan pins its own session: enable it too, so the inner
  -- session check passes and only the outer gate fires.
  enableAsyncSession table psid
  runs <- newIORef (0 :: Int)
  cap <- newCapture
  let del = captureDelivery 64 cap
  before <- tableStats table
  cwGood <- case checkedCallWork psid res (EffectCrypto fxSign) of
    Right c -> pure c
    Left mm -> assertFailure ("real pair must check: " ++ show mm)
  let checkOuter func = do
        r <- startJob table JobRequest
          { jrSession = psid
          , jrFunction = func
          , jrWork = WorkCall cwGood
          , jrTicks = 1
          , jrCapacity = 64
          }
        assertEqual ("call under key refused: " ++ show func)
          (Left StartIncompatibleWork) r
  mapM_ checkOuter [JobGenKey, JobGenKeyPair]
  after <- tableStats table
  assertEqual "refusals consume nothing" before after
  let (_, _, next0) = before
  assertRefusalsUnknown table env [JobGenKey, JobGenKeyPair] next0 runs del
  assertEqual "runner never fired" 0 =<< readIORef runs
  assertEqual "sink never written" [] =<< writesOf cap
  (pw, fx) <- case planGenerateKey defaultRules m0 st aesKeyGenMech
      BS.empty (aesTmpl 32) of
    KeyEffect pw0 fx0 -> pure (pw0, fx0)
    other -> assertFailure ("genkey is not an effect: " ++ show other)
  Right jid <- startJob table JobRequest
    { jrSession = sid
    , jrFunction = JobGenKey
    , jrWork = WorkKey (keyReservation st "outer-control-genkey") pw fx
    , jrTicks = 1
    , jrCapacity = 9
    }
  assertEqual "key pair takes the first id" (JobId next0) jid
  _ <- cancelJob table jid
  controlFixtureDrives table env sid runs cap
  (liveEnd, _, _) <- tableStats table
  assertZero "live_jobs" "refusals table no live jobs" liveEnd

caseOuterKeyUnderCallRefused :: IO ()
caseOuterKeyUnderCallRefused = do
  (env, m0, st) <- openEnvSession
  table <- newAsyncTable 8
  let sid = ssId st
  enableAsyncSession table sid
  runs <- newIORef (0 :: Int)
  cap <- newCapture
  let del = captureDelivery 64 cap
  (pw1, fx1) <- case planGenerateKey defaultRules m0 st aesKeyGenMech
      BS.empty (aesTmpl 32) of
    KeyEffect pw0 fx0 -> pure (pw0, fx0)
    other -> assertFailure ("genkey is not an effect: " ++ show other)
  (pwP, fxP) <- case planGenerateKeyPair defaultRules m0 st
      mlKemKeyPairGenMech kemPubTmpl kemPrivTmpl of
    KeyEffect pw0 fx0 -> pure (pw0, fx0)
    other -> assertFailure ("genkeypair is not an effect: " ++ show other)
  before <- tableStats table
  let bad func work tag = do
        r <- startJob table JobRequest
          { jrSession = sid
          , jrFunction = func
          , jrWork = work
          , jrTicks = 1
          , jrCapacity = 17
          }
        assertEqual ("refused: " ++ tag) (Left StartIncompatibleWork) r
      key1 = WorkKey (keyReservation st "outer-key-1") pw1 fx1
      keyP = WorkKey (keyReservation st "outer-key-p") pwP fxP
  bad JobSign key1 "single key under sign"
  bad JobDigest key1 "single key under digest"
  bad JobSign keyP "pair under sign"
  bad JobGenKey keyP "pair under single-key function"
  bad JobGenKeyPair key1 "single key under pair function"
  after <- tableStats table
  assertEqual "refusals consume nothing" before after
  let (_, _, next0) = before
  assertRefusalsUnknown table env [JobSign, JobDigest, JobGenKey, JobGenKeyPair]
    next0 runs del
  assertEqual "runner never fired" 0 =<< readIORef runs
  assertEqual "sink never written" [] =<< writesOf cap
  Right jid <- startJob table JobRequest
    { jrSession = sid
    , jrFunction = JobGenKey
    , jrWork = key1
    , jrTicks = 1
    , jrCapacity = 17
    }
  assertEqual "key pair takes the first id" (JobId next0) jid
  _ <- cancelJob table jid
  controlFixtureDrives table env sid runs cap
  (liveEnd, _, _) <- tableStats table
  assertZero "live_jobs" "refusals table no live jobs" liveEnd

caseRealPlansSubmitFirstTry :: IO ()
caseRealPlansSubmitFirstTry = do
  (table, _) <- mkTable
  (ssid, sres, sfx) <- realSignPlan
  (dsid, dres, dfx) <- realDigestPlan
  cwS <- case checkedCallWork ssid sres (EffectCrypto sfx) of
    Right c -> pure c
    Left mm -> assertFailure ("sign pair must check: " ++ show mm)
  cwD <- case checkedCallWork dsid dres (EffectCrypto dfx) of
    Right c -> pure c
    Left mm -> assertFailure ("digest pair must check: " ++ show mm)
  Right jS <- startJob table JobRequest
    { jrSession = ssid
    , jrFunction = JobSign
    , jrWork = WorkCall cwS
    , jrTicks = 1
    , jrCapacity = 64
    }
  Right jD <- startJob table JobRequest
    { jrSession = dsid
    , jrFunction = JobDigest
    , jrWork = WorkCall cwD
    , jrTicks = 1
    , jrCapacity = 64
    }
  assertEqual "call pairs take the first ids" [JobId 0, JobId 1] [jS, jD]
  (env, m0, st) <- openEnvSession
  ktable <- newAsyncTable 8
  let ksid = ssId st
  enableAsyncSession ktable ksid
  (pw1, fx1) <- case planGenerateKey defaultRules m0 st aesKeyGenMech
      BS.empty (aesTmpl 32) of
    KeyEffect pw0 fx0 -> pure (pw0, fx0)
    other -> assertFailure ("genkey is not an effect: " ++ show other)
  (pwP, fxP) <- case planGenerateKeyPair defaultRules m0 st
      mlKemKeyPairGenMech kemPubTmpl kemPrivTmpl of
    KeyEffect pw0 fx0 -> pure (pw0, fx0)
    other -> assertFailure ("genkeypair is not an effect: " ++ show other)
  Right jK <- startJob ktable JobRequest
    { jrSession = ksid
    , jrFunction = JobGenKey
    , jrWork = WorkKey (keyReservation st "first-try-genkey") pw1 fx1
    , jrTicks = 1
    , jrCapacity = 9
    }
  Right jKP <- startJob ktable JobRequest
    { jrSession = ksid
    , jrFunction = JobGenKeyPair
    , jrWork = WorkKey (keyReservation st "first-try-genkeypair") pwP fxP
    , jrTicks = 1
    , jrCapacity = 17
    }
  assertEqual "key pairs take the first ids" [JobId 0, JobId 1] [jK, jKP]
  _ <- cancelJob table jS
  _ <- cancelJob table jD
  _ <- cancelJob ktable jK
  _ <- cancelJob ktable jKP
  (liveC, _, _) <- tableStats table
  (liveK, _, _) <- tableStats ktable
  assertZero "live_jobs" "first-try case leaves no live jobs" (liveC + liveK)
  _ <- pure (env, table, ktable)
  pure ()

caseFirstTest :: IO ()
caseFirstTest = do
  (table, env) <- mkTable
  cap <- newCapture
  let del = captureDelivery 64 cap
  runs <- newIORef 0
  let run = countingRunner runs
  Right j0 <- startFixtureJob table (signRequest sid1 2)
  assertEqual "first job id" (JobId 0) j0
  -- Poll 1 of 2: pending, canaries (zero writes) intact.
  p1 <- pollJob run env table JobSign j0
  assertEqual "poll 1 pending" (PollPending 1) p1
  assertWrites "no write on pending poll" cap []
  -- Complete while pending: pending outcome, nothing written, no advance.
  c0 <- completeJob env table JobSign j0 del (\_ -> pure ())
  assertEqual "complete while pending" (CompletePending 1) c0
  assertWrites "no write on pending complete" cap []
  st0 <- inspectJob table j0
  assertEqual "no advance on pending complete" (Just (Just 1)) (fmap jvTicksLeft st0)
  -- Poll 2 of 2: drives the effect, holds the result, still no write.
  p2 <- pollJob run env table JobSign j0
  assertEqual "poll 2 ready" PollReady p2
  assertWrites "drive writes nothing" cap []
  nRuns <- readIORef runs
  assertEqual "effect ran once at drive" 1 nRuns
  -- Complete delivers the golden bytes exactly once.
  c1 <- completeJob env table JobSign j0 del (\_ -> pure ())
  case c1 of
    CompleteDelivered (CompBytes bs) -> assertEqual "delivered bytes" cannedSig bs
    other -> assertFailure ("expected delivery, got " ++ show other)
  assertWrites "exactly one write" cap [goldenBytes]
  -- Double-complete and late cancel both lose; still one write.
  c2 <- completeJob env table JobSign j0 del (\_ -> pure ())
  case c2 of
    CompleteAlready (TermDelivered (CompBytes bs)) ->
      assertEqual "loser observes winner bytes" cannedSig bs
    other -> assertFailure ("expected already-delivered, got " ++ show other)
  k1 <- cancelJob table j0
  case k1 of
    CancelAlready (TermDelivered _) -> pure ()
    other -> assertFailure ("expected cancel-after-deliver loss, got " ++ show other)
  assertWrites "losers write nothing" cap [goldenBytes]
  nRuns2 <- readIORef runs
  assertEqual "effect still ran once" 1 nRuns2
  stFinal <- inspectJob table j0
  assertEqual "epoch: drive + deliver" (Just 2) (fmap jvEpoch stFinal)

caseCancelWins :: IO ()
caseCancelWins = do
  (table, env) <- mkTable
  cap <- newCapture
  let del = captureDelivery 64 cap
  runs <- newIORef 0
  let run = countingRunner runs
  (sid, res, fxSign) <- realSignPlan
  assertEqual "plan session is the table session" sid1 sid
  cwGood <- case checkedCallWork sid res (EffectCrypto fxSign) of
    Right c -> pure c
    Left mm -> assertFailure ("real pair must check: " ++ show mm)
  Right j0 <- startJob table JobRequest
    { jrSession = sid
    , jrFunction = JobSign
    , jrWork = WorkCall cwGood
    , jrTicks = 5
    , jrCapacity = 64
    }
  k <- cancelJob table j0
  assertEqual "cancel wins" CancelOk k
  p <- pollJob run env table JobSign j0
  assertEqual "poll sees cancel" (PollTerminal TermCanceled) p
  c <- completeJob env table JobSign j0 del (\_ -> pure ())
  assertEqual "complete-after-cancel rejected"
    (CompleteAlready TermCanceled) c
  assertWrites "cancel path writes nothing" cap []
  nRuns <- readIORef runs
  assertEqual "engine never ran" 0 nRuns
  stFinal <- inspectJob table j0
  assertEqual "epoch: cancel" (Just 1) (fmap jvEpoch stFinal)

caseCompleteWins :: IO ()
caseCompleteWins = do
  (table, env) <- mkTable
  cap <- newCapture
  let del = captureDelivery 64 cap
  runs <- newIORef 0
  let run = countingRunner runs
  Right j0 <- startFixtureJob table (signRequest sid1 1)
  p <- pollJob run env table JobSign j0
  assertEqual "drive ready" PollReady p
  c <- completeJob env table JobSign j0 del (\_ -> pure ())
  case c of
    CompleteDelivered _ -> pure ()
    other -> assertFailure ("expected delivery, got " ++ show other)
  k <- cancelJob table j0
  case k of
    CancelAlready (TermDelivered (CompBytes bs)) ->
      assertEqual "late cancel observes winner bytes" cannedSig bs
    other -> assertFailure ("expected cancel loss, got " ++ show other)
  assertWrites "late cancel writes nothing" cap [goldenBytes]

caseSessionGate :: IO ()
caseSessionGate = do
  table <- newAsyncTable 8
  let req = signRequest (SessionId 99) 1
  r <- startFixtureJob table req
  assertEqual "sync-only session refused" (Left StartSessionNotAsync) r
  (_, _, nextId) <- tableStats table
  assertEqual "refusal allocates nothing" 0 nextId
  enableAsyncSession table (SessionId 99)
  r2 <- startFixtureJob table req
  case r2 of
    Right (JobId 0) -> pure ()
    other -> assertFailure ("expected JobId 0 after enable, got " ++ show other)

caseDriveError :: IO ()
caseDriveError = do
  (table, env) <- mkTable
  cap <- newCapture
  let del = captureDelivery 64 cap
  let badRun _ = pure (GotCryptoError (CryptoFailed "boom"))
  Right j0 <- startFixtureJob table (signRequest sid1 1)
  p <- pollJob badRun env table JobSign j0
  case p of
    PollTerminal (TermFailed code _) ->
      assertEqual "mapped code" CKR_GENERAL_ERROR code
    other -> assertFailure ("expected terminal failure, got " ++ show other)
  c <- completeJob env table JobSign j0 del (\_ -> pure ())
  case c of
    CompleteAlready (TermFailed code _) ->
      assertEqual "loser observes failure code" CKR_GENERAL_ERROR code
    other -> assertFailure ("expected already-failed, got " ++ show other)
  assertWrites "failed job writes nothing" cap []
  stFinal <- inspectJob table j0
  assertEqual "epoch: fail" (Just 1) (fmap jvEpoch stFinal)
  -- A verdict-shaped answer to a bytes job is a loud failure, not bytes.
  Right j1 <- startFixtureJob table (signRequest sid1 1)
  p1 <- pollJob (\_ -> pure (GotValid True)) env table JobSign j1
  case p1 of
    PollTerminal (TermFailed code _) ->
      assertEqual "verdict mapped" CKR_GENERAL_ERROR code
    other -> assertFailure ("expected verdict failure, got " ++ show other)
  assertWrites "verdict failure writes nothing" cap []

-- ---------------------------------------------------------------------------
-- Completion codecs, wrong-function polling, handle jobs
-- ---------------------------------------------------------------------------

caseCodecRoundTrip :: IO ()
caseCodecRoundTrip = do
  assertEqual "bytes golden decodes"
    (Just (CompBytes cannedSig)) (decodeCompletion goldenBytes)
  assertEqual "bytes golden encodes" goldenBytes (encodeCompletion (CompBytes cannedSig))
  assertEqual "short bytes frame"
    (BS.pack [0x01, 0x00, 0x00, 0x00, 0x03] <> "abc")
    (encodeCompletion (CompBytes "abc"))
  let h7 = ExternalHandle 7
      frame1 = BS.pack [0x02] <> encodeHandle h7
  assertEqual "one-handle golden" 9 (BS.length frame1)
  assertEqual "one-handle encodes" frame1 (encodeCompletion (CompOneHandle h7))
  assertEqual "one-handle decodes" (Just (CompOneHandle h7)) (decodeCompletion frame1)
  let h3 = ExternalHandle 3
      h9 = ExternalHandle 9
      frame2 = BS.pack [0x03] <> encodeHandle h3 <> encodeHandle h9
  assertEqual "two-handle golden" 17 (BS.length frame2)
  assertEqual "two-handle encodes" frame2 (encodeCompletion (CompTwoHandles h3 h9))
  assertEqual "two-handle decodes"
    (Just (CompTwoHandles h3 h9)) (decodeCompletion frame2)
  assertEqual "empty bytes accepted"
    (Just (CompBytes BS.empty))
    (decodeCompletion (BS.pack [0x01, 0x00, 0x00, 0x00, 0x00]))

caseCodecAdversarial :: IO ()
caseCodecAdversarial = do
  let bad =
        [ BS.empty
        , BS.pack [0x00]
        , BS.pack [0x04]
        , BS.pack [0x01, 0x00, 0x00]
        , BS.pack [0x01, 0x00, 0x00, 0x00, 0x03] <> "ab"
        , goldenBytes <> BS.pack [0x00]
        , BS.pack [0x02]
        , BS.pack [0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]
        , BS.pack [0x02] <> encodeHandle (ExternalHandle 1) <> BS.pack [0x00]
        , BS.pack [0x03] <> encodeHandle (ExternalHandle 1)
        , BS.pack [0x03]
            <> encodeHandle (ExternalHandle 1)
            <> encodeHandle (ExternalHandle 2)
            <> BS.pack [0x00]
        ]
  mapM_ (\bs -> assertEqual ("reject " ++ show (BS.length bs)) Nothing (decodeCompletion bs)) bad
  -- An over-bound length rejects even with a full payload behind it.
  let huge = BS.pack [0x01, 0x01, 0x00, 0x00, 0x01]
        <> BS.replicate (fromIntegral maxOutputBytes + 1) 0xAA
  assertEqual "over-bound length rejects" Nothing (decodeCompletion huge)
