{- | Attached-job engine proofs over the real OpenSSL4 backend
through the production driver: a planned digest completes
through shaped finisher outputs (exact KAT bytes, slot
terminated); an HMAC sign completes through the legacy path
with RFC 4231 bytes. The retirement pins exercise the same
surface concurrently: racing cancels admit exactly one winner,
racing completes deliver exactly once, and cross-context or
bogus handles stay stale with the job intact.
-}
{-# LANGUAGE OverloadedStrings #-}
module AsyncEngineSpec (spec) where

import Control.Concurrent (MVar, forkIO, newEmptyMVar, putMVar, takeMVar)
import Control.Exception (bracket, finally)
import Control.Monad (forM, forM_, replicateM, when)
import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import qualified Data.ByteString.Char8 as BC8
import Data.IORef (IORef, newIORef, readIORef, modifyIORef', writeIORef)
import Data.List (isInfixOf)
import qualified Data.Map.Strict as Map
import Data.Maybe (isJust, isNothing)
import Data.Word (Word64, Word8)
import EnvLock (withEnvLock)
import Foreign.C.Types (CULong (..))
import Foreign.Marshal.Alloc (alloca, allocaBytes)
import Foreign.Marshal.Array (peekArray, pokeArray)
import Foreign.Ptr (Ptr, castPtr, nullPtr, plusPtr, wordPtrToPtr)
import Foreign.StablePtr
  ( StablePtr
  , castPtrToStablePtr
  , castStablePtrToPtr
  , deRefStablePtr
  , freeStablePtr
  )
import Foreign.Storable (peek, poke, peekByteOff, pokeByteOff)
import System.Directory (createDirectoryIfMissing, removePathForcibly)
import System.Timeout (timeout)
import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (assertBool, assertEqual, assertFailure, testCase)

import OwnershipCounters (assertZero, counted)
import HexBytes (hex)
import EngineVectors (sha256Abc)
import Haskoki.FFI.Guards (rvOf)
import Haskoki.Engine.Backend
  ( BackendEnv
  , CryptoBackend (..)
  , EngineResult (..)
  , KeyMaterial (..)
  , closeBackend
  , openBackend
  )
import Haskoki.Engine.Driver (runEffect)
import Haskoki.Engine.OpenSSL4 (OpenSSL4 (..), digestExport)
import Haskoki.FFI.Async
  ( AsyncCtx (..)
  , AsyncData
  , JobHandle
  , StoreBox
  , asyncCloseCtx
  , asyncLiveHandles
  , haskokiAsyncCancel
  , haskokiAsyncClose
  , haskokiAsyncComplete
  , haskokiAsyncDigestInit
  , haskokiAsyncGetId
  , jobFunctionCode
  , haskokiAsyncJoin
  , haskokiAsyncOpen
  , haskokiAsyncOpenOn
  , haskokiAsyncPoll
  , haskokiAsyncStart
  , haskokiAsyncStoreClose
  , haskokiAsyncStoreOpen
  , pokeCompletion
  , pokeNeed
  , resolveJobHandle
  , retireCtx
  )
import Haskoki.ReturnCode.Generated (returnCodeToRV)
import Haskoki.FFI.Standard
  ( StdAcquisition (..)
  , StdAsyncBinding (..)
  , StdInstance (..)
  , StdStore (..)
  , haskokiStdClose
  , haskokiStdAsyncComplete
  , haskokiStdAsyncGetId
  , haskokiStdAsyncJoin
  , haskokiStdSessionCancel
  , haskokiStdTerminateSlot
  , haskokiStdCloseAllSessions
  , haskokiStdCloseSession
  , haskokiStdDigest
  , haskokiStdDigestFinal
  , haskokiStdDigestInit
  , haskokiStdDigestKey
  , haskokiStdDigestUpdate
  , haskokiStdFindInit
  , haskokiStdGetSessionInfoWithAsync
  , haskokiStdOpenSession
  , haskokiStdOpenSessionWithAsync
  , lookupStdAsyncBinding
  , openStdInstance
  , openStdInstanceWith
  , stdAcquisition
  )
import Haskoki.Model (Model (..), SessionState (..), lookupSession)
import Haskoki.Operation
  ( CryptoCause (..)
  , CryptoEffect (..)
  , CryptoError (..)
  , CryptoResult (..)
  , DigestStream (..)
  , SlotKind (..)
  , OpAuth (..)
  , activeDigest
  , commonOf
  , insertOp
  , lookupSingle
  , mkActiveDigest
  , mkSlotCommon
  , streamOf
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
import Haskoki.Registry (MechanismId (..), Operation (OpDigest))
import Haskoki.Registry.Generated (mustGeneratedId)
import Haskoki.Recipe.Digest (DigestRecipe (..), digestRecipeFor, digestRecipes)
import Haskoki.Request
  ( FunctionId (..)
  , OutputIntent (..)
  , OutputRegion (..)
  , Request (..)
  )
import Haskoki.Rules (defaultRules)
import Haskoki.CallWork (checkedCallWork, mkFixtureCallWork)
import Haskoki.Runtime.Async
  ( CompleteOutcome (..)
  , Completion (..)
  , Delivery (..)
  , JobFunction (..)
  , JobRequest (..)
  , JobView (..)
  , AsyncWork (..)
  , PollOutcome (..)
  , StartDeny (..)
  , TerminalState (..)
  , completeJob
  , deliveredCount
  , inspectJob
  , sessionJobs
  , enableAsyncSession
  , isAsyncSession
  , newAsyncTable
  , pollJob
  , startFixtureJob
  , startJob
  , tableStats
  , asyncTableId
  , asyncTableSalt
  )
import Haskoki.Runtime.Config (Config, resolveFrom)
import Haskoki.Runtime.Detached
  ( AttachmentView (..)
  , detachSlot
  , detachToken
  , inspectAttachment
  , inspectReverse
  , sameDetachCtx
  )
import Haskoki.Runtime.Storage (JobRecord (..), Store (..), StoreError (..))
import Haskoki.Runtime.Lifecycle
  ( Env
  , defaultInitArgs
  , emitEnvRejectionCause
  , initialize
  , invalidateSession
  , newEnv
  , publish
  , sameEnv
  , seatToken
  , setEnvTracer
  , snapshotModel
  )
import Haskoki.Runtime.Trace (newTracer)
import Haskoki.Transition (finishEffect, planCall)
import Haskoki.Types
  ( EngineResourceId (..)
  , ExternalHandle (..)
  , ObjectId (..)
  , Outcome (..)
  , Pkcs11Version (..)
  , ReturnCode (..)
  , SessionId (..)
  , SlotId (..)
  , TokenId (..)
  , unSessionId
  )

spec :: MVar () -> TestTree
spec envLock = testGroup "Async engine"
  [ testCase "planned digest completes shaped with KAT bytes" (counted "m3-async-engine" "planned-digest-completes-shaped-with-kat-bytes" caseDigestShaped)
  , testCase "driven kept failure emits one cause row" (counted "m3-async-engine" "driven-kept-failure-emits-one-cause-row" caseDriveEmitsKeptCauseOnce)
  , testCase "a rejection cause is written at once" (counted "m3-async-engine" "a-rejection-cause-is-written-at-once" caseRejectionCauseWritten)
  , testCase "hmac sign completes with RFC 4231 bytes" (counted "m3-async-engine" "hmac-sign-completes-with-rfc-4231-bytes" caseHmacSign)
  , testCase "call mismatch refused before the engine runner" (counted "m3-async-engine" "call-mismatch-refused-before-the-engine-runner" caseCallMismatchEngine)
  , testCase "new return codes pin to header values" (counted "m3-async-engine" "new-return-codes-pin-to-header-values" caseRvPins)
  , testCase "FFI digest: pending canaries, exact delivery" (counted "m3-async-engine" "ffi-digest-pending-canaries-exact-delivery" (caseFfiDigestFlow envLock))
  , testCase "FFI wrong function refused; job intact" (counted "m3-async-engine" "ffi-wrong-function-refused-job-intact" (caseFfiWrongFunction envLock))
  , testCase "FFI cancel frees; late use is stale" (counted "m3-async-engine" "ffi-cancel-frees-late-use-is-stale" (caseFfiCancel envLock))
  , testCase "FFI refusals: typed codes, null handles" (counted "m3-async-engine" "ffi-refusals-typed-codes-null-handles" (caseFfiRefusals envLock))
  , testCase "FFI null-value probe sizes without consuming" (counted "m3-async-engine" "ffi-null-value-probe-sizes-without-consuming" (caseFfiProbe envLock))
  , testCase "FFI short complete sizes; retry delivers" (counted "m3-async-engine" "ffi-short-complete-sizes-retry-delivers" (caseFfiShort envLock))
  , testCase "FFI drive error frees the handle exactly once" (counted "m3-async-engine" "ffi-drive-error-frees-the-handle-exactly-once" (caseFfiDriveError envLock))
  , testCase "FFI close drains pending jobs exactly once" (counted "m3-async-engine" "ffi-close-drains-pending-jobs-exactly-once" (caseFfiDrain envLock))
  , testCase "FFI double close is silent" (counted "m3-async-engine" "ffi-double-close-is-silent" (caseFfiDoubleClose envLock))
  , testCase "FFI concurrent cancel: exactly one wins" (counted "m3-async-engine" "ffi-concurrent-cancel-exactly-one-wins" (caseFfiCancelRace envLock))
  , testCase "FFI concurrent complete: single delivery" (counted "m3-async-engine" "ffi-concurrent-complete-single-delivery" (caseFfiCompleteRace envLock))
  , testCase "FFI cross-context handle use is stale" (counted "m3-async-engine" "ffi-cross-context-handle-use-is-stale" (caseFfiCrossContext envLock))
  , testCase "FFI bogus handle refused, nothing touched" (counted "m3-async-engine" "ffi-bogus-handle-refused-nothing-touched" (caseFfiBogusHandle envLock))
  , testCase "struct sink writes all three shapes exactly" (counted "m3-async-engine" "struct-sink-writes-all-three-shapes-exactly" caseSinkShapes)
  , testCase "caseAsyncBorrowedOwnership" (counted "m3-async-engine" "caseasyncborrowedownership" (caseAsyncBorrowedOwnership envLock))
  , testCase "caseAsyncAdmissionWidths" (counted "m3-async-engine" "caseasyncadmissionwidths" (caseAsyncAdmissionWidths envLock))
  , testCase "caseAsyncPublicCompletion" (counted "m3-async-engine" "caseasyncpubliccompletion" (caseAsyncPublicCompletion envLock))
  , testCase "caseAsyncEpochSurface" (counted "m3-async-engine" "caseasyncepochsurface" (caseAsyncEpochSurface envLock))
  , testCase "caseAsyncCleanupSurface" (counted "m3-async-engine" "caseasynccleanupsurface" (caseAsyncCleanupSurface envLock))
  , testCase "FFI close-one keeps other context live" (counted "m3-async-engine" "ffi-close-one-keeps-other-context-live" (caseFfiCloseOneKeepsOther envLock))
  , testCase "FFI simultaneous join: exactly one wins" (counted "m3-async-engine" "ffi-simultaneous-join-exactly-one-wins" (caseFfiJoinRace envLock))
  , testCase "close retires the session find cursor" (counted "m3-async-engine" "close-retires-the-session-find-cursor" (caseCloseRetiresFindCursor envLock))
  , testCase "a refused digest call releases its live context" (caseRefusalReleasesDigest envLock)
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

-- Pinned CK_RV values (0x50/0x205 pinned directly in caseRvPins;
-- no attached-async FFI path emits them: cancel frees the handle, and the ctx
-- session is async by construction).
rvOK, rvBad, rvShort, rvSession, rvNotInit, rvPending, rvHostMem, rvGeneral, rvActive, rvStateUnsaveable :: CULong
rvOK = CULong 0x0
rvGeneral = CULong 0x05
rvStateUnsaveable = CULong 0x180
rvBad = CULong 0x07
rvHostMem = CULong 0x02
rvNotInit = CULong 0x91
rvShort = CULong 0x150
rvPending = CULong 0x204
rvSession = CULong 0xB3
rvActive = CULong 0x90

-- Function codes (the FFI's explicit poller identity).
fnSign, fnDigest :: CULong
fnSign = CULong 1
fnDigest = CULong 2

-- CK_ASYNC_DATA field offsets, pinned by tests/c/layout_320.c.
offVersion, offValueLen, offObject, offObject2 :: Int
offVersion = 0
offValueLen = 16
offObject = 24
offObject2 = 32

offValue :: Int
offValue = 8

structSize :: Int
structSize = 40

caseRvPins :: IO ()
caseRvPins = do
  assertEqual "PENDING" 0x204 (returnCodeToRV CKR_PENDING)
  assertEqual "ASYNC_NOT_SUPPORTED" 0x205 (returnCodeToRV CKR_SESSION_ASYNC_NOT_SUPPORTED)
  assertEqual "CANCELED" 0x50 (returnCodeToRV CKR_FUNCTION_CANCELED)
  assertEqual "HOST_MEMORY" 0x02 (returnCodeToRV CKR_HOST_MEMORY)

withACtx :: MVar () -> (StablePtr AsyncCtx -> IO a) -> IO a
withACtx envLock action =
  alloca $ \(pSlot :: Ptr (StablePtr AsyncCtx)) -> do
    ctx <- withEnvLock envLock haskokiAsyncOpen
    assertBool "ctx opened" (castStablePtrToPtr ctx /= nullPtr)
    poke pSlot ctx
    out <- action ctx
    haskokiAsyncClose pSlot
    nulled <- peek pSlot
    assertBool "slot nulled on close" (castStablePtrToPtr nulled == nullPtr)
    pure out

-- | Two live contexts at once. Both opens share ONE env-lock hold:
-- the lock is not reentrant, so nested 'withACtx' would wedge.
withACtx2 :: MVar () -> (StablePtr AsyncCtx -> StablePtr AsyncCtx -> IO a) -> IO a
withACtx2 envLock action =
  alloca $ \(pA :: Ptr (StablePtr AsyncCtx)) ->
    alloca $ \(pB :: Ptr (StablePtr AsyncCtx)) -> do
      (ctxA, ctxB) <- withEnvLock envLock
        ((,) <$> haskokiAsyncOpen <*> haskokiAsyncOpen)
      assertBool "ctxA opened" (castStablePtrToPtr ctxA /= nullPtr)
      assertBool "ctxB opened" (castStablePtrToPtr ctxB /= nullPtr)
      poke pA ctxA
      poke pB ctxB
      out <- action ctxA ctxB
      haskokiAsyncClose pA
      haskokiAsyncClose pB
      nulledA <- peek pA
      nulledB <- peek pB
      assertBool "slot A nulled on close" (castStablePtrToPtr nulledA == nullPtr)
      assertBool "slot B nulled on close" (castStablePtrToPtr nulledB == nullPtr)
      pure out

-- | No-wedge join for race workers: a lock inversion would hang the
-- take, so the 10s backstop fails loudly instead of wedging the suite.
joinBounded :: String -> MVar a -> IO a
joinBounded name mv = do
  r <- timeout 10000000 (takeMVar mv)
  case r of
    Nothing -> assertFailure ("wedged (>10s): " ++ name)
    Just v -> pure v

hSessionOf :: StablePtr AsyncCtx -> IO CULong
hSessionOf ctx = do
  c <- deRefStablePtr ctx
  pure (CULong (fromIntegral (unSessionId (acSession c))))

initDigestFfi :: StablePtr AsyncCtx -> CULong -> IO CULong
initDigestFfi ctx h = haskokiAsyncDigestInit ctx h 0x250 nullPtr 0

nullJob :: StablePtr JobHandle
nullJob = castPtrToStablePtr nullPtr

isNullJob :: StablePtr JobHandle -> Bool
isNullJob h = castStablePtrToPtr h == nullPtr

startFfi
  :: StablePtr AsyncCtx -> CULong -> CULong -> ByteString -> Word64 -> Word64
  -> IO (CULong, StablePtr JobHandle)
startFfi ctx h func input cap ticks =
  BS.useAsCStringLen input $ \(pIn, nIn) ->
    alloca $ \(pH :: Ptr (StablePtr JobHandle)) -> do
      poke pH nullJob
      rv <- haskokiAsyncStart ctx h func
        (castPtr pIn) (fromIntegral nIn) (CULong cap) (CULong ticks) pH
      hJob <- peek pH
      pure (rv, hJob)

-- | A canary CK_ASYNC_DATA struct over a canary value buffer.
withStruct :: Int -> ((Ptr AsyncData, Ptr Word8) -> IO a) -> IO a
withStruct cap action =
  allocaBytes structSize $ \(pS :: Ptr AsyncData) ->
    allocaBytes cap $ \(pV :: Ptr Word8) -> do
      pokeArray (castPtr pS) (replicate structSize (0xA5 :: Word8))
      pokeArray pV (replicate cap (0xA5 :: Word8))
      pokeByteOff (castPtr pS :: Ptr Word8) offValue pV
      poke (castPtr pS `plusPtr` offValueLen :: Ptr CULong) (CULong (fromIntegral cap))
      action (pS, pV)

readField :: Ptr AsyncData -> Int -> IO CULong
readField pS off = peekByteOff pS off

readBytes :: Ptr Word8 -> Int -> IO ByteString
readBytes pV n = BS.packCStringLen (castPtr pV, n)

assertCanaryStruct :: String -> Ptr AsyncData -> IO ()
assertCanaryStruct msg pS = do
  raw <- peekArray structSize (castPtr pS :: Ptr Word8)
  -- The pValue (8..16) and ulValue (16..24) fields were set up by
  -- withStruct; mask them out, then everything else must be canary.
  let masked = take offValue raw ++ replicate 8 0xA5 ++ drop (offValue + 8) raw
      wipeLen = take offValueLen masked ++ replicate 8 0xA5 ++ drop (offValueLen + 8) masked
  assertEqual msg (replicate structSize 0xA5) wipeLen

assertCanaryBuf :: String -> Ptr Word8 -> Int -> IO ()
assertCanaryBuf msg pV n = do
  raw <- peekArray n pV
  assertEqual msg (replicate n 0xA5) raw

caseFfiDigestFlow :: MVar () -> IO ()
caseFfiDigestFlow envLock = withACtx envLock $ \ctx -> do
  h <- hSessionOf ctx
  rvInit <- initDigestFfi ctx h
  assertEqual "init ok" rvOK rvInit
  (rvStart, hJob) <- startFfi ctx h fnDigest "abc" 32 2
  assertEqual "start pending" rvPending rvStart
  assertBool "handle live" (not (isNullJob hJob))
  nLive <- deRefStablePtr ctx >>= asyncLiveHandles
  assertEqual "one live handle" 1 nLive
  withStruct 32 $ \(pS, pV) -> do
    rvPoll1 <- haskokiAsyncPoll ctx hJob fnDigest
    assertEqual "poll 1 pending" rvPending rvPoll1
    assertCanaryStruct "poll-pending struct intact" pS
    assertCanaryBuf "poll-pending buffer intact" pV 32
    rvComp0 <- haskokiAsyncComplete ctx hJob fnDigest pS
    assertEqual "complete-while-pending" rvPending rvComp0
    assertCanaryStruct "pending-complete struct intact" pS
    assertCanaryBuf "pending-complete buffer intact" pV 32
    rvPoll2 <- haskokiAsyncPoll ctx hJob fnDigest
    assertEqual "poll 2 ready" rvOK rvPoll2
    assertCanaryStruct "drive writes nothing" pS
    rvComp1 <- haskokiAsyncComplete ctx hJob fnDigest pS
    assertEqual "complete ok" rvOK rvComp1
    ver <- readField pS offVersion
    len <- readField pS offValueLen
    o1 <- readField pS offObject
    o2 <- readField pS offObject2
    assertEqual "version" (CULong 1) ver
    assertEqual "length" (CULong 32) len
    assertEqual "hObject zero" (CULong 0) o1
    assertEqual "hAdditional zero" (CULong 0) o2
    out <- readBytes pV 32
    assertEqual "FIPS 180-4 digest of abc" sha256Abc out
  -- Terminal delivery freed the native handle exactly once.
  nLive2 <- deRefStablePtr ctx >>= asyncLiveHandles
  assertZero "live_handles" "handle freed on delivery" nLive2
  rvPoll3 <- haskokiAsyncPoll ctx hJob fnDigest
  assertEqual "poll-after-deliver stale" rvBad rvPoll3
  rvComp2 <- haskokiAsyncComplete ctx hJob fnDigest nullPtr
  assertEqual "double complete stale" rvBad rvComp2

caseFfiWrongFunction :: MVar () -> IO ()
caseFfiWrongFunction envLock = withACtx envLock $ \ctx -> do
  h <- hSessionOf ctx
  rvInit <- initDigestFfi ctx h
  assertEqual "init ok" rvOK rvInit
  (rvStart, hJob) <- startFfi ctx h fnDigest "abc" 32 1
  assertEqual "start pending" rvPending rvStart
  rvPollW <- haskokiAsyncPoll ctx hJob fnSign
  assertEqual "wrong poller refused" rvBad rvPollW
  withStruct 32 $ \(pS, pV) -> do
    rvCompW <- haskokiAsyncComplete ctx hJob fnSign pS
    assertEqual "wrong completer refused" rvBad rvCompW
    assertCanaryStruct "wrong-complete struct intact" pS
    assertCanaryBuf "wrong-complete buffer intact" pV 32
    -- The job is intact: the correct flow still delivers KAT bytes.
    rvPoll <- haskokiAsyncPoll ctx hJob fnDigest
    assertEqual "correct poll ready" rvOK rvPoll
    rvComp <- haskokiAsyncComplete ctx hJob fnDigest pS
    assertEqual "complete ok" rvOK rvComp
    out <- readBytes pV 32
    assertEqual "KAT bytes after refusal" sha256Abc out

caseFfiCancel :: MVar () -> IO ()
caseFfiCancel envLock = withACtx envLock $ \ctx -> do
  h <- hSessionOf ctx
  rvInit <- initDigestFfi ctx h
  assertEqual "init ok" rvOK rvInit
  (rvStart, hJob) <- startFfi ctx h fnDigest "abc" 32 5
  assertEqual "start pending" rvPending rvStart
  rvCancel <- haskokiAsyncCancel ctx hJob
  assertEqual "cancel ok" rvOK rvCancel
  nLive <- deRefStablePtr ctx >>= asyncLiveHandles
  assertZero "live_handles" "handle freed on cancel" nLive
  withStruct 32 $ \(pS, pV) -> do
    rvComp <- haskokiAsyncComplete ctx hJob fnDigest pS
    assertEqual "complete-after-cancel stale" rvBad rvComp
    assertCanaryStruct "cancelled struct intact" pS
    assertCanaryBuf "cancelled buffer intact" pV 32
  rvPoll <- haskokiAsyncPoll ctx hJob fnDigest
  assertEqual "poll-after-cancel stale" rvBad rvPoll
  rvCancel2 <- haskokiAsyncCancel ctx hJob
  assertEqual "double cancel stale" rvBad rvCancel2

-- | Two threads cancel the same pending job through the export
-- boundary. Exactly one wins with OK; the loser is typed - stale
-- when it resolves after retirement, the terminal cancel code when
-- it resolves first and meets the already-canceled job. The
-- handle retires once however the race interleaves, and nothing
-- crashes. (The 0x50 arm is reachable only through this race:
-- sequential paths retire before any second cancel can resolve.)
caseFfiCancelRace :: MVar () -> IO ()
caseFfiCancelRace envLock = withACtx envLock $ \ctx -> do
  let rvCancel = CULong 0x50
  h <- hSessionOf ctx
  rvInit <- initDigestFfi ctx h
  assertEqual "init ok" rvOK rvInit
  (rvStart, hJob) <- startFfi ctx h fnDigest "abc" 32 5
  assertEqual "start pending" rvPending rvStart
  go <- newEmptyMVar
  out1 <- newEmptyMVar
  out2 <- newEmptyMVar
  let racer out = forkIO $ do
        takeMVar go
        rv <- haskokiAsyncCancel ctx hJob
        putMVar out rv
  _ <- racer out1
  _ <- racer out2
  putMVar go ()
  putMVar go ()
  rv1 <- joinBounded "cancel racer 1" out1
  rv2 <- joinBounded "cancel racer 2" out2
  assertBool "exactly one winner" ((rv1 == rvOK) /= (rv2 == rvOK))
  let loser = if rv1 == rvOK then rv2 else rv1
  assertBool "loser typed" (loser == rvBad || loser == rvCancel)
  nLive <- deRefStablePtr ctx >>= asyncLiveHandles
  assertZero "live_handles" "handle retired once" nLive

-- | Two threads complete the same ready job into disjoint canary
-- structs. Delivery happens exactly once - one struct lands KAT
-- bytes, the other is untouched - and both return codes are typed
-- (a second OK reports an already-delivered job and writes
-- nothing). The handle retires once.
caseFfiCompleteRace :: MVar () -> IO ()
caseFfiCompleteRace envLock = withACtx envLock $ \ctx -> do
  h <- hSessionOf ctx
  rvInit <- initDigestFfi ctx h
  assertEqual "init ok" rvOK rvInit
  (rvStart, hJob) <- startFfi ctx h fnDigest "abc" 32 1
  assertEqual "start pending" rvPending rvStart
  rvPoll <- haskokiAsyncPoll ctx hJob fnDigest
  assertEqual "ready" rvOK rvPoll
  withStruct 32 $ \(pS1, pV1) -> withStruct 32 $ \(pS2, pV2) -> do
    go <- newEmptyMVar
    out1 <- newEmptyMVar
    out2 <- newEmptyMVar
    let completer pS out = forkIO $ do
          takeMVar go
          rv <- haskokiAsyncComplete ctx hJob fnDigest pS
          putMVar out rv
    _ <- completer pS1 out1
    _ <- completer pS2 out2
    putMVar go ()
    putMVar go ()
    rv1 <- joinBounded "complete racer 1" out1
    rv2 <- joinBounded "complete racer 2" out2
    assertBool "codes typed" (all (`elem` [rvOK, rvBad]) [rv1, rv2])
    assertBool "a winner" (rv1 == rvOK || rv2 == rvOK)
    d1 <- delivered pS1 pV1
    d2 <- delivered pS2 pV2
    assertBool "delivery exactly once" (d1 /= d2)
    when (rv1 == rvBad) (intact pS1 pV1)
    when (rv2 == rvBad) (intact pS2 pV2)
  nLive <- deRefStablePtr ctx >>= asyncLiveHandles
  assertZero "live_handles" "handle retired once" nLive
  where
    delivered pS pV = do
      ver <- readField pS offVersion
      len <- readField pS offValueLen
      bytes <- readBytes pV 32
      pure (ver == CULong 1 && len == CULong 32 && bytes == sha256Abc)
    intact pS pV = do
      assertCanaryStruct "stale loser struct intact" pS
      assertCanaryBuf "stale loser buffer intact" pV 32

-- | A job's handle used against a second live context is stale on
-- every entry, and the job itself is intact: stale paths tick
-- nothing, so the owning context still drives and delivers it.
-- Both contexts admit their own job first (both tables start at
-- job id 0) under distinct exact salts: each handle must resolve
-- only on its own context despite the shared numeric job id, and
-- the two admitted tokens must differ (equal tokens here would
-- alias one context's job onto the other).
caseFfiCrossContext :: MVar () -> IO ()
caseFfiCrossContext envLock = withACtx2 envLock $ \ctxA ctxB -> do
  hA <- hSessionOf ctxA
  hB <- hSessionOf ctxB
  rvInitA <- initDigestFfi ctxA hA
  assertEqual "init A ok" rvOK rvInitA
  rvInitB <- initDigestFfi ctxB hB
  assertEqual "init B ok" rvOK rvInitB
  (rvStartA, hJobA) <- startFfi ctxA hA fnDigest "abc" 32 2
  assertEqual "start A pending" rvPending rvStartA
  (rvStartB, hJobB) <- startFfi ctxB hB fnDigest "abc" 32 5
  assertEqual "start B pending" rvPending rvStartB
  cA <- deRefStablePtr ctxA
  cB <- deRefStablePtr ctxB
  assertBool "table identities distinct"
    (asyncTableId (acTable cA) /= asyncTableId (acTable cB))
  assertBool "table salts distinct"
    (asyncTableSalt (acTable cA) /= asyncTableSalt (acTable cB))
  assertBool "table salts nonzero"
    (asyncTableSalt (acTable cA) /= 0 && asyncTableSalt (acTable cB) /= 0)
  assertBool "equal job ids admit distinct tokens"
    (castStablePtrToPtr hJobA /= castStablePtrToPtr hJobB)
  rvPollAB <- haskokiAsyncPoll ctxB hJobA fnDigest
  assertEqual "A-handle poll stale on B" rvBad rvPollAB
  rvPollBA <- haskokiAsyncPoll ctxA hJobB fnDigest
  assertEqual "B-handle poll stale on A" rvBad rvPollBA
  withStruct 32 $ \(pS, pV) -> do
    rvCompB <- haskokiAsyncComplete ctxB hJobA fnDigest pS
    assertEqual "cross-context complete stale" rvBad rvCompB
    assertCanaryStruct "cross-context struct intact" pS
    assertCanaryBuf "cross-context buffer intact" pV 32
  rvCancelB <- haskokiAsyncCancel ctxB hJobA
  assertEqual "cross-context cancel stale" rvBad rvCancelB
  rvPoll1 <- haskokiAsyncPoll ctxA hJobA fnDigest
  assertEqual "poll 1 pending" rvPending rvPoll1
  rvPoll2 <- haskokiAsyncPoll ctxA hJobA fnDigest
  assertEqual "poll 2 ready" rvOK rvPoll2
  withStruct 32 $ \(pS, pV) -> do
    rvComp <- haskokiAsyncComplete ctxA hJobA fnDigest pS
    assertEqual "complete ok" rvOK rvComp
    out <- readBytes pV 32
    assertEqual "KAT bytes" sha256Abc out
  rvPollB <- haskokiAsyncPoll ctxB hJobB fnDigest
  assertEqual "B job intact" rvPending rvPollB
  nA <- deRefStablePtr ctxA >>= asyncLiveHandles
  nB <- deRefStablePtr ctxB >>= asyncLiveHandles
  assertZero "live_handles" "A drained" nA
  assertEqual "B keeps one handle" 1 nB

-- | Bogus and null handles are refused on every entry with nothing
-- touched, and the context stays healthy: a real job still starts,
-- drives, and delivers afterwards.
caseFfiBogusHandle :: MVar () -> IO ()
caseFfiBogusHandle envLock = withACtx envLock $ \ctx -> do
  let bogus = castPtrToStablePtr (wordPtrToPtr 0xDEAD) :: StablePtr JobHandle
  rvPoll <- haskokiAsyncPoll ctx bogus fnDigest
  assertEqual "bogus poll stale" rvBad rvPoll
  withStruct 32 $ \(pS, pV) -> do
    rvComp <- haskokiAsyncComplete ctx bogus fnDigest pS
    assertEqual "bogus complete stale" rvBad rvComp
    assertCanaryStruct "bogus struct intact" pS
    assertCanaryBuf "bogus buffer intact" pV 32
  rvCancel <- haskokiAsyncCancel ctx bogus
  assertEqual "bogus cancel stale" rvBad rvCancel
  rvNull <- haskokiAsyncPoll ctx nullJob fnDigest
  assertEqual "null poll stale" rvBad rvNull
  nLive <- deRefStablePtr ctx >>= asyncLiveHandles
  assertZero "live_handles" "nothing admitted" nLive
  h <- hSessionOf ctx
  rvInit <- initDigestFfi ctx h
  assertEqual "init ok" rvOK rvInit
  (rvStart, hJob) <- startFfi ctx h fnDigest "abc" 32 1
  assertEqual "start pending" rvPending rvStart
  rvReady <- haskokiAsyncPoll ctx hJob fnDigest
  assertEqual "ready" rvOK rvReady
  withStruct 32 $ \(pS, pV) -> do
    rvComp <- haskokiAsyncComplete ctx hJob fnDigest pS
    assertEqual "complete ok" rvOK rvComp
    out <- readBytes pV 32
    assertEqual "KAT bytes" sha256Abc out

caseFfiRefusals :: MVar () -> IO ()
caseFfiRefusals envLock = withACtx envLock $ \ctx -> do
  h <- hSessionOf ctx
  -- No init yet: sign start reports not-initialized with no handle.
  (rvSign, hSign) <- startFfi ctx h fnSign "abc" 64 1
  assertEqual "uninit sign refused" rvNotInit rvSign
  assertBool "null handle" (isNullJob hSign)
  -- Bad function, bad session, bad capacity: typed codes, null handles.
  (rvFn, hFn) <- startFfi ctx h 9 "abc" 32 1
  assertEqual "bad function" rvBad rvFn
  assertBool "null handle" (isNullJob hFn)
  (rvSess, hSess) <- startFfi ctx 99 fnDigest "abc" 32 1
  assertEqual "bad session" rvSession rvSess
  assertBool "null handle" (isNullJob hSess)
  rvInit <- initDigestFfi ctx h
  assertEqual "init ok" rvOK rvInit
  (rvCap0, hCap0) <- startFfi ctx h fnDigest "abc" 0 1
  assertEqual "zero cap" rvBad rvCap0
  assertBool "null handle" (isNullJob hCap0)
  -- Fill the table (8 live): the 9th refuses with host-memory.
  jobs <- mapM (\_ -> startFfi ctx h fnDigest "abc" 32 5) [1 .. 8 :: Int]
  assertEqual "8 starts pending" (replicate 8 rvPending) (map fst jobs)
  assertBool "8 live handles" ((not . any (isNullJob . snd)) jobs)
  (rvFull, hFull) <- startFfi ctx h fnDigest "abc" 32 1
  assertEqual "9th start host-memory" rvHostMem rvFull
  assertBool "null handle" (isNullJob hFull)
  nLive <- deRefStablePtr ctx >>= asyncLiveHandles
  assertEqual "8 live" 8 nLive

caseFfiProbe :: MVar () -> IO ()
caseFfiProbe envLock = withACtx envLock $ \ctx -> do
  h <- hSessionOf ctx
  rvInit <- initDigestFfi ctx h
  assertEqual "init ok" rvOK rvInit
  (rvStart, hJob) <- startFfi ctx h fnDigest "abc" 32 2
  assertEqual "start pending" rvPending rvStart
  allocaBytes structSize $ \(pS :: Ptr AsyncData) -> do
    pokeArray (castPtr pS) (replicate structSize (0xA5 :: Word8))
    pokeByteOff (castPtr pS :: Ptr Word8) offValue (nullPtr :: Ptr Word8)
    poke (castPtr pS `plusPtr` offValueLen :: Ptr CULong) (CULong 0)
    -- Probe while pending: PENDING, length untouched.
    rvProbe0 <- haskokiAsyncComplete ctx hJob fnDigest pS
    assertEqual "probe while pending" rvPending rvProbe0
    len0 <- readField pS offValueLen
    assertEqual "probe-pending length intact" (CULong 0) len0
    -- Drive to ready, then probe: OK + sizing, job still ready.
    rvPoll1 <- haskokiAsyncPoll ctx hJob fnDigest
    assertEqual "poll 1 pending" rvPending rvPoll1
    rvPoll2 <- haskokiAsyncPoll ctx hJob fnDigest
    assertEqual "poll 2 ready" rvOK rvPoll2
    rvProbe1 <- haskokiAsyncComplete ctx hJob fnDigest pS
    assertEqual "probe ready sizes" rvOK rvProbe1
    len1 <- readField pS offValueLen
    assertEqual "probe reports need" (CULong 32) len1
    -- The probe consumed nothing: a real complete still delivers.
    withStruct 32 $ \(pS2, pV2) -> do
      rvComp <- haskokiAsyncComplete ctx hJob fnDigest pS2
      assertEqual "complete after probe" rvOK rvComp
      out <- readBytes pV2 32
      assertEqual "KAT bytes" sha256Abc out

caseFfiShort :: MVar () -> IO ()
caseFfiShort envLock = withACtx envLock $ \ctx -> do
  h <- hSessionOf ctx
  rvInit <- initDigestFfi ctx h
  assertEqual "init ok" rvOK rvInit
  (rvStart, hJob) <- startFfi ctx h fnDigest "abc" 32 1
  assertEqual "start pending" rvPending rvStart
  rvPoll <- haskokiAsyncPoll ctx hJob fnDigest
  assertEqual "ready" rvOK rvPoll
  withStruct 8 $ \(pS, pV) -> do
    rvShort1 <- haskokiAsyncComplete ctx hJob fnDigest pS
    assertEqual "short sizes" rvShort rvShort1
    len <- readField pS offValueLen
    assertEqual "need reported" (CULong 32) len
    assertCanaryBuf "short buffer intact" pV 8
  withStruct 32 $ \(pS, pV) -> do
    rvComp <- haskokiAsyncComplete ctx hJob fnDigest pS
    assertEqual "retry delivers" rvOK rvComp
    out <- readBytes pV 32
    assertEqual "KAT bytes" sha256Abc out

caseFfiDriveError :: MVar () -> IO ()
caseFfiDriveError envLock = withACtx envLock $ \ctx -> do
  h <- hSessionOf ctx
  rvInit <- initDigestFfi ctx h
  assertEqual "init ok" rvOK rvInit
  (rvStart, hJob) <- startFfi ctx h fnDigest "abc" 32 1
  assertEqual "start pending" rvPending rvStart
  -- Invalidate the planned revision before the drive poll.
  c <- deRefStablePtr ctx
  invalidateSession (acEnv c) (acSession c)
  rvPoll <- haskokiAsyncPoll ctx hJob fnDigest
  assertEqual "stale drive fails typed" rvGeneral rvPoll
  nLive <- asyncLiveHandles c
  assertZero "live_handles" "error path frees the handle" nLive
  rvPoll2 <- haskokiAsyncPoll ctx hJob fnDigest
  assertEqual "late poll stale, not double-free" rvBad rvPoll2
  withStruct 32 $ \(pS, pV) -> do
    rvComp <- haskokiAsyncComplete ctx hJob fnDigest pS
    assertEqual "complete-after-error stale" rvBad rvComp
    assertCanaryStruct "error struct intact" pS
    assertCanaryBuf "error buffer intact" pV 32

caseFfiDrain :: MVar () -> IO ()
caseFfiDrain envLock = do
  ctx <- withEnvLock envLock haskokiAsyncOpen
  assertBool "ctx opened" (castStablePtrToPtr ctx /= nullPtr)
  h <- hSessionOf ctx
  rvInit <- initDigestFfi ctx h
  assertEqual "init ok" rvOK rvInit
  (rv1, _) <- startFfi ctx h fnDigest "abc" 32 5
  (rv2, _) <- startFfi ctx h fnDigest "abc" 32 1
  assertEqual "starts pending" [rvPending, rvPending] [rv1, rv2]
  c <- deRefStablePtr ctx
  nLive <- asyncLiveHandles c
  assertEqual "2 live" 2 nLive
  -- The export's own worker: every pending job cancels exactly once.
  asyncCloseCtx c
  nLive2 <- asyncLiveHandles c
  assertZero "live_handles" "drained" nLive2
  -- Value-level teardown frees no pointer: retire the
  -- registration the open installed before freeing, so the
  -- pointer value keeps its tombstone after it frees.
  retireCtx ctx
  freeStablePtr ctx

caseFfiDoubleClose :: MVar () -> IO ()
caseFfiDoubleClose envLock =
  alloca $ \(pSlot :: Ptr (StablePtr AsyncCtx)) -> do
    ctx <- withEnvLock envLock haskokiAsyncOpen
    assertBool "ctx opened" (castStablePtrToPtr ctx /= nullPtr)
    poke pSlot ctx
    haskokiAsyncClose pSlot
    haskokiAsyncClose pSlot
    nulled <- peek pSlot
    assertBool "slot stays nulled" (castStablePtrToPtr nulled == nullPtr)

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

-- ---------------------------------------------------------------------------
-- Standard's borrowed views and Digest-only admission (the routing slice).
-- These cases catch private-context ownership, per-session tables, accidental
-- synchronous starts, and orphaned allocations on registry publication failure.
-- Configuration fixtures and SQLite files stay inside this task's evidence.
-- ---------------------------------------------------------------------------

stdAsyncConfig :: MVar () -> String -> Bool -> IO Config
stdAsyncConfig envLock tag sqlite = withEnvLock envLock $ do
  let dir = "dist-release-evidence/async-routing/task-3/fixtures"
      path = dir ++ "/" ++ tag ++ ".toml"
  createDirectoryIfMissing True dir
  -- A store left by an earlier run may carry an older schema, which
  -- the open now refuses: each configuration starts from a fresh file.
  when sqlite $ mapM_ (\suffix -> removePathForcibly (dir ++ "/" ++ tag ++ ".db" ++ suffix)) ["", "-journal"]
  writeFile path $ unlines $
    [ "schema_version = 1"
    , "[tokens]"
    , "labels = [\"haskoki-demo\", \"other-token\"]"
    , "so_pins = [\"5678\", \"6789\"]"
    , "user_pins = [\"1234\", \"2345\"]"
    ] ++ if sqlite then
      [ "[storage]"
      , "kind = \"sqlite\""
      , "path = \"" ++ tag ++ ".db\""
      ] else []
  resolved <- resolveFrom (Just path) Nothing
  either (assertFailure . show) pure resolved

withStdAsync :: Config -> (StablePtr StdInstance -> StdInstance -> IO a) -> IO a
withStdAsync cfg action = bracket (openStdInstance cfg) haskokiStdClose $ \ctx -> do
  assertBool "Standard opened" (castStablePtrToPtr ctx /= nullPtr)
  deRefStablePtr ctx >>= action ctx

openStdAsyncSession :: StablePtr StdInstance -> CULong -> Bool -> IO CULong
openStdAsyncSession ctx slot async = alloca $ \pH -> do
  poke pH 0xA5
  rv <- if async then haskokiStdOpenSessionWithAsync ctx slot 0 1 pH
        else haskokiStdOpenSession ctx slot 0 pH
  assertEqual "open Standard session" rvOK rv
  peek pH

stdSessionId :: CULong -> SessionId
stdSessionId (CULong h) = SessionId (fromIntegral h)

stdAsyncView :: StdInstance -> CULong -> IO (StablePtr AsyncCtx, AsyncCtx)
stdAsyncView inst h = do
  views <- readIORef (siAsyncViews inst)
  case Map.lookup (stdSessionId h) views of
    Nothing -> assertFailure "missing borrowed view"
    Just view -> (view,) <$> deRefStablePtr view

stdDigestBinding :: StdInstance -> CULong -> IO StdAsyncBinding
stdDigestBinding inst h = do
  bindings <- readIORef (siAsyncBindings inst)
  maybe (assertFailure "missing Digest binding") pure $
    lookupStdAsyncBinding (stdSessionId h) JobDigest bindings

assertStdEmpty :: StdInstance -> IO ()
assertStdEmpty inst = do
  (live, _, _) <- tableStats (siAsyncTable inst)
  assertZero "live_jobs" "zero live jobs" live
  assertEqual "zero bindings" 0 . Map.size =<< readIORef (siAsyncBindings inst)
  views <- readIORef (siAsyncViews inst)
  forM_ (Map.elems views) $ \view ->
    deRefStablePtr view >>= asyncLiveHandles >>= assertZero "live_handles" "zero native handles"

stdDigestCall :: StablePtr StdInstance -> CULong -> Ptr Word8 -> Ptr CULong -> IO CULong
stdDigestCall ctx h pOut pLen = BS.useAsCStringLen "abc" $ \(pIn, nIn) ->
  haskokiStdDigest ctx h (castPtr pIn) (fromIntegral nIn) pOut pLen

initStdDigest :: StablePtr StdInstance -> CULong -> IO ()
initStdDigest ctx h =
  haskokiStdDigestInit ctx h 0x250 nullPtr 0 >>= assertEqual "SHA-256 init" rvOK

-- Exercise the existing worker directly; the public Complete adapter belongs
-- to a later slice. No test dereferences a private job token, even after completion.
completeStdBorrowed :: StdInstance -> CULong -> Ptr Word8 -> Int -> IO ()
completeStdBorrowed inst h pOut width = do
  (view, c) <- stdAsyncView inst h
  binding <- stdDigestBinding inst h
  assertEqual "binding function" JobDigest (sabFunction binding)
  assertEqual "function code" 2 (jobFunctionCode (sabFunction binding))
  haskokiAsyncPoll view (sabHandle binding) fnDigest >>= assertEqual "first logical poll" rvPending
  haskokiAsyncPoll view (sabHandle binding) fnDigest >>= assertEqual "second logical poll" rvOK
  allocaBytes structSize $ \pS -> do
    pokeArray (castPtr pS) (replicate structSize (0xA5 :: Word8))
    pokeByteOff pS offValue pOut
    pokeByteOff pS offValueLen (CULong (fromIntegral width))
    haskokiAsyncComplete view (sabHandle binding) fnDigest pS >>= assertEqual "worker delivery" rvOK
    readField pS offValueLen >>= assertEqual "recipe output width" (fromIntegral width)
  asyncLiveHandles c >>= assertZero "live_handles" "worker released handle"

caseAsyncBorrowedOwnership :: MVar () -> IO ()
caseAsyncBorrowedOwnership envLock = do
  cfg <- stdAsyncConfig envLock "borrowed-memory" False
  backend <- withStdAsync cfg $ \ctx inst -> do
    assertBool "memory retains no store" (isNothing (siStore inst))
    assertBool "memory retains no detach contexts" (Map.null (siDetach inst))
    a <- openStdAsyncSession ctx 0 True
    b <- openStdAsyncSession ctx 0 True
    ordinary <- openStdAsyncSession ctx 0 False
    assertEqual "actual distinct model session ids" [1, 2, 3] [a, b, ordinary]
    (_, ca) <- stdAsyncView inst a
    (_, cb) <- stdAsyncView inst b
    (_, co) <- stdAsyncView inst ordinary
    forM_ [(a, ca, True), (b, cb, True), (ordinary, co, False)] $ \(h, c, enabled) -> do
      assertEqual "view uses actual session" (stdSessionId h) (acSession c)
      assertBool "borrowed environment" (sameEnv (siEnv inst) (acEnv c))
      -- BackendEnv is a small data-family wrapper that GHC may rebox. Prove
      -- shared native state: feed its Standard-created resource via the view,
      -- then consume that same resource through Standard's backend.
      initStdDigest ctx h
      model <- snapshotModel (siEnv inst)
      st <- maybe (assertFailure "missing backend-proof session") pure (lookupSession model (acSession c))
      op <- maybe (assertFailure "missing backend-proof digest") pure (lookupSingle (ssOps st) SlotDigest)
      stream <- maybe (assertFailure "missing native digest resource") pure (streamOf (commonOf op))
      digestUpdate (acBackend c) (dsResource stream) "abc" >>= assertEqual "borrowed native resource" (EngineOk ())
      allocaBytes 32 $ \pOut -> alloca $ \pLen -> do
        poke pLen 32
        haskokiStdDigestFinal ctx h pOut pLen >>= assertEqual "consume shared backend resource" rvOK
        readBytes pOut 32 >>= assertEqual "shared backend resource KAT" sha256Abc
      assertEqual "one instance table" (asyncTableId (siAsyncTable inst)) (asyncTableId (acTable c))
      assertBool "memory view cannot detach" (isNothing (acDetach c))
      isAsyncSession (siAsyncTable inst) (acSession c) >>= assertEqual "explicit async only" enabled
      alloca $ \pSlot -> alloca $ \pRO -> alloca $ \pLogin -> alloca $ \pErr -> alloca $ \pAsync -> do
        haskokiStdGetSessionInfoWithAsync ctx h pSlot pRO pLogin pErr pAsync
          >>= assertEqual "session-info ABI" rvOK
        peek pAsync >>= assertEqual "private async scalar" (if enabled then 1 else 0)
    assertBool "separate handle sets" (acLive ca /= acLive cb && acLive ca /= acLive co)
    allocaBytes 32 $ \pOut -> alloca $ \pLen -> do
      forM_ [a, b] $ \h -> do
        initStdDigest ctx h
        poke pLen 32
        stdDigestCall ctx h pOut pLen >>= assertEqual "memory attached start" rvPending
      asyncLiveHandles ca >>= assertEqual "a owns one handle" 1
      asyncLiveHandles cb >>= assertEqual "b owns one handle" 1
      (va, _) <- stdAsyncView inst a
      binding <- stdDigestBinding inst a
      alloca $ \pId -> do
        poke pId (0xA5 :: Word64)
        haskokiAsyncGetId va (sabHandle binding) fnDigest pId >>= assertEqual "memory no-store error" rvStateUnsaveable
        peek pId >>= assertEqual "private no-store worker zeros id" 0
      haskokiStdCloseSession ctx a >>= assertEqual "close one borrowed view" rvOK
      asyncLiveHandles ca >>= assertZero "live_handles" "closed view drained"
      asyncLiveHandles cb >>= assertEqual "other view remains live" 1
      completeStdBorrowed inst b pOut 32
      readBytes pOut 32 >>= assertEqual "backend still usable after view close" sha256Abc
      haskokiStdCloseAllSessions ctx 0 >>= assertEqual "close all borrowed views" rvOK
    assertStdEmpty inst
    assertEqual "all views freed from registry" 0 . Map.size =<< readIORef (siAsyncViews inst)
    assertEqual "all model sessions closed" 0 . Map.size . mSessions =<< snapshotModel (siEnv inst)
    pure (siBackend inst)
  -- This uses the backend's guarded operation, never a raw freed pointer.
  randomBytes backend 1 >>= \case
    EngineFail _ -> pure ()
    EngineOk _ -> assertFailure "instance close did not shut its backend"

  sqlCfg <- stdAsyncConfig envLock "borrowed-sqlite" True
  loads <- newIORef (0 :: Int)
  closes <- newIORef (0 :: Int)
  let countedAcq = stdAcquisition { saOpenStore = \env config -> do
        result <- saOpenStore stdAcquisition env config
        pure $ fmap (fmap (\ss -> ss { stdStore = (stdStore ss)
          { storeLoadJobs = modifyIORef' loads (+ 1) >> storeLoadJobs (stdStore ss)
          , storeClose = modifyIORef' closes (+ 1) >> storeClose (stdStore ss)
          } })) result }
  bracket (openStdInstanceWith countedAcq sqlCfg) haskokiStdClose $ \ctx -> do
    assertBool "SQLite Standard opened" (castStablePtrToPtr ctx /= nullPtr)
    inst <- deRefStablePtr ctx
    ss <- maybe (assertFailure "missing owned store") pure (siStore inst)
    dc <- maybe (assertFailure "missing home detach context") pure
      (Map.lookup (TokenId 1) (siDetach inst))
    dc2 <- maybe (assertFailure "missing second detach context") pure
      (Map.lookup (TokenId 2) (siDetach inst))
    readIORef loads >>= assertEqual "openDetached once per seated token" 2
    assertEqual "home token" (stdToken ss) (detachToken dc)
    assertEqual "home slot" (SlotId 0) (detachSlot dc)
    assertEqual "second token" (TokenId 2) (detachToken dc2)
    assertEqual "second slot" (SlotId 1) (detachSlot dc2)
    home <- openStdAsyncSession ctx 0 True
    other <- openStdAsyncSession ctx 1 True
    (_, ch) <- stdAsyncView inst home
    (_, co) <- stdAsyncView inst other
    dh <- maybe (assertFailure "home view has no detach context") pure (acDetach ch)
    assertBool "home borrows instance detach context" (sameDetachCtx dc dh)
    do2 <- maybe (assertFailure "other view has no detach context") pure (acDetach co)
    assertBool "other slot borrows its token context" (sameDetachCtx dc2 do2)
    readIORef loads >>= assertEqual "views do not reopen detach contexts" 2
    allocaBytes 32 $ \pOut -> alloca $ \pLen -> do
      initStdDigest ctx other
      poke pLen 32
      stdDigestCall ctx other pOut pLen >>= assertEqual "other-slot attached start" rvPending
      completeStdBorrowed inst other pOut 32
      readBytes pOut 32 >>= assertEqual "other-slot attached KAT" sha256Abc
      initStdDigest ctx other
      poke pLen 32
      stdDigestCall ctx other pOut pLen >>= assertEqual "other-slot second start" rvPending
      (vo, _) <- stdAsyncView inst other
      bindingO <- stdDigestBinding inst other
      alloca $ \pIdO ->
        haskokiAsyncGetId vo (sabHandle bindingO) fnDigest pIdO >>= assertEqual "other detaches" rvOK
      storeLoadJobs (stdStore ss) >>= \case
        Left err -> assertFailure (show err)
        Right jobs -> assertBool "other detach stamped token 2"
          (any (\r -> jrToken r == TokenId 2) jobs)
      initStdDigest ctx home
      poke pLen 32
      stdDigestCall ctx home pOut pLen >>= assertEqual "home-slot start" rvPending
      (vh, _) <- stdAsyncView inst home
      binding <- stdDigestBinding inst home
      alloca $ \pId ->
        haskokiAsyncGetId vh (sabHandle binding) fnDigest pId >>= assertEqual "home detaches" rvOK
      storeLoadJobs (stdStore ss) >>= \case
        Left err -> assertFailure (show err)
        Right jobs -> assertBool "detached record is in Standard's owned store" (not (null jobs))
      haskokiStdCloseAllSessions ctx 1 >>= assertEqual "close other slot" rvOK
      assertEqual "home view retained" [stdSessionId home] . Map.keys =<< readIORef (siAsyncViews inst)
    readIORef closes >>= assertEqual "borrowed close never closes store" 0
  readIORef closes >>= assertEqual "instance closes store once" 1
  withStdAsync sqlCfg $ \_ _ -> pure () -- writer lease was released

  -- Finalize must drain pending handles and free views even if retirement of
  -- the borrowed detached table throws. Keep the caller allocation alive until
  -- the owned instance has closed, and inspect only Haskell values afterwards.
  forM_ [False, True] $ \throws -> do
    finalCfg <- stdAsyncConfig envLock (if throws then "finalize-throw" else "finalize") True
    retiring <- newIORef False
    finalCloses <- newIORef (0 :: Int)
    let acquisition = stdAcquisition { saOpenStore = \env config -> do
          result <- saOpenStore stdAcquisition env config
          pure $ fmap (fmap (\ss -> ss { stdStore = (stdStore ss)
            { storeLoadJobs = do
                failNow <- readIORef retiring
                when (throws && failNow) (ioError (userError "retirement injection"))
                storeLoadJobs (stdStore ss)
            , storeClose = modifyIORef' finalCloses (+ 1) >> storeClose (stdStore ss)
            } })) result }
    allocaBytes 32 $ \pOut -> alloca $ \pLen -> do
      pokeArray pOut (replicate 32 0xA5)
      poke pLen 32
      (inst, views) <- bracket (openStdInstanceWith acquisition finalCfg)
        (\ctx -> writeIORef retiring True >> haskokiStdClose ctx) $ \ctx -> do
          assertBool "finalize fixture opened" (castStablePtrToPtr ctx /= nullPtr)
          inst <- deRefStablePtr ctx
          hs <- replicateM 2 (openStdAsyncSession ctx 0 True)
          forM_ hs $ \h -> do
            initStdDigest ctx h
            stdDigestCall ctx h pOut pLen >>= assertEqual "pending at finalize" rvPending
          views <- mapM (fmap snd . stdAsyncView inst) hs
          pure (inst, views)
      assertStdEmpty inst
      forM_ views $ \view -> asyncLiveHandles view >>= assertZero "live_handles" "finalize frees pending handles"
      assertEqual "finalize frees every borrowed view" 0 . Map.size =<< readIORef (siAsyncViews inst)
      tableStats (siAsyncTable inst) >>= assertEqual "finalize cancels both jobs" (0, 2, 2)
      readIORef finalCloses >>= assertEqual "finalize closes writer once" 1
      randomBytes (siBackend inst) 1 >>= \case
        EngineFail _ -> pure ()
        EngineOk _ -> assertFailure "finalize left the shared backend live"
      assertCanaryBuf "finalize revokes without delivery" pOut 32
      peek pLen >>= assertEqual "finalize never retains length pointer" 32
    withStdAsync finalCfg $ \_ _ -> pure ()

  -- Fail inside openDetached after both store and backend were acquired.
  -- The injected actions live on test-local store records, not a public API.
  forM_ [False, True] $ \throws -> do
    failedCfg <- stdAsyncConfig envLock (if throws then "detach-throw" else "detach-deny") True
    storeCloses <- newIORef (0 :: Int)
    backendCloses <- newIORef (0 :: Int)
    acquiredBackend <- newIORef Nothing
    let failing = stdAcquisition
          { saOpenStore = \env config -> do
              result <- saOpenStore stdAcquisition env config
              pure $ fmap (fmap (\ss -> ss { stdStore = (stdStore ss)
                { storeLoadJobs = if throws then ioError (userError "detached allocation injection")
                    else pure (Left (StoreIO "detached allocation injection")) } })) result
          , saOpenBackend = do
              result <- saOpenBackend stdAcquisition
              case result of
                EngineOk be -> writeIORef acquiredBackend (Just be)
                EngineFail _ -> pure ()
              pure result
          , saCloseBackend = \be -> modifyIORef' backendCloses (+ 1) >> saCloseBackend stdAcquisition be
          , saCloseStore = \ss -> modifyIORef' storeCloses (+ 1) >> saCloseStore stdAcquisition ss
          }
    failed <- openStdInstanceWith failing failedCfg
    assertBool "failed detached allocation returns no instance/view" (castStablePtrToPtr failed == nullPtr)
    readIORef storeCloses >>= assertEqual "failed allocation closes writer once" 1
    readIORef backendCloses >>= assertEqual "failed allocation closes backend once" 1
    readIORef acquiredBackend >>= \case
      Nothing -> assertFailure "backend was not acquired before injection"
      Just be -> randomBytes be 1 >>= \case
        EngineFail _ -> pure ()
        EngineOk _ -> assertFailure "failed allocation leaked live backend"
    withStdAsync failedCfg $ \_ inst -> do
      assertEqual "fresh instance has no leaked views" 0 . Map.size =<< readIORef (siAsyncViews inst)
      assertEqual "fresh instance has no session admission" 0 . Map.size . mSessions =<< snapshotModel (siEnv inst)

  withStdAsync cfg $ \ctx inst -> do
    -- A bottom in the destination map throws when the new view is installed.
    -- Restore it for inspection and the enclosing instance's normal close.
    writeIORef (siAsyncViews inst) (error "view installation injection")
    alloca (\pH -> do
      poke pH 0xA5
      haskokiStdOpenSessionWithAsync ctx 0 0 1 pH >>= assertEqual "view install failure fenced" rvGeneral
      peek pH >>= assertEqual "failed view never publishes caller handle" 0xA5)
      `finally` writeIORef (siAsyncViews inst) Map.empty
    assertEqual "failed view leaves no admitted session" 0 . Map.size . mSessions =<< snapshotModel (siEnv inst)
    assertStdEmpty inst
    h <- openStdAsyncSession ctx 0 True
    initStdDigest ctx h -- shared backend survives failed view installation

caseAsyncAdmissionWidths :: MVar () -> IO ()
caseAsyncAdmissionWidths envLock = do
  cfg <- stdAsyncConfig envLock "admission" False
  withStdAsync cfg $ \ctx inst -> do
    h <- openStdAsyncSession ctx 0 True
    initStdDigest ctx h
    allocaBytes 3 $ \pIn -> allocaBytes 32 $ \pOut -> alloca $ \pLen -> do
      pokeArray pIn [97, 98, 99]
      pokeArray pOut (replicate 32 0xA5)
      poke pLen 32
      haskokiStdDigest ctx h pIn 3 pOut pLen >>= assertEqual "fresh full-buffer admission" rvPending
      pokeArray pIn [120, 120, 120]
      assertCanaryBuf "start does not write output" pOut 32
      peek pLen >>= assertEqual "start does not write length" 32
      binding <- stdDigestBinding inst h
      assertEqual "bound caller output" pOut (sabOutput binding)
      assertEqual "bound capacity" 32 (sabCapacity binding)
      completeStdBorrowed inst h pOut 32
      readBytes pOut 32 >>= assertEqual "input copied before caller mutation" sha256Abc
      peek pLen >>= assertEqual "length pointer never retained" 32
    haskokiStdCloseSession ctx h >>= assertEqual "retire completed worker binding" rvOK
    assertStdEmpty inst

  -- Widths come from the canonical recipe list; no adapter-local numeric table.
  -- Every recipe must execute, and width-1 must stay on the short/recall path.
  forM_ digestRecipes $ \recipe -> withStdAsync cfg $ \ctx inst -> do
    let mid = MechanismId (mustGeneratedId (drName recipe))
        width = drOutLen recipe
    assertEqual "canonical recipe lookup" (Just recipe) (digestRecipeFor mid)
    h <- openStdAsyncSession ctx 0 True
    let initRecipe = haskokiStdDigestInit ctx h (fromIntegral (unMechanismId mid)) nullPtr 0
          >>= assertEqual ("init " ++ show (drName recipe)) rvOK
    initRecipe
    allocaBytes width $ \pOut -> alloca $ \pLen -> do
      pokeArray pOut (replicate width 0xA5)
      poke pLen (fromIntegral (width - 1))
      stdDigestCall ctx h pOut pLen >>= assertEqual "recipe short" rvShort
      peek pLen >>= assertEqual "recipe short need" (fromIntegral width)
      assertCanaryBuf "recipe short output untouched" pOut width
      assertStdEmpty inst
      stdDigestCall ctx h pOut pLen >>= assertEqual "recipe recall stays synchronous" rvOK
      expected <- readBytes pOut width
      assertStdEmpty inst
      initRecipe
      poke pLen (fromIntegral width)
      pokeArray pOut (replicate width 0xA5)
      stdDigestCall ctx h pOut pLen >>= assertEqual "recipe full start" rvPending
      binding <- stdDigestBinding inst h
      assertEqual "recipe admitted capacity" (fromIntegral width) (sabCapacity binding)
      assertCanaryBuf "recipe start output untouched" pOut width
      completeStdBorrowed inst h pOut width
      readBytes pOut width >>= assertEqual "async agrees with real synchronous digest" expected

  forM_ [32, maxOutputBytes, maxOutputBytes + 1, maxBound] $ \cap ->
    withStdAsync cfg $ \ctx inst -> do
      h <- openStdAsyncSession ctx 0 True
      initStdDigest ctx h
      allocaBytes 32 $ \pOut -> alloca $ \pLen -> do
        -- Capacity metadata only: no huge allocation and no completion write.
        poke pLen (CULong cap)
        stdDigestCall ctx h pOut pLen >>= assertEqual "bounded capacity starts" rvPending
        binding <- stdDigestBinding inst h
        assertEqual "effective capacity" (min cap 16777216) (sabCapacity binding)
        peek pLen >>= assertEqual "capacity word unchanged" (CULong cap)
        haskokiStdCloseSession ctx h >>= assertEqual "cancel metadata-only start" rvOK
      assertStdEmpty inst

  forM_ [Nothing, Just 0, Just 31] $ \capacity -> withStdAsync cfg $ \ctx inst -> do
    h <- openStdAsyncSession ctx 0 True
    initStdDigest ctx h
    allocaBytes 32 $ \pOut -> alloca $ \pLen -> do
      pokeArray pOut (replicate 32 0xA5)
      poke pLen (maybe 0xA5 id capacity)
      stdDigestCall ctx h (maybe nullPtr (const pOut) capacity) pLen
        >>= assertEqual "query/zero/short dialogue" (maybe rvOK (const rvShort) capacity)
      peek pLen >>= assertEqual "SHA-256 need" 32
      assertCanaryBuf "query/short canary" pOut 32
      tableStats (siAsyncTable inst) >>= assertEqual "query/short allocate no ids" (0, 0, 0)
      assertStdEmpty inst
      stdDigestCall ctx h pOut pLen >>= assertEqual "staged recall synchronous" rvOK
      readBytes pOut 32 >>= assertEqual "staged KAT" sha256Abc
      tableStats (siAsyncTable inst) >>= assertEqual "recall allocates no ids" (0, 0, 0)
      assertStdEmpty inst

  withStdAsync cfg $ \ctx inst -> do
    h <- openStdAsyncSession ctx 0 False
    initStdDigest ctx h
    allocaBytes 32 $ \pOut -> alloca $ \pLen -> do
      poke pLen 32
      stdDigestCall ctx h pOut pLen >>= assertEqual "ordinary synchronous digest" rvOK
      readBytes pOut 32 >>= assertEqual "ordinary KAT" sha256Abc
    assertStdEmpty inst

  withStdAsync cfg $ \ctx inst -> do
    h <- openStdAsyncSession ctx 0 True
    initStdDigest ctx h
    -- A real planner refusal after multipart input must not become a job.
    BS.useAsCStringLen "a" $ \(p, n) ->
      haskokiStdDigestUpdate ctx h (castPtr p) (fromIntegral n) >>= assertEqual "multipart feed" rvOK
    allocaBytes 32 $ \pOut -> alloca $ \pLen -> do
      poke pLen 32
      stdDigestCall ctx h pOut pLen >>= assertEqual "planner refusal preserved" (CULong 0x90)
    assertStdEmpty inst

  withStdAsync cfg $ \ctx inst -> do
    h <- openStdAsyncSession ctx 0 True
    m <- snapshotModel (siEnv inst)
    st <- maybe (assertFailure "missing session") pure (lookupSession m (stdSessionId h))
    let absent = MechanismId 0xFFFFFFFF
        ops = insertOp (mkActiveDigest (mkSlotCommon absent OpDigest Nothing BS.empty AuthNone)) (ssOps st)
    assertEqual "injected recipe is absent" Nothing (digestRecipeFor absent)
    publish (siEnv inst) (O.StateDelta [O.DeltaSetSessionOps (stdSessionId h) ops])
      >>= assertEqual "install recipe-miss fixture" (Right ())
    allocaBytes 32 $ \pOut -> alloca $ \pLen -> do
      poke pLen 32
      stdDigestCall ctx h pOut pLen >>= assertEqual "recipe miss uses synchronous unsupported effect" (CULong 0x70)
    assertStdEmpty inst

  withStdAsync cfg $ \ctx inst -> do
    first <- openStdAsyncSession ctx 0 True
    middle <- replicateM 7 (openStdAsyncSession ctx 0 True)
    ninth <- openStdAsyncSession ctx 0 True
    let sessions = first : middle ++ [ninth]
    forM_ sessions (initStdDigest ctx)
    allocaBytes 32 $ \pOut -> alloca $ \pLen -> do
      forM_ (take 8 sessions) $ \h -> do
        poke pLen 32
        stdDigestCall ctx h pOut pLen >>= assertEqual "first eight starts" rvPending
      tableStats (siAsyncTable inst) >>= assertEqual "shared table capacity eight" (8, 0, 8)
      assertEqual "eight exact bindings" 8 . Map.size =<< readIORef (siAsyncBindings inst)
      live <- forM sessions $ \h -> stdAsyncView inst h >>= asyncLiveHandles . snd
      assertEqual "separate live-handle sets" (replicate 8 1 ++ [0]) live
      poke pLen 32
      stdDigestCall ctx ninth pOut pLen >>= assertEqual "ninth start refused" rvHostMem
      tableStats (siAsyncTable inst) >>= assertEqual "refusal allocates nothing" (8, 0, 8)
      assertEqual "refusal leaves eight bindings" 8 . Map.size =<< readIORef (siAsyncBindings inst)
      haskokiStdCloseSession ctx first >>= assertEqual "close cancels one job" rvOK
      stdDigestCall ctx ninth pOut pLen >>= assertEqual "retry after cancellation" rvPending
      tableStats (siAsyncTable inst) >>= assertEqual "capacity reused" (8, 1, 9)
      haskokiStdCloseAllSessions ctx 0 >>= assertEqual "drain full table" rvOK
    assertStdEmpty inst

  withStdAsync cfg $ \ctx inst -> do
    h <- openStdAsyncSession ctx 0 True
    initStdDigest ctx h
    writeIORef (siAsyncBindings inst) (error "binding installation injection")
    (allocaBytes 32 $ \pOut -> alloca $ \pLen -> do
      pokeArray pOut (replicate 32 0xA5)
      poke pLen 32
      stdDigestCall ctx h pOut pLen >>= assertEqual "binding failure fenced" rvGeneral
      assertCanaryBuf "failed binding never writes output" pOut 32
      peek pLen >>= assertEqual "failed binding never writes length" 32)
      `finally` writeIORef (siAsyncBindings inst) Map.empty
    tableStats (siAsyncTable inst) >>= assertEqual "allocated job canceled before unwind" (0, 1, 1)
    assertStdEmpty inst

-- Public completion transactions. All ordering is logical; no scheduler sleeps.
withAsyncName :: ByteString -> (Ptr Word8 -> IO a) -> IO a
withAsyncName name action = BS.useAsCString name (action . castPtr)

expectAsync :: String -> ReturnCode -> IO CULong -> IO ()
expectAsync label code action = action >>= assertEqual (label ++ ": " ++ show code) (rvOf code)

startPublicDigest :: StablePtr StdInstance -> CULong -> Ptr Word8 -> Word64 -> IO ()
startPublicDigest ctx h pOut cap = do
  initStdDigest ctx h
  alloca $ \pLen -> do
    poke pLen (CULong cap)
    expectAsync "admit" CKR_PENDING (stdDigestCall ctx h pOut pLen)
    peek pLen >>= assertEqual "submission length preserved" (CULong cap)

assertNoBinding :: StdInstance -> CULong -> IO ()
assertNoBinding inst h = do
  bindings <- readIORef (siAsyncBindings inst)
  assertBool "no binding or old output address" (isNothing (lookupStdAsyncBinding (stdSessionId h) JobDigest bindings))

caseAsyncPublicCompletion :: MVar () -> IO ()
caseAsyncPublicCompletion envLock = do
  cfg <- stdAsyncConfig envLock "public-complete" False
  -- Every byte starts canary; independently try all-canary, null/zero, and
  -- a different valid allocation as the incoming (ignored) destination.
  forM_ [0 :: Int, 1, 2] $ \shape -> withStdAsync cfg $ \ctx inst ->
    allocaBytes 64 $ \bound -> allocaBytes 64 $ \other -> allocaBytes 40 $ \result ->
    withAsyncName "C_Digest" $ \name -> do
      h <- openStdAsyncSession ctx 0 True
      pokeArray bound (replicate 64 0xa5)
      pokeArray other (replicate 64 0xa5)
      pokeArray (castPtr result) (replicate 40 (0xa5 :: Word8))
      when (shape == 1) $ do
        pokeByteOff result 8 (nullPtr :: Ptr Word8)
        pokeByteOff result 16 (0 :: CULong)
      when (shape == 2) $ do
        pokeByteOff result 8 other
        pokeByteOff result 16 (64 :: CULong)
      before <- peekArray 40 (castPtr result :: Ptr Word8)
      startPublicDigest ctx h bound 64
      (_, c) <- stdAsyncView inst h
      binding <- stdDigestBinding inst h
      alloca $ \pId -> do
        poke pId 0xa5a5a5a5a5a5a5a5
        expectAsync "public no-store" CKR_STATE_UNSAVEABLE (haskokiStdAsyncGetId ctx h name pId)
        peek pId >>= assertEqual "worker refusal zeros scalar" 0
        asyncLiveHandles c >>= assertEqual "no-store keeps job" 1
      expectAsync "first Complete" CKR_PENDING (haskokiStdAsyncComplete ctx h name result)
      peekArray 40 (castPtr result :: Ptr Word8) >>= assertEqual "all 40 pending bytes" before
      assertCanaryBuf "pending bound allocation" bound 64
      expectAsync "second Complete" CKR_OK (haskokiStdAsyncComplete ctx h name result)
      readBytes bound 32 >>= assertEqual "public SHA-256 abc" sha256Abc
      assertCanaryBuf "only result extent written" (bound `plusPtr` 32) 32
      assertCanaryBuf "incoming destination never used" other 64
      peekByteOff result 8 >>= assertEqual "public bound pointer" bound
      forM_ [(0, 0), (16, 32), (24, 0), (32, 0)] $ \(offset, value) ->
        readField result offset >>= assertEqual "public version/length/objects" value
      assertNoBinding inst h
      asyncLiveHandles c >>= assertZero "live_handles" "private handle freed"
      deliveredCount (siAsyncTable inst) >>= assertEqual "delivered once" 1
      after <- peekArray 40 (castPtr result :: Ptr Word8)
      expectAsync "repeat Complete" CKR_OPERATION_NOT_INITIALIZED (haskokiStdAsyncComplete ctx h name result)
      peekArray 40 (castPtr result :: Ptr Word8) >>= assertEqual "repeat preserves struct" after
      -- Stale token membership is safe; never dereference it.
      (view, _) <- stdAsyncView inst h
      expectAsync "released private token" CKR_ARGUMENTS_BAD (haskokiAsyncPoll view (sabHandle binding) 2)

  -- Both worker-owned release and a terminal refusal with a still-live handle.
  forM_ [False, True] $ \liveError -> withStdAsync cfg $ \ctx inst ->
    allocaBytes 32 $ \bound -> allocaBytes 40 $ \result ->
    withAsyncName "C_Digest" $ \name -> do
      h <- openStdAsyncSession ctx 0 True
      pokeArray bound (replicate 32 0xa5)
      pokeArray (castPtr result) (replicate 40 (0xa5 :: Word8))
      startPublicDigest ctx h bound 32
      (_, c) <- stdAsyncView inst h
      if liveError
        then modifyIORef' (siAsyncBindings inst) (Map.adjust
          (\b -> b { sabFunction = JobSign }) (stdSessionId h, JobDigest))
        else do
          invalidateSession (siEnv inst) (stdSessionId h)
          expectAsync "countdown before stale drive" CKR_PENDING (haskokiStdAsyncComplete ctx h name result)
      expectAsync "terminal worker refusal" (if liveError then CKR_ARGUMENTS_BAD else CKR_GENERAL_ERROR)
        (haskokiStdAsyncComplete ctx h name result)
      peekByteOff result 8 >>= assertEqual "error returns bound address" bound
      forM_ [0, 16, 24, 32] $ \offset ->
        readField result offset >>= assertEqual "error leaves other fields" 0xa5a5a5a5a5a5a5a5
      assertCanaryBuf "error payload unchanged" bound 32
      asyncLiveHandles c >>= assertZero "live_handles" "error reconciles/cancels handle"
      assertNoBinding inst h
      tableStats (siAsyncTable inst) >>= assertEqual "error tombstone" (0, 1, 1)

  -- Deliberately corrupt only the adapter's private sink capacity. Ordinary
  -- admitted widths above must never reach this defensive short branch.
  withStdAsync cfg $ \ctx inst -> allocaBytes 32 $ \bound -> allocaBytes 40 $ \result ->
    withAsyncName "C_Digest" $ \name -> do
      h <- openStdAsyncSession ctx 0 True
      pokeArray bound (replicate 32 0xa5)
      pokeArray (castPtr result) (replicate 40 (0xa5 :: Word8))
      startPublicDigest ctx h bound 32
      modifyIORef' (siAsyncBindings inst) (Map.adjust (\b -> b { sabCapacity = 31 }) (stdSessionId h, JobDigest))
      expectAsync "short fixture first poll" CKR_PENDING (haskokiStdAsyncComplete ctx h name result)
      expectAsync "private sink short" CKR_BUFFER_TOO_SMALL (haskokiStdAsyncComplete ctx h name result)
      peekByteOff result 8 >>= assertEqual "short pointer" bound
      readField result 16 >>= assertEqual "short need" 32
      forM_ [0, 24, 32] $ \offset ->
        readField result offset >>= assertEqual "short leaves unrelated fields" 0xa5a5a5a5a5a5a5a5
      assertCanaryBuf "short payload" bound 32
      stdDigestBinding inst h >>= assertEqual "no capacity enlargement" 31 . sabCapacity
      (_, c) <- stdAsyncView inst h
      asyncLiveHandles c >>= assertEqual "short retains handle" 1
      deliveredCount (siAsyncTable inst) >>= assertEqual "short not delivered" 0

caseAsyncEpochSurface :: MVar () -> IO ()
caseAsyncEpochSurface envLock = do
  cfg <- stdAsyncConfig envLock "epochs" False
  withStdAsync cfg $ \ctx inst -> allocaBytes 32 $ \bound -> allocaBytes 40 $ \result ->
    withAsyncName "C_Digest" $ \name -> withAsyncName "C_Sign" $ \signName ->
     withAsyncName "C_GenerateKey" $ \genName -> do
      h <- openStdAsyncSession ctx 0 True
      free <- openStdAsyncSession ctx 0 True
      pokeArray bound (replicate 32 0xa5)
      pokeArray (castPtr result) (replicate 40 (0xa5 :: Word8))
      startPublicDigest ctx h bound 32
      ids <- sessionJobs (siAsyncTable inst) (stdSessionId h)
      jid <- case ids of [j] -> pure j; _ -> assertFailure "expected fresh single job"
      let epoch n ticks = inspectJob (siAsyncTable inst) jid >>= assertEqual "epoch/ticks" (Just (JobView n ticks))
      epoch 0 (Just 2)
      tableStats (siAsyncTable inst) >>= assertEqual "initial table" (1, 0, 1)
      alloca $ \pId -> do
        poke pId 0xa5a5a5a5a5a5a5a5
        forM_ [(h, signName), (h, genName), (free, name)] $ \(s, selector) -> do
          expectAsync "different exact binding Complete" CKR_OPERATION_NOT_INITIALIZED (haskokiStdAsyncComplete ctx s selector result)
          expectAsync "different exact binding GetID" CKR_OPERATION_NOT_INITIALIZED (haskokiStdAsyncGetId ctx s selector pId)
        peek pId >>= assertEqual "missing binding id sentinel" 0xa5a5a5a5a5a5a5a5
      epoch 0 (Just 2)
      peekArray 40 (castPtr result :: Ptr Word8) >>= assertEqual "refusals preserve whole struct" (replicate 40 0xa5)
      expectAsync "public countdown" CKR_PENDING (haskokiStdAsyncComplete ctx h name result)
      epoch 0 (Just 1)
      (view, _) <- stdAsyncView inst h
      binding <- stdDigestBinding inst h
      expectAsync "private ready barrier" CKR_OK (haskokiAsyncPoll view (sabHandle binding) 2)
      epoch 1 Nothing
      -- Preserve the original proof API's query/short dialogues and pin their
      -- state effects without rewriting the retained private tests.
      forM_ [(nullPtr, 0, 2, CKR_OK), (bound, 31, 2, CKR_BUFFER_TOO_SMALL),
             (bound, 32, 1, CKR_ARGUMENTS_BAD)] $ \(out, cap, fn, code) -> do
        pokeByteOff result 8 out
        pokeByteOff result 16 (cap :: CULong)
        expectAsync "private refusal/query" code (haskokiAsyncComplete view (sabHandle binding) fn result)
        epoch 1 Nothing
        deliveredCount (siAsyncTable inst) >>= assertEqual "refusal delivery count" 0
        assertCanaryBuf "private refusal bytes" bound 32
      expectAsync "public delivery" CKR_OK (haskokiStdAsyncComplete ctx h name result)
      epoch 2 Nothing
      deliveredCount (siAsyncTable inst) >>= assertEqual "one delivery" 1
      tableStats (siAsyncTable inst) >>= assertEqual "delivered tombstone" (0, 1, 1)
      readBytes bound 32 >>= assertEqual "epoch fixture KAT" sha256Abc
      expectAsync "cancel after delivery" CKR_OK (haskokiStdSessionCancel ctx h 0x7f40)
      epoch 2 Nothing
      readBytes bound 32 >>= assertEqual "cancel cannot undo delivery" sha256Abc
      deliveredCount (siAsyncTable inst) >>= assertEqual "cancel cannot deliver twice" 1
      expectAsync "no-store Join independent of bindings" CKR_GENERAL_ERROR (haskokiStdAsyncJoin ctx free name 1 bound 32)

caseAsyncCleanupSurface :: MVar () -> IO ()
caseAsyncCleanupSurface envLock = do
  cfg <- stdAsyncConfig envLock "cleanup" False
  withStdAsync cfg $ \ctx inst -> allocaBytes 32 $ \bound -> allocaBytes 40 $ \result ->
    alloca $ \pLen -> withAsyncName "C_Digest" $ \name -> do
      h <- openStdAsyncSession ctx 0 True
      pokeArray bound (replicate 32 0xa5)
      pokeArray (castPtr result) (replicate 40 (0xa5 :: Word8))
      startPublicDigest ctx h bound 32
      binding <- stdDigestBinding inst h
      poke pLen 32
      forM_
        [ stdDigestCall ctx h bound pLen
        , stdDigestCall ctx h nullPtr pLen
        , haskokiStdDigestInit ctx h 0x250 nullPtr 0
        , haskokiStdDigestUpdate ctx h nullPtr 0
        , haskokiStdDigestFinal ctx h bound pLen
        , haskokiStdDigestFinal ctx h nullPtr pLen
        ] $ expectAsync "occupied Digest slot" CKR_OPERATION_ACTIVE
      after <- stdDigestBinding inst h
      assertBool "occupied calls preserve exact handle" (sabHandle binding == sabHandle after)
      tableStats (siAsyncTable inst) >>= assertEqual "no replacement" (1, 0, 1)
      -- The existing planner is lenient on unknown mask bits, treating them
      -- as unselected. Preserve that policy and pin that these invalid-only
      -- masks, unrelated selectors, and invalid sessions do not retire jobs.
      forM_ [0, 0x100000000, 0x800, 0x40, 1, 0x80000000] $ \flags ->
        expectAsync "unselected cancel" CKR_OK (haskokiStdSessionCancel ctx h flags)
      expectAsync "invalid cancel session" CKR_SESSION_HANDLE_INVALID (haskokiStdSessionCancel ctx 999999 0)
      tableStats (siAsyncTable inst) >>= assertEqual "unselected masks preserve job" (1, 0, 1)
      ids <- sessionJobs (siAsyncTable inst) (stdSessionId h)
      jid <- case ids of [j] -> pure j; _ -> assertFailure "expected one pending job"
      expectAsync "selected Digest cancel" CKR_OK (haskokiStdSessionCancel ctx h 0x400)
      inspectJob (siAsyncTable inst) jid >>= assertEqual "pending cancel epoch 0 to 1" (Just (JobView 1 Nothing))
      assertStdEmpty inst
      expectAsync "cancel wins" CKR_OPERATION_NOT_INITIALIZED (haskokiStdAsyncComplete ctx h name result)
      assertCanaryBuf "cancel writes no bytes" bound 32
      peekArray 40 (castPtr result :: Ptr Word8) >>= assertEqual "cancel-first result untouched" (replicate 40 0xa5)
      forM_ [0 :: Int, 1, 2, 3] $ \mode -> do
        startPublicDigest ctx h bound 32
        case mode of
          0 -> expectAsync "cancel-all" CKR_OK (haskokiStdSessionCancel ctx h 0x7f40)
          1 -> expectAsync "classic bad input" CKR_ARGUMENTS_BAD (haskokiStdDigest ctx h nullPtr 1 bound pLen)
          2 -> expectAsync "classic bad length output" CKR_ARGUMENTS_BAD (stdDigestCall ctx h bound nullPtr)
          _ -> expectAsync "C refusal termination hook" CKR_OK (haskokiStdTerminateSlot ctx h 0)
        assertStdEmpty inst
        expectAsync "terminated operation" CKR_OPERATION_NOT_INITIALIZED (haskokiStdDigestFinal ctx h bound pLen)
        assertCanaryBuf "termination writes nothing" bound 32

  -- Close selection and finalization across sessions and slots.
  allocaBytes 32 $ \bound -> do
    pokeArray bound (replicate 32 0xa5)
    (inst, remaining) <- bracket (openStdInstance cfg) haskokiStdClose $ \ctx -> do
      inst <- deRefStablePtr ctx
      a <- openStdAsyncSession ctx 0 True
      b <- openStdAsyncSession ctx 0 True
      c <- openStdAsyncSession ctx 1 True
      forM_ [a,b,c] $ \h -> startPublicDigest ctx h bound 32
      views <- mapM (fmap snd . stdAsyncView inst) [a,b,c]
      expectAsync "close one" CKR_OK (haskokiStdCloseSession ctx a)
      mapM asyncLiveHandles views >>= assertEqual "close only its session" [0,1,1]
      expectAsync "close slot zero" CKR_OK (haskokiStdCloseAllSessions ctx 0)
      mapM asyncLiveHandles views >>= assertEqual "close only its slot" [0,0,1]
      assertEqual "other-slot binding remains" [(stdSessionId c, JobDigest)] . Map.keys =<< readIORef (siAsyncBindings inst)
      pure (inst, views)
    mapM asyncLiveHandles remaining >>= assertEqual "finalize cancels remaining attachments" [0,0,0]
    assertStdEmpty inst
    tableStats (siAsyncTable inst) >>= assertEqual "three canceled tombstones" (0,3,3)
    assertCanaryBuf "close/finalize writes nothing" bound 32

-- ---------------------------------------------------------------------------
-- Table-scoped joins and close over a shared store (exports)
-- ---------------------------------------------------------------------------

-- | Two contexts on one store through the exports: A starts and
-- detaches, B joins, A closes mid-test - and B's attachment,
-- live handle, reverse entry, and KAT delivery all survive. The
-- closing table retires only its own attachments.
caseFfiCloseOneKeepsOther :: MVar () -> IO ()
-- | Two digest-initialized contexts on one store with a started
-- job: the shared setup of the close-one and join-race cases.
data TwoCtx = TwoCtx (StablePtr AsyncCtx) (StablePtr AsyncCtx) CULong CULong Word64

openTwoCtx :: MVar ()
  -> Ptr (StablePtr StoreBox)
  -> Ptr (StablePtr AsyncCtx)
  -> Ptr (StablePtr AsyncCtx)
  -> IO TwoCtx
openTwoCtx envLock pBox pA pB = do
  box <- haskokiAsyncStoreOpen nullPtr
  assertBool "store opens" (castStablePtrToPtr box /= nullPtr)
  poke pBox box
  (ctxA, ctxB) <- withEnvLock envLock
    ((,) <$> haskokiAsyncOpenOn box <*> haskokiAsyncOpenOn box)
  assertBool "ctxA opens" (castStablePtrToPtr ctxA /= nullPtr)
  assertBool "ctxB opens" (castStablePtrToPtr ctxB /= nullPtr)
  poke pA ctxA
  poke pB ctxB
  hA <- hSessionOf ctxA
  hB <- hSessionOf ctxB
  rvInitA <- initDigestFfi ctxA hA
  assertEqual "init A ok" rvOK rvInitA
  rvInitB <- initDigestFfi ctxB hB
  assertEqual "init B ok" rvOK rvInitB
  (rvStart, hJobA) <- startFfi ctxA hA fnDigest "abc" 32 1
  assertEqual "start pending" rvPending rvStart
  pid <- alloca $ \(pidOut :: Ptr Word64) -> do
    rv <- haskokiAsyncGetId ctxA hJobA fnDigest pidOut
    assertEqual "get_id ok" rvOK rv
    peek pidOut
  pure (TwoCtx ctxA ctxB hA hB pid)

caseFfiCloseOneKeepsOther envLock =
  alloca $ \(pBox :: Ptr (StablePtr StoreBox)) ->
  alloca $ \(pA :: Ptr (StablePtr AsyncCtx)) ->
  alloca $ \(pB :: Ptr (StablePtr AsyncCtx)) -> do
    TwoCtx _ ctxB _ hB pid <- openTwoCtx envLock pBox pA pB
    assertEqual "persistent id" 1 pid
    hJobB <- alloca $ \(hSlot :: Ptr (StablePtr JobHandle)) ->
      alloca $ \(needOut :: Ptr Word64) -> do
        poke hSlot nullJob
        poke needOut 0
        rv <- haskokiAsyncJoin ctxB (CULong pid) fnDigest hB 32 hSlot needOut
        assertEqual "join pending" rvPending rv
        peek hSlot
    assertBool "B handle live" (not (isNullJob hJobB))
    -- Resolve B's job id for the attachment assertions.
    cB <- deRefStablePtr ctxB
    mJidB <- resolveJobHandle cB hJobB
    jidB <- case mJidB of
      Just j -> pure j
      Nothing -> assertFailure "B handle unresolvable"
    dcB <- case acDetach cB of
      Just dc -> pure dc
      Nothing -> assertFailure "B has no detach state"
    let tidB = asyncTableId (acTable cB)
    av0 <- inspectAttachment dcB pid
    assertEqual "B active" (Just (AvActive jidB)) av0
    rev0 <- inspectReverse dcB tidB jidB
    assertEqual "B reverse resolves" (Just pid) rev0
    -- Close A mid-test: B keeps its attachment, handle, and job.
    haskokiAsyncClose pA
    nulledA <- peek pA
    assertBool "slot A nulled" (castStablePtrToPtr nulledA == nullPtr)
    av1 <- inspectAttachment dcB pid
    assertEqual "B still active" (Just (AvActive jidB)) av1
    nLiveB <- asyncLiveHandles cB
    assertEqual "B handle survives" 1 nLiveB
    -- B polls ready and completes KAT bytes exactly once.
    rvPoll <- haskokiAsyncPoll ctxB hJobB fnDigest
    assertEqual "B ready" rvOK rvPoll
    withStruct 32 $ \(pS, pV) -> do
      rv <- haskokiAsyncComplete ctxB hJobB fnDigest pS
      assertEqual "B complete ok" rvOK rv
      ver <- readField pS offVersion
      len <- readField pS offValueLen
      bytes <- readBytes pV 32
      assertEqual "version" (CULong 1) ver
      assertEqual "length" (CULong 32) len
      assertEqual "KAT bytes" sha256Abc bytes
    nLiveB2 <- asyncLiveHandles cB
    assertZero "live_handles" "B handle retired" nLiveB2
    haskokiAsyncClose pB
    nulledB <- peek pB
    assertBool "slot B nulled" (castStablePtrToPtr nulledB == nullPtr)
    haskokiAsyncStoreClose pBox
    nulledBox <- peek pBox
    assertBool "box nulled" (castStablePtrToPtr nulledBox == nullPtr)

-- | Two contexts on one store race the same persistent id
-- through the exports behind a barrier: exactly one join
-- reports PENDING with a live handle; the loser reports
-- OPERATION_ACTIVE (@0x90@) with a null handle. The winner
-- delivers KAT bytes; the public path preserves its return
-- codes on both sides.
caseFfiJoinRace :: MVar () -> IO ()
caseFfiJoinRace envLock =
  alloca $ \(pBox :: Ptr (StablePtr StoreBox)) ->
  alloca $ \(pA :: Ptr (StablePtr AsyncCtx)) ->
  alloca $ \(pB :: Ptr (StablePtr AsyncCtx)) -> do
    TwoCtx ctxA ctxB hA hB pid <- openTwoCtx envLock pBox pA pB
    go <- newEmptyMVar
    outA <- newEmptyMVar
    outB <- newEmptyMVar
    let joiner ctx h out = forkIO $ do
          takeMVar go
          r <- alloca $ \(hSlot :: Ptr (StablePtr JobHandle)) ->
            alloca $ \(needOut :: Ptr Word64) -> do
              poke hSlot nullJob
              poke needOut 0
              rv <- haskokiAsyncJoin ctx (CULong pid) fnDigest h 32 hSlot needOut
              hj <- peek hSlot
              pure (rv, hj)
          putMVar out r
    _ <- joiner ctxA hA outA
    _ <- joiner ctxB hB outB
    putMVar go ()
    putMVar go ()
    (rvA, hA') <- joinBounded "join racer A" outA
    (rvB, hB') <- joinBounded "join racer B" outB
    (ctxW, hW) <- case (rvA, rvB) of
      (rv1, rv2)
        | rv1 == rvPending && rv2 == rvActive -> do
            assertBool "loser handle null" (isNullJob hB')
            assertBool "winner handle live" (not (isNullJob hA'))
            pure (ctxA, hA')
        | rv1 == rvActive && rv2 == rvPending -> do
            assertBool "loser handle null" (isNullJob hA')
            assertBool "winner handle live" (not (isNullJob hB'))
            pure (ctxB, hB')
        | otherwise -> assertFailure
            ("race must split pending/active, got " ++ show (rvA, rvB))
    -- Exactly one live handle across both contexts; the winner
    -- delivers KAT bytes exactly once.
    cA <- deRefStablePtr ctxA
    cB <- deRefStablePtr ctxB
    nA <- asyncLiveHandles cA
    nB <- asyncLiveHandles cB
    assertEqual "one live handle total" 1 (nA + nB)
    rvPoll <- haskokiAsyncPoll ctxW hW fnDigest
    assertEqual "winner ready" rvOK rvPoll
    withStruct 32 $ \(pS, pV) -> do
      rv <- haskokiAsyncComplete ctxW hW fnDigest pS
      assertEqual "winner complete ok" rvOK rv
      bytes <- readBytes pV 32
      assertEqual "KAT bytes" sha256Abc bytes
    haskokiAsyncClose pA
    haskokiAsyncClose pB
    haskokiAsyncStoreClose pBox

-- | CloseSession retires the session's find cursor: after FindInit
-- the session id keys siFind, and after close it no longer does.
-- A fresh session id could never collide anyway (ids only
-- increase), so only this map lookup proves the retirement - the
-- consumer's fresh-session leg merely shows a new id starts
-- cursorless.
caseCloseRetiresFindCursor :: MVar () -> IO ()
caseCloseRetiresFindCursor envLock = do
  cfg <- stdAsyncConfig envLock "close-retires-cursor" False
  withStdAsync cfg $ \ctx inst -> do
    h <- openStdAsyncSession ctx 0 False
    let sid = stdSessionId h
    BS.useAsCStringLen (BS.replicate 8 0) $ \(frame, n) ->
      haskokiStdFindInit ctx h (castPtr frame) (fromIntegral n)
        >>= assertEqual "find cursor opens" rvOK
    before <- readIORef (siFind inst)
    assertBool "cursor present before close" (Map.member sid before)
    haskokiStdCloseSession ctx h >>= assertEqual "close ok" rvOK
    after <- readIORef (siFind inst)
    assertEqual "close retires the cursor" Nothing (Map.lookup sid after)

-- | Every refusal that ends a digest, wherever it is decided, frees the
-- backend context with it.
caseRefusalReleasesDigest :: MVar () -> IO ()
caseRefusalReleasesDigest envLock = do
  cfg <- stdAsyncConfig envLock "refused-digest-release" False
  withStdAsync cfg $ \ctx inst -> do
    h <- openStdAsyncSession ctx 0 False
    let live = do
          m <- snapshotModel (siEnv inst)
          st <- maybe (assertFailure "missing session") pure
            (lookupSession m (stdSessionId h))
          maybe (assertFailure "no live stream") (pure . dsResource)
            (lookupSingle (ssOps st) SlotDigest >>= activeDigest >>= streamOf)
        refusal label call = do
          initStdDigest ctx h
          rid <- live
          before <- digestExport (siBackend inst) rid
          assertBool (label ++ ": context live") (isJust before)
          rv <- call
          assertBool (label ++ ": refused") (rv /= rvOK)
          after <- digestExport (siBackend inst) rid
          assertEqual (label ++ ": context released") Nothing after
    refusal "C guard" (haskokiStdTerminateSlot ctx h 0 >> pure (CULong 7))
    refusal "null data" (haskokiStdDigestUpdate ctx h nullPtr 5)
    refusal "bad key" (haskokiStdDigestKey ctx h 0x7777)
