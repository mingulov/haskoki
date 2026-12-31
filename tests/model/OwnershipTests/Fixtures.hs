{- | OwnershipTests fixtures: tables, gates and worlds.
-}
{-# LANGUAGE ForeignFunctionInterface #-}
{-# LANGUAGE OverloadedStrings #-}
module OwnershipTests.Fixtures
  ( guarded
  , sid1
  , cannedSig
  , signRequest
  , mkTable
  , newCapture
  , captureDelivery
  , countingRunner
  , sha256Mech
  , openEnvSession
  , withGate
  , withKillWorker
  , withRealBackend
  , assertThreadKilled
  , awaitParked
  , assertOutstandingZero
  , assertDigestCountersClean
  , assertEnvCountersClean
  , expectGatedOk
  , sha256abc
  , assertWorkerOk
  , c_gateArmCheckpoint
  , c_gateArmAllocFail
  , c_gateRelease
  , c_gateDigestOutstanding
  ) where

import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import Control.Concurrent
  ( MVar
  , ThreadId
  , forkIO
  , forkIOWithUnmask
  , killThread
  , newEmptyMVar
  , putMVar
  , takeMVar
  , threadDelay
  , tryTakeMVar
  )
import GHC.Conc
  ( ThreadStatus (..)
  , threadStatus
  )
import Control.Exception
  ( AsyncException (..)
  , SomeException
  , allowInterrupt
  , bracket
  , finally
  , fromException
  , try
  , uninterruptibleMask_
  )
import Control.Monad (when)
import Data.IORef
  ( IORef
  , modifyIORef'
  , newIORef
  , readIORef
  , writeIORef
  )
import Data.Word (Word64)
import Foreign.C.Types
  ( CInt (..)
  , CLong (..)
  )
import Foreign.Ptr
  ( Ptr
  , nullPtr
  )
import System.Timeout (timeout)
import Test.Tasty.HUnit
  ( assertEqual
  , assertFailure
  )

import OwnershipCounters (emitCounters)
import StormBudget (stormScaleBudget)
import qualified Haskoki.Engine.Backend as B
import Haskoki.Engine.OpenSSL4
  ( OpenSSL4 (..)
  , TestGate
  )
import Haskoki.Model (Model (..), SessionState (..), lookupSession)
import Haskoki.Operation
  ( CryptoEffect (..)
  , CryptoResult (..)
  )
import Haskoki.Outcome
  ( EffectRequest (..)
  , PlanResult (..)
  , PreparedCommit (..)
  , Reservation (..)
  )
import Haskoki.Registry (MechanismId (..))
import Haskoki.Request
  ( FunctionId (..)
  , Request (..)
  )
import Haskoki.Rules (defaultRules)
import Haskoki.CallWork (mkFixtureCallWork)
import Haskoki.Runtime.Async
  ( AsyncTable
  , AsyncWork (..)
  , Delivery (..)
  , JobFunction (..)
  , JobRequest (..)
  , enableAsyncSession
  , newAsyncTable
  )
import Haskoki.Runtime.Lifecycle
  ( Env
  , defaultInitArgs
  , initialize
  , newEnv
  , publish
  , seatToken
  , snapshotModel
  )
import Haskoki.Transition (planCall)
import Haskoki.Types
  ( Outcome (..)
  , Pkcs11Version (..)
  , SessionId (..)
  , SlotId (..)
  )

-- | No-wedge guard: every probe body runs under the storm-scale
-- 'stormScaleBudget' 'timeout'.
guarded :: String -> IO () -> IO ()
guarded name body = do
  r <- timeout stormScaleBudget body
  case r of
    Nothing -> assertFailure ("wedged (>300s): " ++ name)
    Just () -> pure ()

sid1 :: SessionId
sid1 = SessionId 1

cannedSig :: ByteString
cannedSig = BS.replicate 64 0x51

signRequest :: SessionId -> Int -> JobRequest
signRequest sid ticks = JobRequest
  { jrSession = sid
  , jrFunction = JobSign
  , jrWork = WorkCall (mkFixtureCallWork sid
      (Reservation "async-sign-test" [] Nothing Nothing)
      (EffectCrypto (FxSign (MechanismId 0x251) Nothing BS.empty "hello")))
  , jrTicks = ticks
  , jrCapacity = 64
  }

mkTable :: IO (AsyncTable, Env)
mkTable = do
  table <- newAsyncTable 8
  env <- newEnv defaultRules
  enableAsyncSession table sid1
  pure (table, env)

newCapture :: IO (IORef [ByteString], IORef [Word64])
newCapture = (,) <$> newIORef [] <*> newIORef []

captureDelivery :: Word64 -> IORef [ByteString] -> IORef [Word64] -> Delivery
captureDelivery cap writes needed = Delivery
  { dCapacity = cap
  , dWrite = \bs -> modifyIORef' writes (++ [bs])
  , dReportNeeded = \n -> modifyIORef' needed (++ [n])
  }

countingRunner :: IORef Int -> CryptoEffect -> IO CryptoResult
countingRunner ref _fx = do
  modifyIORef' ref (+ 1)
  pure (GotBytes cannedSig)

sha256Mech :: MechanismId
sha256Mech = MechanismId 0x250

openEnvSession :: IO (Env, Model, SessionState)
openEnvSession = do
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
    other -> assertFailure ("open did not plan immediate: " ++ show other)
  m1 <- snapshotModel env
  case lookupSession m1 sid of
    Just st -> pure (env, m1, st)
    Nothing -> assertFailure "seed session missing"

-- ---------------------------------------------------------------------------
-- Native ownership transfers
-- ---------------------------------------------------------------------------
-- The decisive fault battery for the native transfer gaps: each case
-- routes one operation through a per-test C gate object (created here
-- via test-local FFI; production paths pass NULL and never consult
-- hook state) and asserts native destruction counts (the destroy
-- paths note the -1 themselves, so the counters prove the native
-- free ran), the primary exception, and exactly-once consumption.
-- Fault arms are per-test, so parallel suites cannot cross-trigger;
-- the only shared state is the digest/env live-sets, whose counters
-- are identically zero under the fixed transfer. The sync-fault
-- marker ("hsk_ossl4_test_copy_fault") distinguishes the conditional
-- synchronous checkpoint failure from an ordinary 'ThreadKilled'.
-- Kill-mode protocol: a parked checkpoint is a plain safe foreign
-- call, so it cannot be killed out from under the gate mutex.
-- 'killThread' blocks until delivery, so the kill is issued from a
-- forked killer (proven entered via a status barrier - see
-- 'withKillWorker') while the victim is parked and delivered at
-- the Haskell level after the release, which is exactly the
-- cleanup ordering the transfer guarantees.

foreign import ccall unsafe "hsk_ossl4_test_gate_new" c_gateNew
  :: IO (Ptr TestGate)
foreign import ccall unsafe "hsk_ossl4_test_gate_free" c_gateFree
  :: Ptr TestGate -> IO ()
foreign import ccall unsafe "hsk_ossl4_test_gate_arm_checkpoint" c_gateArmCheckpoint
  :: Ptr TestGate -> CInt -> IO ()
foreign import ccall unsafe "hsk_ossl4_test_gate_arm_alloc_fail" c_gateArmAllocFail
  :: Ptr TestGate -> IO ()
foreign import ccall unsafe "hsk_ossl4_test_gate_parked" c_gateParked
  :: Ptr TestGate -> IO CInt
foreign import ccall unsafe "hsk_ossl4_test_gate_release" c_gateRelease
  :: Ptr TestGate -> CInt -> IO ()
foreign import ccall unsafe "hsk_ossl4_test_gate_buf_outstanding" c_gateBufOutstanding
  :: Ptr TestGate -> IO CLong
foreign import ccall unsafe "hsk_ossl4_test_gate_digest_outstanding" c_gateDigestOutstanding
  :: Ptr TestGate -> IO CLong
foreign import ccall unsafe "hsk_ossl4_test_gate_env_outstanding" c_gateEnvOutstanding
  :: Ptr TestGate -> IO CLong
foreign import ccall unsafe "hsk_ossl4_test_digest_doublefree" c_digestDoublefree
  :: IO CLong
foreign import ccall unsafe "hsk_ossl4_test_env_doublefree" c_envDoublefree
  :: IO CLong

withGate :: (Ptr TestGate -> IO a) -> IO a
withGate = bracket acquire release
  where
    acquire = do
      g <- c_gateNew
      if g == nullPtr
        then assertFailure "test gate allocation failed"
        else pure g
    -- Release-then-free on every exit (harmless with nobody
    -- parked). Kill-mode cases run their worker inside
    -- 'withKillWorker', whose cleanup joins the worker first, so
    -- every gate user has returned before the free on every exit
    -- - including a timeout or a failed assertion mid-test.
    release g = c_gateRelease g 0 >> c_gateFree g

-- | Run a gate-using op in a worker that is released, killed, and
-- joined on EVERY exit. The body receives the done-'MVar' and the
-- killer-firing action, and reads the result with 'readMVar'
-- (non-consuming - the cleanup owns the consuming take, so the
-- join happens exactly once).
--
-- Why a forked killer plus a barrier: 'killThread' blocks until
-- the exception is delivered, and a worker parked in a safe
-- foreign call cannot receive until the release lets the call
-- return - so the releasing thread must not issue the kill
-- itself (that deadlocks). The killer is therefore a separate
-- thread; firing forks it and then waits until its status is
-- 'ThreadBlocked' - against a parked worker 'killThread' cannot
-- return, so blocked proves entry, and entry-before-release is
-- then a fact rather than a scheduling hope (a ready-'MVar'
-- alone cannot order this on multiple capabilities). The kill is
-- delivered at the Haskell level after the release, which is
-- exactly the cleanup-before-delivery ordering the transfer
-- guarantees.
--
-- Masking: the worker is forked with 'forkIOWithUnmask' (a plain
-- 'forkIO' inside 'bracket' would inherit the masked state and
-- the kill would pend forever): 'try' installs its handler while
-- still masked and only the op runs unmasked, while the result
-- publication stays masked - so the done-'MVar' is filled on
-- every path and the join below always returns. (The mirrored
-- 'unmask (try op)' would deliver a queued kill after unmasking
-- but before the handler installs, skipping the publication and
-- hanging the join.) The trailing 'allowInterrupt' is the
-- guaranteed delivery point for a kill still pending when a
-- fully-masked op (like the consuming final) returns: without it
-- the worker could publish 'Right' into the masked tail with
-- 'ThreadKilled' still pending, misclassifying cancellation as
-- success.
--
-- Fired kill after completion: 'killThread' blocking proves the
-- throw was issued, not that the worker will raise it before the op
-- returns. Under load (-N, full suite) the parked call returned,
-- the op completed and the worker finished with the kill never
-- raised: the killer then returned only because its target had
-- finished. GHC allows that interleaving, and the transfer contract
-- (cleanup before delivery) does not order delivery against
-- completion. So once 'fire' has run, the worker waits for the kill
-- after the op ('awaitFiredKill').
withKillWorker :: Ptr TestGate -> IO a
  -> (MVar (Either SomeException a) -> IO () -> IO b) -> IO b
withKillWorker g op body = do
  done <- newEmptyMVar
  killerDone <- newEmptyMVar
  fired <- newIORef False
  let fire tid = do
        writeIORef fired True
        ktid <- forkIO (killThread tid >> putMVar killerDone ())
        awaitBlocked ktid
      -- Release (wakes any parked waiter, and latches for a
      -- worker that polls after it, so no release is ever lost),
      -- kill (vacuous once done), join (the worker puts on every
      -- path, so this always returns). Uninterruptible: 'killThread'
      -- stays interruptible even under 'bracket's mask, so a plain
      -- masked cleanup could be aborted by a timeout before the
      -- join - every operation here is bounded, so deferring the
      -- timeout past the join is safe. The killer needs no join
      -- for gate safety (it never touches the gate) and exits on
      -- its own once its 'killThread' resolves; the best-effort
      -- drain is hygiene only (the killer may never have fired).
      cleanup tid = uninterruptibleMask_ $ do
        c_gateRelease g 1
        killThread tid
        _ <- takeMVar done
        _ <- tryTakeMVar killerDone
        pure ()
  bracket
    (forkIOWithUnmask $ \unmask -> do
      r <- try (unmask (op <* awaitFiredKill fired) <* allowInterrupt)
      putMVar done r)
    cleanup
    (\tid -> body done (fire tid))

-- | After a fired kill, keep the worker waiting (interruptibly,
-- bounded) once the op returns: a kill that is pending but not yet
-- raised when the op completes still lands as 'ThreadKilled'
-- instead of racing the result publication. A kill that never
-- arrives lets the op's own result through after the bound, which
-- fails the caller's 'assertThreadKilled'.
awaitFiredKill :: IORef Bool -> IO ()
awaitFiredKill fired = do
  f <- readIORef fired
  when f (threadDelay 5000000)

-- | Barrier for the forked killer: against a parked worker its
-- 'killThread' must block, so 'ThreadBlocked' proves entry -
-- after this returns, the kill is strictly pending and the
-- release cannot slip through first. Bounded like 'awaitParked'.
awaitBlocked :: ThreadId -> IO ()
awaitBlocked ktid = go (200 :: Int)
  where
    go n
      | n <= 0 = assertFailure "killer never blocked in killThread"
      | otherwise = do
          st <- threadStatus ktid
          case st of
            ThreadBlocked _ -> pure ()
            _ -> threadDelay 1000 >> go (n - 1)

withRealBackend :: (B.BackendEnv OpenSSL4 -> IO a) -> IO a
withRealBackend action = do
  r <- B.openBackend "provider=default"
    :: IO (B.EngineResult (B.BackendEnv OpenSSL4))
  case r of
    B.EngineFail err -> assertFailure ("openBackend failed: " ++ show err)
    B.EngineOk env -> action env `finally` B.closeBackend env

assertThreadKilled :: Either SomeException a -> IO ()
assertThreadKilled (Right _) =
  assertFailure "expected ThreadKilled, the op returned"
assertThreadKilled (Left e) = case fromException e :: Maybe AsyncException of
  Just ThreadKilled -> pure ()
  _ -> assertFailure ("expected ThreadKilled, got: " ++ show e)

-- | Rendezvous for the park scenarios: the victim parks in the
-- checkpoint deterministically (straight-line code past the arm),
-- so this either observes the park or fails bounded (never
-- timing-hope, and the outer 'guarded' backstops the whole case).
awaitParked :: Ptr TestGate -> IO ()
awaitParked g = go (200 :: Int)
  where
    go n
      | n <= 0 = assertFailure "victim never parked in the checkpoint"
      | otherwise = do
          p <- c_gateParked g
          if p /= 0 then pure () else threadDelay 5000 >> go (n - 1)

assertOutstandingZero :: Ptr TestGate -> IO ()
assertOutstandingZero g = do
  b <- c_gateBufOutstanding g
  d <- c_gateDigestOutstanding g
  e <- c_gateEnvOutstanding g
  emitCounters [("bufs", show b), ("digests", show d), ("envs", show e)]
  assertEqual "no stranded buffers" 0 b
  assertEqual "no stranded digests" 0 d
  assertEqual "no stranded envs" 0 e

-- | The digest live-set counters are identically zero under the
-- fixed transfer, so these assert without cross-test quiescence.
assertDigestCountersClean :: IO ()
assertDigestCountersClean = do
  df <- c_digestDoublefree
  emitCounters [("digest_doublefree", show df)]
  assertEqual "no digest double-free" 0 df

-- | The env live-set twin: identically zero under the fixed
-- transfer (no double-free).
assertEnvCountersClean :: IO ()
assertEnvCountersClean = do
  ef <- c_envDoublefree
  emitCounters [("env_doublefree", show ef)]
  assertEqual "no env double-free" 0 ef

expectGatedOk :: Show a => String -> B.EngineResult a -> IO a
expectGatedOk label r = case r of
  B.EngineOk a -> pure a
  B.EngineFail err ->
    assertFailure (label ++ ": expected EngineOk, got " ++ show err)

sha256abc :: ByteString
sha256abc = BS.pack
  [ 0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea
  , 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23
  , 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c
  , 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad
  ]

-- ---------------------------------------------------------------------------
-- Lifetime gate
-- ---------------------------------------------------------------------------

assertWorkerOk :: Either SomeException () -> IO ()
assertWorkerOk (Right ()) = pure ()
assertWorkerOk (Left e) = assertFailure ("worker failed: " ++ show e)
