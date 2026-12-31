{- | OwnershipTests Leases: probes, lease protocol and lifetime gate.
-}
{-# LANGUAGE ForeignFunctionInterface #-}
{-# LANGUAGE OverloadedStrings #-}
module OwnershipTests.Leases
  ( caseThrowingRunner
  , caseKilledRunner
  , caseSeqUpdateRelease
  , caseInterruptedDelivery
  , caseDrainBeforeWrite
  , caseFailingSink
  , caseBorrowHoldsLock
  , caseTakeWaitsForBorrow
  , caseKillInBorrowRestores
  , caseSnapshotLookup
  , caseKillDuringBlockedSink
  , caseCancelWhileWaitingForLease
  , caseGateRaceOneShot
  , caseGateRaceInit
  , caseGateRaceUpdate
  , caseGateRaceFinal
  , caseGateRaceRelease
  , caseGateRaceImportClose
  , caseGateRaceExportClose
  , caseGateSimultaneousClose
  , caseGateCloseWaitsForBorrow
  , caseGateCloseWaitsForFinal
  , caseGateCloseAfterInterrupt
  , caseGateCancelWhileClosing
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
  , newMVar
  , putMVar
  , readMVar
  , takeMVar
  , threadDelay
  , tryTakeMVar
  )
import GHC.Conc (BlockReason (..), ThreadStatus (..), threadStatus)
import Control.Exception
  ( AsyncException (..)
  , SomeException
  , bracket
  , fromException
  , mask_
  , throwIO
  , try
  , uninterruptibleMask_
  )
import Control.Monad (replicateM_)
import Data.IORef
  ( modifyIORef'
  , newIORef
  , readIORef
  )
import qualified Data.Map.Strict as Map
import Data.Word (Word32, Word64)
import Foreign.Ptr (nullPtr)
import Test.Tasty.HUnit
  ( assertBool
  , assertEqual
  , assertFailure
  )

import qualified Haskoki.Engine.Backend as B
import Haskoki.Engine.OpenSSL4
  ( OpenSSL4 (..)
  , digestFinalGated
  , digestInitGated
  , digestOneShotGated
  , lookupRegistry
  , takeRegistry
  , withBorrowedRegistry
  )
import Haskoki.Engine.Synthetic (Synthetic (..))
import Haskoki.Model
  ( SessionState (..)
  )
import Haskoki.Operation
  ( CryptoResult (..)
  )
import Haskoki.Operation.Codec (encodeInitInput)
import Haskoki.Outcome
  ( EffectRequest (..)
  , EngineResult (..)
  , PlanResult (..)
  , PreparedCommit (..)
  , ResourceRelease (..)
  )
import Haskoki.Request
  ( FunctionId (..)
  , OutputIntent (..)
  , OutputRegion (..)
  , Request (..)
  )
import Haskoki.Rules (defaultRules)
import Haskoki.CallWork (checkedCallWork)
import Haskoki.Runtime.Async
  ( AsyncWork (..)
  , CompleteOutcome (..)
  , Completion (..)
  , Delivery (..)
  , JobFunction (..)
  , JobRequest (..)
  , JobView (..)
  , PollOutcome (..)
  , cancelJob
  , completeJob
  , enableAsyncSession
  , inspectJob
  , newAsyncTable
  , pollJob
  , startFixtureJob
  , startJob
  )
import Haskoki.Runtime.Lifecycle
  ( publish
  , snapshotModel
  )
import Haskoki.Transition (finishEffect, planCall)
import Haskoki.Types
  ( EngineResourceId (..)
  , Pkcs11Version (..)
  )
import OwnershipTests.Fixtures

isTerminalPoll :: PollOutcome -> Bool
isTerminalPoll (PollTerminal _) = True
isTerminalPoll _ = False

-- | Sync half: a throwing runner must terminalize the job.
-- Previously the claim committed, the throw skipped the hold, and
-- the job stranded 'JobRunning' (re-poll observed 'PollPending 0').
caseThrowingRunner :: IO ()
caseThrowingRunner = do
  (table, env) <- mkTable
  runs <- newIORef 0
  Right j0 <- startFixtureJob table (signRequest sid1 1)
  let boom _ = throwIO (userError "runner boom")
  _ <- try (pollJob boom env table JobSign j0)
    :: IO (Either SomeException PollOutcome)
  p2 <- pollJob (countingRunner runs) env table JobSign j0
  assertBool ("runner throw must terminalize the job, re-poll saw "
    ++ show p2) (isTerminalPoll p2)
  stFinal <- inspectJob table j0
  assertEqual "epoch: claim kept, fail bumped" (Just 1) (fmap jvEpoch stFinal)

-- | Async half: a kill at a barrier inside the runner must
-- terminalize the job, and the victim must still die 'ThreadKilled'
-- (cancellation preserved after cleanup).
caseKilledRunner :: IO ()
caseKilledRunner = do
  (table, env) <- mkTable
  runs <- newIORef 0
  Right j0 <- startFixtureJob table (signRequest sid1 1)
  entered <- newEmptyMVar
  release <- newEmptyMVar
  let gated _ = do
        putMVar entered ()
        _ <- takeMVar release
        pure (GotBytes cannedSig)
  done <- newEmptyMVar
  tid <- forkIO (try (pollJob gated env table JobSign j0) >>= putMVar done)
  takeMVar entered
  killThread tid
  -- The victim must die WITHOUT the barrier release: it was parked
  -- at a controlled rendezvous, so the kill lands deterministically.
  r <- takeMVar done :: IO (Either SomeException PollOutcome)
  case r of
    Left e -> case fromException e of
      Just ThreadKilled -> pure ()
      _ -> assertFailure ("expected ThreadKilled, got " ++ show e)
    Right oc -> assertFailure ("expected kill, poll returned " ++ show oc)
  p2 <- pollJob (countingRunner runs) env table JobSign j0
  assertBool ("killed runner must terminalize the job, re-poll saw "
    ++ show p2) (isTerminalPoll p2)

-- | Sequential characterization (synthetic backend, passing
-- throughout): update succeeds while registered, release drops the entry,
-- update-after-release answers ResourceGone. The CONCURRENT
-- borrow-vs-close window has no controllable barrier through the
-- public API and is recorded not-reproducible here; the borrowing
-- lease closes it structurally.
caseSeqUpdateRelease :: IO ()
caseSeqUpdateRelease = do
  eEnv <- B.openBackend "0" :: IO (B.EngineResult (B.BackendEnv Synthetic))
  be <- case eEnv of
    B.EngineOk env -> pure env
    B.EngineFail err -> assertFailure ("synthetic open failed: " ++ show err)
  eRid <- B.digestInit be B.D_SHA256
  rid <- case eRid of
    B.EngineOk r -> pure r
    B.EngineFail err -> assertFailure ("synthetic init failed: " ++ show err)
  u1 <- B.digestUpdate be rid "hello"
  case u1 of
    B.EngineOk () -> pure ()
    B.EngineFail err -> assertFailure ("update failed: " ++ show err)
  B.releaseResource be rid
  u2 <- B.digestUpdate be rid "hello"
  case u2 of
    B.EngineFail (B.BackendResourceGone _ _) -> pure ()
    other -> assertFailure ("expected ResourceGone, got " ++ show other)

-- | Interruption AT the delivery write. The sink throws
-- 'ThreadKilled' synchronously to itself - the exact program point
-- where an async kill would land, fully deterministic, no threads.
-- Previously Delivered committed BEFORE writing, so the job
-- stranded Delivered-without-bytes; the implementation writes
-- before committing (masked tail), so the throw leaves Ready and
-- the retry delivers once.
caseInterruptedDelivery :: IO ()
caseInterruptedDelivery = do
  (table, env) <- mkTable
  runs <- newIORef 0
  Right j0 <- startFixtureJob table (signRequest sid1 1)
  p <- pollJob (countingRunner runs) env table JobSign j0
  assertEqual "drive ready" PollReady p
  writes <- newIORef ([] :: [ByteString])
  _needed <- newIORef ([] :: [Word64])
  let killer = Delivery
        { dCapacity = 64
        , dWrite = \_ -> throwIO ThreadKilled
        , dReportNeeded = \_ -> pure ()
        }
  r <- try (completeJob env table JobSign j0 killer (\_ -> pure ()))
    :: IO (Either SomeException CompleteOutcome)
  case r of
    Left e -> case fromException e of
      Just ThreadKilled -> pure ()
      _ -> assertFailure ("expected ThreadKilled, got " ++ show e)
    Right oc -> assertFailure ("expected throw, complete returned " ++ show oc)
  (writes2, needed2) <- newCapture
  let roomy = captureDelivery 64 writes2 needed2
  c2 <- completeJob env table JobSign j0 roomy (\_ -> pure ())
  got1 <- readIORef writes
  got2 <- readIORef writes2
  case c2 of
    CompleteDelivered (CompBytes bs) -> do
      assertEqual "retry delivers the held bytes" cannedSig bs
      assertEqual "killer wrote nothing" [] got1
      assertEqual "exactly one delivery write" 1 (length got2)
    other -> assertFailure ("retry must deliver after an interrupted write, got "
      ++ show other ++ " (killer writes: " ++ show (length got1) ++ ")")

-- | Order characterization (passing throughout): on a completion
-- carrying a release, the drain runs BEFORE the delivery write
-- (publish-then-drain order the implementation preserves across its
-- commit/write reorder). No drain-before-publish path exists -
-- the review-rev ordering difference is already reconciled
-- (see the Publication/Delivery contract in 'Haskoki.Runtime.Async').
caseDrainBeforeWrite :: IO ()
caseDrainBeforeWrite = do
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
      cwF <- case checkedCallWork sid resF eff of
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
  order <- newIORef ([] :: [String])
  writes <- newIORef []
  needed <- newIORef []
  let del = Delivery
        { dCapacity = 64
        , dWrite = \bs -> do
            modifyIORef' order (++ ["write"])
            modifyIORef' writes (++ [bs])
        , dReportNeeded = \_ -> pure ()
        }
      release r = modifyIORef' order (++ ["drain:" ++ show r])
  c <- completeJob env table JobDigest j0 del release
  case c of
    CompleteDelivered (CompBytes bs) -> assertEqual "bytes" digest bs
    other -> assertFailure ("expected delivery, got " ++ show other)
  got <- readIORef order
  assertEqual "drain before write"
    ["drain:" ++ show (ReleaseEngineResource rid), "write"] got
  _ <- readIORef needed
  pure ()

-- | A throwing delivery sink must leave the job recoverable
-- (Ready) with the exception propagated - previously Delivered
-- committed first, so the retry observed a phantom delivery
-- instead of delivering.
caseFailingSink :: IO ()
caseFailingSink = do
  (table, env) <- mkTable
  runs <- newIORef 0
  Right j0 <- startFixtureJob table (signRequest sid1 1)
  p <- pollJob (countingRunner runs) env table JobSign j0
  assertEqual "drive ready" PollReady p
  let flaky = Delivery
        { dCapacity = 64
        , dWrite = \_ -> throwIO (userError "sink boom")
        , dReportNeeded = \_ -> pure ()
        }
  r <- try (completeJob env table JobSign j0 flaky (\_ -> pure ()))
    :: IO (Either SomeException CompleteOutcome)
  case r of
    Left _ -> pure ()
    Right oc -> assertFailure ("expected sink throw, got " ++ show oc)
  (writes, needed) <- newCapture
  let roomy = captureDelivery 64 writes needed
  c2 <- completeJob env table JobSign j0 roomy (\_ -> pure ())
  got <- readIORef writes
  case c2 of
    CompleteDelivered (CompBytes bs) -> do
      assertEqual "retry delivers the held bytes" cannedSig bs
      assertEqual "exactly one delivery write" 1 (length got)
    other -> assertFailure ("retry must deliver after a failing sink, got "
      ++ show other)

-- | Non-blocking lock probe (the 'leaseLockHeld' precedent): the
-- take\/put pair runs masked so the token cannot leak.
lockHeld :: MVar a -> IO Bool
lockHeld mv = mask_ $ do
  m <- tryTakeMVar mv
  case m of
    Nothing -> pure True
    Just v -> putMVar mv v >> pure False

-- | Rule R4: a borrow holds the registry lock across the whole use.
caseBorrowHoldsLock :: IO ()
caseBorrowHoldsLock = do
  reg <- newMVar (Map.singleton (1 :: Word32) ("handle-value" :: String))
  entered <- newEmptyMVar
  release <- newEmptyMVar
  done <- newEmptyMVar
  _ <- forkIO (withBorrowedRegistry reg 1 (\mh -> do
    putMVar entered ()
    takeMVar release
    pure mh) >>= putMVar done)
  takeMVar entered
  held <- lockHeld reg
  assertBool "borrow holds the lock across use" held
  putMVar release ()
  mh <- takeMVar done
  assertEqual "borrowed value" (Just "handle-value") mh
  heldAfter <- lockHeld reg
  assertBool "lock released after use" (not heldAfter)

-- | Rule R4: a take (final\/release\/close) waits for permitted
-- in-flight use instead of freeing under it.
caseTakeWaitsForBorrow :: IO ()
caseTakeWaitsForBorrow = do
  reg <- newMVar (Map.singleton (1 :: Word32) nullPtr)
  entered <- newEmptyMVar
  release <- newEmptyMVar
  borrowDone <- newEmptyMVar
  _ <- forkIO (withBorrowedRegistry reg 1 (\mh -> do
    putMVar entered ()
    takeMVar release
    pure mh) >>= putMVar borrowDone)
  takeMVar entered
  attempting <- newEmptyMVar
  takeDone <- newEmptyMVar
  _ <- forkIO (do
    putMVar attempting ()
    takeRegistry reg (EngineResourceId 1) >>= putMVar takeDone)
  takeMVar attempting
  early <- tryTakeMVar takeDone
  assertEqual "take waits for in-flight borrow" Nothing early
  putMVar release ()
  _ <- takeMVar borrowDone
  taken <- takeMVar takeDone
  assertBool "take got the entry" (taken == Just nullPtr)

-- | Rule R4: a kill inside a borrow restores the lock with the entry
-- intact (borrows never consume), and cancellation is preserved.
caseKillInBorrowRestores :: IO ()
caseKillInBorrowRestores = do
  reg <- newMVar (Map.singleton (1 :: Word32) ("handle-value" :: String))
  entered <- newEmptyMVar
  release <- newEmptyMVar
  done <- newEmptyMVar
  tid <- forkIO (try (withBorrowedRegistry reg 1 (\_ -> do
    putMVar entered ()
    _ <- takeMVar release
    pure ())) >>= putMVar done)
  takeMVar entered
  killThread tid
  r <- takeMVar done :: IO (Either SomeException ())
  case r of
    Left e -> case fromException e of
      Just ThreadKilled -> pure ()
      _ -> assertFailure ("expected ThreadKilled, got " ++ show e)
    Right _ -> assertFailure "expected kill, borrow returned"
  held <- lockHeld reg
  assertBool "lock restored after kill" (not held)
  mh <- lookupRegistry reg 1
  assertEqual "entry intact after kill" (Just "handle-value") mh

-- | Rule R4: snapshot lookup serves immutable values (present and
-- missing). Native handles must borrow instead (see above).
caseSnapshotLookup :: IO ()
caseSnapshotLookup = do
  reg <- newMVar (Map.singleton (7 :: Word32) ("material" :: String))
  mh <- lookupRegistry reg 7
  assertEqual "present" (Just "material") mh
  miss <- lookupRegistry reg 8
  assertEqual "absent" (Nothing :: Maybe String) miss

-- | Rule R6: a true cross-thread kill landing in a BLOCKED
-- delivery sink lands (blocking calls stay killable under 'mask_',
-- the detach precedent) with the job still 'Ready': the victim dies
-- 'ThreadKilled', nothing is written, and the retry delivers
-- exactly once. Implementation-only pin: before the fix the
-- commit preceded the write, so a kill in the
-- sink stranded Delivered-without-bytes - the
-- interruption-at-delivery probe pins that defect with a
-- deterministic synchronous throw instead).
caseKillDuringBlockedSink :: IO ()
caseKillDuringBlockedSink = do
  (table, env) <- mkTable
  runs <- newIORef 0
  Right j0 <- startFixtureJob table (signRequest sid1 1)
  p <- pollJob (countingRunner runs) env table JobSign j0
  assertEqual "drive ready" PollReady p
  entered <- newEmptyMVar
  proceed <- newEmptyMVar
  writes <- newIORef ([] :: [ByteString])
  let gated = Delivery
        { dCapacity = 64
        , dWrite = \bs -> do
            putMVar entered ()
            _ <- takeMVar proceed
            modifyIORef' writes (++ [bs])
        , dReportNeeded = \_ -> pure ()
        }
  done <- newEmptyMVar
  tid <- forkIO (try (completeJob env table JobSign j0 gated (\_ -> pure ()))
    >>= putMVar done)
  takeMVar entered
  killThread tid
  -- The barrier is never released: the victim dies parked in it
  -- (deterministic - no racer), the write never runs, the commit
  -- never runs, the job stays 'Ready'.
  r <- takeMVar done :: IO (Either SomeException CompleteOutcome)
  case r of
    Left e -> case fromException e of
      Just ThreadKilled -> pure ()
      _ -> assertFailure ("expected ThreadKilled, got " ++ show e)
    Right oc -> assertFailure ("expected kill, complete returned " ++ show oc)
  got <- readIORef writes
  assertEqual "killed write wrote nothing" 0 (length got)
  (writes2, needed2) <- newCapture
  c2 <- completeJob env table JobSign j0
    (captureDelivery 64 writes2 needed2) (\_ -> pure ())
  case c2 of
    CompleteDelivered (CompBytes bs) -> do
      assertEqual "retry delivers the held bytes" cannedSig bs
      got2 <- readIORef writes2
      assertEqual "exactly one delivery write" 1 (length got2)
    other -> assertFailure ("retry must deliver after a killed sink, got "
      ++ show other)

-- | Barrier for a closer blocked on the lifetime gate: accepts ONLY
-- 'BlockedOnMVar' - a foreign-call or exception block must never
-- satisfy a gate-wait proof. Bounded like 'awaitBlocked'.
awaitMVarBlocked :: ThreadId -> IO ()
awaitMVarBlocked ctid = go (200 :: Int)
  where
    go n
      | n <= 0 = assertFailure "closer never blocked on the gate MVar"
      | otherwise = do
          st <- threadStatus ctid
          case st of
            ThreadBlocked BlockedOnMVar -> pure ()
            _ -> threadDelay 1000 >> go (n - 1)

-- | Race one op against close on an open backend: the op runs under
-- the exclusive lifetime gate, so its outcome is either the
-- pre-close answer or 'B.BackendInvalidState' - never a crash,
-- never a wedge. The start rendezvous sharpens the race; every
-- assertion accepts both orders (never timing-hope).
raceWithCloseOn :: B.BackendEnv OpenSSL4 -> IO () -> IO ()
raceWithCloseOn env op = do
  start <- newEmptyMVar
  opDone <- newEmptyMVar
  closeDone <- newEmptyMVar
  _ <- forkIO (takeMVar start >> try op >>= putMVar opDone)
  _ <- forkIO (takeMVar start >> try (B.closeBackend env) >>= putMVar closeDone)
  putMVar start ()
  putMVar start ()
  r1 <- takeMVar opDone :: IO (Either SomeException ())
  r2 <- takeMVar closeDone :: IO (Either SomeException ())
  assertWorkerOk r1
  assertWorkerOk r2

-- | One-shot vs close: bytes or InvalidState, typed either way.
caseGateRaceOneShot :: IO ()
caseGateRaceOneShot = replicateM_ 15 $ withRealBackend $ \env ->
  raceWithCloseOn env $ do
    r <- B.digestOneShot env B.D_SHA256 "hello"
    case r of
      B.EngineOk _ -> pure ()
      B.EngineFail (B.BackendInvalidState _ _) -> pure ()
      other -> assertFailure ("one-shot vs close must stay typed, got " ++ show other)

-- | Init vs close: a fresh id (released after the win - release is
-- total even when close drained first) or InvalidState.
caseGateRaceInit :: IO ()
caseGateRaceInit = replicateM_ 15 $ withRealBackend $ \env ->
  raceWithCloseOn env $ do
    r <- B.digestInit env B.D_SHA256
    case r of
      B.EngineOk rid -> B.releaseResource env rid
      B.EngineFail (B.BackendInvalidState _ _) -> pure ()
      other -> assertFailure ("init vs close must stay typed, got " ++ show other)

-- | Update vs close on a live id: unit or InvalidState. Pre-gate
-- this borrowed a handle close could free mid-call; the gate
-- serializes the two, and the counters pin no double-free.
caseGateRaceUpdate :: IO ()
caseGateRaceUpdate = replicateM_ 15 $ withRealBackend $ \env -> do
  rid <- expectGatedOk "init" =<< B.digestInit env B.D_SHA256
  raceWithCloseOn env $ do
    r <- B.digestUpdate env rid "hello"
    case r of
      B.EngineOk () -> pure ()
      B.EngineFail (B.BackendInvalidState _ _) -> pure ()
      other -> assertFailure ("update vs close must stay typed, got " ++ show other)
  assertDigestCountersClean

-- | Final vs close on a fed id: bytes or InvalidState, the handle
-- consumed exactly once either way.
caseGateRaceFinal :: IO ()
caseGateRaceFinal = replicateM_ 15 $ withRealBackend $ \env -> do
  rid <- expectGatedOk "init" =<< B.digestInit env B.D_SHA256
  expectGatedOk "update" =<< B.digestUpdate env rid "hello"
  raceWithCloseOn env $ do
    r <- B.digestFinal env rid
    case r of
      B.EngineOk _ -> pure ()
      B.EngineFail (B.BackendInvalidState _ _) -> pure ()
      other -> assertFailure ("final vs close must stay typed, got " ++ show other)
  assertDigestCountersClean

-- | Release vs close: both take the gate, so the take-to-free and
-- the close drain cannot overlap - exactly one frees the handle.
caseGateRaceRelease :: IO ()
caseGateRaceRelease = replicateM_ 15 $ withRealBackend $ \env -> do
  rid <- expectGatedOk "init" =<< B.digestInit env B.D_SHA256
  raceWithCloseOn env (B.releaseResource env rid)
  assertDigestCountersClean

-- | Simultaneous closes serialize into one drain: every closer
-- returns, the backend reads closed after, native sets stay clean.
caseGateSimultaneousClose :: IO ()
caseGateSimultaneousClose = withRealBackend $ \env -> do
  done <- newEmptyMVar
  let closer = B.closeBackend env >> putMVar done ()
  replicateM_ 16 (forkIO closer)
  replicateM_ 16 (takeMVar done)
  r <- B.digestOneShot env B.D_SHA256 "hello"
  case r of
    B.EngineFail (B.BackendInvalidState _ _) -> pure ()
    other -> assertFailure ("post-close one-shot must be InvalidState, got " ++ show other)
  assertEnvCountersClean
  assertDigestCountersClean

-- | Fork a backend closer joined on EVERY exit (the inner-bracket
-- twin of 'withKillWorker'): the body observes the result with
-- 'readMVar' (non-consuming); the cleanup owns the consuming take,
-- so the join happens exactly once even when the body dies early.
-- The cleanup is uninterruptible (a timeout mid-teardown must not
-- strand the join - every operation here is bounded): the kill
-- lands in the gate wait (prompt 'ThreadKilled', gate untouched)
-- or defers past the bounded uninterruptible drain, and the
-- publication is guaranteed (the handler installs masked, exactly
-- like 'withKillWorker').
withJoinedCloser :: B.BackendEnv OpenSSL4
  -> (MVar (Either SomeException ()) -> ThreadId -> IO b) -> IO b
withJoinedCloser env body = do
  closerDone <- newEmptyMVar
  let spawn = forkIOWithUnmask $ \unmask -> do
        r <- try (unmask (B.closeBackend env))
        putMVar closerDone r
      cleanup tid = uninterruptibleMask_ $ do
        killThread tid
        _ <- takeMVar closerDone
        pure ()
  bracket spawn cleanup (\tid -> body closerDone tid)

-- | Import vs close: a fresh reference or InvalidState. Registry
-- insertion takes the gate, so the outcome is typed either way;
-- wins are kept and must read drained after the race close (a
-- post-drain insertion would strand a live entry - the sequential
-- post-close refusal is pinned in OpenSSLSpec).
caseGateRaceImportClose :: IO ()
caseGateRaceImportClose = replicateM_ 15 $ withRealBackend $ \env -> do
  resVar <- newEmptyMVar
  raceWithCloseOn env $ do
    r <- B.importKey env (B.KeyBytes "import-race-key-material")
    putMVar resVar r
    case r of
      B.EngineOk _ -> pure ()
      B.EngineFail (B.BackendInvalidState _ _) -> pure ()
      other -> assertFailure ("import vs close must stay typed, got " ++ show other)
  rr <- takeMVar resVar
  case rr of
    B.EngineOk ref -> do
      s <- B.resourceSaveability env (B.keyRefId ref)
      case s of
        B.ResourceUnsaveable (B.UnsaveableGone _) -> pure ()
        other -> assertFailure ("won import must drain at close, got " ++ show other)
    B.EngineFail (B.BackendInvalidState _ _) -> pure ()
    other -> assertFailure ("import vs close must stay typed, got " ++ show other)

-- | Export vs close on a live reference: bytes or InvalidState.
caseGateRaceExportClose :: IO ()
caseGateRaceExportClose = replicateM_ 15 $ withRealBackend $ \env -> do
  ref <- expectGatedOk "import" =<< B.importKey env (B.KeyBytes "export-race-key-material")
  raceWithCloseOn env $ do
    r <- B.exportKey env ref
    case r of
      B.EngineOk _ -> pure ()
      B.EngineFail (B.BackendInvalidState _ _) -> pure ()
      other -> assertFailure ("export vs close must stay typed, got " ++ show other)

-- | Close waits for an admitted borrower: the parked one-shot holds
-- the gate (the park is inside the gated FFI call, so past
-- admission by construction), the closer provably blocks
-- ('awaitBlocked'), the release lets the op finish first with
-- correct bytes, and only then does the closer drain. The blocked
-- proof plus undisturbed bytes is the deterministic
-- close-waits-for-use ordering (no timing-hope).
caseGateCloseWaitsForBorrow :: IO ()
caseGateCloseWaitsForBorrow = withGate $ \g -> withRealBackend $ \env -> do
  c_gateArmCheckpoint g 2
  withKillWorker g (digestOneShotGated g env B.D_SHA256 "abc") $ \opDone _fire -> do
    awaitParked g
    withJoinedCloser env $ \closerDone closerTid -> do
      awaitMVarBlocked closerTid
      -- The gate is still held (no release yet), so the closer is
      -- still waiting: a finished close here would prove the drain
      -- ran without the gate.
      preRel <- tryTakeMVar closerDone
      case preRel of
        Nothing -> pure ()
        Just _ -> assertFailure "close finished before release (drain ran without the gate)"
      c_gateRelease g 0
      ro <- readMVar opDone :: IO (Either SomeException (B.EngineResult ByteString))
      case ro of
        Right (B.EngineOk bs) -> assertEqual "parked op bytes" sha256abc bs
        other -> assertFailure ("parked op must complete, got " ++ show other)
      rc <- readMVar closerDone :: IO (Either SomeException ())
      assertWorkerOk rc
      r <- B.digestOneShot env B.D_SHA256 "hello"
      case r of
        B.EngineFail (B.BackendInvalidState _ _) -> pure ()
        other -> assertFailure ("post-close one-shot must be InvalidState, got " ++ show other)
    assertOutstandingZero g
    assertEnvCountersClean
    assertDigestCountersClean

-- | Close waits through the take-to-consume window: the final takes
-- the handle, then parks at its copy checkpoint holding the gate,
-- and the closer provably blocks; the release lets the final
-- deliver first (matching the pre-captured production digest),
-- then the closer drains. The consumed id reads InvalidState
-- after (the closed check precedes the registry lookup).
caseGateCloseWaitsForFinal :: IO ()
caseGateCloseWaitsForFinal = withGate $ \g -> withRealBackend $ \env -> do
  prod <- expectGatedOk "prod digest" =<< B.digestOneShot env B.D_SHA256 "hello"
  rid <- expectGatedOk "gated init" =<< digestInitGated g env B.D_SHA256
  expectGatedOk "update" =<< B.digestUpdate env rid "hello"
  c_gateArmCheckpoint g 2
  withKillWorker g (digestFinalGated g env rid) $ \opDone _fire -> do
    awaitParked g
    withJoinedCloser env $ \closerDone closerTid -> do
      awaitMVarBlocked closerTid
      -- The gate is still held (no release yet), so the closer is
      -- still waiting: a finished close here would prove the drain
      -- ran without the gate.
      preRel <- tryTakeMVar closerDone
      case preRel of
        Nothing -> pure ()
        Just _ -> assertFailure "close finished before release (drain ran without the gate)"
      c_gateRelease g 0
      ro <- readMVar opDone :: IO (Either SomeException (B.EngineResult ByteString))
      case ro of
        Right (B.EngineOk bs) -> assertEqual "final equals one-shot" prod bs
        other -> assertFailure ("parked final must complete, got " ++ show other)
      rc <- readMVar closerDone :: IO (Either SomeException ())
      assertWorkerOk rc
      r <- B.digestFinal env rid
      case r of
        B.EngineFail (B.BackendInvalidState _ _) -> pure ()
        other -> assertFailure ("post-close final must be InvalidState, got " ++ show other)
    assertOutstandingZero g
    assertEnvCountersClean
    assertDigestCountersClean

-- | Interruption cleanup releases the gate: the parked one-shot is
-- killed (forked killer plus release, the 'withKillWorker'
-- protocol), the worker dies 'ThreadKilled', and the closer -
-- provably blocked - proceeds through the freed gate and drains.
caseGateCloseAfterInterrupt :: IO ()
caseGateCloseAfterInterrupt = withGate $ \g -> withRealBackend $ \env -> do
  c_gateArmCheckpoint g 2
  withKillWorker g (digestOneShotGated g env B.D_SHA256 "abc") $ \opDone fire -> do
    awaitParked g
    withJoinedCloser env $ \closerDone closerTid -> do
      awaitMVarBlocked closerTid
      -- The gate is still held (no release yet), so the closer is
      -- still waiting: a finished close here would prove the drain
      -- ran without the gate.
      preRel <- tryTakeMVar closerDone
      case preRel of
        Nothing -> pure ()
        Just _ -> assertFailure "close finished before release (drain ran without the gate)"
      fire
      c_gateRelease g 0
      ro <- readMVar opDone :: IO (Either SomeException (B.EngineResult ByteString))
      assertThreadKilled ro
      rc <- readMVar closerDone :: IO (Either SomeException ())
      assertWorkerOk rc
      r <- B.digestOneShot env B.D_SHA256 "hello"
      case r of
        B.EngineFail (B.BackendInvalidState _ _) -> pure ()
        other -> assertFailure ("post-close one-shot must be InvalidState, got " ++ show other)
    assertOutstandingZero g
    assertEnvCountersClean
    assertDigestCountersClean

-- | Cancel while closing: a gated op parked in its checkpoint holds
-- the env gate, so the closer provably blocks on the gate (status
-- barrier via 'awaitBlocked', never timing-hope). Killing the
-- closer aborts the wait with the gate untouched - the victim dies
-- 'ThreadKilled', the parked op still completes after the release,
-- and close still functions (a lost gate would wedge here under
-- the outer 'guarded' timeout). Both workers bracket their
-- teardown ('withKillWorker' outside, 'withJoinedCloser' inside),
-- so every exit releases and joins both before the backend close
-- and the C gate free.
caseGateCancelWhileClosing :: IO ()
caseGateCancelWhileClosing = withGate $ \g -> withRealBackend $ \env -> do
  c_gateArmCheckpoint g 2
  withKillWorker g (digestOneShotGated g env B.D_SHA256 "abc") $ \opDone _fire -> do
    awaitParked g
    withJoinedCloser env $ \closerDone closerTid -> do
      awaitMVarBlocked closerTid
      -- The gate is still held (no release yet), so the closer is
      -- still waiting: a finished close here would prove the drain
      -- ran without the gate.
      preRel <- tryTakeMVar closerDone
      case preRel of
        Nothing -> pure ()
        Just _ -> assertFailure "close finished before release (drain ran without the gate)"
      killThread closerTid
      rc <- readMVar closerDone :: IO (Either SomeException ())
      assertThreadKilled rc
      c_gateRelease g 0
      ro <- readMVar opDone :: IO (Either SomeException (B.EngineResult ByteString))
      case ro of
        Right (B.EngineOk bs) -> assertEqual "parked op bytes" sha256abc bs
        other -> assertFailure ("parked op must complete, got " ++ show other)
      B.closeBackend env
      r <- B.digestOneShot env B.D_SHA256 "hello"
      case r of
        B.EngineFail (B.BackendInvalidState _ _) -> pure ()
        other -> assertFailure ("post-close one-shot must be InvalidState, got " ++ show other)
    assertOutstandingZero g
    assertEnvCountersClean
    assertDigestCountersClean

-- ---------------------------------------------------------------------------
-- Handle registry
-- ---------------------------------------------------------------------------

-- | A cancel issued while the drive holds the lease waits on it:
-- killing the waiter aborts the wait with 'ThreadKilled' and the
-- lease intact - the drive still publishes Ready and the job
-- still completes exactly once.
caseCancelWhileWaitingForLease :: IO ()
caseCancelWhileWaitingForLease = do
  (table, env) <- mkTable
  (writes, needed) <- newCapture
  let del = captureDelivery 64 writes needed
      golden = BS.pack [0x01, 0x00, 0x00, 0x00, 0x40] <> cannedSig
  entered <- newEmptyMVar
  release <- newEmptyMVar
  let gated _ = do
        putMVar entered ()
        takeMVar release
        pure (GotBytes cannedSig)
  Right j0 <- startFixtureJob table (signRequest sid1 1)
  polled <- newEmptyMVar
  _ <- forkIO (pollJob gated env table JobSign j0 >>= putMVar polled)
  takeMVar entered
  outcome <- newEmptyMVar
  waiter <- forkIO (try (cancelJob table j0) >>= putMVar outcome)
  -- Prove the waiter reached the lease before killing it: it is
  -- blocked on the delivery MVar (past 'try', inside the wait),
  -- so the kill deterministically aborts the wait.
  awaitMVarBlocked waiter
  killThread waiter
  r <- takeMVar outcome
  case r of
    Left e -> case fromException e of
      Just ThreadKilled -> pure ()
      _ -> assertFailure ("waiter must die ThreadKilled, got " ++ show e)
    Right _ -> assertFailure "killed waiter must not report an outcome"
  -- The lease survived: the drive publishes and the job delivers.
  putMVar release ()
  takeMVar polled >>= assertEqual "drive publishes ready" PollReady
  c <- completeJob env table JobSign j0 del (\_ -> pure ())
  case c of
    CompleteDelivered (CompBytes bs) ->
      assertEqual "delivered bytes" cannedSig bs
    other -> assertFailure ("expected delivery, got " ++ show other)
  readIORef writes >>= assertEqual "exactly one write" [golden]
  readIORef needed >>= assertEqual "no sizing reports" []
  stFinal <- inspectJob table j0
  assertEqual "epoch: hold + deliver" (Just 2) (fmap jvEpoch stFinal)
