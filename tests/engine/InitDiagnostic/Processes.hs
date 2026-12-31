{- | Init-diagnostic process cases: FIFOs, spawns, sync reads.
-}
{-# LANGUAGE OverloadedStrings #-}
module InitDiagnostic.Processes
  ( caseFifoDrainReturns
  , caseFifoFullReturns
  , caseShortWriteRetries
  , caseFifoEpipeMasked
  , caseFifoHolderCloexec
  , caseRetryDepth
  , caseSyncPipeCloexec
  , caseSyncReadTimeouts
  , caseSyncEofReapsLive
  , caseSyncTimeoutCleansUp
  , caseFifoWriteOnlyFails
  ) where

import Control.Concurrent (forkIO, killThread, newEmptyMVar, putMVar, takeMVar, threadDelay, threadWaitRead, tryTakeMVar)
import Control.Exception (IOException, bracket, finally, mask, throwIO, try, uninterruptibleMask_)
import Control.Monad (replicateM, replicateM_)
import Data.Either (isLeft, isRight)
import Data.IORef (IORef, modifyIORef', newIORef, readIORef, writeIORef)
import Data.List (isInfixOf, isPrefixOf)
import qualified Data.ByteString as BS
import qualified Data.ByteString.Char8 as BC8
import Foreign.C.Error (Errno (..), eCHILD, eNXIO)
import Foreign.C.Types (CInt)
import Foreign.Marshal.Alloc (allocaBytes)
import Foreign.Ptr (minusPtr)
import GHC.IO.Exception (ioe_errno)
import System.Info (os)
import System.Directory
  ( listDirectory
  )
import System.IO.Error (isEOFError)
import System.Posix.Files (FileStatus, createNamedPipe, deviceID, fileID, getFileStatus, setFileMode)
import System.Posix.IO (FdOption (CloseOnExec), OpenFileFlags (..), OpenMode (..), closeFd, createPipe, defaultFileFlags, dupTo, openFd, setFdOption, stdOutput)
import qualified System.Posix.IO.ByteString as BIO
import System.Posix.Process (ProcessStatus, executeFile, forkProcess, getProcessStatus)
import System.Posix.Signals (Handler (..), installHandler, sigCONT, sigKILL, sigPIPE, sigSTOP, signalProcess)
import System.Posix.Types (CPid (..), Fd (..))
import System.Posix.User (getEffectiveUserID)
import System.Timeout (timeout)
import Test.Tasty.HUnit (HUnitFailure (..), assertBool, assertEqual, assertFailure)

import Haskoki.FFI.Standard
  ( StdAcquisition (..)
  , StdStoreError (..)
  , openStdInstanceWith
  , stdAcquisition
  )
import Haskoki.Runtime.Config
  ( Config (..)
  , StorageCfg (..)
  , StorageKind (..)
  , TraceCfg (..)
  , defaultConfig
  )
import Haskoki.Runtime.Trace
  ( DrainReport (..)
  , Tracer
  , drainTracer
  , droppedTraces
  , fileSink
  , newFileTracer
  , withReaderHeld
  , writeFully
  )
import Haskoki.Session (AdmitDeny (..))
import InitDiagnostic.Fixtures

-- | Drain with the deadline enforced outside the sink's failure
-- handler: 'timeout' delivers asynchronously, but 'Timeout' is
-- not an 'AsyncException' subtype, so 'trySync' would catch it
-- as a sink failure, masking a hang as an expected report.
drainTimed :: Tracer -> IO (Maybe DrainReport)
drainTimed tr = do
  repVar <- newEmptyMVar
  bracket (forkIO (drainTracer tr >>= putMVar repVar)) killThread $ \_ ->
    timeout 5000000 (takeMVar repVar)

-- | Draining to a readerless FIFO returns (fail-fast) instead of
-- stalling the caller: the refusal drain runs synchronously
-- under the initialization lock. Both sinks fail here (no
-- reader is an immediate error); the connected-full case below
-- is the one that discriminates the non-blocking sink.
caseFifoDrainReturns :: IO ()
caseFifoDrainReturns =
  withAliasScratch $ \_dir store trace -> do
    createNamedPipe trace 0o644
    tr <- newFileTracer (TraceCfg True trace)
    let cfg = defaultConfig
          { cfgStorage = (cfgStorage defaultConfig)
              { scKind = StorageSQLite
              , scPath = Just store
              }
          }
        sa = stdAcquisition
          { saTracer = Just tr
          , saOpenStore = \_ _ -> pure (Left (StdStoreSeating AdmitTokensFull))
          }
    sp <- openStdInstanceWith sa cfg
    assertBool "refused open is NULL" (isNull sp)
    mRep <- drainTimed tr
    case mRep of
      Nothing -> assertFailure "drain blocked on a readerless FIFO"
      Just rep -> assertEqual "failed write counted" (DrainReport 0 1) rep

-- | Draining to a connected-but-full FIFO returns instead of
-- stalling on pipe capacity: the reader holds the pipe open
-- without draining, so a blocking sink would wait forever.
-- Every row resolves (written or counted) and backpressure
-- shows as failures.
caseFifoFullReturns :: IO ()
caseFifoFullReturns =
  withAliasScratch $ \_dir store trace -> do
    createNamedPipe trace 0o644
    bracket (openFd trace ReadOnly (defaultFileFlags { nonBlock = True, cloexec = True })) closeFd $ \_reader -> do
      tr <- newFileTracer (TraceCfg True trace)
      let cfg = defaultConfig
            { cfgStorage = (cfgStorage defaultConfig)
                { scKind = StorageSQLite
                , scPath = Just store
                }
            }
          sa = stdAcquisition
            { saTracer = Just tr
            , saOpenStore = \_ _ -> pure (Left (StdStoreSeating AdmitTokensFull))
            }
      replicateM_ 800 $ do
        sp <- openStdInstanceWith sa cfg
        assertBool "refused open is NULL" (isNull sp)
      mRep <- drainTimed tr
      case mRep of
        Nothing -> assertFailure "drain blocked on a full FIFO"
        Just rep -> do
          assertEqual "every row resolved" 800 (drWritten rep + drFailed rep)
          assertBool "pipe filled before failing" (drWritten rep >= 1)
          assertBool "backpressure observed" (drFailed rep >= 1)
      drops <- droppedTraces tr
      assertEqual "no guard drops" 0 drops

-- | Short writes retry to completion with advancing offsets: a
-- scripted prim returning partial counts still moves every byte
-- exactly once, in order. Errors fail; a zero return fails after
-- exactly one call, without spinning. The zero case runs on a
-- worker thread with the timeout bounding only the outer wait,
-- so no Timeout can land inside the prim: a swallowed Timeout
-- cannot explain the False.
caseShortWriteRetries :: IO ()
caseShortWriteRetries = do
  allocaBytes 8 $ \p0 -> do
    srcRef <- newIORef "abcdefgh"
    dstRef <- newIORef ""
    offRef <- newIORef ([] :: [Int])
    scriptRef <- newIORef [3, 2, 3]
    let prim p n = do
          modifyIORef' offRef ((p `minusPtr` p0) :)
          ks <- readIORef scriptRef
          case ks of
            [] -> pure n
            (k : rest) -> do
              writeIORef scriptRef rest
              src <- readIORef srcRef
              let (move, keep) = splitAt k src
              writeIORef srcRef keep
              modifyIORef' dstRef (++ move)
              pure k
    ok <- writeFully prim p0 8
    assertBool "scripted shorts complete" ok
    dst <- readIORef dstRef
    assertEqual "every byte moved once, in order" "abcdefgh" dst
    offs <- readIORef offRef
    assertEqual "offsets advance" [0, 3, 5] (reverse offs)
  allocaBytes 4 $ \p0 -> do
    okErr <- writeFully (\_ _ -> ioError (userError "boom")) p0 4
    assertBool "errors fail" (not okErr)
    zeroCalls <- newIORef (0 :: Int)
    spinless <- newEmptyMVar
    let prim _ _ = modifyIORef' zeroCalls (+ 1) >> pure 0
    worker <- forkIO (writeFully prim p0 4 >>= putMVar spinless)
    mZero <- timeout 5000000 (takeMVar spinless)
    case mZero of
      Nothing -> killThread worker >> assertFailure "zero return spun instead of failing"
      Just okZero -> do
        assertBool "zero return fails" (not okZero)
        calls <- readIORef zeroCalls
        assertEqual "zero return calls the prim exactly once" 1 calls

-- | Readers flapping while rows sink through a FIFO: a held
-- reader writes all rows, no reader fails all rows fast at open,
-- and flapping resolves every row - none lost to termination -
-- even with SIG_DFL installed (as a host may restore after RTS
-- startup), because the sink holds its own reader across each
-- open and its writes. The host disposition is never touched,
-- so foreign C handlers survive. (Pre-fix termination with
-- signal 13 was reproduced at the syscall level during review;
-- masking alone cannot fix it - a blocked SIGPIPE stays pending
-- and delivers on unmask.)
caseFifoEpipeMasked :: IO ()
caseFifoEpipeMasked =
  withAliasScratch $ \dir _store _trace -> do
    let fifo = dir ++ "/pipe"
        row = BC8.pack "{\"r\":1}"
        sink = fileSink (TraceCfg True fifo) row
    createNamedPipe fifo 0o644
    oldH <- installHandler sigPIPE Default Nothing
    finally
      (do
        held <- openFd fifo ReadOnly defaultFileFlags { nonBlock = True, cloexec = True }
        r1 <- replicateM 10 sink
        closeFd held
        assertBool "held reader writes all" (all isRight r1)
        r2 <- replicateM 10 sink
        assertBool "readerless fails all" (all isLeft r2)
        stopVar <- newEmptyMVar
        let flap = do
              stopped <- tryTakeMVar stopVar
              case stopped of
                Just () -> pure ()
                Nothing -> do
                  r <- openFd fifo ReadOnly defaultFileFlags { nonBlock = True, cloexec = True }
                  closeFd r
                  flap
        flapper <- forkIO flap
        r3 <- replicateM 200 sink
        putMVar stopVar ()
        killThread flapper
        assertEqual "every flapping row resolved" 200 (length r3)
        h2 <- installHandler sigPIPE Default Nothing
        case h2 of
          Default -> pure ()
          _ -> assertFailure "host disposition was touched")
      (installHandler sigPIPE oldH Nothing >> pure ())

-- | The held reader is close-on-exec: a child forked+exec'd
-- mid-hold must not retain it (a retained reader would let
-- later writes succeed after the collector is gone). The child
-- signals twice (before and after its own exec), so liveness at
-- check time proves an exec'd sleeper rather than a dying shell;
-- the parent closes its own writer first, so a child that fails
-- before signaling ends the read at EOF instead of hanging it;
-- and the sync pipe itself is close-on-exec, so unrelated
-- children cannot wedge the read. Only ENXIO proves no reader
-- remains (any other open failure fails the case), and the
-- fixture mode is pinned against umask surprises.
caseFifoHolderCloexec :: IO ()
caseFifoHolderCloexec =
  retryOnSpawnFlake $ withAliasScratch $ \dir _store _trace -> do
    let fifo = dir ++ "/pipe"
    createNamedPipe fifo 0o644
    setFileMode fifo 0o600
    -- Outer mask + nested finallys + late restore: the
    -- reader/child finally installs immediately after createPipe
    -- (a setFdOption throw must not strand the fresh pipe), and a
    -- nested finally around setup+fork closes the writer exactly
    -- once - on success (same point as an explicit close, O2
    -- preserved) and on any setup failure (fork EAGAIN,
    -- holder-close EIO) - before restore runs the reads and
    -- assertions. The shared release runs its cleanup
    -- uninterruptibly (bounded: microseconds naturally, 200
    -- attempts with 5 ms delays worst-case fault-only) with the
    -- reader close in its own nested finally, so a cancel landing
    -- mid-cleanup cannot strand the reader. No stdout I/O happens
    -- anywhere on this path (even a buffered diagnostic would
    -- wedge the exit-time flush). The pid is recorded inside the
    -- held callback while masked, so even a holder-close throw
    -- finds it for cleanup. Zero descriptor leaks on every path,
    -- fault-injected throws included; exactly one close per fd
    -- per attempt, and nothing else closes them.
    mask $ \restore -> do
      (rSync, wSync) <- createPipe
      pidRef <- newIORef Nothing
      flip finally (releaseForkTest pidRef rSync) $ do
        p <- flip finally (closeFd wSync) $ do
          _ <- setFdOption rSync CloseOnExec True
          _ <- setFdOption wSync CloseOnExec True
          withReaderHeld True fifo $ do
            q <- forkProcess $ do
              _ <- dupTo wSync stdOutput
              -- Unlike the sync-pin test (which must keep its writer open
              -- pre-exec so the count pins that flag too), this child
              -- drops the duplicate: only the holder's absence is probed
              -- here, and fewer inherited writers is strictly safer.
              closeFd wSync
              executeFile "sh" True ["-c", "echo READY; exec sh -c \"echo ALIVE; exec sleep 30\""] Nothing
            writeIORef pidRef (Just q)
            pure q
        restore $ do
          ready <- readSyncFirst p rSync 6
          assertEqual "child exec'd" (BC8.pack "READY\n") ready
          alive <- readSyncFirst p rSync 6
          assertEqual "child re-exec'd" (BC8.pack "ALIVE\n") alive
          -- ALIVE is written pre-sleep-exec, so wait until the child IS
          -- sleep: liveness-then-probe on a still-starting shell could
          -- pass with sleep missing from PATH (ALIVE arrives, the check
          -- wins the race, the exec fails after). A dead child fails
          -- here loudly instead of probing a zombie.
          waitForComm p "sleep"
          eWriter <- try (openFd fifo WriteOnly defaultFileFlags { nonBlock = True, cloexec = True }) :: IO (Either IOException Fd)
          st <- getProcessStatus False False p
          assertBool "child alive at check" (st == Nothing)
          case eWriter of
            Left io -> assertBool "no reader remains (ENXIO)" (isEnxio io)
            Right w -> closeFd w >> assertFailure "exec'd child retained the holder"
          cleanupChild p
          assertReaped p
  where
    isEnxio io = case ioe_errno io of
      Just n -> Errno n == eNXIO
      Nothing -> False

-- | Retry a fork+exec case on the spawn-flake signature only:
-- under full-suite parallel load the fork child can fail before
-- signaling ("failed to create OS thread", exit 1) when the
-- machine is out of threads, which surfaces as EOF on the sync
-- read. The RETRY COUNT is bounded (5 attempts 100ms apart, logged);
-- the read wait itself is bounded separately by 'readSyncFirst'.
-- Assertion failures are not IOExceptions and propagate on first
-- attempt. EOF arrives with its zombie already reaped and our
-- reader already closed (see 'readSyncFirst'), so a retry leaks
-- nothing and starts from a fresh scratch. Depth 5 covers
-- multi-hundred-ms pressure windows: a 3-exhaustion (three
-- consecutive failed children) was observed live under full-suite
-- load; see 'caseRetryDepth'.
retryOnSpawnFlake :: IO a -> IO a
retryOnSpawnFlake = retryOnSpawnFlakeWith putStrLn

-- | 'retryOnSpawnFlake' with an injected diagnostic sink. Production
-- callers log to stdout (flake forensics); the depth test collects
-- the lines instead, so it never touches stdout itself.
retryOnSpawnFlakeWith :: (String -> IO ()) -> IO a -> IO a
retryOnSpawnFlakeWith logLine act = go (5 :: Int)
  where
    go n = do
      e <- try act
      case e of
        Left io | isEOFError io && n > 1 -> do
          logLine ("spawn-flake retry (" ++ show (6 - n) ++ "/5, EOF)")
          threadDelay 100000
          go (n - 1)
        Left io -> ioError io
        Right v -> pure v

-- | The spawn-flake retry absorbs sustained thread-pressure windows:
-- a persistently-EOF action is attempted exactly five times (100ms
-- apart) before the EOF propagates; anything else propagates on the
-- first attempt. Regression test for a 3-exhaustion observed live
-- (three consecutive "failed to create OS thread" children under
-- full-suite load). Deterministic: EOF comes from /dev/null, which
-- has no writers by construction - no pipe, no fork interaction, no
-- create-then-flag window for a concurrent foreign fork to exploit.
-- The retry diagnostics go to a collecting logger (zero stdout -
-- the test must not stall on a full pipe). The null fd is opened
-- O_CLOEXEC-atomically under plain bracket (masked acquire,
-- guaranteed close, cancel-safe body).
caseRetryDepth :: IO ()
caseRetryDepth =
  bracket (openFd "/dev/null" ReadOnly defaultFileFlags { cloexec = True }) closeFd $ \nullFd -> do
    logLines <- newIORef ([] :: [String])
    count <- newIORef (0 :: Int)
    let quiet = retryOnSpawnFlakeWith (\line -> modifyIORef' logLines (line :))
    eEof <- try (quiet (do
      modifyIORef' count (+ 1)
      _ <- BIO.fdRead nullFd 6
      pure ())) :: IO (Either IOException ())
    n <- readIORef count
    assertEqual "EOF retried to exhaustion" 5 n
    ls <- readIORef logLines
    assertEqual "four retry labels"
      [ "spawn-flake retry (1/5, EOF)"
      , "spawn-flake retry (2/5, EOF)"
      , "spawn-flake retry (3/5, EOF)"
      , "spawn-flake retry (4/5, EOF)"
      ] (reverse ls)
    case eEof of
      Left io | isEOFError io -> pure ()
      _ -> assertFailure ("expected EOF after exhaustion, got: " ++ show eEof)
    count2 <- newIORef (0 :: Int)
    eOther <- try (retryOnSpawnFlake (do
      modifyIORef' count2 (+ 1)
      ioError (userError "boom"))) :: IO (Either IOException ())
    n2 <- readIORef count2
    assertEqual "non-EOF never retried" 1 n2
    case eOther of
      Left io | not (isEOFError io) -> pure ()
      _ -> assertFailure ("expected non-EOF passthrough, got: " ++ show eOther)

-- | Outcome of one bounded sync-pipe read (testable core behind
-- 'readSyncFirst').
data SyncReadOutcome
  = SyncGot BC8.ByteString
  | SyncError IOException
  | SyncTimeout
  deriving (Show)

-- | One sync-pipe read with a deadline (microseconds): a child
-- that is stopped (or otherwise stuck) while holding the sync
-- writer would hang an unbounded 'fdRead' forever - no data, no
-- EOF - so the deadline fails the read instead. The deadline
-- bounds a readability wait, NOT the read itself: unix issues
-- 'read' via @safe@ (not @interruptible@) FFI, so 'timeout'
-- cannot abort a blocked 'fdRead' (proven live: a STOPPED holder
-- wedged the suite 15min). 'threadWaitRead' parks on STM (which
-- the timeout can abort); the follow-up 'fdRead' then returns
-- at once - this test is the sole reader, and EOF also signals
-- readability, so the read never blocks. On EOF (usually the
-- spawn-flake signature: the child died pre-signal) the child is
-- SIGKILLed first - a no-op if already dead - because EOF means
-- only "no writers": a live child that closed its writers and
-- stopped itself would hang the blocking reap below. SIGKILL is
-- unblockable even when stopped, so the reap after it is
-- instant; then the ORIGINAL error is returned for the retry
-- to match on. This layer never closes: every caller owns its
-- reader through exactly one finally (a second close could steal
-- a recycled fd number from another thread). Production uses
-- 2s (ops take about a millisecond; tolerates 100x CI slowdown
-- with room to spare).
tryReadSyncFirst :: Int -> CPid -> Fd -> Int -> IO SyncReadOutcome
tryReadSyncFirst deadlineUs pid fd n = do
  m <- timeout deadlineUs (threadWaitRead fd)
  case m of
    Nothing -> pure SyncTimeout
    Just () -> do
      e <- try (BIO.fdRead fd (fromIntegral n)) :: IO (Either IOException BC8.ByteString)
      case e of
        Right bs -> pure (SyncGot bs)
        Left io
          | isEOFError io -> do
              signalProcess sigKILL pid
              _ <- getProcessStatus True False pid
              pure (SyncError io)
          | otherwise -> pure (SyncError io)

-- | Retry a case whose child may RTS-panic before exec under
-- full-suite thread pressure ("failed to create OS thread",
-- exit 1): 'waitForComm' then fails with "died before exec",
-- which is the same rare class the pin tests retry on via EOF.
-- Matches ONLY that message (3 attempts, logged, delayed); every
-- other failure propagates on first attempt. NOTE: message-coupled
-- to waitForComm's death branch - renaming that message silently
-- disables this retry (the flake would return visibly). A retried
-- attempt leaks nothing: the zombie is reaped by the wait itself
-- and the reader by each test's finally.
retryOnDeadSpawn :: IO () -> IO ()
retryOnDeadSpawn act = go (3 :: Int)
  where
    go n = do
      e <- try act :: IO (Either HUnitFailure ())
      case e of
        Right () -> pure ()
        Left err@(HUnitFailure _ reason)
          | "died before exec" `isInfixOf` reason && n > 1 -> do
              putStrLn ("dead-spawn retry (" ++ show (4 - n) ++ "/3)")
              threadDelay 50000
              go (n - 1)
          | otherwise -> throwIO err

-- | Throwing wrapper: bytes pass through, read errors rethrow
-- the original error (EOF feeds 'retryOnSpawnFlake'; anything
-- else propagates past it). Timeout best-effort cleans the stuck
-- child up before failing loud (a refused kill leaves it live
-- for the harness); like the EOF path it never closes (the
-- caller's finally release owns the reader - one close exists).
readSyncFirst :: CPid -> Fd -> Int -> IO BC8.ByteString
readSyncFirst pid fd n = do
  o <- tryReadSyncFirst 2000000 pid fd n
  case o of
    SyncGot bs -> pure bs
    SyncError io -> ioError io
    SyncTimeout -> do
      cleanupChild pid
      assertFailure "sync read timed out (child stuck holding the writer?)"

-- | Wait until a forked child has exec'd into the expected
-- image (compared by /proc comm prefix): a pre-exec child still
-- holds every inherited descriptor with cloexec pending, so any
-- fd-table inspection must wait past the exec. Fails (instead of
-- hanging) when the child dies first or the deadline passes.
waitForComm :: CPid -> String -> IO ()
waitForComm pid want = go (200 :: Int)
  where
    go 0 = assertFailure ("child never exec'd into " ++ want)
    go n = do
      -- NB: zombies keep a readable comm, so liveness is checked
      -- first: a comm poll alone would watch a dead sh (failed
      -- exec) until the deadline instead of failing on death.
      st <- getProcessStatus False False pid
      case st of
        -- NB: waitpid reaps even non-blocking, so the Just branch
        -- leaves no zombie behind (a second wait would throw ECHILD
        -- and lose this message, which the retry matches on).
        Just _ -> assertFailure ("child died before exec into " ++ want)
        Nothing -> do
          eComm <- try (BS.readFile ("/proc/" ++ show pid ++ "/comm")) :: IO (Either IOException BS.ByteString)
          case eComm of
            Right bs | want `isPrefixOf` BC8.unpack bs -> pure ()
            _ -> threadDelay 5000 >> go (n - 1)

-- | Wait until a forked child is STOPPED (state T): T proves alive
-- (zombies show Z), so reaching it proves the child ran far enough
-- to stop itself - the shape the EOF-with-live-child pin needs.
-- A dead child fails loud (message matches 'retryOnDeadSpawn'):
-- with no shell in PATH the pin fails instead of passing on an
-- EOF from a child that never lived. Deadline instead of hanging.
waitForStop :: CPid -> IO ()
waitForStop pid = go (200 :: Int)
  where
    go 0 = assertFailure "child never stopped itself"
    go n = do
      eStat <- try (BS.readFile ("/proc/" ++ show pid ++ "/stat")) :: IO (Either IOException BS.ByteString)
      case eStat of
        Right bs -> case words (BC8.unpack bs) of
          (_ : _ : state : _) | state == "T" -> pure ()
          (_ : _ : state : _) | state == "Z" -> do
            _ <- getProcessStatus True False pid
            assertFailure "child died before exec into stopped-state"
          _ -> threadDelay 5000 >> go (n - 1)
        Left _ -> do
          st <- getProcessStatus False False pid
          case st of
            Just _ -> assertFailure "child died before exec into stopped-state"
            Nothing -> threadDelay 5000 >> go (n - 1)

-- | Best-effort stuck-child cleanup for finally releases. Ownership
-- is checked FIRST (non-blocking wait): already-reaped
-- (ECHILD) or zombie (reaped by this very call) means hands off
-- - signals only go to a live unwaited-for child, which must be
-- ours: pid reuse needs a competing waiter (a dead child stays a
-- reserved zombie until its own reap), and every test here reaps
-- only its own children, so no competing waiter exists and the
-- window is empty - POSIX offers no atomic check-and-signal.
-- The reap after the kill is POLLED, never blocking-forever: if
-- the kill itself failed the loop gives up after 200 attempts
-- with 5 ms delays, leaving a live child for the harness (by
-- necessity - retrying a refused kill is pointless, throwing
-- would mask the original failure). The give-up is SILENT: no
-- stdout diagnostic exists anywhere on this path, because even a
-- buffered write would wedge GHC's exit-time flush on a full
-- pipe. A surviving child still surfaces loudly in every body
-- that reaches its reaping check - each test asserts ECHILD
-- after the cleanup that must have reaped (the pins after their
-- reads, the rest explicitly in-body). A body cancelled first
-- reports its cancellation instead (the release backstop stays
-- silent by design).
-- Never throws synchronously: every step is tried, so cleanup
-- adds no failure of its own. Under cancel, an in-body call can
-- still be interrupted mid-reap - only release-path calls run
-- uninterruptibly, and the release backstop then takes over instead.
cleanupChild :: CPid -> IO ()
cleanupChild pid = do
  eSt <- try (getProcessStatus False False pid) :: IO (Either IOException (Maybe ProcessStatus))
  case eSt of
    Left _ -> pure ()
    Right (Just _) -> pure ()
    Right Nothing -> do
      _ <- try (signalProcess sigCONT pid) :: IO (Either IOException ())
      _ <- try (signalProcess sigKILL pid) :: IO (Either IOException ())
      reapBounded (200 :: Int)
  where
    reapBounded 0 = pure ()
    reapBounded n = do
      e <- try (getProcessStatus False False pid) :: IO (Either IOException (Maybe ProcessStatus))
      case e of
        Left _ -> pure ()
        Right (Just _) -> pure ()
        Right Nothing -> threadDelay 5000 >> reapBounded (n - 1)

-- | Release shared by all five fork tests: child cleanup runs
-- uninterruptibly (bounded: microseconds naturally, 200 attempts
-- with 5 ms delays worst-case fault-only) with the reader close
-- in its own nested finally. The release performs no stdout I/O
-- at all (a buffered diagnostic would wedge the exit-time flush).
releaseForkTest :: IORef (Maybe CPid) -> Fd -> IO ()
releaseForkTest pidRef rSync =
  uninterruptibleMask_ $
    flip finally (closeFd rSync) $ do
      mPid <- readIORef pidRef
      case mPid of
        Nothing -> pure ()
        Just p -> cleanupChild p

-- | Assert a child is reaped (no unwaited-for status remains for
-- our pid): ECHILD either way - reaped by us, or its number since
-- recycled past us (waitpid only sees our own children, so both
-- mean no unwaited child of ours). Fails loudly naming the
-- survivor status otherwise. Called explicitly in-body by the
-- three non-pin tests after their cleanup (the two pins assert
-- the identical shape inline after their reads).
assertReaped :: CPid -> IO ()
assertReaped p = do
  eSt <- try (getProcessStatus False False p) :: IO (Either IOException (Maybe ProcessStatus))
  case eSt of
    Left err | ioe_errno err == Just (errnoOf eCHILD) -> pure ()
    _ -> assertFailure ("child not reaped: " ++ show eSt)

-- | Sync pipes are close-on-exec: an exec'd sleeper keeps none
-- of their descriptors except the deliberate stdout dup, so no
-- unrelated party can wedge a later EOF read. Proved by
-- inspecting the child's /proc fd table after it signals past
-- its own exec (Linux; vacuous elsewhere).
caseSyncPipeCloexec :: IO ()
caseSyncPipeCloexec
  | os /= "linux" = assertBool "sync cloexec needs /proc (not exercised)" True
  | otherwise = retryOnSpawnFlake $
      -- Outer mask + nested finallys + late restore: the
      -- reader/child finally installs immediately after createPipe
      -- (a setFdOption throw must not strand the fresh pipe), and a
      -- nested finally around setup+fork closes the writer exactly
      -- once - on success (same point as an explicit close, O2
      -- preserved) and on any setup failure (fork EAGAIN, injected
      -- EIO) - before restore runs the reads and assertions. The
      -- shared release runs its cleanup uninterruptibly (bounded:
      -- microseconds naturally, 200 attempts with 5 ms delays
      -- worst-case fault-only) with the reader close in its own
      -- nested finally, so a cancel landing mid-cleanup cannot
      -- strand the reader. No stdout I/O happens anywhere on this
      -- path (even a buffered diagnostic would wedge the
      -- exit-time flush). Zero descriptor leaks on every path,
      -- fault-injected throws
      -- included; exactly one close per fd per attempt, and
      -- nothing else closes them.
      mask $ \restore -> do
        (rSync, wSync) <- createPipe
        pidRef <- newIORef Nothing
        flip finally (releaseForkTest pidRef rSync) $ do
          p <- flip finally (closeFd wSync) $ do
            _ <- setFdOption rSync CloseOnExec True
            _ <- setFdOption wSync CloseOnExec True
            q <- forkProcess $ do
              _ <- dupTo wSync stdOutput
              -- Deliberately no closeFd wSync here: the pin below counts
              -- every survivor, so a missing flag on EITHER end shows as
              -- count >= 2 (writer and reader both present pre-exec;
              -- cloexec must close both at exec). Only the parent closes
              -- its writer (EOF-on-death, O2 - a dead child closes all
              -- of its own descriptors anyway).
              executeFile "sh" True ["-c", "echo READY; exec sleep 30"] Nothing
            writeIORef pidRef (Just q)
            pure q
          pipeId <- fileIdOfFd rSync
          restore $ do
            ready <- readSyncFirst p rSync 6
            assertEqual "child exec'd" (BC8.pack "READY\n") ready
            -- READY is written pre-exec, so wait until the child has
            -- exec'd past sh (else its pre-exec self still holds the
            -- sync reader with cloexec pending, flaking the count).
            waitForComm p "sleep"
            held <- childHoldsPipe p pipeId
            assertEqual "exec'd child keeps one sync fd (its stdout)" 1 held
            cleanupChild p
            assertReaped p
  where
    fileIdOfFd fd = do
      st <- getFileStatus ("/proc/self/fd/" ++ showFd fd)
      pure (deviceID st, fileID st)
    showFd (Fd n) = show n
    childHoldsPipe pid pipeId = do
      let fddir = "/proc/" ++ show pid ++ "/fd"
      eNames <- try (listDirectory fddir) :: IO (Either IOException [FilePath])
      case eNames of
        Left _ -> assertFailure "child died before inspect" >> pure 0
        Right names -> do
          ids <- mapM (\f -> try (getFileStatus (fddir ++ "/" ++ f)) :: IO (Either IOException FileStatus)) names
          pure (length [() | Right st <- ids, (deviceID st, fileID st) == pipeId])

-- | Raw errno word (ECHILD comparisons).
errnoOf :: Errno -> CInt
errnoOf (Errno n) = n

-- | A sleeper child holding its stdout writer (stuck read).
sleeperChild :: Fd -> IO ()
sleeperChild wSync = do
  _ <- dupTo wSync stdOutput
  executeFile "sh" True ["-c", "exec sleep 30"] Nothing

-- | A child that closes its writers and stops itself (EOF
-- with a live child).
eofChild :: Fd -> IO ()
eofChild wSync = do
  _ <- dupTo wSync stdOutput
  closeFd wSync
  executeFile "sh" True ["-c", "exec 1>&-; kill -STOP $$"] Nothing

-- | One fork under the sync-test fixture: outer mask +
-- nested finallys + late restore. The reader/child finally
-- installs immediately after createPipe (a setFdOption throw
-- must not strand the fresh pipe), and a nested finally
-- around setup+fork closes the writer exactly once - on
-- success (same point as an explicit close, O2 preserved)
-- and on any setup failure (fork EAGAIN, injected EIO) -
-- before restore runs the reads and assertions. The shared
-- release runs its cleanup uninterruptibly (bounded:
-- microseconds naturally, 200 attempts with 5 ms delays
-- worst-case fault-only) with the reader close in its own
-- nested finally, so a cancel landing mid-cleanup cannot
-- strand the reader. No stdout I/O happens anywhere on this
-- path (even a buffered diagnostic would wedge the exit-time
-- flush). Zero descriptor leaks on every path,
-- fault-injected throws included; exactly one close per fd
-- per attempt, and nothing else closes them. The caller
-- supplies the child setup and the restored action.
withSyncChild :: (Fd -> IO ()) -> (CPid -> Fd -> IO ()) -> IO ()
withSyncChild childSetup action = retryOnDeadSpawn $
  mask $ \restore -> do
    (rSync, wSync) <- createPipe
    pidRef <- newIORef Nothing
    flip finally (releaseForkTest pidRef rSync) $ do
      p <- flip finally (closeFd wSync) $ do
        _ <- setFdOption rSync CloseOnExec True
        _ <- setFdOption wSync CloseOnExec True
        q <- forkProcess (childSetup wSync)
        writeIORef pidRef (Just q)
        pure q
      restore (action p rSync)

-- | A child stopped (SIGSTOP) while holding the sync writer
-- must time the read out instead of hanging it: no data, no EOF,
-- so only the deadline distinguishes stuck from slow. The child
-- never signals; it is resumed and reaped after. The 200ms
-- deadline here proves the mechanism (hang-vs-fail is
-- value-independent); production reads use 2s. A spawn-flake
-- RTS panic before exec fails waitForComm instead, so the whole
-- case retries on that message (same rare class the pin tests
-- retry on via EOF).
caseSyncReadTimeouts :: IO ()
caseSyncReadTimeouts =
  withSyncChild sleeperChild $ \p rSync -> do
    waitForComm p "sleep"
    signalProcess sigSTOP p
    o <- tryReadSyncFirst 200000 p rSync 6
    case o of
      SyncTimeout -> do
        cleanupChild p
        assertReaped p
      other -> assertFailure ("expected timeout, got: " ++ show other)

-- | EOF with a LIVE child still reaps promptly: a child that
-- closes its writers and stops itself delivers EOF without dying,
-- and a blocking reap of that stopped child would hang. The read
-- kills first (unblockable even when stopped), so the reap after
-- it is instant. Liveness is established up front (STOPPED state
-- proves the child ran and stopped itself - a dead child fails
-- here instead of passing vacuously on death-EOF). The outer 5s
-- bound turns a hang regression into a loud failure instead of
-- wedging the suite. The outer finally release owns the child
-- cleanup and the reader, and a nested setup finally owns the
-- writer (exactly one close per fd exists - nothing else closes
-- them).
caseSyncEofReapsLive :: IO ()
caseSyncEofReapsLive =
  withSyncChild eofChild $ \p rSync -> do
    waitForStop p
    m <- timeout 5000000 (tryReadSyncFirst 2000000 p rSync 6)
    case m of
      Nothing ->
        assertFailure "EOF with live child hung (kill-before-reap missing?)"
      Just o -> case o of
        SyncError io | isEOFError io -> do
          eSt <- try (getProcessStatus False False p) :: IO (Either IOException (Maybe ProcessStatus))
          case eSt of
            Left err | ioe_errno err == Just (errnoOf eCHILD) -> pure ()
            _ -> assertFailure ("child not reaped: " ++ show eSt)
        other -> assertFailure ("expected EOF, got: " ++ show other)

-- | A timed-out throwing read best-effort cleans the stuck child
-- up before failing loud (on the normal path the ECHILD check
-- below observes an already reaped child); the nested setup
-- finally already closed our writer before the reads, and the
-- outer finally closes our reader after (exactly one close per
-- fd exists - nothing else closes them). Reaping
-- is proven (the pid is unwaitable - ECHILD either way,
-- race-free); the close is code-reviewed, NOT re-probed:
-- re-closing the number to observe EBADF would race fd-number
-- reuse (another thread's open landing on the recycled number
-- gets closed by the probe), and every number-based re-check
-- (/proc existence, fcntl, dup-observation) goes stale the same
-- way under parallel opens.
caseSyncTimeoutCleansUp :: IO ()
caseSyncTimeoutCleansUp =
  withSyncChild sleeperChild $ \p rSync -> do
    waitForComm p "sleep"
    signalProcess sigSTOP p
    e <- try (readSyncFirst p rSync 6) :: IO (Either HUnitFailure BC8.ByteString)
    case e of
      Left (HUnitFailure _ reason)
        | "timed out" `isInfixOf` reason -> do
            eSt <- try (getProcessStatus False False p) :: IO (Either IOException (Maybe ProcessStatus))
            case eSt of
              Left err | ioe_errno err == Just (errnoOf eCHILD) -> pure ()
              _ -> assertFailure ("child not reaped: " ++ show eSt)
      other -> assertFailure ("expected timeout failure, got: " ++ show other)

-- | Write-only FIFOs (mode 0200) fail rows instead of risking
-- termination: the holder needs read permission. A reader is
-- connected (opened before the chmod), so the failure is the
-- holder's EACCES, not a missing reader. (At the C layer the
-- loss is silent - the rollback discards the drain report.)
caseFifoWriteOnlyFails :: IO ()
caseFifoWriteOnlyFails = do
  euid <- getEffectiveUserID
  if euid == 0
    then assertBool "write-only test needs non-root (not exercised)" True
    else withAliasScratch $ \dir _store _trace -> do
      let fifo = dir ++ "/pipe"
          row = BC8.pack "{\"r\":1}"
          sink = fileSink (TraceCfg True fifo) row
      createNamedPipe fifo 0o644
      reader <- openFd fifo ReadWrite defaultFileFlags { cloexec = True }
      setFileMode fifo 0o200
      r <- sink
      closeFd reader
      setFileMode fifo 0o644
      case r of
        Left _ -> pure ()
        Right () -> assertFailure "write-only FIFO must fail the row"
