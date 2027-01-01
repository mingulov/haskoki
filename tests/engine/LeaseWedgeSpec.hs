{- | Detach-lease wedge-window probe, behavioral half.

'caseBeginNeverWedges': 'beginDetach' is self-cleaning
("raises implies holds nothing": masked handoff, killable wait,
catch-release-rethrow) - previously it took the job lock unmasked
and read the table before handing the lease to its owner, so an
async exception landing in the take-to-handoff window stranded the
lock forever. A kill can now only clean-abort or be deferred past
the probe's own masked release, deterministically.

Probe shape (statistical but honest): a victim loops over 1000
fresh jobs; per iteration it rendezvouses (@ready@), runs one
'beginDetach' inside @try (restore ...)@, releases an acquired
lease across a MASKED gap (so a kill can never strand the probe's
own pairing - no false positives), and reports (@done@). Main
fires ONE 'killThread' per iteration and then probes the lock with
a 100ms 'beginDetach' (healthy: instant; wedged: timeout). Both
rendezvous carry a 10s 'System.Timeout' backstop ('assertFailure'
on expiry) per the no-wedge rule, and every victim-side 'MVar'
put is kill-retried, so the victim can neither die silently (the
spray failure mode) nor overrun by more than one iteration
(@ready@ fullness backpressures). Kills landing pre-take abort
cleanly (dilution, not signal); the window itself is closed,
so no iteration wedges.

Ordering discipline: 'try' sits OUTSIDE 'restore'. The reversed
order lets a kill that is already pending when the victim unmasks
escape past the handler and kill the victim outright - a probe
bug (@outcome=Just "died: thread killed"@). With
'try' outside, every delivery point is guarded and the victim
cannot die from the probe's kills.

The commit-window half is NOT runnable hook-free:
a kill between the revoke STM and the lock release orphans a
lock on an already-revoked job, which no hook-free observable
can distinguish from a clean commit (the orphan is unreachable
- the job is gone from the table). The commit fix rides with
the begin fix (same uninterruptible-handoff pattern, fixed by
construction), and its regression probe lives in the model
suite ('LeaseScopeSpec', over the 'leaseLockHeld' seam).

The dense-rain probe ('caseDenseNeverWedges') presses the same
handoff with a free-running victim. Shape: burst\/quiesce rounds,
30ms mixed killThread\/throwTo rain per round, spray-off timed
probes, confirm-by-elimination (triple spaced 500ms probes, then
victim termination, then a final quiet probe with no live holder).
Only victim-dead + spray-off + probe-timeout counts as a strand; a
lone timeout that recovers is transient (victim restarted). Every
wait carries a 'System.Timeout' backstop; the case always
terminates (120s overall cap).

This module uses only the long-exported raw lease API.
-}
{-# LANGUAGE NumericUnderscores #-}
{-# LANGUAGE OverloadedStrings #-}
module LeaseWedgeSpec (spec) where

import Control.Concurrent
  ( MVar
  , ThreadId
  , forkIO
  , killThread
  , newEmptyMVar
  , putMVar
  , takeMVar
  , threadDelay
  )
import Control.Exception
  ( Exception
  , SomeException
  , catch
  , mask
  , throwTo
  , try
  )
import Control.Monad (forM_, unless)
import Data.IORef (modifyIORef', newIORef, readIORef, writeIORef)
import System.Timeout (timeout)
import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (assertEqual, assertFailure, testCase)

import Haskoki.CallWork (mkFixtureCallWork)
import Haskoki.Operation (CryptoEffect (..))
import Haskoki.Outcome (EffectRequest (..), Reservation (..))
import Haskoki.Registry (MechanismId (..))
import Haskoki.Runtime.Async
  ( AsyncWork (..)
  , DetachLease
  , JobFunction (..)
  , JobRequest (..)
  , abortDetach
  , beginDetach
  , enableAsyncSession
  , newAsyncTable
  , startFixtureJob
  )
import Haskoki.Types (SessionId (..))

spec :: TestTree
spec = testGroup "Detach-lease wedge windows"
  [ testCase "beginDetach take-to-handoff never wedges under kill"
      caseBeginNeverWedges
  , testCase "beginDetach never strands under dense rain"
      caseDenseNeverWedges
  ]

sid1 :: SessionId
sid1 = SessionId 1

digestRequest :: SessionId -> Int -> JobRequest
digestRequest sid ticks = JobRequest
  { jrSession = sid
  , jrFunction = JobDigest
  , jrWork = WorkCall (mkFixtureCallWork sid
      (Reservation "lease-wedge" [] Nothing Nothing)
      (EffectCrypto (FxDigest (MechanismId 0x250) "abc")))
  , jrTicks = ticks
  , jrCapacity = 64
  }

-- | Victim-side put that survives a kill landing while blocked:
-- a killed put is retried (main's kills are bounded, one per
-- iteration, so retries terminate; main always drains).
putRetry :: MVar a -> a -> IO ()
putRetry mv x = do
  e <- try (putMVar mv x)
  case (e :: Either SomeException ()) of
    Left _ -> putRetry mv x
    Right () -> pure ()

-- | Iterations (fresh job each).
nJobs :: Int
nJobs = 1000

caseBeginNeverWedges :: IO ()
caseBeginNeverWedges = do
  table <- newAsyncTable 2048
  enableAsyncSession table sid1
  jids <- mapM
    (\_ -> do
      ej <- startFixtureJob table (digestRequest sid1 2)
      case ej of
        Left deny -> assertFailure ("job submit refused: " ++ show deny)
        Right j -> pure j
    )
    [1 .. nJobs :: Int]
  ready <- newEmptyMVar
  done <- newEmptyMVar
  let victimLoop = mask $ \restore -> forM_ jids $ \jid -> do
        putRetry ready jid
        -- 'try' OUTSIDE 'restore': a pending kill is always caught.
        mL <- try (restore (beginDetach table jid))
          :: IO (Either SomeException (Maybe DetachLease))
        case mL of
          -- Masked gap: the probe's own pairing never strands.
          Right (Just l) -> abortDetach l
          _ -> pure ()
        putRetry done ()
  victimTid <- forkIO victimLoop
  wedged <- newIORef (0 :: Int)
  forM_ jids $ \jid -> do
    mReady <- timeout 10000000 (takeMVar ready)
    -- No order is asserted here: a kill landing in 'try''s return
    -- path can double-put a ghost token, skewing one rendezvous by
    -- an iteration. Ghosts self-heal (MVars drain) and never touch
    -- the wedge count - only a >100ms held lock counts - so the
    -- rendezvous stays loose on purpose.
    case mReady of
      Nothing -> assertFailure "wedge detected: victim stalled before begin"
      Just _ -> pure ()
    killThread victimTid
    mDone <- timeout 10000000 (takeMVar done)
    case mDone of
      Nothing -> assertFailure "wedge detected: iteration never reported"
      Just () -> pure ()
    mProbe <- timeout 100000 (beginDetach table jid)
    case mProbe of
      Nothing -> modifyIORef' wedged (+ 1)
      Just Nothing -> assertFailure "job vanished mid-probe"
      Just (Just l) -> abortDetach l
  nW <- readIORef wedged
  assertEqual "no beginDetach window wedged" 0 nW

-- | Custom fault, distinct from ThreadKilled: the rain alternates
-- the two, so the victim faces a mixed async-exception stream.
data ProbeEx = ProbeEx deriving (Show)

instance Exception ProbeEx

nRounds :: Int
nRounds = 20

rainUs :: Int
rainUs = 30_000

rainDelayUs :: Int
rainDelayUs = 1

quiesceProbeUs :: Int
quiesceProbeUs = 500_000

settleUs :: Int
settleUs = 100_000

joinUs :: Int
joinUs = 5_000_000

overallUs :: Int
overallUs = 120_000_000

caseDenseNeverWedges :: IO ()
caseDenseNeverWedges = do
  mRes <- timeout overallUs runDense
  case mRes of
    Nothing -> assertFailure "dense probe overall timeout (120s)"
    Just True -> assertFailure "CONFIRMED-STRAND under dense rain"
    Just False -> pure ()

runDense :: IO Bool
runDense = do
  table <- newAsyncTable 2048
  let sid = SessionId 1
  enableAsyncSession table sid
  ej <- startFixtureJob table (digestRequest sid 2)
  jid <- case ej of
    Left deny -> assertFailure ("job submit refused: " ++ show deny)
    Right j -> pure j
  completes <- newIORef (0 :: Int)
  let startVictim = do
        stopVictim <- newIORef False
        victimDone <- newEmptyMVar
        let victimLoop = mask $ \restore -> do
              let go :: IO ()
                  go = do
                    stop <- readIORef stopVictim
                    if stop
                      then putMVar victimDone ()
                      else do
                        r <- try (restore (beginDetach table jid))
                          :: IO (Either SomeException (Maybe DetachLease))
                        case r of
                          Right (Just l) -> do
                            abortDetach l
                            modifyIORef' completes (+ 1)
                          _ -> pure ()
                        go
              go `catch` \(e :: SomeException) -> do
                putStrLn ("VICTIM-ESCAPED: " ++ show e)
                putMVar victimDone ()
        tid <- forkIO victimLoop
        pure (tid, stopVictim, victimDone)
  victimVar <- startVictim >>= newIORef
  let rainLoop :: ThreadId -> Int -> IO ()
      rainLoop victimTid i = do
        (if even i then killThread victimTid else throwTo victimTid ProbeEx)
          `catch` \(_ :: SomeException) -> pure ()
        threadDelay rainDelayUs
        rainLoop victimTid (i + 1)
      probeOnce :: IO Bool
      probeOnce = do
        r <- timeout quiesceProbeUs (beginDetach table jid)
        case r of
          Nothing -> pure False
          Just Nothing -> pure True
          Just (Just l) -> abortDetach l >> pure True
      confirm :: Int -> IO Bool
      confirm n = do
        c0 <- readIORef completes
        p1 <- probeOnce
        c1 <- readIORef completes
        putStrLn ("CONFIRM r" ++ show n
          ++ " p1=" ++ show p1
          ++ " completes-delta=" ++ show (c1 - c0))
        if p1
          then pure False
          else do
            threadDelay settleUs
            p2 <- probeOnce
            c2 <- readIORef completes
            putStrLn ("CONFIRM r" ++ show n
              ++ " p2=" ++ show p2
              ++ " completes-delta=" ++ show (c2 - c1))
            if p2
              then pure False
              else do
                threadDelay settleUs
                p3 <- probeOnce
                putStrLn ("CONFIRM r" ++ show n ++ " p3=" ++ show p3)
                if p3
                  then pure False
                  else do
                    putStrLn ("CONFIRM r" ++ show n
                      ++ ": terminating victim for quiet probe")
                    (tid, stopRef, doneMv) <- readIORef victimVar
                    writeIORef stopRef True
                    j <- timeout joinUs (takeMVar doneMv)
                    case j of
                      Just () -> pure ()
                      Nothing ->
                        killThread tid
                          `catch` \(_ :: SomeException) -> pure ()
                    _ <- timeout joinUs (takeMVar doneMv)
                    threadDelay settleUs
                    p4 <- probeOnce
                    putStrLn ("CONFIRM r" ++ show n
                      ++ " p4-quiet=" ++ show p4)
                    if p4
                      then do
                        putStrLn ("ROUND " ++ show n
                          ++ ": TRANSIENT (quiet probe answered)")
                        nv <- startVictim
                        writeIORef victimVar nv
                        pure False
                      else do
                        putStrLn ("ROUND " ++ show n
                          ++ ": CONFIRMED-STRAND"
                          ++ " (victim dead, system quiet,"
                          ++ " lock still held)")
                        pure True
      loop :: Int -> IO Bool
      loop n
        | n > nRounds = do
            (tid2, stopRef2, doneMv2) <- readIORef victimVar
            writeIORef stopRef2 True
            _ <- timeout joinUs (takeMVar doneMv2)
            killThread tid2 `catch` \(_ :: SomeException) -> pure ()
            c <- readIORef completes
            putStrLn ("DENSE-RESULT: ROUNDS=" ++ show nRounds
              ++ " COMPLETES=" ++ show c ++ " ALL-CLEAN")
            pure False
        | otherwise = do
            (vtid, _, _) <- readIORef victimVar
            killerTid <- forkIO (rainLoop vtid n)
            threadDelay rainUs
            killThread killerTid `catch` \(_ :: SomeException) -> pure ()
            threadDelay 2_000
            c0 <- readIORef completes
            ok <- probeOnce
            c1 <- readIORef completes
            unless ok $ putStrLn ("ROUND " ++ show n
              ++ ": quiesce probe timed out (completes-delta="
              ++ show (c1 - c0) ++ "), confirming...")
            wedge <- if ok then pure False else confirm n
            if wedge
              then do
                c <- readIORef completes
                putStrLn ("DENSE-RESULT: ROUNDS=" ++ show n
                  ++ " COMPLETES=" ++ show c ++ " CONFIRMED-STRAND")
                pure True
              else loop (n + 1)
  loop 1
