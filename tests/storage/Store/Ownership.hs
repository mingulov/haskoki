{- | Who may use a store at the same time, and what they hear of each
other.
-}
{-# LANGUAGE OverloadedStrings #-}
module Store.Ownership
  ( testCancelledOpenRetriesClose
  , testLeftoverLockIgnored
  , testMarks
  , testNews
  , testReserveDeathGap
  , testSecondOpenRefuses
  , testSharedUse
  , testWriteLock
  ) where

import Control.Concurrent (forkIO, killThread)
import Control.Concurrent.MVar (MVar, newEmptyMVar, putMVar, takeMVar, tryPutMVar)
import Control.Exception (AsyncException (ThreadKilled), SomeException, bracket, fromException, try)
import Data.IORef (modifyIORef', newIORef, readIORef)
import Data.List (isInfixOf)
import qualified Data.Map.Strict as Map
import Data.Maybe (listToMaybe)
import qualified Data.Set as Set
import Data.Word (Word64)
import System.Directory (removeDirectoryRecursive)
import System.FilePath ( (</>))
import System.Posix.Signals (sigKILL, signalProcess)
import System.Timeout (timeout)
import Test.Tasty.HUnit (assertBool, assertEqual, assertFailure)
import Haskoki.FFI.Standard (StdStore (..), StdStoreError (..), openStdStoreWith)
import Haskoki.Runtime.Config
  ( Config (..)
  , StorageCfg (..)
  , StorageKind (..)
  , defaultConfig
  )
import Haskoki.Runtime.Lifecycle (newEnv, rulesFromConfig)
import Haskoki.Runtime.Storage
  ( CommitResult (..)
  , FaultInjector (..)
  , FaultPoint (..)
  , JobRecord (..)
  , Store (..)
  , StoreDelta (..)
  , StoreError (..)
  , StoreMark (..)
  , ObjectRecord (..)
  , StoreNews (..)
  , TokenRecord (..)
  , defaultLimits
  , emptyDelta
  , scriptedFaults
  )
import Haskoki.Runtime.Storage.SQLite (openSQLiteStore, openSQLiteStoreWith, withOwnedStoreFile)
import Haskoki.Types (TokenId (..))
import StoreFixtures
  ( EnvScope, awaitHolderExit, claimReap
  , makeTempDir, rawExec
  , releaseHolder, spawnedPid, waitBounded
  )
import Store.Fixtures

openOrFail :: String -> FilePath -> IO Store
openOrFail what path =
  openSQLiteStore path >>= either (\e -> assertFailure (what ++ ": " ++ show e)) pure

-- | Another process has the store open: ours opens it too, and an
-- offline command is refused until the last user is gone.
testSharedUse :: IO EnvScope -> IO ()
testSharedUse mkScope =
  bracket (makeTempDir "haskoki-storage-shared") removeDirectoryRecursive $ \dir -> do
    reaped <- newIORef False
    let path = dir </> "store.db"
        doneFile = dir </> "holder.done"
        readyFile = dir </> "holder.ready"
        offline = withOwnedStoreFile path (const (pure ()))
        refused what r = case r of
          Left (StoreSecondWriter _) -> pure ()
          other -> assertFailure (what ++ ": " ++ show other)
    bracket (spawnHolder mkScope path doneFile readyFile) (releaseHolder reaped) $ \ph -> do
      awaitDone readyFile (6000 :: Int)
      offline >>= refused "offline command beside the other process"
      s <- openOrFail "open beside another process" path
      storeCommit s emptyDelta >>= assertEqual "commit beside another process" Committed
      writeFile doneFile "done\n"
      awaitHolderExit reaped ph "shared"
      offline >>= refused "offline command beside our own store"
      storeClose s
    offline >>= assertEqual "offline command on a free store" (Right ())
    -- And the other way round: nobody opens a store that is worked on.
    r <- withOwnedStoreFile path (\_ -> openSQLiteStore path)
    case r of
      Right (Left (StoreSecondWriter _)) -> pure ()
      Right (Right s) -> storeClose s >> assertFailure "opened beside an offline command"
      Right (Left e) -> assertFailure ("wrong refusal: " ++ show e)
      Left e -> assertFailure ("offline command: " ++ show e)

-- | Two handles in one process would drop each other's locks.
testSecondOpenRefuses :: IO ()
testSecondOpenRefuses =
  bracket (makeTempDir "haskoki-storage-second-open") removeDirectoryRecursive $ \dir -> do
    let path = dir </> "store.db"
    s0 <- openOrFail "first open" path
    e1 <- openSQLiteStore path
    case e1 of
      Right s1 -> storeClose s1 >> storeClose s0 >> assertFailure "second open in the same process succeeded"
      Left (StoreSecondWriter msg) ->
        assertBool ("refusal names the reason, got: " ++ msg) ("already open in this process" `isInfixOf` msg)
      Left other -> storeClose s0 >> assertFailure ("second open wrong error: " ++ show other)
    storeCommit s0 emptyDelta >>= assertEqual "first handle keeps serving" Committed
    storeClose s0
    openOrFail "reopen after close" path >>= storeClose

-- | Versions before 0.8 left a lock file beside the store after a
-- crash. It says nothing now.
testLeftoverLockIgnored :: IO ()
testLeftoverLockIgnored =
  bracket (makeTempDir "haskoki-storage-leftover") removeDirectoryRecursive $ \dir -> do
    let path = dir </> "store.db"
    writeFile (path ++ ".lock") "1\n"
    openOrFail "open beside a leftover lock file" path >>= storeClose
    readFile (path ++ ".lock") >>= assertEqual "left alone" "1\n"

-- | A commit of another connection is news once; our own is none.
testNews :: IO ()
testNews =
  bracket (makeTempDir "haskoki-storage-news") removeDirectoryRecursive $ \dir -> do
    let path = dir </> "store.db"
    s <- openOrFail "open" path
    (tok, objs) <- seedStore s
    let have = Map.fromList [(orId o, orRevision o) | o <- objs]
        quiet what = storeNews s have >>= either (assertFailure . show)
          (assertBool what . null . fmap snMeta)
    quiet "own commit is no news"
    rawExec path "INSERT INTO store_meta (key, value) VALUES ('news', '1')"
    let hear what known = storeNews s known >>= either (assertFailure . show) pure >>= expectJust what
    news <- hear "a foreign commit is news" have
    assertEqual "it carries the meta rows" (Just "1") (lookup "news" (snMeta news))
    assertEqual "and the tokens" [trId tok] (map trId (snTokens news))
    assertEqual "and which objects there are" (Map.keysSet have) (snPresent news)
    assertEqual "but no object that the caller has" [] (map orId (snObjects news))
    quiet "it is news once"
    changed <- expectJust "a seeded object" (orId <$> listToMaybe objs)
    rawExec path "UPDATE objects SET revision = revision + 7 WHERE object_id = (SELECT min(object_id) FROM objects)"
    later <- hear "a changed object is news" have
    assertEqual "that object only" [changed] (map orId (snObjects later))
    rawExec path "DELETE FROM objects WHERE object_id = (SELECT min(object_id) FROM objects)"
    gone <- hear "a dropped object is news" have
    assertEqual "it is not there" (Set.delete changed (Map.keysSet have)) (snPresent gone)
    storeClose s

-- | The write lock of a call ends with its commit or without one, and a
-- second one can follow.
testWriteLock :: IO ()
testWriteLock =
  bracket (makeTempDir "haskoki-storage-writelock") removeDirectoryRecursive $ \dir -> do
    let path = dir </> "store.db"
        write = rawExec path "UPDATE store_meta SET value = value"
    s <- openOrFail "open" path
    storeBeginWrite s >>= assertEqual "take it" (Right ())
    blocked <- try write :: IO (Either SomeException ())
    assertBool "others wait for it" (either (const True) (const False) blocked)
    storeEndWrite s
    write
    storeBeginWrite s >>= assertEqual "take it again" (Right ())
    storeCommit s emptyDelta { sdPutMeta = [("mine", "1")] } >>= assertEqual "commit in it" Committed
    write
    storeEndWrite s
    meta <- storeLoadMeta s >>= either (assertFailure . show) pure
    assertEqual "the commit stands" (Just "1") (lookup "mine" meta)
    storeClose s

-- | Our own marks do not count as marks of another process.
testMarks :: IO ()
testMarks =
  bracket (makeTempDir "haskoki-storage-marks") removeDirectoryRecursive $ \dir -> do
    s <- openOrFail "open" (dir </> "store.db")
    let mark = SessionsOn (TokenId 1)
    storeMark s mark
    storeMarkedElsewhere s mark >>= assertEqual "own mark" False
    storeUnmark s mark
    storeMarkedElsewhere s (WorkingOn maxBound) >>= assertEqual "no mark" False
    storeClose s

-- | Cancelled open retries a faulted close: killing a
-- serving open blocked mid-body (post-acquire) with a one-shot
-- 'FaultClose' armed must still propagate the kill (not the
-- injected close failure), attempt the close exactly twice (the
-- fault spends on the first attempt, the retry closes for real),
-- and release the lock. The block comes from a 'FaultBeforeCommit'
-- probe that signals entry and parks (the commit runs after the
-- store is acquired, so the cleanup owns a live handle); the kill
-- lands there deterministically. The close count pins the retry:
-- a fault that never fired, or a missing retry, reports a count
-- other than two and fails here. Without the real second close
-- the reopen below would be refused.
testCancelledOpenRetriesClose :: IO ()
testCancelledOpenRetriesClose =
  bracket (makeTempDir "haskoki-storage-cancelretry") removeDirectoryRecursive $ \dir -> do
    let path = dir </> "store.db"
        cfg = defaultConfig
          { cfgStorage = StorageCfg StorageSQLite (Just path)
          }
    env <- newEnv (rulesFromConfig cfg)
    base <- scriptedFaults [FaultClose]
    entered <- newEmptyMVar
    closeCount <- newIORef (0 :: Int)
    never <- newEmptyMVar :: IO (MVar ())
    let inj = base { fiFire = fire }
        fire FaultClose = do
          modifyIORef' closeCount (+1)
          fiFire base FaultClose
        fire FaultBeforeCommit = do
          _ <- tryPutMVar entered ()
          takeMVar never
          pure True
        fire p = fiFire base p
    resVar <- newEmptyMVar :: IO (MVar (Either SomeException (Either StdStoreError (Maybe StdStore))))
    tid <- forkIO (do
      eOpen <- try (openStdStoreWith (\p -> openSQLiteStoreWith p defaultLimits inj) env cfg)
      putMVar resVar eOpen)
    -- The commit block is post-acquire by construction (the fault
    -- fires inside the seed commit on a live handle); killing
    -- before entry is impossible - entry precedes the kill.
    mEntered <- timeout (15 * 1000000) (takeMVar entered)
    case mEntered of
      Nothing -> assertFailure "cancelretry: open never reached the commit block"
      Just () -> pure ()
    killThread tid
    -- 15s guard: the supervisor bounds cleanup at 10s, so a
    -- correct run joins in milliseconds; only a true hang
    -- trips this.
    mDone <- timeout (15 * 1000000) (takeMVar resVar)
    eOpen <- case mDone of
      Nothing -> assertFailure "cancelretry: killed open never completed its cleanup"
      Just e -> pure e
    case eOpen of
      Left e -> case fromException e of
        Just ThreadKilled -> pure ()
        _ -> assertFailure ("cancelretry: kill replaced by cleanup failure: " ++ show e)
      Right _ -> assertFailure "cancelretry: killed open returned a value"
    nCloses <- readIORef closeCount
    assertEqual "cancelretry: cleanup did not attempt the close twice (retry missing or fault never fired)" 2 nCloses
    -- The retry closed for real: the lock is free for a reopen.
    eRe <- openSQLiteStore path
    case eRe of
      Left err -> assertFailure ("cancelretry: lock still held after retried close: " ++ show err)
      Right sRe -> storeClose sRe

-- | Death between reservation and insertion: a holder child in
-- reserve mode opens the store, durably reserves one id,
-- records it, and parks; the parent SIGKILLs it there (no
-- close, no insert), opens the
-- store, and proves the burned id is absent and never reused.
testReserveDeathGap :: IO EnvScope -> IO ()
testReserveDeathGap mkScope =
  bracket (makeTempDir "haskoki-storage-reservedeath") removeDirectoryRecursive $ \dir -> do
    reaped <- newIORef False
    let path = dir </> "store.db"
        doneFile = dir </> "holder.done"
        readyFile = dir </> "holder.ready"
        pidFile = dir </> "holder.pid"
    e0 <- openSQLiteStore path
    s0 <- either (\e -> assertFailure ("reserve-death seed open: " ++ show e)) pure e0
    (tok, _) <- seedStore s0
    storeClose s0
    let childEnv =
          [ ("HASKOKI_HOLDER_MODE", "reserve")
          , ("HASKOKI_HOLDER_PIDFILE", pidFile)
          ]
    bracket (spawnHolderEnv mkScope childEnv path doneFile readyFile) (releaseHolder reaped) $ \ph -> do
      holderPid <- spawnedPid ph "reserve-death"
      awaitDone readyFile (6000 :: Int)
      pidText <- readFile pidFile
      burned <- case reads pidText of
        [(n, _)] -> pure (n :: Word64)
        _ -> assertFailure "reserve-death: child recorded no id"
      -- True process death in the reserve/insert window.
      signalProcess sigKILL holderPid
      mSt <- waitBounded ph 1000
      case mSt of
        Nothing -> assertFailure "reserve-death: child survived SIGKILL"
        Just _ -> do
          _ <- claimReap reaped
          pure ()
      e1 <- openSQLiteStore path
      s1 <- either (\e -> assertFailure ("reserve-death open failed: " ++ show e)) pure e1
      eJobs <- storeLoadJobs s1
      jobs <- either (\e -> assertFailure ("reserve-death load jobs: " ++ show e)) pure eJobs
      assertEqual "burned id names no record" [] jobs
      next <- storeReserveJobId s1 >>= expectRight "reserve-death next"
      assertEqual "gap, never a reuse" (burned + 1) next
      landed <- storeCommit s1 emptyDelta
        { sdPutJobs = [demoJobPending next (trId tok) (trGeneration tok)] }
      assertEqual "insert lands" Committed landed
      eJobs2 <- storeLoadJobs s1
      jobs2 <- either (\e -> assertFailure ("reserve-death reload jobs: " ++ show e)) pure eJobs2
      assertEqual "only the new record exists" [next] (map jrPersistentId jobs2)
      storeClose s1
