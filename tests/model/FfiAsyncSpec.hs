{-# LANGUAGE OverloadedStrings #-}
{- | Instance opens that fail or are killed, and the async jobs of a
session context against a failing store, a kill and a reopen.
-}
module FfiAsyncSpec (spec, commitPathWarmup) where

import Control.Concurrent
  ( forkIO
  , killThread
  , newEmptyMVar
  , putMVar
  , takeMVar
  , tryPutMVar
  )
import Control.Exception
  ( AsyncException (..)
  , IOException
  , SomeException
  , bracket
  , fromException
  , throwIO
  , try
  )
import Data.IORef (IORef, atomicModifyIORef', newIORef, readIORef, writeIORef)
import qualified Data.Set as Set
import Data.Word (Word64)
import Foreign.C.Types (CULong)
import Foreign.Ptr (nullPtr)
import Foreign.StablePtr (StablePtr, castStablePtrToPtr)
import GHC.Clock (getMonotonicTimeNSec)
import System.Directory (createDirectory, getTemporaryDirectory, removeDirectoryRecursive)
import System.FilePath ((</>))
import System.Timeout (timeout)
import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (assertBool, assertEqual, assertFailure, testCase)

import AsyncContexts
import Haskoki.FFI.Async (AsyncCtx (..), abandonAsync, cancelAsync, joinAsync, liveAsyncJobs, submitAsync)
import Haskoki.FFI.Guards (rvOf)
import Haskoki.FFI.Standard
  ( StdAcquisition (..)
  , StdInstance (..)
  , haskokiStdClose
  , openStdInstance
  , openStdInstanceWith
  , stdAcquisition
  )
import Haskoki.Runtime.Async
  ( CancelOutcome (..)
  , JobFunction (..)
  , TerminalState (..)
  , cancelJob
  , tableStats
  )
import Haskoki.Runtime.Config
  ( Config (..)
  , StorageCfg (..)
  , StorageKind (..)
  , TokensCfg (..)
  , defaultConfig
  )
import Haskoki.Runtime.Detached
  ( AttachmentView (..)
  , inspectAttachment
  , retireLiveTable
  , setJoinTestHook
  )
import Haskoki.Runtime.Storage (CommitResult (..), JobRecord (..), JobExecState (..), Store (..), StoreError (..))
import Haskoki.Runtime.Storage.Memory (openMemoryStore)
import Haskoki.Runtime.Storage.SQLite (openSQLiteStore)
import Haskoki.Types (JobId (..), ReturnCode (..))
import OwnershipCounters (assertZero, counted)

spec :: TestTree
spec = testGroup "FFI acquisition"
  [ acquisition "std open succeeds then closes" caseStdSuccess
  , acquisition "std open bad sqlite path is NULL" caseStdBadSqlite
  , acquisition "std open oversize catalog is NULL" caseStdOversize
  , acquisition "std failed open does not poison the next" caseStdNonPoison
  , acquisition "std async kill aborts the open (none swallowed)" caseStdAsyncSlow
  , acquisition "submit under a key function refuses without allocating" caseSubmitKeyFunctionRefuses
  , acquisition "join publishes a live job" caseJoinPublishes
  , acquisition "kill during a join rolls the claim back" caseJoinKillRollsBack
  , testGroup "standalone ownership"
      [ standalone "store failure in retirement keeps the record joinable"
          (caseRetirementWithoutLoad (pure (Left (StoreIO "injected load failure"))))
      , standalone "store throw in retirement keeps the record joinable"
          (caseRetirementWithoutLoad (throwIO (userError "injected load throw")))
      , standalone "commit throw reports only the uncommitted rows" caseCommitThrowReportsOnlyUncommitted
      , standalone "failed commit still releases the retired job" caseFailedCommitStillReleasesRetiredJob
      , standalone "failed unlock keeps abandon retryable" caseFailedUnlockKeepsAbandonRetryable
      , standalone "joined cleanup lets the same store reopen" caseMemoryStoreReopens
      , standalone "joined cleanup lets the same sqlite store reopen" caseSqliteStoreReopens
      ]
  ]
  where
    acquisition = countedCase "m3-ffi-acquisition"
    standalone = countedCase "m3-standalone-ownership"
    countedCase group name = testCase name . counted group name

-- | GHC #27272 warm-up MITIGATION (not a fix), run once by the
-- model suite's 'Main' before tasty forks any worker: one
-- seat-token commit, single-threaded, so the commit-path constants
-- are values before any two workers can first-evaluate them
-- together (the orphaned-black-hole hang of the known upstream
-- runtime bug GHC #27272). This lowers the hang rate; it does not
-- fix the upstream bug.
commitPathWarmup :: IO ()
commitPathWarmup = () <$ homeStore

-- ---------------------------------------------------------------------------
-- Instance opens
-- ---------------------------------------------------------------------------

isNull :: StablePtr a -> Bool
isNull sp = castStablePtrToPtr sp == nullPtr

-- Config-injected failures: always NULL.

badSqliteCfg :: Config
badSqliteCfg = defaultConfig
  { cfgStorage = (cfgStorage defaultConfig)
      { scKind = StorageSQLite
      , scPath = Just "/nonexistent-dir-xyz/store.db"
      }
  }

oversizeCatalogCfg :: Config
oversizeCatalogCfg = defaultConfig
  { cfgTokens = TokensCfg [("tok-" ++ show n, "0000", "1111") | n <- [0 .. 16 :: Int]] }

caseStdSuccess :: IO ()
caseStdSuccess = do
  sp <- openStdInstance defaultConfig
  assertBool "memory open succeeds" (not (isNull sp))
  haskokiStdClose sp

caseStdBadSqlite :: IO ()
caseStdBadSqlite = do
  sp <- openStdInstance badSqliteCfg
  assertBool "bad sqlite path is NULL" (isNull sp)

caseStdOversize :: IO ()
caseStdOversize = do
  sp <- openStdInstance oversizeCatalogCfg
  assertBool "oversize catalog refusal is NULL" (isNull sp)

caseStdNonPoison :: IO ()
caseStdNonPoison = do
  bad <- openStdInstance badSqliteCfg
  assertBool "bad open is NULL" (isNull bad)
  good <- openStdInstance defaultConfig
  assertBool "next open succeeds" (not (isNull good))
  haskokiStdClose good

-- | A kill delivered while the open is provably in flight: the
-- victim opens through injected acquisition steps whose backend
-- step signals @entered@ and then parks on @proceed@, so the
-- victim is blocked inside the open (past the store acquire, in
-- the restored backend step) when the single 'killThread' lands.
-- No timing margin: however late the kill arrives, the victim
-- cannot have completed the open, so the outcome is always
-- 'Left'. After the kill the main thread releases @proceed@, so
-- a missed kill (a real defect) would surface as a completed
-- open instead of a wedge.
caseStdAsyncSlow :: IO ()
caseStdAsyncSlow = do
  entered <- newEmptyMVar
  proceed <- newEmptyMVar
  outcome <- newEmptyMVar
  let sa = stdAcquisition
        { saOpenBackend = putMVar entered () >> takeMVar proceed
            >> saOpenBackend stdAcquisition
        }
  victimTid <- forkIO $ do
    r <- try $ openStdInstanceWith sa defaultConfig
    putMVar outcome (r :: Either SomeException (StablePtr StdInstance))
  mEntered <- timeout 10000000 (takeMVar entered)
  case mEntered of
    Nothing -> assertFailure "wedge detected: victim never entered the open"
    Just () -> pure ()
  -- Single kill: the victim is parked at the backend gate inside
  -- the open (it cannot proceed until released below), so this is
  -- delivered mid-open and returns (no spray, no exit race).
  killThread victimTid
  _ <- tryPutMVar proceed ()
  mOut <- timeout 10000000 (takeMVar outcome)
  case mOut of
    Nothing -> assertFailure "wedge detected: open never reported after kill"
    Just (Left _) -> pure ()
    Just (Right sp) -> do
      if isNull sp then pure () else haskokiStdClose sp
      assertFailure "async swallowed: kill mid-open did not abort the open"

-- ---------------------------------------------------------------------------
-- Jobs of a session context
-- ---------------------------------------------------------------------------

caseSubmitKeyFunctionRefuses :: IO ()
caseSubmitKeyFunctionRefuses = withBareCtx $ \ctx -> do
  initDigestOn ctx
  before <- tableStats (acTable ctx)
  submitAsync ctx JobGenKey "abc" 32 1
    >>= assertEqual "key-function submit refuses" (Left (rvOf CKR_ARGUMENTS_BAD))
  tableStats (acTable ctx) >>= assertEqual "refusal consumes nothing" before
  liveCount ctx >>= assertZero "live_handles" "no job admitted"

caseJoinPublishes :: IO ()
caseJoinPublishes = withHome $ \store -> withStoreCtx store $ \ctx -> do
  initDigestOn ctx
  pid <- submitDetached ctx
  liveCount ctx >>= assertZero "live_handles" "detach ended the live job"
  jid <- joinDigest ctx pid
  liveAsyncJobs ctx >>= assertEqual "the join is live" (Set.singleton jid)
  dc <- ctxDetach ctx
  inspectAttachment dc pid >>= assertEqual "attachment active" (Just (AvActive jid))
  cancelAsync ctx jid >>= assertEqual "cancel" (rvOf CKR_OK)
  liveCount ctx >>= assertZero "live_handles" "cancel drains clean"
  rowStates store pid >>= assertEqual "record canceled" [JobCanceled]

-- | A kill inside a join, after its fresh job starts and before its
-- claim commits, retires the fresh job and rolls the claim back: the
-- joiner dies 'ThreadKilled', the record stands untouched, and a retry
-- joins it.
caseJoinKillRollsBack :: IO ()
caseJoinKillRollsBack = withHome $ \store -> withStoreCtx store $ \ctx -> do
  initDigestOn ctx
  pid <- submitDetached ctx
  dc <- ctxDetach ctx
  entered <- newEmptyMVar
  proceed <- newEmptyMVar
  done <- newEmptyMVar
  setJoinTestHook dc (putMVar entered () >> takeMVar proceed)
  joiner <- forkIO $ do
    r <- try (joinAsync ctx JobDigest pid 32)
    putMVar done (r :: Either SomeException (Either CULong JobId))
  timeout 10000000 (takeMVar entered)
    >>= maybe (assertFailure "joiner never entered the claim window") pure
  (liveMid, _, nextMid) <- tableStats (acTable ctx)
  assertEqual "fresh job started" 1 liveMid
  inspectAttachment dc pid >>= assertEqual "claim uncommitted" (Just AvIdle)
  liveCount ctx >>= assertZero "live_handles" "not live yet"
  killThread joiner
  r <- timeout 10000000 (takeMVar done)
    >>= maybe (assertFailure "joiner never reported after the kill") pure
  case r of
    Left e | Just ThreadKilled <- fromException e -> pure ()
    Left e -> assertFailure ("expected ThreadKilled, got " ++ show e)
    Right out -> assertFailure ("kill swallowed, join returned " ++ show out)
  inspectAttachment dc pid >>= assertEqual "claim rolled back" (Just AvIdle)
  liveCount ctx >>= assertZero "live_handles" "the killed join is not live"
  (liveAfter, _, _) <- tableStats (acTable ctx)
  assertZero "live_jobs" "no live orphan" liveAfter
  cancelJob (acTable ctx) (JobId (nextMid - 1))
    >>= assertEqual "fresh job canceled" (CancelAlready TermCanceled)
  rowStates store pid >>= assertEqual "record untouched" [JobQueued]
  setJoinTestHook dc (pure ())
  _ <- joinDigest ctx pid
  pure ()

-- | Retirement over a store that cannot load its jobs still ends: it
-- reports the failure and gives the record up for adoption, the local
-- job can be canceled, and a fresh context over the same world joins
-- the record once.
caseRetirementWithoutLoad :: IO (Either StoreError [JobRecord]) -> IO ()
caseRetirementWithoutLoad failure = do
  (world, plain) <- homeStore
  armed <- newIORef False
  let store = plain { storeLoadJobs = whenArmed armed failure (storeLoadJobs plain) }
  pid <- withStoreCtx store $ \ctx -> do
    initDigestOn ctx
    pid <- submitDetached ctx
    jid <- joinDigest ctx pid
    dc <- ctxDetach ctx
    retired <- withArmed armed (retireLiveTable dc)
    case retired of
      [(p, Just (StoreIO _))] -> assertEqual "retired id" pid p
      other -> assertFailure ("expected one failed row, got " ++ show other)
    inspectAttachment dc pid >>= assertEqual "attachment idle for adoption" (Just AvIdle)
    cancelAsync ctx jid >>= assertEqual "the local job still cancels" (rvOf CKR_OK)
    rowStates store pid >>= assertEqual "durable record untouched" [JobQueued]
    liveCount ctx >>= assertZero "live_handles" "the close drained the job"
    (live, term, next) <- tableStats (acTable ctx)
    assertZero "live_jobs" "no live jobs" live
    assertEqual "one terminal job" 1 term
    assertEqual "two jobs minted" 2 next
    pure pid
  storeClose store
  joinsOnceAfterReopen (openMemoryStore world) pid
  openMemoryStore world >>= either (assertFailure . show) storeClose

-- | A commit throw mid-loop reports only the uncommitted rows: the
-- first of two retired rows is canceled durably, the second carries the
-- throw, stays queued and can be adopted.
caseCommitThrowReportsOnlyUncommitted :: IO ()
caseCommitThrowReportsOnlyUncommitted = withHome $ \plain -> do
  armed <- newIORef False
  commits <- newIORef (0 :: Int)
  let store = plain
        { storeCommit = \delta -> whenArmed armed
            (do n <- atomicModifyIORef' commits (\c -> (c + 1, c + 1))
                if n == 2
                  then throwIO (userError "injected commit throw")
                  else storeCommit plain delta)
            (storeCommit plain delta)
        }
  withStoreCtx store $ \ctx -> do
    initDigestOn ctx
    pid0 <- submitDetached ctx
    initDigestOn ctx
    pid1 <- submitDetached ctx
    jid0 <- joinDigest ctx pid0
    jid1 <- joinDigest ctx pid1
    dc <- ctxDetach ctx
    retired <- withArmed armed (retireLiveTable dc)
    case retired of
      [(p0, e0), (p1, Just (StoreIO _))] -> do
        assertEqual "rows in join order" (pid0, pid1) (p0, p1)
        assertEqual "first row committed clean" Nothing e0
      other -> assertFailure ("expected a clean and a failed row, got " ++ show other)
    inspectAttachment dc pid0
      >>= assertEqual "first attachment terminal" (Just (AvTerminal JobCanceled))
    inspectAttachment dc pid1
      >>= assertEqual "second attachment idle for adoption" (Just AvIdle)
    rowStates store pid0 >>= assertEqual "first row canceled" [JobCanceled]
    rowStates store pid1 >>= assertEqual "second row queued" [JobQueued]
    mapM_ (cancelAsync ctx) [jid0, jid1]
    liveCount ctx >>= assertZero "live_handles" "the close drained the jobs"
    (live, term, next) <- tableStats (acTable ctx)
    assertZero "live_jobs" "no live jobs" live
    assertEqual "two terminals" 2 term
    assertEqual "four jobs minted" 4 next

-- | A full disk during retirement reports the error but still releases
-- the job for adoption, its row queued (#97).
caseFailedCommitStillReleasesRetiredJob :: IO ()
caseFailedCommitStillReleasesRetiredJob = withHome $ \plain -> do
  armed <- newIORef False
  let full = pure (NotCommitted (StoreFull "injected full disk"))
      store = plain { storeCommit = whenArmed armed full . storeCommit plain }
  withStoreCtx store $ \ctx -> do
    initDigestOn ctx
    pid <- submitDetached ctx
    _ <- joinDigest ctx pid
    dc <- ctxDetach ctx
    retired <- withArmed armed (retireLiveTable dc)
    case retired of
      [(p, Just (StoreFull _))] -> assertEqual "retired id" pid p
      other -> assertFailure ("expected one full-disk row, got " ++ show other)
    inspectAttachment dc pid >>= assertEqual "attachment idle for adoption" (Just AvIdle)
    rowStates store pid >>= assertEqual "row still queued" [JobQueued]

-- | A failing unlock during abandon reaches the caller with the binding
-- still active on the live job, so a close can be retried; the retry
-- gives the record up and cancels the job.
caseFailedUnlockKeepsAbandonRetryable :: IO ()
caseFailedUnlockKeepsAbandonRetryable = withHome $ \plain -> do
  armed <- newIORef False
  let store = plain
        { storeUnmark = whenArmed armed (throwIO (userError "injected unmark throw")) . storeUnmark plain }
  withStoreCtx store $ \ctx -> do
    initDigestOn ctx
    pid <- submitDetached ctx
    jid <- joinDigest ctx pid
    dc <- ctxDetach ctx
    r <- try (withArmed armed (abandonAsync ctx jid)) :: IO (Either SomeException ())
    either (const (pure ())) (\() -> assertFailure "abandon must propagate the unlock failure") r
    writeIORef armed False
    inspectAttachment dc pid >>= assertEqual "binding still active" (Just (AvActive jid))
    liveAsyncJobs ctx >>= assertEqual "job still live in the context" (Set.singleton jid)
    (live, _, _) <- tableStats (acTable ctx)
    assertEqual "job still live in the table" 1 live
    abandonAsync ctx jid
    inspectAttachment dc pid >>= assertEqual "retry relinquishes" (Just AvIdle)
    liveCount ctx >>= assertZero "live_handles" "retry retires the job"
    (liveFinal, _, _) <- tableStats (acTable ctx)
    assertZero "live_jobs" "retry cancels the job" liveFinal

caseMemoryStoreReopens :: IO ()
caseMemoryStoreReopens = do
  (world, store) <- homeStore
  detachAndClose store >>= joinsOnceAfterReopen (openMemoryStore world)

caseSqliteStoreReopens :: IO ()
caseSqliteStoreReopens = withPrivateDir $ \dir -> do
  let open = openSQLiteStore (dir </> "store.sqlite")
  store <- open >>= either (assertFailure . show) pure
  seatHome store
  detachAndClose store >>= joinsOnceAfterReopen open

-- | Detach one job, then close the context and the store.
detachAndClose :: Store -> IO Word64
detachAndClose store = do
  pid <- withStoreCtx store $ \ctx -> do
    initDigestOn ctx
    pid <- submitDetached ctx
    (live, _, _) <- tableStats (acTable ctx)
    assertZero "live_jobs" "detach revoked the live job" live
    pure pid
  pid <$ storeClose store

-- | A reopened store serves a detached job to exactly one join.
joinsOnceAfterReopen :: IO (Either StoreError Store) -> Word64 -> IO ()
joinsOnceAfterReopen open pid =
  bracket (open >>= either (\e -> assertFailure ("reopen failed: " ++ show e)) pure) storeClose $ \store ->
    withStoreCtx store $ \ctx -> do
      initDigestOn ctx
      jid <- joinDigest ctx pid
      joinAsync ctx JobDigest pid 32
        >>= assertEqual "second join refused" (Left (rvOf CKR_OPERATION_ACTIVE))
      dc <- ctxDetach ctx
      inspectAttachment dc pid >>= assertEqual "rejoined attachment active" (Just (AvActive jid))

withHome :: (Store -> IO a) -> IO a
withHome = bracket (snd <$> homeStore) storeClose

joinDigest :: AsyncCtx -> Word64 -> IO JobId
joinDigest ctx pid = joinAsync ctx JobDigest pid 32
  >>= either (\rv -> assertFailure ("join refused: " ++ show rv)) pure

rowStates :: Store -> Word64 -> IO [JobExecState]
rowStates store pid = do
  jobs <- storeLoadJobs store >>= either (assertFailure . show) pure
  pure [jrState r | r <- jobs, jrPersistentId r == pid]

-- | The first action while the switch is on, else the second.
whenArmed :: IORef Bool -> IO a -> IO a -> IO a
whenArmed armed fault plain = readIORef armed >>= \on -> if on then fault else plain

withArmed :: IORef Bool -> IO a -> IO a
withArmed armed act = writeIORef armed True *> act <* writeIORef armed False

-- | A fresh private directory under the temp root, removed on exit.
withPrivateDir :: (FilePath -> IO a) -> IO a
withPrivateDir = bracket create (\d -> try' (removeDirectoryRecursive d))
  where
    create = do
      base <- getTemporaryDirectory
      let go :: Int -> IO FilePath
          go n = do
            t <- getMonotonicTimeNSec
            let d = base </> ("haskoki-standalone-" ++ show t ++ "-" ++ show n)
            r <- try (createDirectory d)
            case r of
              Right () -> pure d
              Left (e :: IOException)
                | n < 100 -> go (n + 1)
                | otherwise -> ioError e
      go 0
    try' :: IO () -> IO ()
    try' act = do
      _ <- (try act :: IO (Either IOException ()))
      pure ()
