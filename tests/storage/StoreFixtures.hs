{-# LANGUAGE OverloadedStrings #-}
{- | Shared storage-test fixtures: scratch directories, read-only raw
views of a store file (never a migrating or recovering open), the
committed released-binary stores, and redaction assertions.
-}
module StoreFixtures
  ( asyncHomeEntry
  , makeTempDir, storePackageRoot, rawExec, rawTexts, roTexts, withScratch
  , EnvScope, newEnvScope
  , openReconciled, closeAcquired
  , copyReleasedFixture, readManifest, loadConfigOrFail
  , fixtureLabels, fixtureSo, fixtureUser, fixturePins, assertNoPins, carriesPinBytes
  , scratchStem
  , withFileMode, reapedPid
  , walChildMain, plantForeignWal, withSymlinkedFixture
  , withFifoWriter, fifoWriterMain
  , StoreState (..), captureState, assertUnchanged, makeSchemaStore
  , writeStoreConfig, expectStdNeedsMigration, fixtureToken
  , spawnedPid, claimReap, waitBounded, releaseHolder, awaitHolderExit
  , slotMoves
  , pragmaInt, waitForFile
  , rendezvousTimeout
  , withWorker
  ) where

import Control.Concurrent (ThreadId, forkFinally, killThread, threadDelay)
import Control.Concurrent.MVar (MVar, newEmptyMVar, putMVar, takeMVar)
import Control.Exception (SomeException, bracket, bracket_, finally)
import Control.Monad (when)
import qualified Data.ByteString as BS
import Data.IORef (IORef, atomicModifyIORef', newIORef)
import Data.Char (digitToInt, intToDigit, isDigit, isHexDigit)
import Data.List (isInfixOf, isPrefixOf, sort, sortOn)
import Data.Ord (Down (..))
import qualified Data.Text as T
import qualified Database.SQLite3 as S
import System.Directory (createDirectory, doesFileExist, getTemporaryDirectory, removeDirectoryRecursive, removeFile)
import System.Environment (getEnvironment, getExecutablePath)
import System.Exit (ExitCode (..))
import System.FilePath (takeDirectory, (</>))
import System.IO (hPutStrLn, stderr)
import System.IO.Error (catchIOError, isAlreadyExistsError, isDoesNotExistError, tryIOError)
import System.Posix.Files (createSymbolicLink, fileExist, fileMode, getFileStatus, setFileMode)
import System.Posix.IO (OpenMode (..), closeFd, defaultFileFlags, openFd)
import System.Posix.IO.ByteString (fdWrite)
import System.Posix.Process (exitImmediately, getProcessID)
import System.Posix.Signals (scheduleAlarm, sigKILL, signalProcess)
import System.Posix.Types (FileMode, ProcessID)
import System.Process (ProcessHandle, createProcess, getPid, getProcessExitCode, proc, CreateProcess (..))
import System.Timeout (timeout)
import Test.Tasty.HUnit (assertBool, assertEqual, assertFailure)

import Haskoki.FFI.Standard (StdStore (..), StdStoreError (..), openStdStore)
import Haskoki.Runtime.Catalog (homeCatalogEntry)
import Haskoki.Runtime.Config
import Haskoki.Runtime.Lifecycle (newEnv, rulesFromConfig)
import Haskoki.Runtime.Storage
  ( CommitResult (..), CredentialRecord, StoreDelta (..), StoreError (..), TokenRecord (..)
  , emptyDelta, storeClose, storeCommit
  )
import Haskoki.Runtime.Storage.SQLite (openSQLiteStore)
import Haskoki.Session (tokenAuthNew)
import Haskoki.Types (Generation (..), SlotId (..), TokenId (..))

-- | The process environment taken once at suite start, for the
-- children the tests spawn.
type EnvScope = [(String, String)]

newEnvScope :: IO EnvScope
newEnvScope = getEnvironment

-- | Run with a fresh scratch directory, removed afterwards.
withScratch :: String -> (FilePath -> IO a) -> IO a
withScratch prefix = bracket (makeTempDir prefix) removeDirectoryRecursive

-- | Rows of one text column through a READ-ONLY connection: never
-- creates the file, never rolls back a journal, never migrates.
roTexts :: FilePath -> T.Text -> IO [String]
roTexts path sql =
  bracket (S.open2 (T.pack path) [S.SQLOpenReadOnly] S.SQLVFSDefault) S.close
    (`rawTexts` sql)

-- | The home token of a store that an async-only release created:
-- label, SO PIN, user PIN. Such stores still exist, so migration and
-- preflight keep them working.
asyncHomeEntry :: (String, String, String)
asyncHomeEntry = ("haskoki-async", so, user)
  where (_, so, user) = homeCatalogEntry

fixtureLabels, fixtureSo, fixtureUser, fixturePins :: [String]
fixtureLabels = ["haskoki-demo", "haskoki-ops"]
fixtureSo = ["58213946", "69324057"]
fixtureUser = ["12873465", "23984576"]
-- | Every PIN value any test uses (fixture, in-band, test-only).
fixturePins = fixtureSo ++ fixtureUser ++ ["34095687", "45106798", "70435168", "81546279"]
  ++ [asyncSo, asyncUser]
  where (_, asyncSo, asyncUser) = asyncHomeEntry

-- | Fail if any PIN value occurs in an output text as a whole
-- number: an occurrence counts when the characters on either side
-- are not digits. A plain substring scan would also hit a 4-digit
-- PIN inside a longer number, such as a pid in a scratch path.
assertNoPins :: String -> String -> IO ()
assertNoPins ctx text =
  mapM_ (\p -> assertBool (ctx ++ ": output carries a PIN value") (not (pinOccurs p text)))
    fixturePins

-- | Whether the PIN occurs in the text with no digit directly
-- before or after it.
pinOccurs :: String -> String -> Bool
pinOccurs pin = go False
  where
    n = length pin
    go prevDigit s =
      (not prevDigit && pin `isPrefixOf` s && not (startsWithDigit (drop n s)))
        || case s of
             [] -> False
             (c : cs) -> go (isDigit c) cs
    startsWithDigit (c : _) = isDigit c
    startsWithDigit [] = False

-- | Whether an output text carries a PIN's bytes anywhere, digits
-- on either side included, once every run-dependent token in it is
-- cut out. Such tokens (a scratch path holding the pid, an epoch
-- from the clock, a digest) carry digits the code under test did
-- not choose, so a raw scan over them fails at random. Each cut
-- leaves a non-digit marker, so two digit runs never join into a
-- false PIN; a token no longer than the PIN is never cut, so a
-- token list can never hide a PIN printed on its own.
carriesPinBytes :: [String] -> String -> String -> Bool
carriesPinBytes tokens pin text = pin `isInfixOf` foldl cutAll text longestFirst
  where
    longestFirst = sortOn (Down . length) (filter ((> length pin) . length) tokens)
    cutAll s tok = go s
      where
        go [] = []
        go r@(c : cs)
          | tok `isPrefixOf` r = '_' : go (drop (length tok) r)
          | otherwise = c : go cs

-- | Copy a committed released-binary store into a scratch directory
-- (mode 0600) and write its config from the template, pointing at
-- the copy. Returns (store path, config path). The committed file is
-- only read.
copyReleasedFixture :: String -> FilePath -> IO (FilePath, FilePath)
copyReleasedFixture tag dir = do
  root <- storePackageRoot
  let stores = root </> "tests" </> "fixtures" </> "stores"
      store = dir </> "store.sqlite"
      cfgPath = dir </> "config.toml"
  BS.readFile (stores </> tag </> "store.sqlite") >>= BS.writeFile store
  setFileMode store 0o600
  tmpl <- readFile (stores </> "config.toml.in")
  writeFile cfgPath (T.unpack (T.replace "@STORE@" (T.pack store) (T.pack tmpl)))
  pure (store, cfgPath)

-- | @key: value@ lines of a fixture manifest.
readManifest :: FilePath -> IO [(String, String)]
readManifest path = do
  body <- readFile path
  pure [ (k, drop 2 rest) | l <- lines body, let (k, rest) = break (== ':') l, ": " `isPrefixOf` rest ]

loadConfigOrFail :: FilePath -> IO Config
loadConfigOrFail p = loadConfigFile p >>= either (assertFailure . show) pure

-- | Make a fresh scratch directory: pid-suffixed, retrying the next name
-- on an already-exists error (no new dependencies; concurrent runs cannot collide).
makeTempDir :: String -> IO FilePath
makeTempDir prefix = do
  base <- getTemporaryDirectory
  pid <- getProcessID
  tryNames base (scratchStem prefix pid) (0 :: Int)
  where
    tryNames :: FilePath -> String -> Int -> IO FilePath
    tryNames base stem n
      | n > 10000 = ioError (userError ("makeTempDir: exhausted names for " ++ stem))
      | otherwise = do
          let dir = base </> (stem ++ show n)
          -- Decide from the error itself: a concurrent test may create and
          -- already remove the same name, so a later existence check races.
          (createDirectory dir >> pure dir) `catchIOError` \e ->
            if isAlreadyExistsError e
              then tryNames base stem (n + 1)
              else ioError (userError ("makeTempDir: cannot create " ++ dir ++ ": " ++ show e))

-- | A scratch directory name stem: the prefix and this process's
-- pid, zero-padded to eight digits. A 4-digit PIN can then never
-- stand as a whole number in a scratch path (a pid of 1234 reads
-- 00001234), so 'assertNoPins' over output naming the path does
-- not depend on the pid the run happens to get.
scratchStem :: String -> ProcessID -> String
scratchStem prefix pid = prefix ++ "-" ++ replicate (8 - length digits) '0' ++ digits ++ "-"
  where digits = show pid

-- | The package root, resolved CWD-independently (same
-- funnel-cwd hardening as the model suite: walk up from the test
-- binary's own directory to haskoki.cabal).
storePackageRoot :: IO FilePath
storePackageRoot = do
  exeDir <- takeDirectory <$> getExecutablePath
  ascend exeDir
  where
    ascend dir = do
      here <- doesFileExist (dir </> "haskoki.cabal")
      if here
        then pure dir
        else let parent = takeDirectory dir
             in if parent == dir
                  then assertFailure "haskoki.cabal not found above the test binary"
                  else ascend parent

-- | Run one raw statement against a closed database file.
rawExec :: FilePath -> T.Text -> IO ()
rawExec path sql = do
  db <- S.open (T.pack path)
  S.exec db sql
  S.close db

-- | Read one text column from every row of a raw query.
rawTexts :: S.Database -> T.Text -> IO [String]
rawTexts db sql =
  bracket (S.prepare db sql) S.finalize collect
  where
    collect stmt = do
      r <- S.step stmt
      case r of
        S.Done -> pure []
        S.Row -> do
          cols <- S.columns stmt
          rest <- collect stmt
          pure ([T.unpack t | S.SQLText t <- cols] ++ rest)

-- | Open the store file at the path through the production
-- acquisition (the same 'openStdStore' the instance open
-- threads): typed reconciliation errors, no assembly. The caller's
-- env-seam opt-in is preserved: forcing it off here would silently
-- discard a setting the caller deliberately enabled.
openReconciled :: FilePath -> Config -> IO (Either StdStoreError (Maybe StdStore))
openReconciled path cfg = do
  env <- newEnv (rulesFromConfig cfg)
  openStdStore env cfg { cfgStorage = StorageCfg StorageSQLite (Just path) }

-- | Close an acquired store handle, if any.
closeAcquired :: Maybe StdStore -> IO ()
closeAcquired Nothing = pure ()
closeAcquired (Just ss) = storeClose (stdStore ss)

-- | The spawned child's pid for the lock-ownership handshake;
-- fails fast when the child already exited before handshaking.
spawnedPid :: ProcessHandle -> String -> IO ProcessID
spawnedPid ph tag = do
  mPid <- getPid ph
  case mPid of
    Just pid -> pure pid
    Nothing -> assertFailure (tag ++ ": holder child exited before handshake")

-- | Claim the exactly-once right to reap a holder child: True
-- for the first claimer (it owns signal+reap), False once the
-- child has been reaped. A reaped numeric pid may be recycled by
-- an unrelated process, so it must never be signaled again.
claimReap :: IORef Bool -> IO Bool
claimReap ref = atomicModifyIORef' ref (\done -> (True, not done))

-- | Bounded wait on a holder child (10ms non-blocking polls), so
-- a wedged child cannot hang the suite. Nothing on timeout; every
-- error is swallowed on the release path.
waitBounded :: ProcessHandle -> Int -> IO (Maybe ExitCode)
waitBounded _ 0 = pure Nothing
waitBounded ph n = do
  mSt <- catchIOError (getProcessExitCode ph) (\_ -> pure Nothing)
  case mSt of
    Just st -> pure (Just st)
    Nothing -> threadDelay 10000 >> waitBounded ph (n - 1)

-- | Bracket release for a holder child: exactly-once SIGKILL plus
-- a bounded wait. A no-op when the body already reaped the child.
-- The kill targets only our own unreaped child (its pid cannot be
-- recycled before we reap it), never a recycled numeric pid.
-- Every failure is swallowed: the release must not mask the test
-- verdict.
releaseHolder :: IORef Bool -> ProcessHandle -> IO ()
releaseHolder reaped ph = do
  ours <- claimReap reaped
  when ours $ do
    catchIOError (getPid ph >>= maybe (pure ()) (signalProcess sigKILL)) (\_ -> pure ())
    _ <- waitBounded ph 500
    pure ()

-- | Bounded join on a holder child (10s cap) with checked exit
-- status; marks the child reaped so the bracket release skips it.
awaitHolderExit :: IORef Bool -> ProcessHandle -> String -> IO ()
awaitHolderExit reaped ph tag = do
  mSt <- waitBounded ph 1000
  case mSt of
    Nothing -> assertFailure (tag ++ ": holder child did not exit within 10s")
    Just st -> do
      _ <- claimReap reaped
      case st of
        ExitSuccess -> pure ()
        other -> assertFailure (tag ++ ": holder child failed: " ++ show other)

-- | Run with a path's mode overridden, restoring it afterwards
-- (a denied mode must never strand an undeletable fixture, even
-- when the action throws).
withFileMode :: FilePath -> FileMode -> IO a -> IO a
withFileMode p mode action = do
  st <- getFileStatus p
  bracket_ (setFileMode p mode) (setFileMode p (fileMode st)) action

-- | Child process body for planting a foreign WAL: opens the given
-- scratch store in WAL mode with no autocheckpoint, applies one
-- foreign write, and _exits without closing, so the -wal file
-- remains. Mode "meta" inserts a foreign store_meta row; mode
-- "credential" rewrites token 2's SO PIN inside its credential
-- document (the v0.4 fixture's token-2 row). Dispatched from the
-- test binary's @--wal-child@ flag; the parent waits for it.
walChildMain :: FilePath -> String -> IO ()
walChildMain store mode = do
  db <- S.open (T.pack store)
  S.exec db "PRAGMA journal_mode=WAL"
  S.exec db "PRAGMA wal_autocheckpoint=0"
  case mode of
    "meta" -> S.exec db "INSERT INTO store_meta(key,value) VALUES ('foreign-marker','merged')"
    "credential" ->
      S.exec db "UPDATE credentials SET record_json = replace(record_json, 'NjkzMjQwNTc=', 'MTExMTExMTE=')"
    _ -> exitImmediately (ExitFailure 2)
  exitImmediately ExitSuccess

-- | Plant a valid foreign -wal beside the target store: the WAL is
-- built against a scratch copy (the child flips only the copy to WAL
-- mode) and the resulting -wal file is copied beside the target,
-- whose own bytes stay exactly as they were. Mirrors a WAL left by
-- foreign tooling.
plantForeignWal :: IO EnvScope -> FilePath -> String -> IO ()
plantForeignWal mkScope target mode = do
  frozenEnv <- mkScope
  let dir = takeDirectory target
      scratch = dir </> "wal-scratch.sqlite"
  BS.readFile target >>= BS.writeFile scratch
  mapM_ removeIfExists [scratch ++ "-wal", scratch ++ "-shm"]
  exe <- getExecutablePath
  reaped <- newIORef False
  bracket (spawnWalChild frozenEnv exe scratch mode) (releaseHolder reaped) $ \ph ->
    awaitHolderExit reaped ph "wal-child"
  walBytes <- BS.readFile (scratch ++ "-wal")
  assertBool "the WAL child left a non-empty WAL" (not (BS.null walBytes))
  BS.writeFile (target ++ "-wal") walBytes
  where
    spawnWalChild frozen exe scratch m = do
      (_, _, _, ph) <- createProcess ((proc exe ["--wal-child", scratch, m]) { close_fds = True, env = Just frozen })
      pure ph
    removeIfExists p = do
      exists <- doesFileExist p
      when exists (removeFile p)

-- | Keep a FIFO writable while the action runs: a re-executed
-- @--fifo-writer@ child loops raw blocking opens of the FIFO (each
-- open unblocks one reader open), writing the given bytes, and
-- closing (so readers see EOF instead of hanging). A process, not
-- a thread: only the kernel schedules it, so no RTS or masking
-- interaction can stall either side; and fork-plus-exec with
-- @close_fds@, not a bare fork, so the child inherits no database
-- or lock fd whose flock would wedge parallel tests. The child is
-- killed and reaped afterwards; it also exits once the scratch
-- FIFO is deleted, or after two minutes (so a killed run cannot
-- leak it forever). Keeps a regression from hanging the suite: it
-- fails instead.
withFifoWriter :: IO EnvScope -> FilePath -> BS.ByteString -> IO a -> IO a
withFifoWriter mkScope fifo bytes act = do
  frozenEnv <- mkScope
  exe <- getExecutablePath
  reaped <- newIORef False
  bracket (spawnWriter frozenEnv exe) (releaseHolder reaped) (const act)
  where
    spawnWriter frozen exe = do
      (_, _, _, ph) <- createProcess
        ((proc exe ["--fifo-writer", fifo, hexEncode bytes]) { close_fds = True, env = Just frozen })
      pure ph

-- | The @--fifo-writer@ child: loop blocking opens of the FIFO,
-- writing the hex-decoded bytes each time. Exits once the FIFO is
-- gone, or after two minutes.
fifoWriterMain :: FilePath -> String -> IO ()
fifoWriterMain fifo hexBytes = case unhex hexBytes of
  Nothing -> exitImmediately (ExitFailure 2)
  Just bytes -> do
    _ <- scheduleAlarm 120
    writerLoop bytes
  where
    writerLoop bytes = do
      e <- tryIOError (bracket (openFd fifo WriteOnly defaultFileFlags) closeFd (`fdWrite` bytes))
      case e of
        Left err | isDoesNotExistError err -> exitImmediately ExitSuccess
        _ -> writerLoop bytes

hexEncode :: BS.ByteString -> String
hexEncode bs =
  [ c | w <- BS.unpack bs
      , c <- [intToDigit (fromIntegral w `div` 16), intToDigit (fromIntegral w `mod` 16)] ]

unhex :: String -> Maybe BS.ByteString
unhex [] = Just BS.empty
unhex (a : b : rest)
  | isHexDigit a && isHexDigit b =
      BS.cons (fromIntegral (digitToInt a * 16 + digitToInt b)) <$> unhex rest
  | otherwise = Nothing
unhex _ = Nothing

-- | Copy a released fixture under a real directory, point a symlink
-- at the copy, and write a config naming the symlink (as an
-- operator aliasing the store would). Returns the symlink path, the
-- config path and the real store path.
withSymlinkedFixture :: String -> FilePath -> IO (FilePath, FilePath, FilePath)
withSymlinkedFixture tag dir = do
  let realDir = dir </> "real"
  createDirectory realDir
  (realStore, _) <- copyReleasedFixture tag realDir
  let link = dir </> "link.sqlite"
  createSymbolicLink realStore link
  cfgPath <- writeStoreConfig (dir </> "config.toml") link fixtureLabels fixtureSo fixtureUser
  pure (link, cfgPath, realStore)

-- | A provably-dead pid: spawn a fresh process with no inherited
-- store descriptors, reap it, and confirm @\/proc@ has no entry
-- (a reused pid is retried). A raw fork can keep another parallel
-- test's database guard locked after that test closes its store.
reapedPid :: IO EnvScope -> IO Int
reapedPid mkScope = go (0 :: Int)
  where
    go n
      | n > 50 = assertFailure "could not reap a dead pid"
      | otherwise = do
          frozenEnv <- mkScope
          reaped <- newIORef False
          bracket (spawnReaper frozenEnv) (releaseHolder reaped) $ \ph -> do
            pid <- spawnedPid ph "dead-pid"
            awaitHolderExit reaped ph "dead-pid"
            alive <- fileExist ("/proc/" ++ show (fromIntegral pid :: Int))
            if alive then go (n + 1) else pure (fromIntegral pid)
    spawnReaper :: [(String, String)] -> IO ProcessHandle
    spawnReaper frozenEnv = do
      (_, _, _, ph) <- createProcess ((proc "/bin/true" []) { close_fds = True, env = Just frozenEnv })
      pure ph

-- | Everything a refused open must leave as it was. Credential
-- documents carry base64 PINs: compare them, never print them.
data StoreState = StoreState
  { ssBytes :: !BS.ByteString
  , ssSchema :: ![String]
  , ssTables :: ![String]
  , ssCredentials :: ![(String, String)]
  , ssLockPresent :: !Bool
  , ssJournalPresent :: !Bool
  }

captureState :: FilePath -> IO StoreState
captureState path = do
  bytes <- BS.readFile path
  schema <- roTexts path "SELECT value FROM store_meta WHERE key = 'schema_version'"
  tables <- sort <$> roTexts path "SELECT name FROM sqlite_master WHERE type = 'table'"
  ids <- if "credentials" `elem` tables
    then roTexts path "SELECT token_id FROM credentials ORDER BY token_id" else pure []
  docs <- if "credentials" `elem` tables
    then roTexts path "SELECT record_json FROM credentials ORDER BY token_id" else pure []
  lock <- doesFileExist (path ++ ".lock")
  journal <- doesFileExist (path ++ "-journal")
  pure (StoreState bytes schema tables (zip ids docs) lock journal)

-- | The store at the path is exactly as captured: raw bytes, schema
-- marker, table set and credential authority; the transient sidecar
-- lock and any journal are gone.
assertUnchanged :: String -> StoreState -> FilePath -> IO ()
assertUnchanged ctx before path = do
  after <- captureState path
  assertBool (ctx ++ ": database bytes unchanged") (ssBytes before == ssBytes after)
  assertEqual (ctx ++ ": schema marker unchanged") (ssSchema before) (ssSchema after)
  assertEqual (ctx ++ ": tables unchanged") (ssTables before) (ssTables after)
  assertBool (ctx ++ ": credential rows unchanged") (ssCredentials before == ssCredentials after)
  assertBool (ctx ++ ": no lock left behind") (not (ssLockPresent after))
  assertBool (ctx ++ ": no journal left behind") (not (ssJournalPresent after))

fixtureToken :: Int -> Int -> String -> TokenRecord
fixtureToken tid slot label =
  TokenRecord (TokenId (fromIntegral tid)) (SlotId (fromIntegral slot)) (Generation 0) label tokenAuthNew

-- | Build a store file at a given schema through the PRODUCTION
-- encoders: a fresh schema-3 store, the given rows committed, then
-- the marker moved down (schema 1 also drops the credentials table,
-- which is exactly the version-1 shape).
makeSchemaStore :: Int -> FilePath -> [TokenRecord] -> [CredentialRecord] -> IO ()
makeSchemaStore v path toks creds = do
  e <- openSQLiteStore path
  s <- either (assertFailure . show) pure e
  r <- storeCommit s emptyDelta { sdPutTokens = toks, sdPutCredentials = creds }
  storeClose s
  assertEqual "fixture rows commit" Committed r
  case v of
    1 -> do
      assertBool "a schema-1 store has no credential rows" (null creds)
      rawExec path "DROP TABLE credentials"
      rawExec path "UPDATE store_meta SET value = '1' WHERE key = 'schema_version'"
    2 -> rawExec path "UPDATE store_meta SET value = '2' WHERE key = 'schema_version'"
    3 -> pure ()
    _ -> assertFailure "makeSchemaStore: schema 1, 2 or 3"

-- | Write a config file naming a store and a token catalog; returns
-- the config path.
writeStoreConfig :: FilePath -> FilePath -> [String] -> [String] -> [String] -> IO FilePath
writeStoreConfig cfgPath store labels sos users = do
  writeFile cfgPath $ unlines
    [ "schema_version = 1"
    , "[storage]", "kind = \"sqlite\"", "path = " ++ show store
    , "[trace]", "enabled = false"
    , "[tokens]", "labels = " ++ show labels, "so_pins = " ++ show sos
    , "user_pins = " ++ show users
    ]
  pure cfgPath

expectStdNeedsMigration :: Int -> Either StdStoreError (Maybe StdStore) -> IO ()
expectStdNeedsMigration found r = case r of
  Left (StdStoreSQLite (StoreNeedsMigration f t)) -> do
    assertEqual "found schema" found f
    assertEqual "target schema" 3 t
  Left other -> assertFailure ("refused for the wrong reason: " ++ show other)
  Right acq -> closeAcquired acq >> assertFailure "an old-schema store opened"

-- | Wait for a child process to create a file: 10ms polls, a
-- bounded number of them, then a failure naming the file.
waitForFile :: FilePath -> Int -> IO ()
waitForFile p polls = do
  ok <- doesFileExist p
  if ok then pure ()
    else if polls <= 0 then assertFailure ("timed out waiting for " ++ p)
    else threadDelay 10000 >> waitForFile p (polls - 1)

-- | The single integer a pragma returns, read on an open handle.
pragmaInt :: S.Database -> T.Text -> IO Int
pragmaInt db sql = bracket (S.prepare db sql) S.finalize $ \stmt -> do
  _ <- S.step stmt
  cols <- S.columns stmt
  case cols of
    [S.SQLInteger n] -> pure (fromIntegral n)
    other -> assertFailure ("pragma " ++ T.unpack sql ++ ": " ++ show other)

-- | The write that puts stored tokens into other slots. No call and no
-- command does this; it stands for a store that another layout wrote.
slotMoves :: [(TokenId, SlotId)] -> [TokenRecord] -> StoreDelta
slotMoves moves stored = emptyDelta
  { sdPutTokens = [t { trSlot = slot } | (tid, slot) <- moves, t <- stored, trId t == tid] }

-- | Bounded rendezvous for every cross-thread wait in the
-- interruption cases: 5 seconds, matching the pre-split guards.
rendezvousTimeout :: Int
rendezvousTimeout = 5000000

-- | Run a worker with 'forkFinally' outcome capture. The fork happens
-- BEFORE any masking: forking inside 'bracket' acquisition would run
-- the worker masked (acquisition is masked and 'forkFinally' restores
-- that masked state into the worker), but the post-commit rendezvous
-- must run unmasked, in the caller's state. Every exit path -- pass
-- or failure -- cancels a still-live worker and joins the outcome
-- with bounded waits, so a stuck worker cannot leak past the case.
-- The body observes the outcome with 'readMVar' (leaving it for the
-- bounded join to drain instantly); the join only blocks when the
-- worker never reported. Release is best-effort hygiene with a
-- last-resort stderr breadcrumb: every body wait already fails with
-- its own diagnostic before release can time out, so release never
-- raises (it must not mask the body's report). Join failure is
-- defense-in-depth only: the worker path holds no uninterruptible
-- operations ('mask_'-only commit regions plus interruptible waits;
-- the backend's single 'unsafe' FFI call is a non-blocking open-path
-- flock), so cancellation is always deliverable and the join always
-- succeeds; blocking teardown on confirmed completion instead would
-- turn a bounded failure into a potential suite hang.
withWorker
  :: IO ()
  -> ((ThreadId, MVar (Either SomeException ())) -> IO a)
  -> IO a
withWorker action use = do
  outcomeVar <- newEmptyMVar
  tid <- forkFinally action (putMVar outcomeVar)
  use (tid, outcomeVar) `finally` release tid outcomeVar
  where
    release tid outcomeVar = do
      _ <- timeout rendezvousTimeout (killThread tid)
      mJoined <- timeout rendezvousTimeout (takeMVar outcomeVar)
      case mJoined of
        Just _ -> pure ()
        Nothing -> hPutStrLn stderr
          "withWorker: worker join timed out after kill (5s guard)"
