{- | Preflight recovery cases.
-}
{-# LANGUAGE OverloadedStrings #-}
module Preflight.Recovery
  ( migrateChildMain
  , migrateChildSmallMain
  , caseKilledMigrationRecovers
  , caseKilledRestoreMovesJournal
  , caseKilledSmallMigrationClears
  , caseRestoreBringsBackOldCredentials
  , caseNewerSchemaRefusedEverywhere
  , caseCheckNeverOwns
  ) where

import qualified Data.ByteString as BS
import Control.Concurrent (threadDelay)
import Control.Exception (bracket, onException)
import Control.Monad (forever)
import Data.IORef (newIORef)
import Data.List (isInfixOf, isPrefixOf, isSuffixOf, stripPrefix)
import qualified Database.SQLite3 as S
import qualified Data.Text as T
import System.Directory (createDirectory, doesFileExist, listDirectory, renameFile)
import System.Environment (getExecutablePath)
import System.Exit (ExitCode (ExitFailure), exitWith)
import System.FilePath ((</>))
import System.Posix.Files (fileSize, getFileStatus)
import System.Posix.Signals (sigKILL, signalProcess)
import System.IO (IOMode (AppendMode), hClose, openFile)
import System.Posix.User (getEffectiveUserID)
import System.Process (CreateProcess (..), ProcessHandle, StdStream (..), createProcess, getPid, proc, waitForProcess)
import Test.Tasty.HUnit (assertBool, assertEqual, assertFailure)

import Haskoki.Ctl (CtlExit (..), runCtl)
import Haskoki.FFI.Standard (StdStoreError (..))
import Haskoki.Runtime.Storage
  (CommitResult (..), CredentialRecord (..), StoreDelta (..), StoreError (..), Store (..), emptyDelta)
import Haskoki.Types (TokenId (..))
import Haskoki.Runtime.Config (loadConfigFile)

import Haskoki.Runtime.Storage.Preflight
  ( MigrateError (..), MigrateHooks (..), MigrateOutcome (..), MigrationOp (..), MigrationReceipt (..)
  , PlanVerdict (..), PreflightRefusal (..), StoreOpenPlan (..)
  , backupCandidates, checkStoreOpen, configSelectsStore, migrateStore, migrateStoreWith
  , noMigrateHooks, planVerdict, renderMigrateError, renderMigrateErrorAfterClear, renderPlan, renderReceipt, renderStoreRefusal
  , sha256Hex )
import Haskoki.Runtime.Storage.SQLite
  (MigrationHooks (..), noMigrationHooks, openSQLiteStore)

import StoreFixtures
import Preflight.Fixtures

-- | Child process for the kill test: a real migration that pauses
-- forever after its transaction body, just before COMMIT.
migrateChildMain :: FilePath -> FilePath -> FilePath -> FilePath -> IO ()
migrateChildMain store cfgPath backups ready = do
  cfg <- loadConfigFile cfgPath >>= either (fail . show) pure
  let pause = noMigrateHooks { mhSQLite = noMigrationHooks { mgBeforeCommit = \db -> do
        -- Force the journal hot before pausing: overwrite one meta
        -- row with a 20MB value, far beyond the 8MB default page
        -- cache, so dirty pages spill to the database file and SQLite
        -- finalizes the journal header. A small transaction kept
        -- entirely in cache leaves a cold journal no open ever rolls
        -- back. The write is uncommitted (the parent kills us), so it
        -- vanishes with the rollback. The ready file goes out only
        -- after the spill, so the parent can only observe a hot
        -- journal; a kill before that fails loudly on the ready wait.
        S.exec db ("UPDATE store_meta SET value = '" <> T.replicate 20000000 "x" <> "' WHERE key = 'schema_version'")
        writeFile ready "paused\n"
        forever (threadDelay 1000000) } }
  _ <- migrateStoreWith pause store cfg backups
  exitWith (ExitFailure 3)

-- | Child process for the small kill test: a real migration that
-- pauses forever just before COMMIT without spilling anything, so the
-- killed transaction leaves a cold journal (zeroed header, database
-- unchanged), as a real small migration kill does.
migrateChildSmallMain :: FilePath -> FilePath -> FilePath -> FilePath -> IO ()
migrateChildSmallMain store cfgPath backups ready = do
  cfg <- loadConfigFile cfgPath >>= either (fail . show) pure
  let pause = noMigrateHooks { mhSQLite = noMigrationHooks { mgBeforeCommit = \_ -> do
        writeFile ready "paused\n"
        forever (threadDelay 1000000) } }
  _ <- migrateStoreWith pause store cfg backups
  exitWith (ExitFailure 3)

-- | Start a migrate child on a copy of the v0.4.0.0 fixture, wait
-- until it pauses before COMMIT, SIGKILL it and reap it. The child
-- runs under a bracket (killed and reaped on any failure), its stdio
-- goes to a log file, and the ready wait fails fast if the child
-- exits early.
killPausedMigration :: IO EnvScope -> String -> FilePath -> IO (FilePath, FilePath, FilePath, BS.ByteString)
killPausedMigration mkScope childFlag dir = do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"; ready = dir </> "ready"; logPath = dir </> "migrate-child.log"
  createDirectory backups
  pre <- BS.readFile store
  exe <- getExecutablePath
  reaped <- newIORef False
  bracket (spawnMigrateChild mkScope exe childFlag store cfgPath backups ready logPath) (releaseHolder reaped) $ \ph -> do
    waitForFileOrExit ph ready 3000
    getPid ph >>= maybe (assertFailure "migrate child exited early") (signalProcess sigKILL)
    _ <- waitForProcess ph
    _ <- claimReap reaped
    pure (store, cfgPath, backups, pre)

-- | Spawn a migrate child with its stdio captured to a log file (a
-- child that dies early must not noise the runner's output).
spawnMigrateChild :: IO EnvScope -> FilePath -> String -> FilePath -> FilePath -> FilePath -> FilePath -> FilePath -> IO ProcessHandle
spawnMigrateChild mkScope exe childFlag store cfgPath backups ready logPath = do
  frozenEnv <- mkScope
  h <- openFile logPath AppendMode
  (_, _, _, ph) <- createProcess ((proc exe [childFlag, store, cfgPath, backups, ready])
    { close_fds = True, std_in = NoStream, std_out = UseHandle h, std_err = UseHandle h, env = Just frozenEnv })
    `onException` hClose h
  hClose h
  pure ph

killMidMigration :: IO EnvScope -> FilePath -> IO (FilePath, FilePath, FilePath, BS.ByteString)
killMidMigration mkScope dir = do
  (store, cfgPath, backups, pre) <- killPausedMigration mkScope "--migrate-child" dir
  -- Premise of the killed-migration scenario: the journal carries a
  -- finalized header (SQLite's documented magic), i.e. it is hot and
  -- the next serving open rolls it back. A zeroed header would be a
  -- cold journal the open leaves in place.
  jMagic <- BS.take 8 <$> BS.readFile (store ++ "-journal")
  assertEqual "the killed transaction left a hot journal"
    (BS.pack [0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7]) jMagic
  pure (store, cfgPath, backups, pre)

-- | Kill a small paused migration: the transaction never spills from
-- the page cache, so the journal is cold (zeroed header) and the
-- database is unchanged, as a real small migration kill leaves them.
killMidMigrationSmall :: IO EnvScope -> FilePath -> IO (FilePath, FilePath, FilePath, BS.ByteString)
killMidMigrationSmall mkScope dir = do
  (store, cfgPath, backups, pre) <- killPausedMigration mkScope "--migrate-child-small" dir
  jBytes <- BS.readFile (store ++ "-journal")
  assertBool "the killed small transaction left a journal" (BS.length jBytes > 0)
  assertEqual "the small journal is cold (zeroed header)"
    (BS.replicate 8 0) (BS.take 8 jBytes)
  BS.readFile store >>= \b -> assertBool "the small transaction never spilled" (b == pre)
  pure (store, cfgPath, backups, pre)

caseKilledMigrationRecovers :: IO EnvScope -> IO ()
caseKilledMigrationRecovers mkScope = withScratch "killed" $ \dir -> do
  (store, cfgPath, backups, pre) <- killMidMigration mkScope dir
  let journal = store ++ "-journal"
  jSize <- fileSize <$> getFileStatus journal
  assertBool "the killed transaction left a hot journal" (jSize > 0)
  jBytes <- BS.readFile journal
  dbBytes <- BS.readFile store
  c <- runCtl ["store", "check", "--path", store, "--config", cfgPath]
  assertEqual "check refuses" 1 (ceCode c)
  assertBool "check names the journal" ("store-journal-present:" `isPrefixOf` ceErr c)
  m <- runCtl ["store", "migrate", "--path", store, "--config", cfgPath, "--backup-dir", backups]
  assertEqual "migrate refuses" 1 (ceCode m)
  BS.readFile journal >>= \b -> assertBool "journal untouched" (b == jBytes)
  BS.readFile store >>= \b -> assertBool "db untouched" (b == dbBytes)
  baks <- filter (".bak" `isSuffixOf`) <$> listDirectory backups
  case baks of
    [b] -> BS.readFile (backups </> b) >>= \bb -> assertBool "the killed run's backup is complete" (bb == pre)
    other -> assertFailure ("expected one backup, found " ++ show other)
  rcpts <- filter (".receipt" `isSuffixOf`) <$> listDirectory backups
  assertEqual "no receipt for the killed run" [] rcpts
  -- the serving open rolls the interrupted transaction back, then refuses
  cfg <- loadConfigOrFail cfgPath
  openReconciled store cfg >>= expectStdNeedsMigration 2
  gone <- not <$> doesFileExist journal
  assertBool "journal rolled back" gone
  BS.readFile store >>= \b -> assertBool "store equals its pre-migration bytes" (b == pre)
  r <- runCtl ["store", "migrate", "--path", store, "--config", cfgPath, "--backup-dir", backups]
  assertEqual "retry migrates" 0 (ceCode r)
  baks2 <- filter (".bak" `isSuffixOf`) <$> listDirectory backups
  assertEqual "the retry wrote a new backup" 2 (length baks2)
  roTexts store "SELECT value FROM store_meta WHERE key = 'schema_version'"
    >>= assertEqual "retry migrated to schema 3" ["3"]
  rcpts2 <- filter (".receipt" `isSuffixOf`) <$> listDirectory backups
  assertEqual "the retry wrote its receipt" 1 (length rcpts2)
  afterBytes <- BS.readFile store
  assertBool "the 20MB spill value is gone (db back to normal size)" (BS.length afterBytes < 1000000)

caseKilledRestoreMovesJournal :: IO EnvScope -> IO ()
caseKilledRestoreMovesJournal mkScope = withScratch "killed" $ \dir -> do
  (store, cfgPath, backups, pre) <- killMidMigration mkScope dir
  let aside = dir </> "aside"
  createDirectory aside
  renameFile store (aside </> "store.sqlite")
  renameFile (store ++ "-journal") (aside </> "store.sqlite-journal")
  baks <- filter (".bak" `isSuffixOf`) <$> listDirectory backups
  b <- case baks of
    [one] -> pure one
    other -> assertFailure ("expected one backup, found " ++ show other)
  BS.readFile (backups </> b) >>= BS.writeFile store
  c <- runCtl ["store", "check", "--path", store, "--config", cfgPath]
  assertEqual "restored store checks as migration-required" 1 (ceCode c)
  assertBool "verdict" ("verdict: migration-required" `isInfixOf` ceOut c)
  BS.readFile store >>= \s -> assertBool "restored bytes" (s == pre)
  kept <- (&&) <$> doesFileExist (aside </> "store.sqlite") <*> doesFileExist (aside </> "store.sqlite-journal")
  assertBool "the moved-aside pair is kept" kept

-- A real killed small migration with no spill leaves a cold journal;
-- the check names it distinctly, and migrate clears it under
-- exclusive locks and completes, recording the clearing on stdout
-- and in the receipt.
caseKilledSmallMigrationClears :: IO EnvScope -> IO ()
caseKilledSmallMigrationClears mkScope = withScratch "killed" $ \dir -> do
  (store, cfgPath, backups, pre) <- killMidMigrationSmall mkScope dir
  let journal = store ++ "-journal"
  c <- runCtl ["store", "check", "--path", store, "--config", cfgPath]
  assertEqual "check refuses" 1 (ceCode c)
  assertBool "check names the cold journal" ("store-journal-cold:" `isPrefixOf` ceErr c)
  assertBool "remedy names store migrate" ("store migrate" `isInfixOf` ceErr c)
  m <- runCtl ["store", "migrate", "--path", store, "--config", cfgPath, "--backup-dir", backups]
  assertEqual "migrate clears and migrates" 0 (ceCode m)
  assertBool "stdout records the clearing" ("cold-journal-removed: yes" `elem` lines (ceOut m))
  assertBool "done" ("migrate-done" `elem` lines (ceOut m))
  rcpt <- case [l' | l <- lines (ceOut m), Just l' <- [stripPrefix "receipt: " l]] of
    [one] -> pure one
    other -> assertFailure ("expected one receipt line, found " ++ show other)
  readFile rcpt >>= assertBool "receipt records the clearing" . ("cold-journal-removed: yes" `isInfixOf`)
  gone <- not <$> doesFileExist journal
  assertBool "journal removed" gone
  baks <- filter (".bak" `isSuffixOf`) <$> listDirectory backups
  assertEqual "the killed run plus the retry each kept a backup" 2 (length baks)
  mapM_ (\b -> BS.readFile (backups </> b) >>= \bb -> assertBool "backup complete" (bb == pre)) baks
  ch <- runCtl ["store", "check", "--path", store, "--config", cfgPath]
  assertEqual "check ok afterwards" 0 (ceCode ch)

caseRestoreBringsBackOldCredentials :: IO ()
caseRestoreBringsBackOldCredentials = withScratch "restore" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"
  createDirectory backups
  pre <- captureState store
  r <- runCtl ["store", "migrate", "--path", store, "--config", cfgPath, "--backup-dir", backups]
  assertEqual "migrated" 0 (ceCode r)
  -- after the upgrade, token 2's PIN changes durably
  e <- openSQLiteStore store
  s <- either (assertFailure . show) pure e
  c <- storeCommit s emptyDelta { sdPutCredentials = [CredentialRecord (TokenId 2) "69324057" (Just "45106798")] }
  storeClose s
  assertEqual "post-upgrade PIN change" Committed c
  migrated <- captureState store
  assertBool "migrated credentials differ from pre (frozen row plus changed PIN)"
    (ssCredentials migrated /= ssCredentials pre)
  -- restore: move the migrated store aside, copy the backup in
  bak <- case [l' | l <- lines (ceOut r), Just l' <- [stripPrefix "backup: " l]] of
    [one] -> pure one
    other -> assertFailure ("expected one backup line, found " ++ show other)
  renameFile store (dir </> "store.sqlite.migrated")
  BS.readFile bak >>= BS.writeFile store
  after' <- captureState store
  assertBool "restored bytes are the pre-migration bytes" (ssBytes after' == ssBytes pre)
  assertEqual "old schema is back" ["2"] (ssSchema after')
  assertBool "old credential rows are back (token 2's v0.4 PIN, token 1 rowless)"
    (ssCredentials after' == ssCredentials pre)
  ch <- runCtl ["store", "check", "--path", store, "--config", cfgPath]
  assertEqual "restored store needs migration again" 1 (ceCode ch)

caseNewerSchemaRefusedEverywhere :: IO ()
caseNewerSchemaRefusedEverywhere = withScratch "newer" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"
  createDirectory backups
  rawExec store "UPDATE store_meta SET value = '4' WHERE key = 'schema_version'"
  before <- captureState store
  c <- runCtl ["store", "check", "--path", store, "--config", cfgPath]
  m <- runCtl ["store", "migrate", "--path", store, "--config", cfgPath, "--backup-dir", backups]
  cfg <- loadConfigOrFail cfgPath
  o <- openReconciled store cfg
  assertBool "check refuses" ("store-unsupported-version:" `isPrefixOf` ceErr c)
  assertBool "migrate refuses" ("store-unsupported-version:" `isPrefixOf` ceErr m)
  case o of
    Left (StdStoreSQLite (StoreSchemaVersion 3 "4")) -> pure ()
    other -> assertFailure ("open: " ++ either show (const "opened") other)
  assertUnchanged "newer schema" before store
  listDirectory backups >>= assertEqual "no backup" []

caseCheckNeverOwns :: IO ()
caseCheckNeverOwns = withScratch "ro" $ \dir -> do
  let sub = dir </> "ro"; backups = dir </> "backups"
  createDirectory sub
  createDirectory backups
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" sub
  euid <- getEffectiveUserID
  if euid == 0
    then putStrLn "skipped the read-only check: mode 0555/0444 does not deny root"
    else withFileMode store 0o444 $ withFileMode sub 0o555 $ do
      c <- runCtl ["store", "check", "--path", store, "--config", cfgPath]
      assertBool "check read the store" ("verdict: migration-required" `isInfixOf` ceOut c)
      m <- runCtl ["store", "migrate", "--path", store, "--config", cfgPath, "--backup-dir", backups]
      assertEqual "migrate cannot write here" 1 (ceCode m)
      assertBool "nobody is said to use it" (not ("in use" `isInfixOf` ceErr m))
  roTexts store "SELECT value FROM store_meta WHERE key = 'schema_version'" >>= assertEqual "unmigrated" ["2"]
