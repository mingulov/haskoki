{- | Store-command migrate cases.
-}
{-# LANGUAGE OverloadedStrings #-}
module StoreCtl.Migrate
  ( caseMigrateSpellingFirst
  , caseMigrateBackupDirSpelling
  , caseMigrateBackupDirUri
  , caseMigrateBackupDirSymlinkSlash
  , caseMigrateBackupDirUriSlash
  , caseMigrateBackupSpellingFirst
  , caseMigrateUriDotDot
  , caseMigrateBackupDirSymlinkDot
  , caseMigrateBackupDirUriDot
  , caseMigrateCliV04
  , caseMigrateCliNotNeeded
  , caseMigrateCliRefusesDrift
  , caseMigrateCliLive
  , caseMigrateCliJournal
  , caseMigrateCliJournalHot
  , caseMigrateCliWal
  , caseMigrateCliShm
  , caseMigrateSymlinkWal
  , caseMigrateSymlinkBare
  , caseMigrateCliReportsClearOnFailure
  , caseMigrateBadBackupRemoved
  , caseMigrateFifoStore
  , caseMigrateCliColdWal
  , caseMigrateCliSchema3Cold
  , caseMigrateCliMissingBackupDir
  , caseMigrateCliUnwritableBackupDir
  , caseMigrateCliWrongConfig
  , caseMigrateCliUsage
  , caseMigrateCliNoPins
  , caseMigrateUnexpectedRedacted
  , caseMigrateInterrupt130
  , caseMigrateSyncFailureDistinctTag
  , caseMigrateCommitUnknownTag
  , caseMigrateAsyncRethrown
  , caseMigrateSymlinkBackupDir
  , caseMigrateClearBackupExistsHonest
  , caseMigrateClearBackupFailedHonest
  , caseMigrateClearTxnFailedHonest
  , caseMigrateClearRecordedAtClearTime
  , caseMigrateBackupReadbackFailureRemoved
  ) where

import Control.Concurrent (forkIO, myThreadId, newEmptyMVar, putMVar, takeMVar, throwTo)
import Control.Exception (AsyncException (..), bracket, throwIO, toException, try)
import qualified Data.ByteString as BS
import qualified Data.ByteString.Char8 as BC8
import Data.IORef (newIORef, readIORef, writeIORef)
import Data.List (isInfixOf, isPrefixOf, isSuffixOf)
import qualified Data.Text as T
import qualified Database.SQLite3 as S
import GHC.IO.Handle (hDuplicate, hDuplicateTo)
import System.IO (BufferMode (..), IOMode (..), hClose, hFlush, hGetBuffering, hSetBuffering, openFile, stdout)
import System.IO.Error (isEOFError)
import System.Directory (createDirectory, doesFileExist, listDirectory)
import System.FilePath ((</>))
import System.Posix.Files (createNamedPipe, createSymbolicLink, removeLink)
import System.Posix.IO (OpenMode (..), closeFd, defaultFileFlags, openFd)
import System.Posix.IO.ByteString (fdRead)
import System.Posix.User (getEffectiveUserID)
import System.Timeout (timeout)
import Test.Tasty.HUnit (assertBool, assertEqual, assertFailure)

import Haskoki.Ctl (CtlExit (..), runCtl)
import Haskoki.Ctl.Store (renderUnexpectedFailure, storeMigrateCommandWith)
import Haskoki.Runtime.Storage.Preflight (MigrateHooks (..), backupCandidates, noMigrateHooks)
import Haskoki.Runtime.Storage (CommitResult (..), Store (..), StoreError (..), emptyDelta)
import Haskoki.Runtime.Storage.SQLite (MigrationHooks (..), noMigrationHooks, openSQLiteStore)

import StoreFixtures
import StoreCtl.Fixtures

-- | Same order for migrate: with a mismatching config AND a bad
-- --path, the spelling refusal wins (the config check cannot
-- place a path the opener would refuse).
caseMigrateSpellingFirst :: IO ()
caseMigrateSpellingFirst = withScratch "ctl-migrate" $ \dir -> do
  (store, _) <- copyReleasedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"
  createDirectory backups
  other <- writeStoreConfig (dir </> "o.toml") (dir </> "original.sqlite") fixtureLabels fixtureSo fixtureUser
  before <- captureState store
  m <- migrateCli "file:%zz" other backups
  assertEqual "exit 1" 1 (ceCode m)
  assertBool "tag" ("store-spelling:" `isPrefixOf` ceErr m)
  assertBool "reason" ("file: URI does not decode: file:%zz" `isInfixOf` ceErr m)
  assertUnchanged "refused migrate" before store
  listDirectory backups >>= assertEqual "no backup" []

-- | The backup directory decodes with the same rule: an
-- undecodable --backup-dir fails the run with the precise
-- spelling reason (backup candidates enter SQLite on verify,
-- where a file: prefix would re-enter URI interpretation).
caseMigrateBackupDirSpelling :: IO ()
caseMigrateBackupDirSpelling = withScratch "ctl-migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  before <- captureState store
  m <- migrateCli store cfgPath "file:%zz"
  assertEqual "exit 1" 1 (ceCode m)
  assertBool "tag" ("migrate-unsafe-backup-dir:" `isPrefixOf` ceErr m)
  assertBool "reason" ("file: URI does not decode: file:%zz" `isInfixOf` ceErr m)
  assertUnchanged "refused migrate" before store

-- | A URI --backup-dir decodes and is USED: the backup lands in
-- the decoded directory, not beside a literal file: twin.
caseMigrateBackupDirUri :: IO ()
caseMigrateBackupDirUri = withScratch "ctl-migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"
  createDirectory backups
  r <- migrateCli store cfgPath ("file:" ++ backups)
  assertEqual "exit 0" 0 (ceCode r)
  assertBool "done" ("migrate-done" `elem` lines (ceOut r))
  files <- listDirectory backups
  assertBool "backup written to the decoded dir" (any (".bak" `isSuffixOf`) files)

-- | A trailing slash must not smuggle a symlinked backup dir
-- past the symlink refusal: lstat follows through the slash,
-- so the check strips it and sees the link itself.
caseMigrateBackupDirSymlinkSlash :: IO ()
caseMigrateBackupDirSymlinkSlash = withScratch "ctl-migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  let real = dir </> "real"
      link = dir </> "link"
  createDirectory real
  createSymbolicLink real link
  before <- captureState store
  m <- migrateCli store cfgPath (link ++ "/")
  assertEqual "exit 1" 1 (ceCode m)
  assertBool "tag" ("migrate-unsafe-backup-dir:" `isPrefixOf` ceErr m)
  assertBool "reason" ("is a symbolic link" `isInfixOf` ceErr m)
  assertUnchanged "refused migrate" before store
  listDirectory real >>= assertEqual "no backup through the link" []

-- | Same refusal through a URI spelling: the decoded trailing
-- slash (%2F) strips before the lstat too.
caseMigrateBackupDirUriSlash :: IO ()
caseMigrateBackupDirUriSlash = withScratch "ctl-migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  let real = dir </> "real"
      link = dir </> "link"
  createDirectory real
  createSymbolicLink real link
  before <- captureState store
  m <- migrateCli store cfgPath ("file:" ++ link ++ "%2F")
  assertEqual "exit 1" 1 (ceCode m)
  assertBool "tag" ("migrate-unsafe-backup-dir:" `isPrefixOf` ceErr m)
  assertBool "reason" ("is a symbolic link" `isInfixOf` ceErr m)
  assertUnchanged "refused migrate" before store
  listDirectory real >>= assertEqual "no backup through the link" []

-- | Input validity precedes identity: with a mismatching config
-- AND a bad --backup-dir spelling, the spelling refusal wins
-- (the CLI no longer pre-selects the config for migrate; the
-- select runs inside, after both spellings check).
caseMigrateBackupSpellingFirst :: IO ()
caseMigrateBackupSpellingFirst = withScratch "ctl-migrate" $ \dir -> do
  (store, _) <- copyReleasedFixture "v0.4.0.0" dir
  other <- writeStoreConfig (dir </> "o.toml") (dir </> "original.sqlite") fixtureLabels fixtureSo fixtureUser
  before <- captureState store
  m <- migrateCli store other "file:%zz"
  assertEqual "exit 1" 1 (ceCode m)
  assertBool "tag" ("migrate-unsafe-backup-dir:" `isPrefixOf` ceErr m)
  assertBool "reason" ("file: URI does not decode: file:%zz" `isInfixOf` ceErr m)
  assertUnchanged "refused migrate" before store

-- | Same acceptance for migrate: the resolved CLI spelling
-- selects the store, so a current store reports not-needed.
caseMigrateUriDotDot :: IO ()
caseMigrateUriDotDot = withScratch "ctl-migrate" $ \dir -> do
  let store = dir </> "store.sqlite"; backups = dir </> "backups"
  createDirectory backups
  cfgPath <- writeStoreConfig (dir </> "c.toml") store fixtureLabels fixtureSo fixtureUser
  cfg <- loadConfigOrFail cfgPath
  openReconciled store cfg >>= either (assertFailure . show) closeAcquired
  r <- migrateCli ("file:" ++ dir ++ "/missing/../store.sqlite") cfgPath backups
  assertEqual "exit 0" 0 (ceCode r)
  assertBool "not needed" ("migrate-not-needed:" `isPrefixOf` ceOut r)
  listDirectory backups >>= assertEqual "no backup" []

-- | A terminal dot is the directory itself, not a child: lstat
-- follows through @link/.@, so the check strips it and sees
-- the link (same refusal as the bare link).
caseMigrateBackupDirSymlinkDot :: IO ()
caseMigrateBackupDirSymlinkDot = withScratch "ctl-migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  let real = dir </> "real"
      link = dir </> "link"
  createDirectory real
  createSymbolicLink real link
  before <- captureState store
  m <- migrateCli store cfgPath (link ++ "/.")
  assertEqual "exit 1" 1 (ceCode m)
  assertBool "tag" ("migrate-unsafe-backup-dir:" `isPrefixOf` ceErr m)
  assertBool "reason" ("is a symbolic link" `isInfixOf` ceErr m)
  assertUnchanged "refused migrate" before store
  listDirectory real >>= assertEqual "no backup through the link" []

-- | Same refusal through a URI spelling: the decoded terminal
-- dot (%2e) strips before the lstat too.
caseMigrateBackupDirUriDot :: IO ()
caseMigrateBackupDirUriDot = withScratch "ctl-migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  let real = dir </> "real"
      link = dir </> "link"
  createDirectory real
  createSymbolicLink real link
  before <- captureState store
  m <- migrateCli store cfgPath ("file:" ++ link ++ "/%2e")
  assertEqual "exit 1" 1 (ceCode m)
  assertBool "tag" ("migrate-unsafe-backup-dir:" `isPrefixOf` ceErr m)
  assertBool "reason" ("is a symbolic link" `isInfixOf` ceErr m)
  assertUnchanged "refused migrate" before store
  listDirectory real >>= assertEqual "no backup through the link" []

caseMigrateCliV04 :: IO ()
caseMigrateCliV04 = withScratch "ctl-migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"
  createDirectory backups
  r <- migrateCli store cfgPath backups
  assertEqual "exit 0" 0 (ceCode r)
  assertBool "done" ("migrate-done" `elem` lines (ceOut r))
  assertBool "frozen" ("frozen-credentials: 0000000000000001" `elem` lines (ceOut r))
  assertBool "preserved" ("preserved-credentials: 0000000000000002" `elem` lines (ceOut r))
  assertEqual "quiet stderr" "" (ceErr r)
  c <- runCtl ["store", "check", "--path", store, "--config", cfgPath]
  assertEqual "check ok afterwards" 0 (ceCode c)

caseMigrateCliNotNeeded :: IO ()
caseMigrateCliNotNeeded = withScratch "ctl-migrate" $ \dir -> do
  let store = dir </> "store.sqlite"; backups = dir </> "backups"
  createDirectory backups
  cfgPath <- writeStoreConfig (dir </> "c.toml") store fixtureLabels fixtureSo fixtureUser
  cfg <- loadConfigOrFail cfgPath
  openReconciled store cfg >>= either (assertFailure . show) closeAcquired
  r <- migrateCli store cfgPath backups
  assertEqual "exit 0" 0 (ceCode r)
  assertBool "not needed" ("migrate-not-needed:" `isPrefixOf` ceOut r)
  listDirectory backups >>= assertEqual "no backup" []

caseMigrateCliRefusesDrift :: IO ()
caseMigrateCliRefusesDrift = withScratch "ctl-migrate" $ \dir -> do
  (store, _) <- copyReleasedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"
  createDirectory backups
  cfgPath <- writeStoreConfig (dir </> "d.toml") store ["haskoki-renamed", "haskoki-ops"] fixtureSo fixtureUser
  before <- captureState store
  r <- migrateCli store cfgPath backups
  assertEqual "exit 1" 1 (ceCode r)
  assertBool "tag" ("store-identity-refused:" `isPrefixOf` ceErr r)
  assertUnchanged "refused migrate" before store
  listDirectory backups >>= assertEqual "no backup" []

caseMigrateCliLive :: IO ()
caseMigrateCliLive = withScratch "ctl-migrate" $ \dir -> do
  let store = dir </> "store.sqlite"; backups = dir </> "backups"
  createDirectory backups
  cfgPath <- writeStoreConfig (dir </> "c.toml") store fixtureLabels fixtureSo fixtureUser
  e <- openSQLiteStore store
  s <- either (assertFailure . show) pure e
  before <- captureState store
  r <- migrateCli store cfgPath backups
  c <- storeCommit s emptyDelta
  storeClose s
  assertEqual "exit 1" 1 (ceCode r)
  assertBool "tag" ("store-live:" `isPrefixOf` ceErr r)
  assertEqual "owner kept serving" Committed c
  assertUnchanged "refused migrate" before store
  listDirectory backups >>= assertEqual "no backup" []

caseMigrateCliJournal :: IO ()
caseMigrateCliJournal = withScratch "ctl-migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"
  createDirectory backups
  dbBytes <- BS.readFile store
  BS.writeFile (store ++ "-journal") "interrupted"
  jBytes <- BS.readFile (store ++ "-journal")
  r <- migrateCli store cfgPath backups
  assertEqual "exit 1" 1 (ceCode r)
  assertBool "tag" ("store-journal-present:" `isPrefixOf` ceErr r)
  BS.readFile (store ++ "-journal") >>= \b -> assertBool "journal untouched" (b == jBytes)
  BS.readFile store >>= \b -> assertBool "store untouched" (b == dbBytes)
  listDirectory backups >>= assertEqual "no backup" []

-- A hot journal header (SQLite's magic) stays refused: only a cold
-- journal is ever cleared.
caseMigrateCliJournalHot :: IO ()
caseMigrateCliJournalHot = withScratch "ctl-migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"
  createDirectory backups
  dbBytes <- BS.readFile store
  BS.writeFile (store ++ "-journal")
    (BS.pack [0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7] <> BS.replicate 504 0)
  jBytes <- BS.readFile (store ++ "-journal")
  r <- migrateCli store cfgPath backups
  assertEqual "exit 1" 1 (ceCode r)
  assertBool "tag" ("store-journal-present:" `isPrefixOf` ceErr r)
  BS.readFile (store ++ "-journal") >>= \b -> assertBool "journal untouched" (b == jBytes)
  BS.readFile store >>= \b -> assertBool "store untouched" (b == dbBytes)
  listDirectory backups >>= assertEqual "no backup" []

-- The store is rollback-journal only, so a -wal file can only come
-- from foreign tooling: migration refuses it like a journal.
caseMigrateCliWal :: IO ()
caseMigrateCliWal = withScratch "ctl-migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"
  createDirectory backups
  dbBytes <- BS.readFile store
  BS.writeFile (store ++ "-wal") "foreign write-ahead log"
  wBytes <- BS.readFile (store ++ "-wal")
  r <- migrateCli store cfgPath backups
  assertEqual "exit 1" 1 (ceCode r)
  assertBool "tag" ("store-foreign-sidecar:" `isPrefixOf` ceErr r)
  BS.readFile (store ++ "-wal") >>= \b -> assertBool "wal untouched" (b == wBytes)
  BS.readFile store >>= \b -> assertBool "store untouched" (b == dbBytes)
  listDirectory backups >>= assertEqual "no backup" []

-- Likewise for a -shm file.
caseMigrateCliShm :: IO ()
caseMigrateCliShm = withScratch "ctl-migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"
  createDirectory backups
  dbBytes <- BS.readFile store
  BS.writeFile (store ++ "-shm") "foreign shared memory"
  sBytes <- BS.readFile (store ++ "-shm")
  r <- migrateCli store cfgPath backups
  assertEqual "exit 1" 1 (ceCode r)
  assertBool "tag" ("store-foreign-sidecar:" `isPrefixOf` ceErr r)
  BS.readFile (store ++ "-shm") >>= \b -> assertBool "shm untouched" (b == sBytes)
  BS.readFile store >>= \b -> assertBool "store untouched" (b == dbBytes)
  listDirectory backups >>= assertEqual "no backup" []

-- Migrating through a symlink must not merge a foreign WAL sitting
-- beside the real file: the run refuses, the file keeps its bytes
-- (a read-only query would see through the WAL, so the credential
-- check reads the file bytes: the original token-2 SO PIN stays and
-- the WAL's replacement never lands), and the WAL stays in place
-- for the operator.
caseMigrateSymlinkWal :: IO EnvScope -> IO ()
caseMigrateSymlinkWal mkScope = withScratch "ctl-migrate" $ \dir -> do
  (link, cfgPath, real) <- withSymlinkedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"
      originalSo = "NjkzMjQwNTc="    -- token 2's v0.4 SO PIN, base64
      foreignSo = "MTExMTExMTE="     -- the WAL's replacement value
  createDirectory backups
  plantForeignWal mkScope real "credential"
  dbBefore <- BS.readFile real
  wBefore <- BS.readFile (real ++ "-wal")
  assertBool "the WAL carries the replacement" (foreignSo `BS.isInfixOf` wBefore)
  assertBool "the file starts without it" (not (foreignSo `BS.isInfixOf` dbBefore))
  r <- migrateCli link cfgPath backups
  assertEqual "exit 1" 1 (ceCode r)
  assertBool "tag" ("store-foreign-sidecar:" `isPrefixOf` ceErr r)
  dbAfter <- BS.readFile real
  assertBool "store untouched" (dbAfter == dbBefore)
  assertBool "original credential still filed" (originalSo `BS.isInfixOf` dbAfter)
  assertBool "foreign credential never filed" (not (foreignSo `BS.isInfixOf` dbAfter))
  BS.readFile (real ++ "-wal") >>= \b -> assertBool "wal untouched" (b == wBefore)
  shmLeft <- doesFileExist (real ++ "-shm")
  assertBool "no -shm created" (not shmLeft)
  listDirectory backups >>= assertEqual "no backup" []

-- A bare symlink is a legitimate store path: check plans it and
-- migrate moves the real file, leaving no lock at either name.
caseMigrateSymlinkBare :: IO ()
caseMigrateSymlinkBare = withScratch "ctl-migrate" $ \dir -> do
  (link, cfgPath, real) <- withSymlinkedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"
  createDirectory backups
  c <- check link cfgPath
  assertEqual "check exit 1" 1 (ceCode c)
  assertBool "plan" ("verdict: migration-required" `isInfixOf` ceOut c)
  r <- migrateCli link cfgPath backups
  assertEqual "migrate exit 0" 0 (ceCode r)
  assertBool "done" ("migrate-done" `elem` lines (ceOut r))
  roTexts real "SELECT value FROM store_meta WHERE key = 'schema_version'"
    >>= assertEqual "real file migrated" ["3"]
  lockLink <- doesFileExist (link ++ ".lock")
  lockReal <- doesFileExist (real ++ ".lock")
  assertBool "no lock at the link" (not lockLink)
  assertBool "no lock at the target" (not lockReal)

-- Every outcome after a clear reports it on stdout: here the
-- backup digest fails after the cold journal is gone, and the
-- failure output still carries the clearing line.
caseMigrateCliReportsClearOnFailure :: IO ()
caseMigrateCliReportsClearOnFailure = withScratch "ctl-migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"
  createDirectory backups
  BS.writeFile (store ++ "-journal") (BS.replicate 512 0)
  let failing = noMigrateHooks { mhDigest = \_ -> pure (Left "SHA-256 engine unavailable: test") }
  (code, out, err) <- storeMigrateCommandWith failing
    ["--path", store, "--config", cfgPath, "--backup-dir", backups]
  assertEqual "exit 1" 1 code
  assertBool "tag" ("migrate-backup-failed:" `isPrefixOf` err)
  assertBool "clearing reported" ("cold-journal-removed: yes" `elem` lines out)
  gone <- not <$> doesFileExist (store ++ "-journal")
  assertBool "journal removed" gone

-- A backup that fails verification is removed, never left behind
-- for a later restore to trust: the hook swaps the just-created
-- file under the writer so the byte readback differs.
caseMigrateBadBackupRemoved :: IO ()
caseMigrateBadBackupRemoved = withScratch "ctl-migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"
  createDirectory backups
  let swap = noMigrateHooks { mhAfterCreate = \p -> removeLink p >> BS.writeFile p "bogus" }
  (code, _, err) <- storeMigrateCommandWith swap
    ["--path", store, "--config", cfgPath, "--backup-dir", backups]
  assertEqual "exit 1" 1 code
  assertBool "tag" ("migrate-backup-failed:" `isPrefixOf` err)
  listDirectory backups >>= assertEqual "bad backup removed" []

-- Likewise for migrate: no backup, nothing written beside the FIFO.
caseMigrateFifoStore :: IO EnvScope -> IO ()
caseMigrateFifoStore mkScope = withScratch "ctl-migrate" $ \dir -> do
  let store = dir </> "store.sqlite"; backups = dir </> "backups"
  createNamedPipe store 0o600
  createDirectory backups
  cfgPath <- writeStoreConfig (dir </> "c.toml") store fixtureLabels fixtureSo fixtureUser
  withFifoWriter mkScope store "not a database file, only pipe garbage" $ do
    r <- migrateCli store cfgPath backups
    assertEqual "exit 1" 1 (ceCode r)
    assertBool "tag" ("store-unreadable:" `isPrefixOf` ceErr r)
    assertBool "names non-regular" ("not a regular file" `isInfixOf` ceErr r)
    listDirectory backups >>= assertEqual "no backup" []

-- A cold journal must not bypass the -wal refusal: check names the
-- -wal (not the cold journal) and migrate refuses with every byte
-- untouched, before any SQLite connection opens.
caseMigrateCliColdWal :: IO ()
caseMigrateCliColdWal = withScratch "ctl-migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"; journal = store ++ "-journal"; wal = store ++ "-wal"
  createDirectory backups
  dbBefore <- BS.readFile store
  BS.writeFile journal (BS.replicate 512 0)
  BS.writeFile wal "foreign write-ahead log"
  jBefore <- BS.readFile journal
  wBefore <- BS.readFile wal
  c <- runCtl ["store", "check", "--path", store, "--config", cfgPath]
  assertEqual "check refuses" 1 (ceCode c)
  assertBool "check names the wal" ("store-foreign-sidecar:" `isPrefixOf` ceErr c)
  assertBool "check does not report cold" (not ("store-journal-cold:" `isPrefixOf` ceErr c))
  m <- migrateCli store cfgPath backups
  assertEqual "migrate refuses" 1 (ceCode m)
  assertBool "migrate names the wal" ("store-foreign-sidecar:" `isPrefixOf` ceErr m)
  BS.readFile store >>= \b -> assertBool "store untouched" (b == dbBefore)
  BS.readFile journal >>= \b -> assertBool "journal untouched" (b == jBefore)
  BS.readFile wal >>= \b -> assertBool "wal untouched" (b == wBefore)
  listDirectory backups >>= assertEqual "no backup" []
  shmLeft <- doesFileExist (store ++ "-shm")
  assertBool "no -shm created" (not shmLeft)

-- A current store with a cold journal is openable: the check
-- exits 0 with the harmless-journal line (the serving open takes
-- the store and the next write reuses the file), while migrate
-- still needs nothing and leaves the journal untouched.
caseMigrateCliSchema3Cold :: IO ()
caseMigrateCliSchema3Cold = withScratch "ctl-migrate" $ \dir -> do
  let store = dir </> "store.sqlite"; backups = dir </> "backups"; journal = store ++ "-journal"
  createDirectory backups
  cfgPath <- writeStoreConfig (dir </> "c.toml") store fixtureLabels fixtureSo fixtureUser
  cfg <- loadConfigOrFail cfgPath
  openReconciled store cfg >>= either (assertFailure . show) closeAcquired
  dbBefore <- BS.readFile store
  BS.writeFile journal (BS.replicate 512 0)
  jBefore <- BS.readFile journal
  c <- runCtl ["store", "check", "--path", store, "--config", cfgPath]
  assertEqual "check accepts the cold journal on a current store" 0 (ceCode c)
  assertBool "verdict ok" ("verdict: ok" `isInfixOf` ceOut c)
  assertBool "journal line" ("journal: cold (harmless; left alone by this command)" `elem` lines (ceOut c))
  assertEqual "quiet stderr" "" (ceErr c)
  m <- migrateCli store cfgPath backups
  assertEqual "migrate needs nothing" 0 (ceCode m)
  assertBool "not needed" ("migrate-not-needed:" `isPrefixOf` ceOut m)
  BS.readFile journal >>= \b -> assertBool "journal untouched" (b == jBefore)
  BS.readFile store >>= \b -> assertBool "store untouched" (b == dbBefore)
  listDirectory backups >>= assertEqual "no backup" []

-- A missing backup directory is refused through migrate with nothing
-- written anywhere.
caseMigrateCliMissingBackupDir :: IO ()
caseMigrateCliMissingBackupDir = withScratch "ctl-migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  let backups = dir </> "backups" -- never created
  before <- captureState store
  r <- migrateCli store cfgPath backups
  assertEqual "exit 1" 1 (ceCode r)
  assertBool "tag" ("migrate-unsafe-backup-dir:" `isPrefixOf` ceErr r)
  assertUnchanged "refused migrate" before store
  created <- doesFileExist backups
  assertBool "backup dir not created" (not created)

-- An unwritable backup directory is refused through migrate with
-- nothing written.
caseMigrateCliUnwritableBackupDir :: IO ()
caseMigrateCliUnwritableBackupDir = withScratch "ctl-migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"
  createDirectory backups
  before <- captureState store
  euid <- getEffectiveUserID
  if euid == 0
    then putStrLn "skipped the unwritable backup dir: mode 0555 does not deny root"
    else withFileMode backups 0o555 $ do
      r <- migrateCli store cfgPath backups
      assertEqual "exit 1" 1 (ceCode r)
      assertBool "tag" ("migrate-unsafe-backup-dir:" `isPrefixOf` ceErr r)
  assertUnchanged "refused migrate" before store
  listDirectory backups >>= assertEqual "no backup" []

-- A config that names another store, or one that does not parse, is
-- refused through migrate with nothing written.
caseMigrateCliWrongConfig :: IO ()
caseMigrateCliWrongConfig = withScratch "ctl-migrate" $ \dir -> do
  (store, _) <- copyReleasedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"
  createDirectory backups
  other <- writeStoreConfig (dir </> "o.toml") (dir </> "original.sqlite") fixtureLabels fixtureSo fixtureUser
  writeFile (dir </> "broken.toml") "[tokens]\nso_pins = [\"58213946\"\nlabels = 7\n"
  before <- captureState store
  m <- migrateCli store other backups
  assertEqual "mismatch: exit 1" 1 (ceCode m)
  assertBool "mismatch: tag" ("config-mismatch:" `isPrefixOf` ceErr m)
  b <- migrateCli store (dir </> "broken.toml") backups
  assertEqual "broken: exit 1" 1 (ceCode b)
  assertBool "broken: tag" ("config-invalid:" `isPrefixOf` ceErr b)
  assertNoPins "wrong config" (ceOut m ++ ceErr m ++ ceOut b ++ ceErr b)
  assertUnchanged "refused migrate" before store
  listDirectory backups >>= assertEqual "no backup" []

caseMigrateCliUsage :: IO ()
caseMigrateCliUsage = mapM_ one
  [ ["store", "migrate", "--path", "a", "--config", "b"]
  , ["store", "migrate", "--path", "a", "--config", "b", "--backup-dir"]
  , ["store", "migrate", "--path", "a", "--config", "b", "--backup-dir", "c", "--force"]
  , ["store", "migrate", "--path", "a", "--config", "b", "--backup-dir", "c", "--async-home"]
  ]
  where
    one args = do
      r <- runCtl args
      assertEqual (unwords args) 2 (ceCode r)
      assertBool (unwords args ++ ": store-migrate usage on stderr")
        ("store migrate: " `isPrefixOf` ceErr r || "usage: haskoki-ctl store migrate " `isPrefixOf` ceErr r)
      assertBool (unwords args ++ ": usage text names the command")
        ("usage: haskoki-ctl store migrate [--dir DIR | --config FILE] [--path FILE] --backup-dir DIR" `isInfixOf` ceErr r)
      assertEqual (unwords args ++ ": nothing on stdout") "" (ceOut r)

caseMigrateCliNoPins :: IO ()
caseMigrateCliNoPins = withScratch "ctl-migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"
  createDirectory backups
  drift <- writeStoreConfig (dir </> "d.toml") store ["haskoki-renamed", "haskoki-ops"] fixtureSo fixtureUser
  r1 <- migrateCli store drift backups
  r2 <- migrateCli store cfgPath backups
  r3 <- migrateCli store cfgPath backups
  receipts <- filter (".receipt" `isSuffixOf`) <$> listDirectory backups
  texts <- mapM (readFile . (backups </>)) receipts
  assertEqual "r1 refused" 1 (ceCode r1)
  assertEqual "r2 migrated" 0 (ceCode r2)
  assertEqual "r3 not needed" 0 (ceCode r3)
  assertBool "a receipt was written" (not (null receipts))
  mapM_ (\r -> assertNoPins "migrate output" (ceOut r ++ ceErr r)) [r1, r2, r3]
  mapM_ (assertNoPins "receipt") texts

-- An unexpected exception through migrate prints a fixed tagged line
-- with the exception type only: no raw message text ever reaches
-- operator output, so no PIN of any shape can survive.
caseMigrateUnexpectedRedacted :: IO ()
caseMigrateUnexpectedRedacted = do
  let (tag, detail) = renderUnexpectedFailure (toException (userError "boom 58213946"))
  assertEqual "tag" "migrate-unexpected" tag
  assertBool "fixed shape" ("unexpected failure: " `isPrefixOf` detail)
  assertBool "names the exception type" ("IOException" `isInfixOf` detail)
  assertBool "no raw message" (not ("boom" `isInfixOf` detail))
  assertBool "no PIN" (not ("58213946" `isInfixOf` detail))
  assertBool "names the next step" ("run store check before anything else" `isInfixOf` detail)
  assertBool "single line" ('\n' `notElem` detail)
  assertNoPins "unexpected failure" (tag ++ ": " ++ detail)
  let (_, alpha) = renderUnexpectedFailure (toException (userError "auth ab12CD34"))
  assertBool "no alphanumeric message" (not ("ab12CD34" `isInfixOf` alpha))
  assertNoPins "alphanumeric failure" alpha
  let (_, store) = renderUnexpectedFailure (toException (StoreIO "disk 58213946"))
  assertBool "store type" ("StoreError" `isInfixOf` store)
  assertBool "no store message" (not ("disk" `isInfixOf` store))
  assertNoPins "store failure" store

-- A true async interrupt during migrate is exit 130 with the fixed
-- interrupted line: never migrate-failed, which reports a failed
-- transaction (rollback conditional and unverified). The hook only
-- synchronises: a second
-- thread throws, so the exception arrives the way SIGINT delivers
-- it (a 'throwIO' would be a synchronous raise, not an interrupt).
caseMigrateInterrupt130 :: IO ()
caseMigrateInterrupt130 = withScratch "ctl-migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"
  createDirectory backups
  me <- myThreadId
  fired <- newEmptyMVar
  _ <- forkIO (takeMVar fired >> throwTo me UserInterrupt)
  let interrupted = noMigrateHooks { mhAfterPlan = putMVar fired () }
  (code, _, err) <- storeMigrateCommandWith interrupted
    ["--path", store, "--config", cfgPath, "--backup-dir", backups]
  assertEqual "exit 130" 130 code
  assertEqual "interrupted line"
    "migrate-interrupted: store state unknown; run store check\n" err

-- A synchronous failure the plan did not foresee keeps a tag of its
-- own: migrate-failed is reserved for a rolled-back transaction.
caseMigrateSyncFailureDistinctTag :: IO ()
caseMigrateSyncFailureDistinctTag = withScratch "ctl-migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"
  createDirectory backups
  let failing = noMigrateHooks { mhAfterPlan = throwIO (userError "boom") }
  (code, _, err) <- storeMigrateCommandWith failing
    ["--path", store, "--config", cfgPath, "--backup-dir", backups]
  assertEqual "exit 1" 1 code
  assertBool "distinct tag" ("migrate-unexpected:" `isPrefixOf` err)
  assertBool "not migrate-failed" (not ("migrate-failed:" `isPrefixOf` err))

-- An unknown COMMIT outcome reaches the operator under its own
-- tag: the store may already be at schema 3, so the
-- failed-transaction tag must not appear.
caseMigrateCommitUnknownTag :: IO ()
caseMigrateCommitUnknownTag = withScratch "ctl-migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.3.1.0" dir
  let backups = dir </> "backups"
  createDirectory backups
  let commitEarly = noMigrateHooks
        { mhSQLite = noMigrationHooks { mgBeforeCommit = (`S.exec` "COMMIT") } }
  (code, _, err) <- storeMigrateCommandWith commitEarly
    ["--path", store, "--config", cfgPath, "--backup-dir", backups]
  assertEqual "exit 1" 1 code
  assertBool "distinct unknown-outcome tag" ("migrate-commit-unknown:" `isPrefixOf` err)
  assertBool "no unchanged claim" (not ("was not changed" `isInfixOf` err))
  assertBool "says COMMIT failed" ("COMMIT failed" `isInfixOf` err)
  assertBool "says outcome unknown" ("outcome is unknown" `isInfixOf` err)
  assertBool "backup kept" ("Backup kept at" `isInfixOf` err)

-- An async exception that is not an interrupt propagates out of the
-- migrate command instead of being reported as a store outcome. The
-- kill arrives from a second thread, the way 'killThread' delivers
-- it (a 'throwIO' would be a synchronous raise).
caseMigrateAsyncRethrown :: IO ()
caseMigrateAsyncRethrown = withScratch "ctl-migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"
  createDirectory backups
  me <- myThreadId
  fired <- newEmptyMVar
  proceed <- newEmptyMVar
  _ <- forkIO (takeMVar fired >> throwTo me ThreadKilled)
  -- The hook parks the migrate after the plan until the killer's
  -- throw lands: the kill is delivered while the migrate is
  -- provably in flight (no timing margin), and the parked hook
  -- cannot complete first, so the outcome is always 'Left'. The
  -- park carries an explicit 30 s backstop (a safety net, not a
  -- tuning knob): a lost kill fails loudly here instead of
  -- relying on RTS deadlock detection.
  let killing = noMigrateHooks
        { mhAfterPlan = putMVar fired () >> do
            mR <- timeout 30000000 (takeMVar proceed)
            case mR of
              Nothing -> assertFailure "migrate killer never delivered ThreadKilled"
              Just () -> pure ()
        }
  r <- try (storeMigrateCommandWith killing
    ["--path", store, "--config", cfgPath, "--backup-dir", backups])
    :: IO (Either AsyncException (Int, String, String))
  case r of
    Left ThreadKilled -> pure ()
    Left other -> assertFailure ("wrong async exception: " ++ show other)
    Right outcome -> assertFailure ("swallowed ThreadKilled: " ++ show outcome)

-- The backup-dir guard compares against the resolved store path: a
-- backup dir beside the real file refuses even when --path names a
-- link from elsewhere.
caseMigrateSymlinkBackupDir :: IO ()
caseMigrateSymlinkBackupDir = withScratch "ctl-migrate" $ \dir -> do
  (link, cfgPath, real) <- withSymlinkedFixture "v0.4.0.0" dir
  let realDir = dir </> "real"
  dbBefore <- BS.readFile real
  r <- migrateCli link cfgPath realDir
  assertEqual "exit 1" 1 (ceCode r)
  assertBool "tag" ("migrate-unsafe-backup-dir:" `isPrefixOf` ceErr r)
  BS.readFile real >>= \b -> assertBool "store untouched" (b == dbBefore)
  leftovers <- filter (\f -> ".bak" `isSuffixOf` f || ".receipt" `isSuffixOf` f)
    <$> listDirectory realDir
  assertEqual "no backup beside the store" [] leftovers

-- Hooks with a fixed clock, so every backup name is known up front.
epochClock :: MigrateHooks
epochClock = noMigrateHooks { mhClock = pure 1700000000 }

-- After clearing a cold journal, an exhausted backup namespace must
-- not claim nothing was written: no backup went out, the journal
-- is gone, and even the database bytes are unclaimable (recovery
-- during the clear's BEGIN can roll back a late hot journal).
caseMigrateClearBackupExistsHonest :: IO ()
caseMigrateClearBackupExistsHonest = withScratch "ctl-migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"; journal = store ++ "-journal"
  createDirectory backups
  BS.writeFile journal (BS.replicate 512 0)
  mapM_ (`writeFile` "taken") (backupCandidates store backups 2 1700000000)
  (code, out, err) <- storeMigrateCommandWith epochClock
    ["--path", store, "--config", cfgPath, "--backup-dir", backups]
  assertEqual "exit 1" 1 code
  assertBool "tag" ("migrate-backup-exists:" `isPrefixOf` err)
  assertBool "clearing reported" ("cold-journal-removed: yes" `elem` lines out)
  gone <- not <$> doesFileExist journal
  assertBool "journal removed" gone
  assertBool "no nothing-written claim" (not ("nothing was written" `isInfixOf` err))
  assertBool "no backup written" ("no backup was written" `isInfixOf` err)
  assertBool "no unchanged claim" (not ("was not changed" `isInfixOf` err))
  assertBool "names the clearing" ("cold journal was unlinked or treated as absent" `isInfixOf` err)

-- After clearing a cold journal, a backup failure must not claim
-- the store was unchanged: the backup did not complete, the
-- journal is gone, and even the database bytes are unclaimable
-- (recovery during the clear's BEGIN can roll back a late hot
-- journal).
caseMigrateClearBackupFailedHonest :: IO ()
caseMigrateClearBackupFailedHonest = withScratch "ctl-migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"; journal = store ++ "-journal"
  createDirectory backups
  BS.writeFile journal (BS.replicate 512 0)
  let failing = noMigrateHooks { mhDigest = \_ -> pure (Left "SHA-256 engine unavailable: test") }
  (code, out, err) <- storeMigrateCommandWith failing
    ["--path", store, "--config", cfgPath, "--backup-dir", backups]
  assertEqual "exit 1" 1 code
  assertBool "tag" ("migrate-backup-failed:" `isPrefixOf` err)
  assertBool "clearing reported" ("cold-journal-removed: yes" `elem` lines out)
  gone <- not <$> doesFileExist journal
  assertBool "journal removed" gone
  assertBool "backup not completed" ("the backup was not completed" `isInfixOf` err)
  assertBool "no unchanged claim" (not ("was not changed" `isInfixOf` err))
  assertBool "names the clearing" ("cold journal was unlinked or treated as absent" `isInfixOf` err)

-- After clearing a cold journal, a failed transaction reports the
-- failure without claiming a rollback or an unchanged store; the
-- backup is still kept and the clearing is named.
caseMigrateClearTxnFailedHonest :: IO ()
caseMigrateClearTxnFailedHonest = withScratch "ctl-migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.3.1.0" dir
  let backups = dir </> "backups"; journal = store ++ "-journal"
  createDirectory backups
  BS.writeFile journal (BS.replicate 512 0)
  let full = noMigrateHooks { mhSQLite = noMigrationHooks { mgAfterBegin = \db -> do
        n <- pragmaInt db "PRAGMA page_count"
        S.exec db (T.pack ("PRAGMA max_page_count = " ++ show n)) } }
  (code, out, err) <- storeMigrateCommandWith full
    ["--path", store, "--config", cfgPath, "--backup-dir", backups]
  assertEqual "exit 1" 1 code
  assertBool "tag" ("migrate-failed:" `isPrefixOf` err)
  assertBool "clearing reported" ("cold-journal-removed: yes" `elem` lines out)
  gone <- not <$> doesFileExist journal
  assertBool "journal removed" gone
  assertBool "says transaction failed" ("transaction failed" `isInfixOf` err)
  assertBool "says before committing" ("before committing" `isInfixOf` err)
  assertBool "says establish state" ("to establish the store state" `isInfixOf` err)
  assertBool "says run store check" ("store check" `isInfixOf` err)
  assertBool "names the clearing" ("cold journal was unlinked or treated as absent" `isInfixOf` err)
  assertBool "no rollback word" (not ("rollback" `isInfixOf` err))
  assertBool "no rolled-back claim" (not ("rolled back" `isInfixOf` err))
  assertBool "no unchanged claim" (not ("was not changed" `isInfixOf` err))
  assertBool "backup kept" ("Backup kept at" `isInfixOf` err)

-- | Run an action with the process stdout redirected to a file
-- (block-buffered, so only flushed bytes land there), restoring the
-- original stdout afterwards.
withStdoutToFile :: FilePath -> IO a -> IO a
withStdoutToFile file act = bracket acquire release (const act)
  where
    acquire = do
      hFlush stdout
      mode <- hGetBuffering stdout
      backup <- hDuplicate stdout
      h <- openFile file WriteMode
      hDuplicateTo h stdout
      hSetBuffering stdout (BlockBuffering (Just 65536))
      pure (backup, h, mode)
    release (backup, h, mode) = do
      hFlush stdout
      hDuplicateTo backup stdout
      hSetBuffering stdout mode
      hClose backup
      hClose h

-- | Snapshot a file's current bytes through a fresh POSIX
-- descriptor. A second System.IO open would fail on GHC's file
-- lock while the capture handle holds the file for writing; the
-- raw descriptor takes no lock and reads only flushed bytes (the
-- snapshot never flushes stdout itself, so an unflushed record
-- stays invisible).
snapshotFile :: FilePath -> IO String
snapshotFile path =
  bracket (openFd path ReadOnly defaultFileFlags) closeFd drain
  where
    drain fd = go []
      where
        go acc = do
          eBs <- try (fdRead fd 65536) :: IO (Either IOError BS.ByteString)
          case eBs of
            Left e | isEOFError e -> pure (BC8.unpack (BS.concat (reverse acc)))
            Left e -> ioError e
            Right bs -> go (bs : acc)

-- The clearing is recorded on stdout the moment it happens, not
-- only in the end-of-run output: a hook that runs after the backup
-- (still mid-run) already sees the flushed line in the captured
-- stdout. Without the immediate record, a kill after the clear
-- leaves no trace of it.
caseMigrateClearRecordedAtClearTime :: IO ()
caseMigrateClearRecordedAtClearTime = withScratch "ctl-migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"; journal = store ++ "-journal"; capture = dir </> "stdout.log"
  createDirectory backups
  BS.writeFile journal (BS.replicate 512 0)
  seenRef <- newIORef ""
  let hooks = noMigrateHooks
        { mhAfterBackup = snapshotFile capture >>= writeIORef seenRef }
  (code, out, err) <- withStdoutToFile capture $
    storeMigrateCommandWith hooks ["--path", store, "--config", cfgPath, "--backup-dir", backups]
  seen <- readIORef seenRef
  assertEqual ("exit 0; stderr: " ++ err) 0 code
  assertBool "clearing reported at the end" ("cold-journal-removed: yes" `elem` lines out)
  assertBool ("clearing already on stdout mid-run; seen: " ++ seen) ("cold-journal-removed: yes" `isInfixOf` seen)

-- A backup that cannot even be read back is removed like any other
-- unverified backup: the hook swaps the just-created file for a
-- dangling symlink, which the O_NOFOLLOW read-back refuses.
caseMigrateBackupReadbackFailureRemoved :: IO ()
caseMigrateBackupReadbackFailureRemoved = withScratch "ctl-migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"
  createDirectory backups
  let dangling = noMigrateHooks
        { mhAfterCreate = \p -> removeLink p >> createSymbolicLink (dir </> "no-such-target") p }
  (code, _, err) <- storeMigrateCommandWith dangling
    ["--path", store, "--config", cfgPath, "--backup-dir", backups]
  assertEqual "exit 1" 1 code
  assertBool "tag" ("migrate-backup-failed:" `isPrefixOf` err)
  assertBool "names the read-back" ("cannot read back the backup" `isInfixOf` err)
  listDirectory backups >>= assertEqual "unreadable backup removed" []
