{- | Preflight migrate cases.
-}
{-# LANGUAGE OverloadedStrings #-}
module Preflight.Migrate
  ( caseMigrateV04
  , caseMigrateV031
  , caseMigrateSchema3Rowless
  , caseMigrateAsyncV04
  , caseMigrateNotNeeded
  , caseMigrateRefusesIdentityDrift
  , caseMigrateRefusesConfigMismatch
  , caseMigrateUnsafeBackupDirs
  , caseMigrateLiveOwner
  , caseMigrateHotJournal
  , caseMigrateZeroByteJournal
  , caseMigrateClearsColdJournal
  , caseMigrateColdJournalWithWalRefuses
  , caseMigrateSymlinkLocksTarget
  , caseMigrateStoreChangedKeepsColdJournal
  , caseMigrateVanishedColdJournalCleared
  , caseMigrateReportsClearOnFailure
  , caseMigrateSchema3ColdNotNeeded
  , caseMigrateReceiptColdJournalNo
  , caseColdJournalReservedRefuses
  , reservedHolderMain
  , caseMigrateStoreChanged
  , caseMigrateNeverOverwrites
  , caseMigrateBackupNamesExhausted
  , caseMigrateHashFailure
  , caseMigrateClockReadings
  , caseBackupVerifiedBeforeBegin
  , caseMigrateBackupWriteFails
  , caseMigrateInterruptedWriteLeavesNoFile
  , caseMigrateVerifyFails
  , caseMigrateReceiptFails
  , caseMigrateStaleReceiptTmpIgnored
  , caseMigrateStaleReceiptTmpCleaned
  , caseMigrateInterruptedWriteRepeated
  , caseMigrateReceiptLinkFallback
  , caseMigrateReceiptLinkFallbackNeverOverwrites
  , caseMigrateReceiptLinkOtherFails
  , caseMigrateTxnFailureKeepsStore
  , caseMigrateCommitBusyRollsBack
  , caseMigrateCommitFailureHonest
  , caseMigrateLeavesSeedsToOpen
  , caseBackupCandidates
  , caseMigrateErrorRender
  , caseForeignSidecarRemedy
  ) where

import qualified Data.ByteString as BS
import qualified Data.ByteString.Char8 as BC8
import Control.Exception (AsyncException (ThreadKilled), bracket, throwIO, try)
import Data.Bits ((.&.))
import Data.IORef (atomicModifyIORef', newIORef, readIORef, writeIORef)
import Data.List (isInfixOf, isPrefixOf, isSuffixOf, nub, sort)
import qualified Database.SQLite3 as S
import Foreign.C.Error (eACCES, eNOTSUP, eOPNOTSUPP, ePERM, eXDEV, errnoToIOError)
import qualified Data.Text as T
import System.Directory (createDirectory, doesFileExist, listDirectory, removeFile)
import System.Environment (getExecutablePath)
import System.FilePath ((</>))
import System.Posix.Files (createSymbolicLink, fileMode, getFileStatus)
import System.IO.Error (fullErrorType, mkIOError)
import System.Posix.User (getEffectiveUserID)
import System.Process (CreateProcess (..), ProcessHandle, createProcess, proc)
import Test.Tasty.HUnit (assertBool, assertEqual, assertFailure)

import Haskoki.Runtime.Storage
  (CredentialRecord (..), IdentityRefusal (..), StoreError (..), Store (..))
import Haskoki.Types (SlotId (..), TokenId (..))
import Haskoki.Runtime.Catalog (asyncHomeEntry)

import Haskoki.Runtime.Storage.Preflight
  ( MigrateError (..), MigrateHooks (..), MigrateOutcome (..), MigrationOp (..), MigrationReceipt (..)
  , PlanVerdict (..), PreflightRefusal (..), StoreOpenPlan (..)
  , backupCandidates, checkStoreOpen, configSelectsStore, migrateStore, migrateStoreWith
  , noMigrateHooks, planVerdict, renderMigrateError, renderMigrateErrorAfterClear, renderPlan, renderReceipt, renderStoreRefusal
  , sha256Hex )
import Haskoki.Runtime.Storage.SQLite
  (MigrationHooks (..), OwnerState (..), noMigrationHooks, openSQLiteStore, probeOwner)

import StoreFixtures
import Preflight.Fixtures

fixedClock :: MigrateHooks
fixedClock = noMigrateHooks { mhClock = pure 1700000000 }

listBackups :: FilePath -> IO [FilePath]
listBackups d = sort <$> listDirectory d

migrateFixture :: String -> FilePath -> IO (FilePath, FilePath, FilePath, MigrationReceipt, BS.ByteString)
migrateFixture tag dir = do
  (store, cfgPath) <- copyReleasedFixture tag dir
  let backups = dir </> "backups"
  createDirectory backups
  pre <- BS.readFile store
  cfg <- loadConfigOrFail cfgPath
  r <- migrateStoreWith fixedClock store cfg backups
  receipt <- case r of
    Right (Migrated rc) -> pure rc
    other -> assertFailure ("migration failed: " ++ show other)
  pure (store, cfgPath, backups, receipt, pre)

caseMigrateV04 :: IO ()
caseMigrateV04 = withScratch "migrate" $ \dir -> do
  (store, cfgPath, backups, rc, pre) <- migrateFixture "v0.4.0.0" dir
  assertEqual "from" 2 (mrFrom rc)
  assertEqual "to" 3 (mrTo rc)
  assertEqual "frozen" [TokenId 1] (mrFrozen rc)
  assertEqual "preserved" [TokenId 2] (mrPreserved rc)
  assertEqual "backup name" (backups </> "store.sqlite.pre-migrate.schema2.1700000000.bak") (mrBackup rc)
  assertEqual "receipt name" (mrBackup rc ++ ".receipt") (mrReceipt rc)
  assertEqual "epoch" 1700000000 (mrEpoch rc)
  assertEqual "backup bytes" (BS.length pre) (mrBackupBytes rc)
  BS.readFile (mrBackup rc) >>= \b -> assertBool "backup equals the pre-migration bytes" (b == pre)
  sha256Hex pre >>= assertEqual "receipt digest" (Right (mrBackupSha256 rc))
  receiptText <- readFile (mrReceipt rc)
  assertEqual "receipt file is the rendering" (renderReceipt rc) receiptText
  assertBool "receipt names the digest" (("backup-sha256: " ++ mrBackupSha256 rc) `isInfixOf` receiptText)
  assertBool "receipt names the frozen id" ("frozen-credentials: 0000000000000001" `isInfixOf` receiptText)
  assertBool "receipt names the kept id" ("preserved-credentials: 0000000000000002" `isInfixOf` receiptText)
  assertNoPins "receipt" receiptText
  assertNoPins "show receipt" (show rc)
  mode <- fileMode <$> getFileStatus (mrReceipt rc)
  assertEqual "receipt is private" 0o600 (mode .&. 0o777)
  bmode <- fileMode <$> getFileStatus (mrBackup rc)
  assertEqual "backup is private" 0o600 (bmode .&. 0o777)
  listBackups backups >>= assertEqual "exactly the backup and its receipt"
    ["store.sqlite.pre-migrate.schema2.1700000000.bak", "store.sqlite.pre-migrate.schema2.1700000000.bak.receipt"]
  roTexts store "SELECT value FROM store_meta WHERE key = 'schema_version'" >>= assertEqual "marker" ["3"]
  -- durable authority: token 1 frozen from config, token 2 keeps its in-band PIN
  e <- openSQLiteStore store
  s <- either (assertFailure . show) pure e
  creds <- storeLoadCredentials s
  storeClose s
  assertBool "credential rows"
    (creds == Right [ CredentialRecord (TokenId 1) "58213946" (Just "12873465")
                    , CredentialRecord (TokenId 2) "69324057" (Just "34095687") ])
  cfg <- loadConfigOrFail cfgPath
  openReconciled store cfg >>= either (assertFailure . show) closeAcquired
  lockLeft <- doesFileExist (store ++ ".lock")
  assertBool "ownership released" (not lockLeft)

caseMigrateV031 :: IO ()
caseMigrateV031 = withScratch "migrate" $ \dir -> do
  (store, cfgPath, backups, rc, _) <- migrateFixture "v0.3.1.0" dir
  assertEqual "from" 1 (mrFrom rc)
  assertEqual "frozen" [TokenId 1, TokenId 2] (mrFrozen rc)
  assertEqual "preserved" [] (mrPreserved rc)
  assertEqual "backup name" (backups </> "store.sqlite.pre-migrate.schema1.1700000000.bak") (mrBackup rc)
  readFile (mrReceipt rc) >>= \t -> assertBool "nothing preserved" ("preserved-credentials: none" `isInfixOf` t)
  cfg <- loadConfigOrFail cfgPath
  openReconciled store cfg >>= either (assertFailure . show) closeAcquired

-- A supported migrate input: the marker is already 3, so the
-- migration only freezes the rowless token's credentials.
caseMigrateSchema3Rowless :: IO ()
caseMigrateSchema3Rowless = withScratch "migrate" $ \dir -> do
  let store = dir </> "store.sqlite"; backups = dir </> "backups"
      kept = CredentialRecord (TokenId 2) "69324057" (Just "34095687")
  createDirectory backups
  makeSchemaStore 3 store [fixtureToken 1 0 "haskoki-demo", fixtureToken 2 1 "haskoki-ops"] [kept]
  cfgPath <- writeStoreConfig (dir </> "c.toml") store fixtureLabels fixtureSo fixtureUser
  cfg <- loadConfigOrFail cfgPath
  r <- migrateStoreWith fixedClock store cfg backups
  rc <- case r of
    Right (Migrated rc) -> pure rc
    other -> assertFailure ("migration failed: " ++ show other)
  assertEqual "from" 3 (mrFrom rc)
  assertEqual "to" 3 (mrTo rc)
  assertEqual "frozen" [TokenId 1] (mrFrozen rc)
  assertEqual "preserved" [TokenId 2] (mrPreserved rc)
  assertEqual "backup name" (backups </> "store.sqlite.pre-migrate.schema3.1700000000.bak") (mrBackup rc)
  readFile (mrReceipt rc) >>= \t -> assertBool "schema-from 3" ("schema-from: 3\n" `isInfixOf` t)
  roTexts store "SELECT value FROM store_meta WHERE key = 'schema_version'" >>= assertEqual "marker" ["3"]
  e <- openSQLiteStore store
  s <- either (assertFailure . show) pure e
  creds <- storeLoadCredentials s
  storeClose s
  assertBool "rows frozen, in-band row kept"
    (creds == Right [CredentialRecord (TokenId 1) "58213946" (Just "12873465"), kept])
  openReconciled store cfg >>= either (assertFailure . show) closeAcquired

-- A store the v0.4 async open created (label haskoki-async, no
-- credential row) migrates end to end under the async home catalog,
-- freezing the async home PINs.
caseMigrateAsyncV04 :: IO ()
caseMigrateAsyncV04 = withScratch "migrate" $ \dir -> do
  let store = dir </> "store.sqlite"; backups = dir </> "backups"
      (label, so, user) = asyncHomeEntry
  createDirectory backups
  makeSchemaStore 2 store [fixtureToken 1 0 label] []
  cfgPath <- writeStoreConfig (dir </> "c.toml") store ["haskoki-demo"] ["58213946"] ["12873465"]
  cfg <- loadConfigOrFail cfgPath
  before <- captureState store
  std <- migrateStore store cfg backups
  case std of
    Left (MigrateIdentityRefused (RefuseLabelChanged (TokenId 1) _ "haskoki-async" "haskoki-demo")) -> pure ()
    other -> assertFailure ("standard catalog: " ++ show other)
  expectRefusedClean store backups before
  r <- migrateStoreWith fixedClock store (asyncHomeConfig cfg) backups
  rc <- case r of
    Right (Migrated rc) -> pure rc
    other -> assertFailure ("migration failed: " ++ show other)
  assertEqual "from" 2 (mrFrom rc)
  assertEqual "frozen" [TokenId 1] (mrFrozen rc)
  assertEqual "preserved" [] (mrPreserved rc)
  assertNoPins "receipt" (renderReceipt rc)
  roTexts store "SELECT value FROM store_meta WHERE key = 'schema_version'" >>= assertEqual "marker" ["3"]
  e <- openSQLiteStore store
  s <- either (assertFailure . show) pure e
  creds <- storeLoadCredentials s
  storeClose s
  assertBool "async home PINs frozen"
    (creds == Right [CredentialRecord (TokenId 1) (BC8.pack so) (Just (BC8.pack user))])
  checkStoreOpen store (asyncHomeConfig cfg) >>= either (assertFailure . show)
    (assertEqual "openable after migration" VerdictOpenable . planVerdict)

caseMigrateNotNeeded :: IO ()
caseMigrateNotNeeded = withScratch "migrate" $ \dir -> do
  let store = dir </> "store.sqlite"; backups = dir </> "backups"
  createDirectory backups
  cfgPath <- writeStoreConfig (dir </> "c.toml") store fixtureLabels fixtureSo fixtureUser
  cfg <- loadConfigOrFail cfgPath
  openReconciled store cfg >>= either (assertFailure . show) closeAcquired
  before <- captureState store
  migrateStore store cfg backups >>= assertEqual "not needed" (Right MigrateNotNeeded)
  listBackups backups >>= assertEqual "no backup" []
  assertUnchanged "not needed" before store

-- | Shared: a refused migration wrote nothing anywhere.
expectRefusedClean :: FilePath -> FilePath -> StoreState -> IO ()
expectRefusedClean store backups before = do
  assertUnchanged "refused migration" before store
  listBackups backups >>= assertEqual "backup dir untouched" []

caseMigrateRefusesIdentityDrift :: IO ()
caseMigrateRefusesIdentityDrift = withScratch "migrate" $ \dir -> do
  (store, _) <- copyReleasedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"
  createDirectory backups
  cfgPath <- writeStoreConfig (dir </> "d.toml") store ["haskoki-renamed", "haskoki-ops"] fixtureSo fixtureUser
  cfg <- loadConfigOrFail cfgPath
  before <- captureState store
  r <- migrateStore store cfg backups
  case r of
    Left (MigrateIdentityRefused (RefuseLabelChanged (TokenId 1) _ _ _)) -> pure ()
    other -> assertFailure ("wrong result: " ++ show other)
  expectRefusedClean store backups before

caseMigrateRefusesConfigMismatch :: IO ()
caseMigrateRefusesConfigMismatch = withScratch "migrate" $ \dir -> do
  (store, _) <- copyReleasedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"
  createDirectory backups
  other <- writeStoreConfig (dir </> "o.toml") (dir </> "original.sqlite") fixtureLabels fixtureSo fixtureUser
  cfg <- loadConfigOrFail other
  before <- captureState store
  r <- migrateStore store cfg backups
  case r of
    Left (MigrateConfig (ConfigPathMismatch _ _)) -> pure ()
    bad -> assertFailure ("wrong result: " ++ show bad)
  expectRefusedClean store backups before

caseMigrateUnsafeBackupDirs :: IO ()
caseMigrateUnsafeBackupDirs = withScratch "migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  cfg <- loadConfigOrFail cfgPath
  let real = dir </> "real"; aFile = dir </> "a-file"; link = dir </> "link"; ro = dir </> "ro"
  createDirectory real
  writeFile aFile "x"
  createSymbolicLink real link
  createDirectory ro
  before <- captureState store
  let expectUnsafe d = do
        r <- migrateStore store cfg d
        case r of
          Left (MigrateUnsafeBackupDir _ _) -> pure ()
          other -> assertFailure (d ++ ": " ++ show other)
  mapM_ expectUnsafe [dir </> "missing", aFile, link, dir]
  euid <- getEffectiveUserID
  if euid == 0
    then putStrLn "skipped the read-only directory: mode 0555 does not deny root"
    else withFileMode ro 0o555 (expectUnsafe ro)
  assertUnchanged "unsafe backup dirs" before store
  listBackups real >>= assertEqual "nothing written through the link" []
  listBackups ro >>= assertEqual "nothing written in ro" []
  readFile aFile >>= assertEqual "the file is untouched" "x"
  listBackups dir >>= assertEqual "nothing new beside the store"
    ["a-file", "config.toml", "link", "real", "ro", "store.sqlite"]

caseMigrateLiveOwner :: IO ()
caseMigrateLiveOwner = withScratch "migrate" $ \dir -> do
  let store = dir </> "store.sqlite"; backups = dir </> "backups"
  createDirectory backups
  makeSchemaStore 2 store [fixtureToken 1 0 "haskoki-demo"] []
  rawExec store "UPDATE store_meta SET value = '3' WHERE key = 'schema_version'"
  e <- openSQLiteStore store   -- schema 3 now: the serving open accepts it
  s <- either (assertFailure . show) pure e
  rawExec store "UPDATE store_meta SET value = '2' WHERE key = 'schema_version'"
  cfgPath <- writeStoreConfig (dir </> "c.toml") store ["haskoki-demo"] ["58213946"] ["12873465"]
  cfg <- loadConfigOrFail cfgPath
  r <- migrateStore store cfg backups
  storeClose s
  case r of
    Left (MigrateStore (StoreSecondWriter _)) -> pure ()
    other -> assertFailure ("live owner not refused: " ++ show other)
  listBackups backups >>= assertEqual "no backup" []
  roTexts store "SELECT value FROM store_meta WHERE key = 'schema_version'" >>= assertEqual "unmigrated" ["2"]

-- The owned transaction does not refuse a hot journal itself (its
-- SQLite open would roll it back); the read-only recheck refuses
-- first, before ownership, and leaves both files as they were.
caseMigrateHotJournal :: IO ()
caseMigrateHotJournal = withScratch "migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"; journal = store ++ "-journal"
  createDirectory backups
  cfg <- loadConfigOrFail cfgPath
  BS.writeFile journal "\217\213\5\249 interrupted"
  dbBefore <- BS.readFile store
  jBefore <- BS.readFile journal
  planned <- newIORef False
  let watch = fixedClock { mhAfterPlan = atomicModifyIORef' planned (const (True, ())) }
  r <- migrateStoreWith watch store cfg backups
  assertEqual "refused" (Left (MigrateStore (StoreJournalPresent journal))) r
  readIORef planned >>= assertBool "refused by the unowned check, before ownership" . not
  BS.readFile store >>= \b -> assertBool "db untouched" (b == dbBefore)
  BS.readFile journal >>= \j -> assertBool "journal untouched" (j == jBefore)
  listBackups backups >>= assertEqual "no backup" []
  lockLeft <- doesFileExist (store ++ ".lock")
  assertBool "no lock left" (not lockLeft)
  assertEqual "tag" "store-journal-present"
    (fst (renderMigrateError (MigrateStore (StoreJournalPresent journal))))
  -- a journal that appears after the plan: the owned recheck refuses
  -- it before the backup and before any SQLite write open
  removeFile journal
  let late = fixedClock { mhAfterPlan = BS.writeFile journal jBefore }
  r2 <- migrateStoreWith late store cfg backups
  assertEqual "late journal refused" (Left (MigrateStore (StoreJournalPresent journal))) r2
  BS.readFile store >>= \b -> assertBool "db untouched (late)" (b == dbBefore)
  BS.readFile journal >>= \j -> assertBool "journal untouched (late)" (j == jBefore)
  listBackups backups >>= assertEqual "no backup (late)" []

-- A zero-byte leftover journal is not hot (SQLite ignores it), so it
-- does not block the migration.
caseMigrateZeroByteJournal :: IO ()
caseMigrateZeroByteJournal = withScratch "migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"
  createDirectory backups
  cfg <- loadConfigOrFail cfgPath
  BS.writeFile (store ++ "-journal") BS.empty
  r <- migrateStoreWith fixedClock store cfg backups
  case r of
    Right (Migrated rc) -> assertEqual "frozen" [TokenId 1] (mrFrozen rc)
    other -> assertFailure ("zero-byte journal blocked the migration: " ++ show other)
  roTexts store "SELECT value FROM store_meta WHERE key = 'schema_version'" >>= assertEqual "marker" ["3"]

-- A cold journal (nonzero, zeroed header: SQLite itself treats it as
-- not hot, so the database already reads as committed state) is
-- cleared under exclusive locks then the migration runs; the receipt
-- records the clearing.
caseMigrateClearsColdJournal :: IO ()
caseMigrateClearsColdJournal = withScratch "migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"
      bak = backups </> "store.sqlite.pre-migrate.schema2.1700000000.bak"
      journal = store ++ "-journal"
  createDirectory backups
  pre <- BS.readFile store
  cfg <- loadConfigOrFail cfgPath
  BS.writeFile journal (BS.replicate 512 0)
  r <- migrateStoreWith fixedClock store cfg backups
  rc <- case r of
    Right (Migrated got) -> pure got
    other -> assertFailure ("cold journal not cleared: " ++ show other)
  assertBool "receipt records the clearing" (mrColdJournalRemoved rc)
  assertEqual "backup" bak (mrBackup rc)
  BS.readFile bak >>= \b -> assertBool "backup holds the pre-migration bytes" (b == pre)
  readFile (mrReceipt rc) >>= assertBool "receipt line" . ("cold-journal-removed: yes\n" `isInfixOf`)
  gone <- not <$> doesFileExist journal
  assertBool "journal removed" gone
  roTexts store "SELECT value FROM store_meta WHERE key = 'schema_version'" >>= assertEqual "migrated" ["3"]
  r2 <- migrateStoreWith fixedClock store cfg backups
  assertEqual "second run needs nothing" (Right MigrateNotNeeded) r2

-- A cold journal plus a foreign -wal refuses with everything
-- untouched: the -wal is checked before the cold classification,
-- and no SQLite connection opens.
caseMigrateColdJournalWithWalRefuses :: IO ()
caseMigrateColdJournalWithWalRefuses = withScratch "migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"; journal = store ++ "-journal"; wal = store ++ "-wal"
  createDirectory backups
  cfg <- loadConfigOrFail cfgPath
  dbBefore <- BS.readFile store
  BS.writeFile journal (BS.replicate 512 0)
  BS.writeFile wal "foreign write-ahead log"
  jBefore <- BS.readFile journal
  wBefore <- BS.readFile wal
  r <- migrateStoreWith fixedClock store cfg backups
  case r of
    Left (MigrateStore (StoreForeignSidecar p)) ->
      assertBool "names the wal" (p == wal)
    other -> assertFailure ("wrong result: " ++ show other)
  BS.readFile store >>= \b -> assertBool "store untouched" (b == dbBefore)
  BS.readFile journal >>= \b -> assertBool "journal untouched" (b == jBefore)
  BS.readFile wal >>= \b -> assertBool "wal untouched" (b == wBefore)
  listBackups backups >>= assertEqual "no backup" []

-- A migration through a symlink holds the real file.
caseMigrateSymlinkLocksTarget :: IO ()
caseMigrateSymlinkLocksTarget = withScratch "migrate" $ \dir -> do
  (link, cfgPath, real) <- withSymlinkedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"
  createDirectory backups
  cfg <- loadConfigOrFail cfgPath
  seen <- newIORef OwnerAbsent
  let watch = fixedClock { mhAfterBackup = do
        o <- probeOwner real
        atomicModifyIORef' seen (const (o, ())) }
  r <- migrateStoreWith watch link cfg backups
  case r of
    Right (Migrated _) -> pure ()
    other -> assertFailure ("migration through a symlink failed: " ++ show other)
  held <- readIORef seen
  assertBool "the target is held" (held /= OwnerAbsent)

-- The clear runs after the snapshot comparison inside the single
-- ownership window: a store that changed after the plan refuses
-- with its cold journal still in place (never removed
-- unreported). The poke appends one trailing byte (SQLite ignores
-- it; the file identity changes): poking through a read-write
-- SQLite open would itself delete the cold journal on close.
caseMigrateStoreChangedKeepsColdJournal :: IO ()
caseMigrateStoreChangedKeepsColdJournal = withScratch "migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"; journal = store ++ "-journal"
  createDirectory backups
  cfg <- loadConfigOrFail cfgPath
  BS.writeFile journal (BS.replicate 512 0)
  jBefore <- BS.readFile journal
  cleared <- newIORef False
  let poke = noMigrateHooks
        { mhAfterPlan = BS.appendFile store "x"
        , mhOnColdClear = writeIORef cleared True }
  r <- migrateStoreWith poke store cfg backups
  assertEqual "changed store refused" (Left MigrateStoreChanged) r
  BS.readFile journal >>= \b -> assertBool "journal still in place" (b == jBefore)
  readIORef cleared >>= assertEqual "no clearing reported" False
  listBackups backups >>= assertEqual "no backup" []
  lockLeft <- doesFileExist (store ++ ".lock")
  assertBool "ownership released" (not lockLeft)

-- A cold journal that vanished between the plan and the clear
-- counts as already cleared: the migration proceeds and records
-- the clearing.
caseMigrateVanishedColdJournalCleared :: IO ()
caseMigrateVanishedColdJournalCleared = withScratch "migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"; journal = store ++ "-journal"
  createDirectory backups
  cfg <- loadConfigOrFail cfgPath
  BS.writeFile journal (BS.replicate 512 0)
  cleared <- newIORef False
  let vanish = fixedClock
        { mhAfterPlan = removeFile journal
        , mhOnColdClear = writeIORef cleared True }
  r <- migrateStoreWith vanish store cfg backups
  rc <- case r of
    Right (Migrated got) -> pure got
    other -> assertFailure ("vanished journal blocked the migration: " ++ show other)
  assertBool "receipt records the clearing" (mrColdJournalRemoved rc)
  readIORef cleared >>= assertEqual "clearing reported" True
  gone <- not <$> doesFileExist journal
  assertBool "journal gone" gone
  roTexts store "SELECT value FROM store_meta WHERE key = 'schema_version'" >>= assertEqual "migrated" ["3"]

-- Every outcome after a clear reports it: a transaction failure
-- after the clear still fires the clearing hook (the CLI prints
-- the line on stdout). Uses the v0.3.1 store, whose migration
-- needs a fresh page, so the page-count cap bites.
caseMigrateReportsClearOnFailure :: IO ()
caseMigrateReportsClearOnFailure = withScratch "migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.3.1.0" dir
  let backups = dir </> "backups"; journal = store ++ "-journal"
  createDirectory backups
  cfg <- loadConfigOrFail cfgPath
  BS.writeFile journal (BS.replicate 512 0)
  cleared <- newIORef False
  let full = fixedClock
        { mhOnColdClear = writeIORef cleared True
        , mhSQLite = noMigrationHooks { mgAfterBegin = \db -> do
            n <- pragmaInt db "PRAGMA page_count"
            S.exec db (T.pack ("PRAGMA max_page_count = " ++ show n)) } }
  r <- migrateStoreWith full store cfg backups
  case r of
    Left (MigrateTxnFailed _ (StoreFull _)) -> pure ()
    other -> assertFailure ("wrong result: " ++ show other)
  readIORef cleared >>= assertEqual "clearing reported" True
  gone <- not <$> doesFileExist journal
  assertBool "journal removed" gone

-- A schema-3 store plus a cold journal needs nothing and the
-- journal is left untouched: clearing runs only when the plan says
-- the migration proceeds.
caseMigrateSchema3ColdNotNeeded :: IO ()
caseMigrateSchema3ColdNotNeeded = withScratch "migrate" $ \dir -> do
  let store = dir </> "store.sqlite"; backups = dir </> "backups"; journal = store ++ "-journal"
  createDirectory backups
  cfgPath <- writeStoreConfig (dir </> "c.toml") store fixtureLabels fixtureSo fixtureUser
  cfg <- loadConfigOrFail cfgPath
  openReconciled store cfg >>= either (assertFailure . show) closeAcquired
  dbBefore <- BS.readFile store
  BS.writeFile journal (BS.replicate 512 0)
  jBefore <- BS.readFile journal
  r <- migrateStoreWith fixedClock store cfg backups
  assertEqual "not needed" (Right MigrateNotNeeded) r
  BS.readFile journal >>= \b -> assertBool "journal untouched" (b == jBefore)
  BS.readFile store >>= \b -> assertBool "store untouched" (b == dbBefore)
  listBackups backups >>= assertEqual "no backup" []

-- Without a cold journal the receipt says so.
caseMigrateReceiptColdJournalNo :: IO ()
caseMigrateReceiptColdJournalNo = withScratch "migrate" $ \dir -> do
  (_, _, _, rc, _) <- migrateFixture "v0.4.0.0" dir
  assertBool "not removed" (not (mrColdJournalRemoved rc))
  readFile (mrReceipt rc) >>= assertBool "receipt line" . ("cold-journal-removed: no\n" `isInfixOf`)

-- A cold journal while another process holds a SQLite RESERVED
-- lock refuses: the clearing only runs when no other writer is in
-- the database. The holder is a separate OS process, so the BUSY
-- must come through kernel locks, not SQLite's in-process inode
-- table. Releasing the lock lets the retry clear and migrate.
caseColdJournalReservedRefuses :: IO EnvScope -> IO ()
caseColdJournalReservedRefuses mkScope = withScratch "migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"
      journal = store ++ "-journal"
      ready = dir </> "holder.ready"
      go = dir </> "holder.go"
  createDirectory backups
  pre <- BS.readFile store
  cfg <- loadConfigOrFail cfgPath
  BS.writeFile journal (BS.replicate 512 0)
  reaped <- newIORef False
  bracket (spawnReservedHolder mkScope store ready go) (releaseHolder reaped) $ \ph -> do
    waitForFileOrExit ph ready 3000
    r <- migrateStore store cfg backups
    case r of
      Left (MigrateStore (StoreJournalCold j)) -> assertEqual "names the journal" journal j
      other -> assertFailure ("wrong result: " ++ show other)
    BS.readFile journal >>= \b -> assertBool "journal kept" (b == BS.replicate 512 0)
    BS.readFile store >>= \b -> assertBool "store unchanged" (b == pre)
    listBackups backups >>= assertEqual "no backup" []
    writeFile go "go\n"
    awaitHolderExit reaped ph "reserved-holder"
    r2 <- migrateStore store cfg backups
    case r2 of
      Right (Migrated rc) -> assertBool "retry cleared" (mrColdJournalRemoved rc)
      other -> assertFailure ("retry: " ++ show other)

-- | Child process holding a SQLite RESERVED lock in a separate OS
-- process: BEGIN IMMEDIATE, signal ready, wait for the go file, then
-- COMMIT and exit. A missing go file times out and fails, so a dead
-- parent never strands the holder.
reservedHolderMain :: FilePath -> FilePath -> FilePath -> IO ()
reservedHolderMain store readyFile goFile = do
  holder <- S.open (T.pack store)
  S.exec holder "BEGIN IMMEDIATE"
  writeFile readyFile "held\n"
  waitForFile goFile 3000
  S.exec holder "COMMIT"
  S.close holder

-- | Spawn the RESERVED holder child (separate OS process, no shared
-- SQLite state, stdio inherited).
spawnReservedHolder :: IO EnvScope -> FilePath -> FilePath -> FilePath -> IO ProcessHandle
spawnReservedHolder mkScope store ready go = do
  frozenEnv <- mkScope
  exe <- getExecutablePath
  (_, _, _, ph) <- createProcess (proc exe ["--reserved-holder", store, ready, go]) { close_fds = True, env = Just frozenEnv }
  pure ph

caseMigrateStoreChanged :: IO ()
caseMigrateStoreChanged = withScratch "migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"
  createDirectory backups
  cfg <- loadConfigOrFail cfgPath
  let poke = noMigrateHooks { mhAfterPlan = rawExec store "INSERT INTO store_meta(key, value) VALUES ('poke', '1')" }
  r <- migrateStoreWith poke store cfg backups
  assertEqual "changed store refused" (Left MigrateStoreChanged) r
  listBackups backups >>= assertEqual "no backup" []
  roTexts store "SELECT value FROM store_meta WHERE key = 'schema_version'" >>= assertEqual "unmigrated" ["2"]
  lockLeft <- doesFileExist (store ++ ".lock")
  assertBool "ownership released" (not lockLeft)

caseMigrateNeverOverwrites :: IO ()
caseMigrateNeverOverwrites = withScratch "migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"
      taken = backups </> "store.sqlite.pre-migrate.schema2.1700000000.bak"
      orphan = backups </> "store.sqlite.pre-migrate.schema2.1700000000-1.bak.receipt"
  createDirectory backups
  writeFile taken "keep"
  writeFile orphan "keep receipt"
  cfg <- loadConfigOrFail cfgPath
  r <- migrateStoreWith fixedClock store cfg backups
  case r of
    Right (Migrated rc) ->
      assertEqual "next free name (a taken receipt name skips its backup name too)"
        (backups </> "store.sqlite.pre-migrate.schema2.1700000000-2.bak") (mrBackup rc)
    other -> assertFailure (show other)
  readFile taken >>= assertEqual "existing file untouched" "keep"
  readFile orphan >>= assertEqual "existing receipt untouched" "keep receipt"

-- Every one of the 100 names is taken (by a backup or by a receipt):
-- refuse, write nothing, change nothing.
caseMigrateBackupNamesExhausted :: IO ()
caseMigrateBackupNamesExhausted = withScratch "migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"
      names = backupCandidates store backups 2 1700000000
  createDirectory backups
  mapM_ (\(k, c) -> writeFile (if even k then c else c ++ ".receipt") "taken") (zip [0 :: Int ..] names)
  existing <- listBackups backups
  assertEqual "100 names taken" 100 (length existing)
  cfg <- loadConfigOrFail cfgPath
  before <- captureState store
  r <- migrateStoreWith fixedClock store cfg backups
  case r of
    Left err@(MigrateBackupExists first) -> do
      assertEqual "names the first candidate" (backups </> "store.sqlite.pre-migrate.schema2.1700000000.bak") first
      assertEqual "tag" "migrate-backup-exists" (fst (renderMigrateError err))
    other -> assertFailure ("wrong result: " ++ show other)
  assertUnchanged "names exhausted" before store
  listBackups backups >>= assertEqual "backup dir unchanged" existing

-- No real-to-synthetic fallback: without a digest there is no backup
-- and no migration.
caseMigrateHashFailure :: IO ()
caseMigrateHashFailure = withScratch "migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"
  createDirectory backups
  cfg <- loadConfigOrFail cfgPath
  before <- captureState store
  let noDigest = fixedClock { mhDigest = \_ -> pure (Left "SHA-256 engine unavailable: test") }
  r <- migrateStoreWith noDigest store cfg backups
  case r of
    Left err@(MigrateBackupFailed why) -> do
      assertBool "names the hashing failure" ("SHA-256 engine unavailable" `isInfixOf` why)
      assertEqual "tag" "migrate-backup-failed" (fst (renderMigrateError err))
    other -> assertFailure ("wrong result: " ++ show other)
  expectRefusedClean store backups before

-- The backup name and 'mrEpoch' share one clock reading; the receipt's
-- completion time is a second reading, taken after the commit and its
-- read-back.
caseMigrateClockReadings :: IO ()
caseMigrateClockReadings = withScratch "migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"
  createDirectory backups
  cfg <- loadConfigOrFail cfgPath
  ticks <- newIORef (1700000000 :: Integer)
  let ticking = noMigrateHooks { mhClock = atomicModifyIORef' ticks (\t -> (t + 7, t)) }
  r <- migrateStoreWith ticking store cfg backups
  rc <- case r of
    Right (Migrated rc) -> pure rc
    other -> assertFailure ("migration failed: " ++ show other)
  assertEqual "epoch" 1700000000 (mrEpoch rc)
  assertEqual "backup name carries the same epoch"
    (backups </> "store.sqlite.pre-migrate.schema2.1700000000.bak") (mrBackup rc)
  assertEqual "completion is the second reading" 1700000007 (mrCompleted rc)
  readIORef ticks >>= assertEqual "read exactly twice" 1700000014
  t <- readFile (mrReceipt rc)
  assertBool "receipt: backup epoch" ("backup-epoch-seconds: 1700000000\n" `isInfixOf` t)
  assertBool "receipt: completion" ("completed-epoch-seconds: 1700000007\n" `isInfixOf` t)

-- The verified backup's path and digest are recorded before the
-- transaction begins, so a killed run still leaves a digest the
-- restore step can verify against.
caseBackupVerifiedBeforeBegin :: IO ()
caseBackupVerifiedBeforeBegin = withScratch "migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"
  createDirectory backups
  cfg <- loadConfigOrFail cfgPath
  order <- newIORef ([] :: [String])
  seen <- newIORef ("", 0, "")
  let mark s = atomicModifyIORef' order (\ss -> (ss ++ [s], ()))
      hooks = fixedClock
        { mhOnBackupVerified = \bak n sha -> do
            writeIORef seen (bak, n, sha)
            mark "backup-verified"
        , mhSQLite = noMigrationHooks { mgAfterBegin = \_ -> mark "begin" }
        }
  r <- migrateStoreWith hooks store cfg backups
  rc <- case r of
    Right (Migrated rc) -> pure rc
    other -> assertFailure ("migration failed: " ++ show other)
  readIORef order >>= assertEqual "recorded before BEGIN" ["backup-verified", "begin"]
  (bak, n, sha) <- readIORef seen
  assertEqual "recorded path" (mrBackup rc) bak
  assertEqual "recorded bytes" (mrBackupBytes rc) n
  assertEqual "recorded digest" (mrBackupSha256 rc) sha

-- A failure after the backup file is created (here a simulated full
-- disk) refuses: the incomplete file is removed and the next name is
-- NOT tried. Only an existing name (EEXIST) moves to the next one.
caseMigrateBackupWriteFails :: IO ()
caseMigrateBackupWriteFails = withScratch "migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"
      taken = backups </> "store.sqlite.pre-migrate.schema2.1700000000.bak"
      second = backups </> "store.sqlite.pre-migrate.schema2.1700000000-1.bak"
  createDirectory backups
  writeFile taken "keep"
  cfg <- loadConfigOrFail cfgPath
  before <- captureState store
  created <- newIORef []
  let failing = fixedClock { mhAfterCreate = \p -> do
        atomicModifyIORef' created (\ps -> (ps ++ [p], ()))
        ioError (mkIOError fullErrorType "simulated full disk" Nothing (Just p)) }
  r <- migrateStoreWith failing store cfg backups
  case r of
    Left err@(MigrateBackupFailed why) -> do
      assertBool "names the file" (second `isInfixOf` why)
      assertEqual "tag" "migrate-backup-failed" (fst (renderMigrateError err))
    other -> assertFailure ("wrong result: " ++ show other)
  readIORef created >>= assertEqual "one create, after the existing name only" [second]
  listBackups backups >>= assertEqual "incomplete file removed; existing kept"
    ["store.sqlite.pre-migrate.schema2.1700000000.bak"]
  readFile taken >>= assertEqual "existing file untouched" "keep"
  assertUnchanged "backup write failure" before store

-- An asynchronous exception between the create and the last byte
-- removes the file and propagates; ownership is released.
caseMigrateInterruptedWriteLeavesNoFile :: IO ()
caseMigrateInterruptedWriteLeavesNoFile = withScratch "migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"
  createDirectory backups
  cfg <- loadConfigOrFail cfgPath
  before <- captureState store
  let killed = fixedClock { mhAfterCreate = \_ -> throwIO ThreadKilled }
  r <- try (migrateStoreWith killed store cfg backups)
  case r of
    Left ThreadKilled -> pure ()
    Left other -> assertFailure ("wrong exception: " ++ show other)
    Right other -> assertFailure ("not interrupted: " ++ show other)
  listBackups backups >>= assertEqual "no file left" []
  assertUnchanged "interrupted backup" before store

-- The transaction commits but the read-back disagrees (here the
-- objects vanish inside the transaction): reported as
-- MigrateVerifyFailed with the backup, no receipt.
caseMigrateVerifyFails :: IO ()
caseMigrateVerifyFails = withScratch "migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"
      bak = backups </> "store.sqlite.pre-migrate.schema2.1700000000.bak"
  createDirectory backups
  pre <- BS.readFile store
  cfg <- loadConfigOrFail cfgPath
  let lossy = fixedClock { mhSQLite = noMigrationHooks { mgBeforeCommit = (`S.exec` "DELETE FROM objects") } }
  r <- migrateStoreWith lossy store cfg backups
  case r of
    Left err@(MigrateVerifyFailed b why) -> do
      assertEqual "backup" bak b
      assertEqual "reason" "object or job count changed" why
      assertEqual "tag" "migrate-verify-failed" (fst (renderMigrateError err))
      assertBool "names the backup" (bak `isInfixOf` snd (renderMigrateError err))
    other -> assertFailure ("wrong result: " ++ show other)
  BS.readFile bak >>= \b -> assertBool "backup holds the pre-migration bytes" (b == pre)
  listBackups backups >>= assertEqual "no receipt" ["store.sqlite.pre-migrate.schema2.1700000000.bak"]
  lockLeft <- doesFileExist (store ++ ".lock")
  assertBool "ownership released" (not lockLeft)

-- The receipt name appears after the backup was chosen: the migration
-- has committed, the receipt is reported unwritten, and the other file
-- is left exactly as it was (no temp file stays behind).
caseMigrateReceiptFails :: IO ()
caseMigrateReceiptFails = withScratch "migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"
      bak = backups </> "store.sqlite.pre-migrate.schema2.1700000000.bak"
      receipt = bak ++ ".receipt"
  createDirectory backups
  cfg <- loadConfigOrFail cfgPath
  let squat = fixedClock { mhAfterBackup = writeFile receipt "not ours" }
  r <- migrateStoreWith squat store cfg backups
  case r of
    Left err@(MigrateReceiptFailed b _) -> do
      assertEqual "backup" bak b
      assertEqual "tag" "migrate-receipt-failed" (fst (renderMigrateError err))
    other -> assertFailure ("wrong result: " ++ show other)
  readFile receipt >>= assertEqual "existing receipt untouched" "not ours"
  listBackups backups >>= assertEqual "backup and the squatted name only"
    ["store.sqlite.pre-migrate.schema2.1700000000.bak", "store.sqlite.pre-migrate.schema2.1700000000.bak.receipt"]
  roTexts store "SELECT value FROM store_meta WHERE key = 'schema_version'" >>= assertEqual "committed" ["3"]

-- A crash between the receipt's temporary write and its move leaves
-- a stale <receipt>.tmp behind; the next migration ignores it (the
-- temporary name is unique per attempt) instead of refusing after
-- the commit.
caseMigrateStaleReceiptTmpIgnored :: IO ()
caseMigrateStaleReceiptTmpIgnored = withScratch "migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"
      bak = backups </> "store.sqlite.pre-migrate.schema2.1700000000.bak"
      receipt = bak ++ ".receipt"
      stale = receipt ++ ".tmp"
  createDirectory backups
  writeFile stale "stale temporary from a crashed run"
  cfg <- loadConfigOrFail cfgPath
  r <- migrateStoreWith fixedClock store cfg backups
  rc <- case r of
    Right (Migrated got) -> pure got
    other -> assertFailure ("stale temporary was fatal: " ++ show other)
  assertEqual "backup" bak (mrBackup rc)
  assertEqual "receipt" receipt (mrReceipt rc)
  readFile stale >>= assertEqual "stale temporary left alone" "stale temporary from a crashed run"
  readFile receipt >>= assertBool "receipt written" . ("haskoki-store-migration-receipt: 1" `isPrefixOf`)
  listBackups backups >>= assertEqual "backup, receipt and the stale file only"
    [ "store.sqlite.pre-migrate.schema2.1700000000.bak"
    , "store.sqlite.pre-migrate.schema2.1700000000.bak.receipt"
    , "store.sqlite.pre-migrate.schema2.1700000000.bak.receipt.tmp" ]

-- A stale new-format temporary (<receipt>.tmp.<pid>.<nonce>) from a
-- dead pid is removed when the next migration writes its receipt;
-- only provably-dead owners are cleaned.
caseMigrateStaleReceiptTmpCleaned :: IO EnvScope -> IO ()
caseMigrateStaleReceiptTmpCleaned mkScope = withScratch "migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"
      bak = backups </> "store.sqlite.pre-migrate.schema2.1700000000.bak"
      receipt = bak ++ ".receipt"
  createDirectory backups
  dead <- reapedPid mkScope
  let stale = receipt ++ ".tmp." ++ show dead ++ ".0"
  writeFile stale "stale temporary from a crashed run"
  cfg <- loadConfigOrFail cfgPath
  r <- migrateStoreWith fixedClock store cfg backups
  rc <- case r of
    Right (Migrated got) -> pure got
    other -> assertFailure ("migration failed: " ++ show other)
  assertEqual "receipt" receipt (mrReceipt rc)
  gone <- not <$> doesFileExist stale
  assertBool "stale temporary cleaned" gone
  listBackups backups >>= assertEqual "backup and receipt only, stale cleaned"
    [ "store.sqlite.pre-migrate.schema2.1700000000.bak"
    , "store.sqlite.pre-migrate.schema2.1700000000.bak.receipt" ]

-- Repeated asynchronous interruptions of the backup write never
-- leave a file behind: the descriptor release is registered before
-- the write is unmasked.
caseMigrateInterruptedWriteRepeated :: IO ()
caseMigrateInterruptedWriteRepeated = withScratch "migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"
  createDirectory backups
  cfg <- loadConfigOrFail cfgPath
  before <- captureState store
  let killed = fixedClock { mhAfterCreate = \_ -> throwIO ThreadKilled }
      once = do
        r <- try (migrateStoreWith killed store cfg backups)
        case r of
          Left ThreadKilled -> pure ()
          Left other -> assertFailure ("wrong exception: " ++ show other)
          Right other -> assertFailure ("not interrupted: " ++ show other)
        listBackups backups >>= assertEqual "no file left" []
  sequence_ (replicate 20 once)
  assertUnchanged "interrupted backups" before store

-- Backup directories on filesystems without hard links (vfat, some
-- FUSE/NFS) fail the receipt's link(2) with EPERM, ENOTSUP,
-- EOPNOTSUPP or EXDEV; the receipt then falls back to an O_EXCL
-- create-and-write of the final name.
caseMigrateReceiptLinkFallback :: IO ()
caseMigrateReceiptLinkFallback = mapM_ one
  [ ("EPERM", ePERM)
  , ("ENOTSUP", eNOTSUP)
  , ("EOPNOTSUPP", eOPNOTSUPP)
  , ("EXDEV", eXDEV) ]
  where
    one (name, errno) = withScratch "migrate" $ \dir -> do
      (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
      let backups = dir </> "backups"
          bak = backups </> "store.sqlite.pre-migrate.schema2.1700000000.bak"
          receipt = bak ++ ".receipt"
      createDirectory backups
      cfg <- loadConfigOrFail cfgPath
      let noLinks = fixedClock { mhLink = \_ _ -> ioError (errnoToIOError "link" errno Nothing Nothing) }
      r <- migrateStoreWith noLinks store cfg backups
      rc <- case r of
        Right (Migrated got) -> pure got
        other -> assertFailure (name ++ ": no fallback: " ++ show other)
      assertEqual (name ++ ": receipt") receipt (mrReceipt rc)
      readFile receipt >>= assertBool (name ++ ": receipt written") . ("haskoki-store-migration-receipt: 1" `isPrefixOf`)
      listBackups backups >>= assertEqual (name ++ ": backup and receipt only, no temporary left")
        [ "store.sqlite.pre-migrate.schema2.1700000000.bak"
        , "store.sqlite.pre-migrate.schema2.1700000000.bak.receipt" ]

-- The link fallback still never overwrites: when the final receipt
-- name appears mid-migration on a link-less filesystem, the receipt
-- is reported unwritten and the other file is untouched.
caseMigrateReceiptLinkFallbackNeverOverwrites :: IO ()
caseMigrateReceiptLinkFallbackNeverOverwrites = withScratch "migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"
      bak = backups </> "store.sqlite.pre-migrate.schema2.1700000000.bak"
      receipt = bak ++ ".receipt"
  createDirectory backups
  cfg <- loadConfigOrFail cfgPath
  let squat = fixedClock
        { mhAfterBackup = writeFile receipt "not ours"
        , mhLink = \_ _ -> ioError (errnoToIOError "link" ePERM Nothing Nothing) }
  r <- migrateStoreWith squat store cfg backups
  case r of
    Left err@(MigrateReceiptFailed b why) -> do
      assertEqual "backup" bak b
      assertEqual "tag" "migrate-receipt-failed" (fst (renderMigrateError err))
      assertBool "the direct write refused the taken name"
        ("appeared during the migration" `isInfixOf` why)
    other -> assertFailure ("wrong result: " ++ show other)
  readFile receipt >>= assertEqual "existing receipt untouched" "not ours"
  listBackups backups >>= assertEqual "backup and the squatted name only"
    [ "store.sqlite.pre-migrate.schema2.1700000000.bak"
    , "store.sqlite.pre-migrate.schema2.1700000000.bak.receipt" ]

-- Any other link failure (here EACCES) stays a receipt failure: no
-- fallback, the migration is reported committed-but-unreceipted.
caseMigrateReceiptLinkOtherFails :: IO ()
caseMigrateReceiptLinkOtherFails = withScratch "migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"
      bak = backups </> "store.sqlite.pre-migrate.schema2.1700000000.bak"
  createDirectory backups
  cfg <- loadConfigOrFail cfgPath
  let badLink = fixedClock { mhLink = \_ _ -> ioError (errnoToIOError "link" eACCES Nothing Nothing) }
  r <- migrateStoreWith badLink store cfg backups
  case r of
    Left err@(MigrateReceiptFailed b _) -> do
      assertEqual "backup" bak b
      assertEqual "tag" "migrate-receipt-failed" (fst (renderMigrateError err))
    other -> assertFailure ("wrong result: " ++ show other)
  listBackups backups >>= assertEqual "backup only, no temporary left"
    ["store.sqlite.pre-migrate.schema2.1700000000.bak"]

caseMigrateTxnFailureKeepsStore :: IO ()
caseMigrateTxnFailureKeepsStore = withScratch "migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.3.1.0" dir
  let backups = dir </> "backups"
  createDirectory backups
  cfg <- loadConfigOrFail cfgPath
  before <- captureState store
  let full = fixedClock { mhSQLite = noMigrationHooks { mgAfterBegin = \db -> do
        n <- pragmaInt db "PRAGMA page_count"
        S.exec db (T.pack ("PRAGMA max_page_count = " ++ show n)) } }
  r <- migrateStoreWith full store cfg backups
  bak <- case r of
    Left (MigrateTxnFailed b (StoreFull _)) -> pure b
    other -> assertFailure ("wrong result: " ++ show other)
  assertUnchanged "failed transaction" before store
  BS.readFile bak >>= \b -> assertBool "backup kept and complete" (b == ssBytes before)
  receipts <- filter (".receipt" `isSuffixOf`) <$> listBackups backups
  assertEqual "no receipt" [] receipts
  r2 <- migrateStoreWith fixedClock store cfg backups
  case r2 of
    Right (Migrated rc) -> assertBool "a new backup name" (mrBackup rc /= bak)
    other -> assertFailure ("retry: " ++ show other)

-- | A COMMIT failure with the transaction still active takes the
-- failed-transaction path, never the unknown-outcome error: a second
-- connection holds a read transaction while the writer's busy
-- timeout is zeroed before COMMIT, so COMMIT reports busy with the
-- transaction open. The report says the transaction failed before
-- committing with no rollback claim at all (this path rolls back
-- under verification, but the shared constructor cannot say so),
-- never claiming a rollback or an unchanged store (this fixture's
-- bytes do happen to be unchanged, asserted below).
caseMigrateCommitBusyRollsBack :: IO ()
caseMigrateCommitBusyRollsBack = withScratch "migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"
  createDirectory backups
  cfg <- loadConfigOrFail cfgPath
  before <- captureState store
  bracket (S.open (T.pack store)) S.close $ \reader -> do
    S.exec reader "BEGIN"
    S.exec reader "SELECT value FROM store_meta"
    let impatient = fixedClock { mhSQLite = noMigrationHooks { mgBeforeCommit = \db ->
          S.exec db "PRAGMA busy_timeout = 0" } }
    r <- migrateStoreWith impatient store cfg backups
    case r of
      Left err@(MigrateTxnFailed _ _) -> do
        let (tag, detail) = renderMigrateError err
        assertEqual "tag" "migrate-failed" tag
        assertBool "says transaction failed" ("transaction failed" `isInfixOf` detail)
        assertBool "says before committing" ("before committing" `isInfixOf` detail)
        assertBool "says establish state" ("to establish the store state" `isInfixOf` detail)
        assertBool "says run store check" ("store check" `isInfixOf` detail)
        assertBool "no rollback word" (not ("rollback" `isInfixOf` detail))
        assertBool "no rolled-back claim" (not ("rolled back" `isInfixOf` detail))
        assertBool "no unchanged claim" (not ("was not changed" `isInfixOf` detail))
        assertBool "no unknown outcome" (not ("outcome is unknown" `isInfixOf` detail))
        assertBool "backup kept" ("Backup kept at" `isInfixOf` detail)
      other -> assertFailure ("wrong result: " ++ show other)
    assertUnchanged "blocked COMMIT" before store

-- | A COMMIT failure (here an early COMMIT through the
-- before-commit seam, so the outer COMMIT has no transaction and
-- the store moved) never claims the store was unchanged: both
-- renderers say the COMMIT failed with an unknown outcome, name
-- running store check, and keep the backup. The error is the
-- dedicated unknown-outcome constructor, matched by pattern, under
-- its own tag.
caseMigrateCommitFailureHonest :: IO ()
caseMigrateCommitFailureHonest = withScratch "migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.3.1.0" dir
  let backups = dir </> "backups"
  createDirectory backups
  cfg <- loadConfigOrFail cfgPath
  before <- captureState store
  let commitEarly = fixedClock { mhSQLite = noMigrationHooks { mgBeforeCommit = (`S.exec` "COMMIT") } }
  r <- migrateStoreWith commitEarly store cfg backups
  case r of
    Left err@(MigrateCommitUnknown _ _) -> do
      let (tag, detail) = renderMigrateError err
          (_, detailAfter) = renderMigrateErrorAfterClear err
      assertEqual "tag" "migrate-commit-unknown" tag
      mapM_ (\(ctx, d) -> do
        assertBool (ctx ++ ": says COMMIT failed") ("COMMIT failed" `isInfixOf` d)
        assertBool (ctx ++ ": says outcome unknown") ("outcome is unknown" `isInfixOf` d)
        assertBool (ctx ++ ": says store may be at schema 3") ("may already be at schema 3" `isInfixOf` d)
        assertBool (ctx ++ ": says run check") ("store check" `isInfixOf` d)
        assertBool (ctx ++ ": backup kept") ("Backup kept at" `isInfixOf` d)
        assertBool (ctx ++ ": no did-not-commit claim") (not ("did not commit" `isInfixOf` d))
        assertBool (ctx ++ ": no unchanged claim") (not ("was not changed" `isInfixOf` d))
        assertBool (ctx ++ ": no unchanged word") (not ("unchanged" `isInfixOf` d))
        ) [("plain", detail), ("after-clear", detailAfter)]
      assertBool "after-clear names the clearing" ("cold journal was unlinked or treated as absent" `isInfixOf` detailAfter)
      moved <- captureState store
      assertBool "store moved (early commit landed)" (ssBytes before /= ssBytes moved)
      names <- listBackups backups
      case filter (not . (".receipt" `isSuffixOf`)) names of
        [b] -> BS.readFile (backups </> b) >>= \bytes ->
          assertBool "backup kept and complete" (bytes == ssBytes before)
        bs -> assertFailure ("expected one backup, got: " ++ show bs)
    other -> assertFailure ("wrong result: " ++ show other)

caseMigrateLeavesSeedsToOpen :: IO ()
caseMigrateLeavesSeedsToOpen = withScratch "migrate" $ \dir -> do
  (store, _) <- copyReleasedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"
  createDirectory backups
  cfgPath <- writeStoreConfig (dir </> "s.toml") store
    (fixtureLabels ++ ["haskoki-audit"]) (fixtureSo ++ ["70435168"]) (fixtureUser ++ ["81546279"])
  cfg <- loadConfigOrFail cfgPath
  r <- migrateStore store cfg backups
  case r of
    Right (Migrated rc) -> assertEqual "frozen only stored rowless" [TokenId 1] (mrFrozen rc)
    other -> assertFailure (show other)
  roTexts store "SELECT token_id FROM tokens ORDER BY token_id"
    >>= assertEqual "migrate created no token" ["0000000000000001", "0000000000000002"]
  openReconciled store cfg >>= either (assertFailure . show) closeAcquired
  roTexts store "SELECT token_id FROM credentials ORDER BY token_id"
    >>= assertEqual "the open seeded token 3 with its row"
          ["0000000000000001", "0000000000000002", "0000000000000003"]

caseBackupCandidates :: IO ()
caseBackupCandidates = do
  let cs = backupCandidates "/srv/t/token.sqlite" "/b" 2 1700000000
  assertEqual "count" 100 (length cs)
  case cs of
    (c0 : c1 : _) -> do
      assertEqual "first" "/b/token.sqlite.pre-migrate.schema2.1700000000.bak" c0
      assertEqual "second" "/b/token.sqlite.pre-migrate.schema2.1700000000-1.bak" c1
    _ -> assertFailure "fewer than two candidates"
  assertEqual "last" ["/b/token.sqlite.pre-migrate.schema2.1700000000-99.bak"] (drop 99 cs)
  assertEqual "distinct" 100 (length (nub cs))

caseMigrateErrorRender :: IO ()
caseMigrateErrorRender = do
  let bak = "/b/store.sqlite.pre-migrate.schema2.1700000000.bak"
      cases =
        [ (MigrateConfig ConfigNoPath, "config-mismatch")
        , (MigrateUnsafeBackupDir "/b" "is not writable", "migrate-unsafe-backup-dir")
        , (MigrateStore (StoreNeedsMigration 2 3), "store-migration-required")
        , (MigrateIdentityRefused (RefuseLabelChanged (TokenId 2) (SlotId 1) "haskoki-ops" "x"), "store-identity-refused")
        , (MigrateDemoPinsRefused [TokenId 1], "store-demo-pins-refused")
        , (MigrateStoreChanged, "migrate-store-changed")
        , (MigrateBackupExists bak, "migrate-backup-exists")
        , (MigrateBackupFailed "cannot write", "migrate-backup-failed")
        , (MigrateTxnFailed bak (StoreFull "disk full"), "migrate-failed")
        , (MigrateCommitUnknown bak (StoreIO "cannot commit: database is locked"), "migrate-commit-unknown")
        , (MigrateVerifyFailed bak "schema marker not advanced", "migrate-verify-failed")
        , (MigrateReceiptFailed bak "disk full", "migrate-receipt-failed")
        ]
  mapM_ (\(err, tag) -> do
          let (t, detail) = renderMigrateError err
          assertEqual ("tag of " ++ show err) tag t
          assertNoPins ("render of " ++ show err) detail
          assertNoPins "show" (show err)) cases
  mapM_ (\err -> assertBool ("names the backup: " ++ show err) (bak `isInfixOf` snd (renderMigrateError err)))
    [MigrateTxnFailed bak (StoreFull "disk full"), MigrateCommitUnknown bak (StoreIO "x"), MigrateVerifyFailed bak "x", MigrateReceiptFailed bak "x"]
  let unknownDetail = snd (renderMigrateError (MigrateCommitUnknown bak (StoreIO "x")))
  assertBool "unknown says COMMIT failed" ("COMMIT failed" `isInfixOf` unknownDetail)
  assertBool "unknown says outcome unknown" ("outcome is unknown" `isInfixOf` unknownDetail)
  assertBool "unknown names schema 3" ("may already be at schema 3" `isInfixOf` unknownDetail)
  assertBool "unknown never says did not commit" (not ("did not commit" `isInfixOf` unknownDetail))
  assertBool "unknown never says was not changed" (not ("was not changed" `isInfixOf` unknownDetail))
  assertBool "unknown never says unchanged" (not ("unchanged" `isInfixOf` unknownDetail))

-- The foreign-sidecar refusal never sends the operator to the
-- serving open (whose checkpoint would merge the WAL): it names
-- moving both files aside, keeping them, and checking again.
caseForeignSidecarRemedy :: IO ()
caseForeignSidecarRemedy = do
  let (tag, detail) = renderStoreRefusal (StoreForeignSidecar "/srv/t/token.sqlite-wal")
  assertEqual "tag" "store-foreign-sidecar" tag
  assertBool "names the wal" ("/srv/t/token.sqlite-wal" `isInfixOf` detail)
  assertBool "names the shm" ("/srv/t/token.sqlite-shm" `isInfixOf` detail)
  assertBool "never start the service" ("do not start the service" `isInfixOf` detail)
  assertBool "keep both" ("keep both" `isInfixOf` detail)
  assertBool "check again" ("run store check again" `isInfixOf` detail)
  assertBool "no start-the-service route" (not ("Start the serving" `isInfixOf` detail))
  assertBool "single line" ('\n' `notElem` detail)
  assertNoPins "remedy" (tag ++ ": " ++ detail)
  let (tag2, detail2) = renderStoreRefusal (StoreForeignSidecar "/srv/t/token.sqlite-shm")
  assertEqual "shm tag" "store-foreign-sidecar" tag2
  assertBool "shm names the wal" ("/srv/t/token.sqlite-wal" `isInfixOf` detail2)
  assertEqual "migrate tag" "store-foreign-sidecar"
    (fst (renderMigrateError (MigrateStore (StoreForeignSidecar "/b/store.sqlite-wal"))))
