{-# LANGUAGE ForeignFunctionInterface #-}
{-# LANGUAGE OverloadedStrings #-}
{- | Store preflight, explicit migration and recovery (AC-05):
released-binary fixtures, refused opens that write nothing, the
read-only snapshot and plan, the owned migration, and recovery.
-}
module PreflightSpec (spec, migrateChildMain, migrateChildSmallMain, reservedHolderMain) where

import qualified Data.ByteString as BS
import qualified Data.ByteString.Char8 as BC8
import qualified Data.Map.Strict as Map
import Control.Concurrent (forkIO, threadDelay)
import Control.Concurrent.MVar (newEmptyMVar, putMVar, takeMVar)
import Control.Exception (AsyncException (ThreadKilled), IOException, bracket, onException, throwIO, try)
import Control.Monad (forever, when)
import Data.Bits ((.&.))
import Data.IORef (atomicModifyIORef', newIORef, readIORef, writeIORef)
import Data.List (isInfixOf, isPrefixOf, isSuffixOf, nub, sort, stripPrefix)
import qualified Database.SQLite3 as S
import Foreign.C.Error (eACCES, eNOTSUP, eOPNOTSUPP, ePERM, eXDEV, errnoToIOError)
import Foreign.C.Types (CInt (..))
import qualified Data.Text as T
import System.Directory (createDirectory, doesFileExist, listDirectory, removeFile, renameFile)
import System.Environment (getExecutablePath)
import System.Exit (ExitCode (ExitFailure), exitWith)
import System.FilePath ((</>))
import System.Posix.Files (createNamedPipe, createSymbolicLink, fileMode, fileSize, getFileStatus, modificationTime)
import System.Posix.IO (OpenMode (ReadOnly), closeFd, defaultFileFlags, openFd)
import System.Posix.Process (getProcessID)
import System.Posix.Signals (sigKILL, signalProcess)
import System.IO (IOMode (AppendMode), hClose, openFile)
import System.IO.Error (fullErrorType, mkIOError)
import System.Posix.User (getEffectiveUserID)
import System.Timeout (timeout)
import System.Process (CreateProcess (..), ProcessHandle, StdStream (..), createProcess, getPid, getProcessExitCode, proc, waitForProcess)
import Test.Tasty (DependencyType (AllFinish), TestTree, after, testGroup)
import Test.Tasty.HUnit (HUnitFailure, assertBool, assertEqual, assertFailure, testCase)

import Haskoki.Ctl (CtlExit (..), runCtl)
import Haskoki.FFI.Standard (StdStoreError (..))
import Haskoki.Runtime.Storage
  (CommitResult (..), CredentialRecord (..), IdentityRefusal (..), StoreDelta (..), StoreError (..), TokenRecord (..), Store (..), emptyDelta, renderIdentityRefusal)
import Haskoki.Types (SlotId (..), TokenId (..))
import Haskoki.Runtime.Catalog (asyncHomeConfig, asyncHomeEntry, homeCatalogEntry, identityCatalog)
import Haskoki.Runtime.Config (Config (..), StorageCfg (..), StorageKind (..), defaultConfig, loadConfigFile)

import Haskoki.Runtime.Storage.Preflight
  ( MigrateError (..), MigrateHooks (..), MigrateOutcome (..), MigrationOp (..), MigrationReceipt (..)
  , PlanVerdict (..), PreflightRefusal (..), StoreOpenPlan (..)
  , backupCandidates, checkStoreOpen, configSelectsStore, migrateStore, migrateStoreWith
  , noMigrateHooks, planVerdict, renderMigrateError, renderMigrateErrorAfterClear, renderPlan, renderReceipt, renderStoreRefusal
  , sha256Hex )
import Haskoki.Runtime.Storage.SQLite
  (MigrateTxnError (..), MigrationHooks (..), OwnerState (..), SQLiteMigration (..), StoreSnapshot (..), migrateOwned, noMigrationHooks, openSQLiteStore, probeOwner, readStoreSnapshot, withOwnedStoreFile)

import StoreFixtures

spec :: IO EnvScope -> TestTree
spec mkScope = testGroup "Store preflight"
  [ testGroup "released fixtures"
      [ testCase "query URI refuses before the check" caseSpellingRefused
      , testCase "sha-256 is the standard digest" caseSha256Vector
      , testCase "sha-256 of the empty string" caseSha256Empty
      , testCase "sha-256 of the 448-bit FIPS message" caseSha256Long
      , testCase "v0.3.1.0 fixture matches its manifest" (caseFixtureManifest "v0.3.1.0")
      , testCase "v0.4.0.0 fixture matches its manifest" (caseFixtureManifest "v0.4.0.0")
      , testCase "v0.3.1.0 manifest names the committed generator and template" (caseManifestGenerator "v0.3.1.0")
      , testCase "v0.4.0.0 manifest names the committed generator and template" (caseManifestGenerator "v0.4.0.0")
      ]
  , testGroup "refused open"
      [ testCase "v0.3.1.0 store refuses unchanged under its own config" (caseOldStoreRefuses "v0.3.1.0" 1 False)
      , testCase "v0.3.1.0 store refuses unchanged under a drifted config" (caseOldStoreRefuses "v0.3.1.0" 1 True)
      , testCase "v0.4.0.0 store refuses unchanged under its own config" (caseOldStoreRefuses "v0.4.0.0" 2 False)
      , testCase "v0.4.0.0 store refuses unchanged under a drifted config" (caseOldStoreRefuses "v0.4.0.0" 2 True)
      , testCase "an empty schema-1 store refuses unchanged" caseEmptyV1Refuses
      , testCase "a fully provisioned schema-2 store refuses unchanged" caseProvisionedV2Refuses
      , testCase "schema 1 with a credentials table is corrupt, unchanged" caseV1WithCredentialsCorrupt
      , testCase "unknown schema versions refuse unchanged" caseUnknownVersionsRefuse
      , testCase "schema-3 rowless tokens still name their ids" caseV3RowlessNamesIds
      , testCase "a foreign WAL refuses the serving open, merging nothing" (caseServingRefusesForeignWal mkScope)
      , testCase "a FIFO store refuses the serving open without hanging" (caseServingRefusesFifoStore mkScope)
      ]
  , testGroup "snapshot"
      [ testCase "snapshot reads a released store without writing" caseSnapshotReadsFixture
      , testCase "snapshot never creates a missing store" caseSnapshotNeverCreates
      , testCase "snapshot reads a store in a read-only directory" caseSnapshotReadOnlyDir
      , testCase "snapshot refuses a hot journal, touching nothing" caseSnapshotRefusesJournal
      , testCase "snapshot refuses a symlinked, FIFO or device journal without hanging" (caseSnapshotRefusesNonRegularJournal mkScope)
      , testCase "snapshot diagnoses garbage and corrupt records" caseSnapshotDiagnoses
      , testCase "owner probe: absent and in-process live" caseProbeAbsentAndLive
      , after AllFinish "/death after reservation leaves a gap, never reuse/" $
          testCase "owner probe: stale lock reported and left in place" (caseProbeStaleLeftInPlace mkScope)
      , testCase "owner probe: unreadable lock is live" (caseProbeUnreadableLive mkScope)
      , after AllFinish "/death after reservation leaves a gap, never reuse/" $
          caseProbeStaleTakeover
      ]
  , testGroup "plan"
      [ testCase "v0.4.0.0 plan: freeze the rowless token, move to 3" casePlanV04
      , testCase "v0.3.1.0 plan: create the table, freeze both, move to 3" casePlanV031
      , testCase "a current provisioned store is openable" casePlanCurrentOpenable
      , testCase "a drifted catalog is an identity refusal" casePlanDrift
      , testCase "configured but unstored tokens are seeds, not migration" casePlanSeeds
      , testCase "plan rendering carries ids, never PINs" casePlanRedacted
      , testCase "config must select the same sqlite file" caseConfigSelects
      , testCase "config select compares decoded spellings" caseConfigSelectsUri
      , testCase "schema-3 rowless tokens plan a freeze with no version move" casePlanV3Rowless
      , testCase "a v0.4 async-created store plans a freeze and a move under the async home catalog" casePlanAsyncV04
      , testCase "a schema-3 async-created store is openable under the async home catalog" casePlanAsyncSeededV3
      , testCase "the async home entry is the async label with the home PINs" caseAsyncHomeEntry
      , testCase "check on a missing path says there is no store" casePlanMissingPath
      , testCase "check on a store held by another fd is refused as live" casePlanLiveOwner
      , testCase "check rides out a kernel lock released a moment later" casePlanTransientLockFree
      , testCase "store-full has its own refusal tag" caseStoreFullTag
      , testCase "the redaction check matches PINs at digit boundaries" caseNoPinsDigitBoundary
      , testCase "refusal prose names no relabel command and no phase" caseRefusalProse
      , after AllFinish "/death after reservation leaves a gap, never reuse/" $
          caseCheckStaleTakeover
      ]
  , testGroup "owned migration"
      [ testCase "schema 1 migrates: table, rows, marker; nothing else moves" caseOwnedMigratesV1
      , testCase "schema 2 migrates; an existing row is kept byte-exact" caseOwnedMigratesV2KeepsRow
      , testCase "a v0.4 async-created store migrates under the async plan" caseOwnedMigratesAsync
      , testCase "schema 3 freezes rows with the marker unchanged" caseOwnedFreezesAtV3
      , testCase "a freeze over an existing row aborts the whole migration" caseOwnedRefusesReplacingRow
      , testCase "a moved schema marker aborts unchanged" caseOwnedSchemaMoved
      , testCase "a crash before commit rolls back and releases ownership" caseOwnedCrashRollsBack
      , testCase "a full disk rolls back unchanged" caseOwnedFullDisk
      , testCase "the migration connection runs with synchronous EXTRA" caseOwnedPinsSynchronousExtra
      , testCase "ownership is refused while an owner is live" caseOwnedRefusesLive
      , testCase "ownership never creates a store file" caseOwnedNeverCreates
      ]
  , testGroup "migrate"
      [ testCase "v0.4.0.0: freeze the rowless token, keep the in-band row" caseMigrateV04
      , testCase "v0.3.1.0: freeze both tokens" caseMigrateV031
      , testCase "schema 3: freeze the rowless token, marker stays 3" caseMigrateSchema3Rowless
      , testCase "a v0.4 async-created store migrates under the async home catalog" caseMigrateAsyncV04
      , testCase "a current store needs nothing and gets no backup" caseMigrateNotNeeded
      , testCase "a drifted catalog refuses before any write" caseMigrateRefusesIdentityDrift
      , testCase "another store's config refuses before any write" caseMigrateRefusesConfigMismatch
      , testCase "unsafe backup directories refuse before any write" caseMigrateUnsafeBackupDirs
      , testCase "a live owner refuses before any write" caseMigrateLiveOwner
      , testCase "a hot journal refuses before ownership, both files untouched" caseMigrateHotJournal
      , testCase "a zero-byte journal is ignored" caseMigrateZeroByteJournal
      , testCase "a cold journal is cleared under exclusive locks, then the migration runs" caseMigrateClearsColdJournal
      , testCase "a cold journal plus a foreign -wal refuses with everything untouched" caseMigrateColdJournalWithWalRefuses
      , testCase "a migration through a symlink locks the target file" caseMigrateSymlinkLocksTarget
      , testCase "a store changed after the plan keeps its cold journal" caseMigrateStoreChangedKeepsColdJournal
      , testCase "a cold journal that vanished counts as already cleared" caseMigrateVanishedColdJournalCleared
      , testCase "a failure after the clear still reports the clearing" caseMigrateReportsClearOnFailure
      , testCase "a schema-3 store plus a cold journal needs nothing, journal untouched" caseMigrateSchema3ColdNotNeeded
      , testCase "a migration with no cold journal records cold-journal-removed: no" caseMigrateReceiptColdJournalNo
      , testCase "a cold journal while another process holds RESERVED refuses" (caseColdJournalReservedRefuses mkScope)
      , testCase "a store changed after the plan refuses" caseMigrateStoreChanged
      , testCase "an existing backup name is never overwritten" caseMigrateNeverOverwrites
      , testCase "all 100 backup names taken refuses" caseMigrateBackupNamesExhausted
      , testCase "a hashing failure refuses before any write" caseMigrateHashFailure
      , testCase "the clock: one reading names the backup, completion is read after the commit" caseMigrateClockReadings
      , testCase "the verified backup is recorded before BEGIN" caseBackupVerifiedBeforeBegin
      , testCase "a backup write failing after create refuses; only an existing name advances" caseMigrateBackupWriteFails
      , testCase "an interrupted backup write leaves no file" caseMigrateInterruptedWriteLeavesNoFile
      , testCase "a failed read-back after commit is reported with the backup" caseMigrateVerifyFails
      , testCase "a receipt name taken after the backup is never overwritten" caseMigrateReceiptFails
      , testCase "a stale receipt temporary from a crash is ignored, not fatal" caseMigrateStaleReceiptTmpIgnored
      , testCase "a stale receipt temporary from a dead pid is cleaned on the next migrate" (caseMigrateStaleReceiptTmpCleaned mkScope)
      , testCase "repeated interrupted backup writes leave no file" caseMigrateInterruptedWriteRepeated
      , testCase "a link failure for want of hard links falls back to a direct receipt write" caseMigrateReceiptLinkFallback
      , testCase "the link fallback never overwrites a taken receipt name" caseMigrateReceiptLinkFallbackNeverOverwrites
      , testCase "any other link failure stays a receipt failure" caseMigrateReceiptLinkOtherFails
      , testCase "a failed transaction keeps the store and the backup" caseMigrateTxnFailureKeepsStore
      , testCase "a COMMIT blocked by a reader rolls back unchanged" caseMigrateCommitBusyRollsBack
      , testCase "appended catalog tokens are left to the next open" caseMigrateLeavesSeedsToOpen
      , testCase "naming: candidate backup names" caseBackupCandidates
      , testCase "migrate errors render tags and paths, never PINs" caseMigrateErrorRender
      , testCase "a foreign sidecar refusal names moving both files aside" caseForeignSidecarRemedy
      , after AllFinish "/death after reservation leaves a gap, never reuse/" $
          caseMigrateStaleTakeover
      , testCase "a COMMIT failure never claims the store was unchanged" caseMigrateCommitFailureHonest
      ]
  , testGroup "recovery"
      [ after AllFinish "/death after reservation leaves a gap, never reuse/" $
          testCase "a killed migration: refused, rolled back by the open, retried" (caseKilledMigrationRecovers mkScope)
      , after AllFinish "/death after reservation leaves a gap, never reuse/" $
          testCase "a killed migration: restore with the journal moved aside" (caseKilledRestoreMovesJournal mkScope)
      , after AllFinish "/death after reservation leaves a gap, never reuse/" $
          testCase "a killed small migration leaves a cold journal that migrate clears" (caseKilledSmallMigrationClears mkScope)
      , testCase "restore brings back the older credentials and schema" caseRestoreBringsBackOldCredentials
      , testCase "a newer schema is refused by open, check and migrate" caseNewerSchemaRefusedEverywhere
      , testCase "check reports from a read-only directory; migrate cannot own it" caseCheckNeverOwns
      ]
  ]

-- | The check entry normalizes spellings like the open: a query
-- URI refuses before any filesystem touch (no fixture needed).
caseSpellingRefused :: IO ()
caseSpellingRefused = do
  let q = "file:/definitely/missing.db?mode=memory"
  r <- checkStoreOpen q defaultConfig
  case r of
    Left (StoreIO msg) -> assertEqual "exact refusal"
      ("file: URI with query/fragment refused (bare paths only): " ++ q) msg
    Left other -> assertFailure ("query URI must refuse by spelling, got: " ++ show other)
    Right _ -> assertFailure "query URI passed the check"

caseSha256Vector :: IO ()
caseSha256Vector = do
  r <- sha256Hex "abc"
  assertEqual "FIPS 180-2 vector"
    (Right "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") r

caseSha256Empty :: IO ()
caseSha256Empty = do
  r <- sha256Hex ""
  assertEqual "FIPS 180-4 empty vector"
    (Right "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") r

caseSha256Long :: IO ()
caseSha256Long = do
  r <- sha256Hex "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
  assertEqual "FIPS 180-4 448-bit vector"
    (Right "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1") r

-- | The committed store is byte-for-byte the one the manifest
-- describes, and its read-only shape matches the recorded shape.
caseFixtureManifest :: String -> IO ()
caseFixtureManifest tag = withScratch "fixture-manifest" $ \dir -> do
  root <- storePackageRoot
  manifest <- readManifest (root </> "tests" </> "fixtures" </> "stores" </> tag </> "manifest.txt")
  (store, _) <- copyReleasedFixture tag dir
  digest <- sha256Hex =<< BS.readFile store
  assertEqual "store digest" (fmap Right (lookup "store-sha256" manifest)) (Just digest)
  schema <- roTexts store "SELECT value FROM store_meta WHERE key = 'schema_version'"
  assertEqual "schema" (fmap words (lookup "schema-version" manifest)) (Just schema)
  toks <- roTexts store "SELECT token_id FROM tokens ORDER BY token_id"
  assertEqual "tokens" (fmap words (lookup "tokens" manifest)) (Just toks)
  tables <- roTexts store "SELECT name FROM sqlite_master WHERE type = 'table'"
  creds <- if "credentials" `elem` tables
    then roTexts store "SELECT token_id FROM credentials ORDER BY token_id"
    else pure []
  let want = fmap (\v -> if v == "none" then [] else words v) (lookup "credentials" manifest)
  assertEqual "credential rows" want (Just creds)
  case lookup "release-tag" manifest of
    Just t | t == tag -> pure ()
    other -> assertFailure ("manifest names the wrong release: " ++ show other)

-- | A released old store, opened through the production acquisition
-- with its own or a drifted config, refuses as migration-required
-- and leaves bytes, schema, tables and credential authority intact.
caseOldStoreRefuses :: String -> Int -> Bool -> IO ()
caseOldStoreRefuses tag found drifted = withScratch "refused-open" $ \dir -> do
  (store, cfgPath0) <- copyReleasedFixture tag dir
  cfgPath <- if drifted
    then writeStoreConfig (dir </> "drift.toml") store
           ["haskoki-demo", "haskoki-ops-renamed"] fixtureSo fixtureUser
    else pure cfgPath0
  cfg <- loadConfigOrFail cfgPath
  before <- captureState store
  r <- openReconciled store cfg
  expectStdNeedsMigration found r
  assertUnchanged (tag ++ " after a refused open") before store

caseEmptyV1Refuses :: IO ()
caseEmptyV1Refuses = withScratch "refused-open" $ \dir -> do
  let store = dir </> "store.db"
  makeSchemaStore 1 store [] []
  cfgPath <- writeStoreConfig (dir </> "c.toml") store ["haskoki-demo"] ["58213946"] ["12873465"]
  cfg <- loadConfigOrFail cfgPath
  before <- captureState store
  openReconciled store cfg >>= expectStdNeedsMigration 1
  assertUnchanged "empty schema-1 store" before store

caseProvisionedV2Refuses :: IO ()
caseProvisionedV2Refuses = withScratch "refused-open" $ \dir -> do
  let store = dir </> "store.db"
  makeSchemaStore 2 store [fixtureToken 1 0 "haskoki-demo"]
    [CredentialRecord (TokenId 1) "58213946" (Just "12873465")]
  cfgPath <- writeStoreConfig (dir </> "c.toml") store ["haskoki-demo"] ["58213946"] ["12873465"]
  cfg <- loadConfigOrFail cfgPath
  before <- captureState store
  openReconciled store cfg >>= expectStdNeedsMigration 2
  assertUnchanged "provisioned schema-2 store" before store

caseV1WithCredentialsCorrupt :: IO ()
caseV1WithCredentialsCorrupt = withScratch "refused-open" $ \dir -> do
  let store = dir </> "store.db"
  makeSchemaStore 2 store [fixtureToken 1 0 "haskoki-demo"] []
  rawExec store "UPDATE store_meta SET value = '1' WHERE key = 'schema_version'"
  before <- captureState store
  r <- openSQLiteStore store
  case r of
    Left (StoreCorrupt _) -> pure ()
    Left other -> assertFailure ("wrong refusal: " ++ show other)
    Right s -> storeClose s >> assertFailure "a schema-1 file with credentials opened"
  assertUnchanged "schema-1 file with a credentials table" before store

caseUnknownVersionsRefuse :: IO ()
caseUnknownVersionsRefuse = mapM_ one ["0", "4", "999", "two"]
  where
    one v = withScratch "refused-open" $ \dir -> do
      let store = dir </> "store.db"
      makeSchemaStore 3 store [fixtureToken 1 0 "haskoki-demo"] []
      rawExec store (T.pack ("UPDATE store_meta SET value = '" ++ v ++ "' WHERE key = 'schema_version'"))
      before <- captureState store
      r <- openSQLiteStore store
      case r of
        Left (StoreSchemaVersion 3 found) -> assertEqual "found version" v found
        Left other -> assertFailure (v ++ ": wrong refusal: " ++ show other)
        Right s -> storeClose s >> assertFailure (v ++ ": opened")
      assertUnchanged ("schema " ++ v) before store

caseV3RowlessNamesIds :: IO ()
caseV3RowlessNamesIds = withScratch "refused-open" $ \dir -> do
  let store = dir </> "store.db"
  makeSchemaStore 3 store [fixtureToken 1 0 "haskoki-demo"] []
  cfgPath <- writeStoreConfig (dir </> "c.toml") store ["haskoki-demo"] ["58213946"] ["12873465"]
  cfg <- loadConfigOrFail cfgPath
  before <- captureState store
  r <- openReconciled store cfg
  case r of
    Left (StdStoreMigrationRequired ids) -> assertEqual "legacy ids" [TokenId 1] ids
    Left other -> assertFailure ("wrong refusal: " ++ show other)
    Right acq -> closeAcquired acq >> assertFailure "rowless store opened"
  assertUnchanged "schema-3 rowless store" before store

-- A valid foreign WAL beside a current store refuses the serving
-- open before any SQLite connection opens: the store bytes are
-- unchanged, the WAL stays in place, and no lock or -shm remains.
caseServingRefusesForeignWal :: IO EnvScope -> IO ()
caseServingRefusesForeignWal mkScope = withScratch "refused-open" $ \dir -> do
  let store = dir </> "store.db"
  makeSchemaStore 3 store [fixtureToken 1 0 "haskoki-demo", fixtureToken 2 1 "haskoki-ops"]
    [ CredentialRecord (TokenId 1) "58213946" (Just "12873465")
    , CredentialRecord (TokenId 2) "69324057" (Just "34095687") ]
  plantForeignWal mkScope store "meta"
  dbBefore <- BS.readFile store
  wBefore <- BS.readFile (store ++ "-wal")
  r <- openSQLiteStore store
  case r of
    Left (StoreForeignSidecar p) -> assertEqual "names the wal" (store ++ "-wal") p
    Left other -> assertFailure ("wrong refusal: " ++ show other)
    Right s -> storeClose s >> assertFailure "the serving open took a store with a foreign WAL"
  BS.readFile store >>= \b -> assertBool "store untouched" (b == dbBefore)
  BS.readFile (store ++ "-wal") >>= \b -> assertBool "wal untouched" (b == wBefore)
  shmLeft <- doesFileExist (store ++ "-shm")
  assertBool "no -shm created" (not shmLeft)
  lockLeft <- doesFileExist (store ++ ".lock")
  assertBool "no lock left" (not lockLeft)

-- A FIFO at the store path refuses the serving open by lstat,
-- never opened: the held writer only keeps a regression from
-- hanging the suite.
caseServingRefusesFifoStore :: IO EnvScope -> IO ()
caseServingRefusesFifoStore mkScope = withScratch "refused-open" $ \dir -> do
  let store = dir </> "store.db"
  createNamedPipe store 0o600
  withFifoWriter mkScope store "not a database file, only pipe garbage" $ do
    r <- openSQLiteStore store
    case r of
      Left (StoreIO m) -> assertBool "names non-regular" ("not a regular file" `isInfixOf` m)
      Left other -> assertFailure ("wrong refusal: " ++ show other)
      Right s -> storeClose s >> assertFailure "the serving open took a FIFO store"

-- | The manifest's generator and template digests name the files in
-- the tree, so an edit to either cannot leave a stale record.
caseManifestGenerator :: String -> IO ()
caseManifestGenerator tag = do
  root <- storePackageRoot
  manifest <- readManifest (root </> "tests" </> "fixtures" </> "stores" </> tag </> "manifest.txt")
  gen <- sha256Hex =<< BS.readFile (root </> "scripts" </> "make-store-fixtures.sh")
  assertEqual "generator digest" (fmap Right (lookup "generator-sha256" manifest)) (Just gen)
  tmpl <- sha256Hex =<< BS.readFile (root </> "tests" </> "fixtures" </> "stores" </> "config.toml.in")
  assertEqual "template digest" (fmap Right (lookup "config-template-sha256" manifest)) (Just tmpl)

caseSnapshotReadsFixture :: IO ()
caseSnapshotReadsFixture = withScratch "snapshot" $ \dir -> do
  (store, _) <- copyReleasedFixture "v0.4.0.0" dir
  before <- captureState store
  st0 <- getFileStatus store
  r <- readStoreSnapshot store
  snap <- either (assertFailure . show) pure r
  assertEqual "schema" 2 (snapSchema snap)
  assertEqual "tokens" [TokenId 1, TokenId 2] (map trId (snapTokens snap))
  assertEqual "credential holders" [TokenId 2] (snapCredentialTokens snap)
  assertEqual "objects" 2 (snapObjectCount snap)
  assertUnchanged "snapshot" before store
  st1 <- getFileStatus store
  assertEqual "mtime unchanged" (modificationTime st0) (modificationTime st1)

caseSnapshotNeverCreates :: IO ()
caseSnapshotNeverCreates = withScratch "snapshot" $ \dir -> do
  let store = dir </> "absent.db"
  r <- readStoreSnapshot store
  case r of
    Left (StoreIO _) -> pure ()
    other -> assertFailure ("wrong result: " ++ show other)
  absent <- not <$> doesFileExist store
  noLock <- not <$> doesFileExist (store ++ ".lock")
  assertBool "no file created" absent
  assertBool "no lock created" noLock

-- | The serving open needs to create its sidecar, so it fails in a
-- read-only directory; the snapshot, which never takes ownership or
-- writes, still reads.
caseSnapshotReadOnlyDir :: IO ()
caseSnapshotReadOnlyDir = withScratch "snapshot" $ \dir -> do
  let sub = dir </> "ro"
  createDirectory sub
  (store, _) <- copyReleasedFixture "v0.4.0.0" sub
  withFileMode store 0o444 $ withFileMode sub 0o555 $ do
    r <- readStoreSnapshot store
    assertEqual "snapshot reads" (Right 2) (snapSchema <$> r)
    o <- openSQLiteStore store
    case o of
      Left _ -> pure ()
      Right s -> storeClose s >> assertFailure "owning open succeeded in a read-only directory"

caseSnapshotRefusesJournal :: IO ()
caseSnapshotRefusesJournal = withScratch "snapshot" $ \dir -> do
  (store, _) <- copyReleasedFixture "v0.4.0.0" dir
  BS.writeFile (store ++ "-journal") "\217\213\5\249 interrupted"
  dbBefore <- BS.readFile store
  jBefore <- BS.readFile (store ++ "-journal")
  r <- readStoreSnapshot store
  assertEqual "refused" (Left (StoreJournalPresent (store ++ "-journal"))) (snapSchema <$> r)
  BS.readFile store >>= assertEqual "db untouched" dbBefore
  BS.readFile (store ++ "-journal") >>= assertEqual "journal untouched" jBefore

-- A journal that is not a regular file is refused without opening
-- it: a symlink to a FIFO would block forever, a symlink to a
-- device misclassifies. Each FIFO probe holds a writer first, so a
-- regression that opens the journal reads zeros (cold, the wrong
-- refusal) and fails instead of hanging the suite; the timeout is
-- only a backstop. A device read is interruptible, so the /dev/zero
-- probe keeps the timeout alone.
caseSnapshotRefusesNonRegularJournal :: IO EnvScope -> IO ()
caseSnapshotRefusesNonRegularJournal mkScope = withScratch "snapshot" $ \dir -> do
  (store, _) <- copyReleasedFixture "v0.4.0.0" dir
  let journal = store ++ "-journal"
      zeros = BS.replicate 512 0
  let fifo = dir </> "fifo"
  createNamedPipe fifo 0o600
  createSymbolicLink fifo journal
  mr1 <- withFifoWriter mkScope fifo zeros (timeout 5000000 (readStoreSnapshot store))
  case mr1 of
    Nothing -> assertFailure "snapshot hung on a symlinked FIFO journal"
    Just r1 -> case r1 of
      Left (StoreJournalPresent _) -> pure ()
      other -> assertFailure ("symlink FIFO: " ++ show (fmap snapSchema other))
  removeFile journal
  createNamedPipe journal 0o600
  mr2 <- withFifoWriter mkScope journal zeros (timeout 5000000 (readStoreSnapshot store))
  case mr2 of
    Nothing -> assertFailure "snapshot hung on a FIFO journal"
    Just r2 -> case r2 of
      Left (StoreJournalPresent _) -> pure ()
      other -> assertFailure ("FIFO: " ++ show (fmap snapSchema other))
  removeFile journal
  createSymbolicLink "/dev/zero" journal
  mr3 <- timeout 5000000 (readStoreSnapshot store)
  case mr3 of
    Nothing -> assertFailure "snapshot hung on a symlinked device journal"
    Just r3 -> case r3 of
      Left (StoreJournalPresent _) -> pure ()
      other -> assertFailure ("device symlink: " ++ show (fmap snapSchema other))

caseSnapshotDiagnoses :: IO ()
caseSnapshotDiagnoses = withScratch "snapshot" $ \dir -> do
  let garbage = dir </> "garbage.db"
  BS.writeFile garbage (BS.replicate 4096 0x41)
  rg <- readStoreSnapshot garbage
  case rg of
    Left (StoreIO _) -> pure ()
    other -> assertFailure ("garbage: " ++ show other)
  let store = dir </> "store.db"
  makeSchemaStore 3 store [fixtureToken 1 0 "haskoki-demo"] []
  rawExec store "UPDATE tokens SET record_json = '{broken'"
  rc <- readStoreSnapshot store
  case rc of
    Left (StoreCorrupt _) -> pure ()
    other -> assertFailure ("corrupt token: " ++ show other)

caseProbeAbsentAndLive :: IO ()
caseProbeAbsentAndLive = withScratch "probe" $ \dir -> do
  let store = dir </> "store.db"
  makeSchemaStore 3 store [] []
  probeOwner False store >>= assertEqual "offline" OwnerAbsent
  e <- openSQLiteStore store
  s <- either (assertFailure . show) pure e
  lockBefore <- BS.readFile (store ++ ".lock")
  p <- probeOwner False store
  case p of
    OwnerLive _ -> pure ()
    other -> assertFailure ("held store not live: " ++ show other)
  BS.readFile (store ++ ".lock") >>= assertEqual "owner lock untouched" lockBefore
  r <- storeCommit s emptyDelta
  assertEqual "owner keeps serving" Committed r
  storeClose s

caseProbeStaleLeftInPlace :: IO EnvScope -> IO ()
caseProbeStaleLeftInPlace mkScope = withScratch "probe" $ \dir -> do
  let store = dir </> "store.db"
  makeSchemaStore 3 store [] []
  pid <- reapedPid mkScope
  writeFile (store ++ ".lock") (show pid ++ "\n")
  before <- BS.readFile (store ++ ".lock")
  probeOwner False store >>= assertEqual "stale" (OwnerStale pid)
  BS.readFile (store ++ ".lock") >>= assertEqual "stale lock left in place" before

caseProbeUnreadableLive :: IO EnvScope -> IO ()
caseProbeUnreadableLive mkScope = withScratch "probe" $ \dir -> do
  let store = dir </> "store.db"
  makeSchemaStore 3 store [] []
  euid <- getEffectiveUserID
  if euid == 0
    then putStrLn "skipped: chmod 000 does not deny root"
    else do
      dead <- reapedPid mkScope
      writeFile (store ++ ".lock") (show dead ++ "\n")
      p <- withFileMode (store ++ ".lock") 0o000 (probeOwner False store)
      case p of
        OwnerLive _ -> pure ()
        other -> assertFailure ("unreadable lock not live: " ++ show other)

-- | The kernel flock is the authority for stale sidecars, one
-- case per lock content: a lock naming the probing process
-- itself, a live pid (1), an empty file, garbage with or without
-- a trailing newline, or NUL bytes reports exactly offline when
-- the database kernel lock is free, and live while another fd
-- holds it. An empty held lock reports empty, never unreadable.
caseProbeStaleTakeover :: TestTree
caseProbeStaleTakeover = testGroup "owner probe: stale locks are offline when no holder keeps them"
  [ testCase "own pid, free reports offline" $
      withOwnPid (\content -> testFree "own-pid" content)
  , testCase "own pid, held reports live" $
      withOwnPid (\content -> testHeld "own-pid" content "this process, or one with the same pid in another container, holds the store")
  , testCase "pid-1, free reports offline" $ testFree "pid-1" "1\n"
  , testCase "pid-1, held reports live" $ testHeld "pid-1" "1\n" "pid 1 holds the lock"
  , testCase "empty, free reports offline" $ testFree "empty" ""
  , testCase "empty, held reports live" $ testHeld "empty" "" "empty"
  , testCase "garbage with newline, free reports offline" $ testFree "garbage-nl" "garbage\n"
  , testCase "garbage with newline, held reports live" $ testHeld "garbage-nl" "garbage\n" "names no pid"
  , testCase "garbage without newline, free reports offline" $ testFree "garbage" "garbage"
  , testCase "garbage without newline, held reports live" $ testHeld "garbage" "garbage" "names no pid"
  , testCase "NUL bytes, free reports offline" $ testFree "nuls" "\0\0\0\0\0"
  , testCase "NUL bytes, held reports live" $ testHeld "nuls" "\0\0\0\0\0" "names no pid"
  ]
  where
    withOwnPid act = do
      me <- getProcessID
      act (show me ++ "\n")
    testFree tag content = withScratch ("probe-" ++ tag) $ \dir -> do
      let store = dir </> "store.db"
      makeSchemaStore 3 store [] []
      writeFile (store ++ ".lock") content
      before <- BS.readFile (store ++ ".lock")
      p <- probeOwner False store
      assertEqual (tag ++ ": stale lock offline with no holder") OwnerAbsent p
      BS.readFile (store ++ ".lock") >>= assertEqual (tag ++ ": probe left the lock in place") before
    testHeld tag content expectHeld = withScratch ("probe-held-" ++ tag) $ \dir -> do
      let store = dir </> "store.db"
      makeSchemaStore 3 store [] []
      writeFile (store ++ ".lock") content
      bracket (openFd store ReadOnly defaultFileFlags) closeFd $ \fd -> do
        rc <- c_flockT (fromIntegral fd) 2
        assertEqual (tag ++ ": test holds the db lock") 0 rc
        p <- probeOwner False store
        case p of
          OwnerLive why -> do
            assertBool (tag ++ ": held refusal names " ++ expectHeld ++ ", got: " ++ why)
              (expectHeld `isInfixOf` why)
            when (tag == "empty") $
              assertBool ("empty held must not say unreadable, got: " ++ why)
                (not ("unreadable" `isInfixOf` why))
          other -> assertFailure (tag ++ ": held lock not live: " ++ show other)
      p2 <- probeOwner False store
      assertEqual (tag ++ ": offline after the holder released") OwnerAbsent p2

-- | Store check takes over the same stale sidecars, one case
-- per lock content: with no holder the v0.4 plan is
-- migration-required, while a held database kernel lock refuses
-- as live. Empty held reports empty, never unreadable.
caseCheckStaleTakeover :: TestTree
caseCheckStaleTakeover = testGroup "check takes over stale locks when no holder keeps them"
  [ testCase "own pid, free plans migration" $
      withOwnPid (\content -> testFree "own-pid" content)
  , testCase "own pid, held refuses live" $
      withOwnPid (\content -> testHeld "own-pid" content "this process, or one with the same pid in another container, holds the store")
  , testCase "pid-1, free plans migration" $ testFree "pid-1" "1\n"
  , testCase "pid-1, held refuses live" $ testHeld "pid-1" "1\n" "pid 1 holds the lock"
  , testCase "empty, free plans migration" $ testFree "empty" ""
  , testCase "empty, held refuses live" $ testHeld "empty" "" "empty"
  , testCase "garbage, free plans migration" $ testFree "garbage" "garbage\n"
  , testCase "garbage, held refuses live" $ testHeld "garbage" "garbage\n" "names no pid"
  ]
  where
    withOwnPid act = do
      me <- getProcessID
      act (show me ++ "\n")
    testFree tag content = withScratch ("check-" ++ tag) $ \dir -> do
      (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
      cfg <- loadConfigOrFail cfgPath
      writeFile (store ++ ".lock") content
      r <- checkStoreOpen store cfg
      plan <- either (\e -> assertFailure (tag ++ ": stale lock refused the check: " ++ show e)) pure r
      assertEqual (tag ++ ": migration still planned") VerdictMigrationRequired (planVerdict plan)
    testHeld tag content expectHeld = withScratch ("check-held-" ++ tag) $ \dir -> do
      (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
      cfg <- loadConfigOrFail cfgPath
      writeFile (store ++ ".lock") content
      bracket (openFd store ReadOnly defaultFileFlags) closeFd $ \fd -> do
        rc <- c_flockT (fromIntegral fd) 2
        assertEqual (tag ++ ": test holds the db lock") 0 rc
        r <- checkStoreOpen store cfg
        case r of
          Left (StoreSecondWriter m) -> do
            assertBool (tag ++ ": says in use") ("in use" `isInfixOf` m)
            assertBool (tag ++ ": names " ++ expectHeld ++ ", got: " ++ m) (expectHeld `isInfixOf` m)
            when (tag == "empty") $
              assertBool ("empty held must not say unreadable, got: " ++ m)
                (not ("unreadable" `isInfixOf` m))
          other -> assertFailure (tag ++ ": held lock not refused: " ++ show (fmap sopPath other))
      r2 <- checkStoreOpen store cfg
      plan <- either (\e -> assertFailure (tag ++ ": still refused after release: " ++ show e)) pure r2
      assertEqual (tag ++ ": migration planned after release") VerdictMigrationRequired (planVerdict plan)

-- | Store migrate takes over the same stale sidecars, one case
-- per lock content: with no holder the v0.4 store migrates, while
-- a held database kernel lock refuses as live before any write.
-- Empty held reports empty, never unreadable.
caseMigrateStaleTakeover :: TestTree
caseMigrateStaleTakeover = testGroup "migrate takes over stale locks when no holder keeps them"
  [ testCase "own pid, free migrates" $
      withOwnPid (\content -> testFree "own-pid" content)
  , testCase "own pid, held refuses without writing" $
      withOwnPid (\content -> testHeld "own-pid" content "this process, or one with the same pid in another container, holds the store")
  , testCase "pid-1, free migrates" $ testFree "pid-1" "1\n"
  , testCase "pid-1, held refuses without writing" $ testHeld "pid-1" "1\n" "pid 1 holds the lock"
  , testCase "empty, free migrates" $ testFree "empty" ""
  , testCase "empty, held refuses without writing" $ testHeld "empty" "" "empty"
  , testCase "garbage, free migrates" $ testFree "garbage" "garbage\n"
  , testCase "garbage, held refuses without writing" $ testHeld "garbage" "garbage\n" "names no pid"
  ]
  where
    withOwnPid act = do
      me <- getProcessID
      act (show me ++ "\n")
    testFree tag content = withScratch ("migrate-" ++ tag) $ \dir -> do
      (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
      let backups = dir </> "backups"
      createDirectory backups
      cfg <- loadConfigOrFail cfgPath
      writeFile (store ++ ".lock") content
      r <- migrateStoreWith fixedClock store cfg backups
      case r of
        Right (Migrated rc) -> assertEqual (tag ++ ": migrated from 2") 2 (mrFrom rc)
        other -> assertFailure (tag ++ ": stale lock refused the migration: " ++ show other)
      lockLeft <- doesFileExist (store ++ ".lock")
      assertBool (tag ++ ": ownership released") (not lockLeft)
    testHeld tag content expectHeld = withScratch ("migrate-held-" ++ tag) $ \dir -> do
      (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
      let backups = dir </> "backups"
      createDirectory backups
      cfg <- loadConfigOrFail cfgPath
      dbBefore <- BS.readFile store
      writeFile (store ++ ".lock") content
      lockBefore <- BS.readFile (store ++ ".lock")
      bracket (openFd store ReadOnly defaultFileFlags) closeFd $ \fd -> do
        rc <- c_flockT (fromIntegral fd) 2
        assertEqual (tag ++ ": test holds the db lock") 0 rc
        r <- migrateStoreWith fixedClock store cfg backups
        case r of
          Left (MigrateStore (StoreSecondWriter m)) -> do
            assertBool (tag ++ ": says in use") ("in use" `isInfixOf` m)
            assertBool (tag ++ ": names " ++ expectHeld ++ ", got: " ++ m) (expectHeld `isInfixOf` m)
            when (tag == "empty") $
              assertBool ("empty held must not say unreadable, got: " ++ m)
                (not ("unreadable" `isInfixOf` m))
          other -> assertFailure (tag ++ ": held lock not refused: " ++ show other)
      BS.readFile store >>= assertEqual (tag ++ ": db untouched by held refusal") dbBefore
      BS.readFile (store ++ ".lock") >>= assertEqual (tag ++ ": stale lock left in place") lockBefore
      listBackups backups >>= assertEqual (tag ++ ": no backup") []
      r2 <- migrateStoreWith fixedClock store cfg backups
      case r2 of
        Right (Migrated rc) -> assertEqual (tag ++ ": migrated after release") 2 (mrFrom rc)
        other -> assertFailure (tag ++ ": still refused after release: " ++ show other)
      lockLeft <- doesFileExist (store ++ ".lock")
      assertBool (tag ++ ": ownership released") (not lockLeft)

fixturePlan :: String -> FilePath -> IO (FilePath, FilePath, StoreOpenPlan)
fixturePlan tag dir = do
  (store, cfgPath) <- copyReleasedFixture tag dir
  cfg <- loadConfigOrFail cfgPath
  r <- checkStoreOpen store cfg
  plan <- either (assertFailure . show) pure r
  pure (store, cfgPath, plan)

casePlanV04 :: IO ()
casePlanV04 = withScratch "plan" $ \dir -> do
  (store, _, plan) <- fixturePlan "v0.4.0.0" dir
  assertEqual "schema" 2 (sopSchema plan)
  assertEqual "rowless" [TokenId 1] (sopAbsentCredentials plan)
  assertEqual "holders" [TokenId 2] (sopCredentialTokens plan)
  assertEqual "ops" [OpFreezeCredentials [TokenId 1], OpSetSchemaVersion 2 3] (sopOps plan)
  assertEqual "verdict" VerdictMigrationRequired (planVerdict plan)
  lockAbsent <- not <$> doesFileExist (store ++ ".lock")
  assertBool "check created no lock" lockAbsent

casePlanV031 :: IO ()
casePlanV031 = withScratch "plan" $ \dir -> do
  (_, _, plan) <- fixturePlan "v0.3.1.0" dir
  assertEqual "ops"
    [ OpCreateCredentialsTable, OpFreezeCredentials [TokenId 1, TokenId 2]
    , OpSetSchemaVersion 1 3 ] (sopOps plan)

casePlanCurrentOpenable :: IO ()
casePlanCurrentOpenable = withScratch "plan" $ \dir -> do
  let store = dir </> "store.db"
  cfgPath <- writeStoreConfig (dir </> "c.toml") store fixtureLabels fixtureSo fixtureUser
  cfg <- loadConfigOrFail cfgPath
  openReconciled store cfg >>= either (assertFailure . show) closeAcquired
  r <- checkStoreOpen store cfg
  plan <- either (assertFailure . show) pure r
  assertEqual "no ops" [] (sopOps plan)
  assertEqual "openable" VerdictOpenable (planVerdict plan)

casePlanDrift :: IO ()
casePlanDrift = withScratch "plan" $ \dir -> do
  (store, _) <- copyReleasedFixture "v0.4.0.0" dir
  cfgPath <- writeStoreConfig (dir </> "d.toml") store ["haskoki-demo", "haskoki-ops-renamed"] fixtureSo fixtureUser
  cfg <- loadConfigOrFail cfgPath
  r <- checkStoreOpen store cfg
  plan <- either (assertFailure . show) pure r
  case planVerdict plan of
    VerdictIdentityRefused (RefuseLabelChanged (TokenId 2) _ "haskoki-ops" "haskoki-ops-renamed") -> pure ()
    other -> assertFailure ("wrong verdict: " ++ show other)
  assertEqual "ops still required"
    [OpFreezeCredentials [TokenId 1], OpSetSchemaVersion 2 3] (sopOps plan)

casePlanSeeds :: IO ()
casePlanSeeds = withScratch "plan" $ \dir -> do
  (store, _) <- copyReleasedFixture "v0.4.0.0" dir
  cfgPath <- writeStoreConfig (dir </> "s.toml") store
    (fixtureLabels ++ ["haskoki-audit"]) (fixtureSo ++ ["70435168"]) (fixtureUser ++ ["81546279"])
  cfg <- loadConfigOrFail cfgPath
  r <- checkStoreOpen store cfg
  plan <- either (assertFailure . show) pure r
  assertEqual "seed id 3" (Right [TokenId 3]) (sopIdentity plan)
  assertEqual "freeze only the stored rowless token"
    [OpFreezeCredentials [TokenId 1], OpSetSchemaVersion 2 3] (sopOps plan)

casePlanRedacted :: IO ()
casePlanRedacted = withScratch "plan" $ \dir -> do
  (_, _, plan) <- fixturePlan "v0.4.0.0" dir
  let out = renderPlan plan
  assertNoPins "renderPlan" out
  assertNoPins "show plan" (show plan)
  assertBool "names the rowless id" ("credentials-absent: 0000000000000001" `isInfixOf` out)
  assertBool "names the verdict" ("verdict: migration-required" `isInfixOf` out)

caseConfigSelects :: IO ()
caseConfigSelects = withScratch "plan" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  cfg <- loadConfigOrFail cfgPath
  configSelectsStore store store cfg >>= assertEqual "same string" (Right ())
  createSymbolicLink store (dir </> "alias.sqlite")
  aliasCfgPath <- writeStoreConfig (dir </> "a.toml") (dir </> "alias.sqlite") fixtureLabels fixtureSo fixtureUser
  cfgA <- loadConfigOrFail aliasCfgPath
  -- The symlink spelling sits in the CONFIG here (the CLI side
  -- arrives resolved), so only the inode fallback can accept:
  -- identity legs cannot match distinct spellings.
  configSelectsStore store store cfgA >>= assertEqual "same inode" (Right ())
  other <- writeStoreConfig (dir </> "o.toml") (dir </> "other.sqlite") fixtureLabels fixtureSo fixtureUser
  cfgO <- loadConfigOrFail other
  r <- configSelectsStore store store cfgO
  assertEqual "different file" (Left (ConfigPathMismatch (dir </> "other.sqlite") store)) r
  configSelectsStore store store cfg { cfgStorage = (cfgStorage cfg) { scKind = StorageMemory } }
    >>= assertEqual "memory" (Left ConfigNotSQLite)

-- | The select compares EFFECTIVE (decoded) spellings on both
-- sides, matching the opener: a URI twin of the configured store
-- selects it (identity short-circuits before any stat, so a
-- literal twin file beside the store cannot sway the verdict),
-- while an undecodable side or a URI decoding elsewhere
-- mismatches with the operator's spellings named.
caseConfigSelectsUri :: IO ()
caseConfigSelectsUri = withScratch "config-uri" $ \dir -> do
  (store, _) <- copyReleasedFixture "v0.4.0.0" dir
  cfgPath <- writeStoreConfig (dir </> "c.toml") store fixtureLabels fixtureSo fixtureUser
  cfg <- loadConfigOrFail cfgPath
  uriCfgPath <- writeStoreConfig (dir </> "u.toml") ("file:" ++ store) fixtureLabels fixtureSo fixtureUser
  cfgUri <- loadConfigOrFail uriCfgPath
  configSelectsStore store store cfgUri >>= assertEqual "URI config, POSIX CLI" (Right ())
  configSelectsStore store ("file:" ++ store) cfg >>= assertEqual "POSIX config, URI CLI" (Right ())
  badCfgPath <- writeStoreConfig (dir </> "b.toml") "file:%zz" fixtureLabels fixtureSo fixtureUser
  cfgBad <- loadConfigOrFail badCfgPath
  rBad <- configSelectsStore store store cfgBad
  assertEqual "undecodable config mismatches" (Left (ConfigPathMismatch "file:%zz" store)) rBad
  rElse <- configSelectsStore (dir </> "elsewhere.sqlite") ("file:" ++ dir </> "elsewhere.sqlite") cfg
  assertEqual "URI decoding elsewhere mismatches"
    (Left (ConfigPathMismatch store ("file:" ++ dir </> "elsewhere.sqlite"))) rElse
  -- A .. through a missing directory places no file (stat
  -- cannot traverse it), so it mismatches conservatively even
  -- when the collapsed spelling would name the store: the
  -- select never invents a resolution the opener did not
  -- perform.
  missingCfgPath <- writeStoreConfig (dir </> "m.toml") (dir </> "missing" </> ".." </> "store.sqlite") fixtureLabels fixtureSo fixtureUser
  cfgMissing <- loadConfigOrFail missingCfgPath
  rMissing <- configSelectsStore store store cfgMissing
  assertEqual "dot-dot through missing mismatches"
    (Left (ConfigPathMismatch (dir </> "missing" </> ".." </> "store.sqlite") store)) rMissing
  -- The CLI side arrives resolved (the opener's spelling), so a
  -- CLI dot-dot through missing selects by identity with the
  -- configured store.
  rDotDot <- configSelectsStore store ("file:" ++ dir ++ "/missing/../store.sqlite") cfg
  assertEqual "CLI dot-dot through missing selects" (Right ()) rDotDot

-- A supported migrate input: the marker is already 3, so only the
-- rows are frozen and no version move is planned.
casePlanV3Rowless :: IO ()
casePlanV3Rowless = withScratch "plan" $ \dir -> do
  let store = dir </> "store.db"
  makeSchemaStore 3 store [fixtureToken 1 0 "haskoki-demo", fixtureToken 2 1 "haskoki-ops"]
    [CredentialRecord (TokenId 2) "69324057" (Just "23984576")]
  cfgPath <- writeStoreConfig (dir </> "c.toml") store fixtureLabels fixtureSo fixtureUser
  cfg <- loadConfigOrFail cfgPath
  r <- checkStoreOpen store cfg
  plan <- either (assertFailure . show) pure r
  assertEqual "schema" 3 (sopSchema plan)
  assertEqual "ops" [OpFreezeCredentials [TokenId 1]] (sopOps plan)
  assertEqual "verdict" VerdictMigrationRequired (planVerdict plan)
  assertNoPins "renderPlan" (renderPlan plan)

-- A store the v0.4 async open created: one token labelled
-- haskoki-async and, in that build, no credential row (its open
-- committed the token alone). The parser's slot-0 anchor keeps any
-- loaded config from naming that label, so the plan runs under the
-- async home catalog; the standard catalog refuses on identity.
casePlanAsyncV04 :: IO ()
casePlanAsyncV04 = withScratch "plan" $ \dir -> do
  let store = dir </> "store.db"
  makeSchemaStore 2 store [fixtureToken 1 0 "haskoki-async"] []
  std <- writeStoreConfig (dir </> "s.toml") store ["haskoki-demo"] ["5678"] ["1234"]
  cfg <- loadConfigOrFail std
  checkStoreOpen store cfg >>= either (assertFailure . show) (\p ->
    case planVerdict p of
      VerdictIdentityRefused (RefuseLabelChanged (TokenId 1) _ "haskoki-async" "haskoki-demo") -> pure ()
      other -> assertFailure ("standard config: wrong verdict: " ++ show other))
  r <- checkStoreOpen store (asyncHomeConfig cfg)
  plan <- either (assertFailure . show) pure r
  assertEqual "rowless" [TokenId 1] (sopAbsentCredentials plan)
  assertEqual "ops" [OpFreezeCredentials [TokenId 1], OpSetSchemaVersion 2 3] (sopOps plan)
  assertEqual "verdict" VerdictMigrationRequired (planVerdict plan)
  assertNoPins "renderPlan" (renderPlan plan)

-- A store this build's async open creates: schema 3 with the home
-- credential row seeded, so nothing to migrate.
casePlanAsyncSeededV3 :: IO ()
casePlanAsyncSeededV3 = withScratch "plan" $ \dir -> do
  let store = dir </> "store.db"
      (_, so, user) = homeCatalogEntry
  makeSchemaStore 3 store [fixtureToken 1 0 "haskoki-async"]
    [CredentialRecord (TokenId 1) (BC8.pack so) (Just (BC8.pack user))]
  std <- writeStoreConfig (dir </> "s.toml") store ["haskoki-demo"] ["5678"] ["1234"]
  cfg <- loadConfigOrFail std
  r <- checkStoreOpen store (asyncHomeConfig cfg)
  plan <- either (assertFailure . show) pure r
  assertEqual "no ops" [] (sopOps plan)
  assertEqual "verdict" VerdictOpenable (planVerdict plan)
  checkStoreOpen store cfg >>= either (assertFailure . show) (\p ->
    case planVerdict p of
      VerdictIdentityRefused (RefuseLabelChanged {}) -> pure ()
      other -> assertFailure ("standard config: wrong verdict: " ++ show other))

caseAsyncHomeEntry :: IO ()
caseAsyncHomeEntry = withScratch "plan" $ \dir -> do
  let (label, so, user) = asyncHomeEntry
      (_, hso, huser) = homeCatalogEntry
  assertEqual "label" "haskoki-async" label
  assertEqual "pins" (hso, huser) (so, user)
  cfgPath <- writeStoreConfig (dir </> "c.toml") (dir </> "s.db") fixtureLabels fixtureSo fixtureUser
  cfg <- loadConfigOrFail cfgPath
  assertEqual "catalog" [(SlotId 0, (TokenId 1, "haskoki-async"))]
    (Map.toList (identityCatalog (asyncHomeConfig cfg)))

casePlanMissingPath :: IO ()
casePlanMissingPath = withScratch "plan" $ \dir -> do
  let store = dir </> "absent.db"
  cfgPath <- writeStoreConfig (dir </> "c.toml") store fixtureLabels fixtureSo fixtureUser
  cfg <- loadConfigOrFail cfgPath
  r <- checkStoreOpen store cfg
  case r of
    Left (StoreIO m) -> assertBool "names the missing store" ("no store file" `isInfixOf` m)
    other -> assertFailure ("wrong result: " ++ show (fmap sopPath other))
  exists <- doesFileExist store
  assertBool "check created nothing" (not exists)

foreign import ccall unsafe "flock" c_flockT :: CInt -> CInt -> IO CInt

casePlanLiveOwner :: IO ()
casePlanLiveOwner = withScratch "plan" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  cfg <- loadConfigOrFail cfgPath
  bracket (openFd store ReadOnly defaultFileFlags) closeFd $ \fd -> do
    rc <- c_flockT (fromIntegral fd) 2 -- LOCK_EX
    assertEqual "test holds the db lock" 0 rc
    r <- checkStoreOpen store cfg
    case r of
      Left (StoreSecondWriter m) -> assertBool "says in use" ("in use" `isInfixOf` m)
      other -> assertFailure ("wrong result: " ++ show (fmap sopPath other))

-- A kernel lock held only for a moment (a forked child that has not
-- exec'd yet keeps an inherited copy past the owner's close) does not
-- refuse the check: the probe retries briefly before reporting live.
casePlanTransientLockFree :: IO ()
casePlanTransientLockFree = withScratch "plan" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  cfg <- loadConfigOrFail cfgPath
  bracket (openFd store ReadOnly defaultFileFlags) closeFd $ \fd -> do
    rc <- c_flockT (fromIntegral fd) 2 -- LOCK_EX
    assertEqual "test holds the db lock" 0 rc
    -- Condition-based release: the holder waits for the check to
    -- start, then releases after a 1ms head start so the probe has
    -- attempted the lock (contention, not a vacuous early release),
    -- well inside the 20ms retry window.
    started <- newEmptyMVar
    _ <- forkIO (takeMVar started >> threadDelay 1000 >> voidFlock fd)
    putMVar started ()
    r <- checkStoreOpen store cfg
    case r of
      Right plan -> assertEqual "migration still planned" VerdictMigrationRequired (planVerdict plan)
      other -> assertFailure ("transient lock refused: " ++ show (fmap sopPath other))
  where
    voidFlock fd = c_flockT (fromIntegral fd) 8 >> pure () -- LOCK_UN

caseStoreFullTag :: IO ()
caseStoreFullTag = do
  assertEqual "store-full" "store-full" (fst (renderStoreRefusal (StoreFull "disk full")))
  assertEqual "io" "store-unreadable" (fst (renderStoreRefusal (StoreIO "x")))

caseRefusalProse :: IO ()
caseRefusalProse = do
  let label = renderIdentityRefusal (RefuseLabelChanged (TokenId 2) (SlotId 1) "a" "b")
      removed = renderIdentityRefusal (RefuseStoredUnconfigured (TokenId 2) (SlotId 1) "a")
      moved = renderIdentityRefusal (RefuseSlotChanged (TokenId 2) (SlotId 1) (SlotId 2) "a")
  mapM_ (\m -> assertBool "no phase wording" (not ("in this phase" `isInfixOf` m))) [label, removed, moved]
  assertBool "relabel: no command exists" ("no relabel command" `isInfixOf` label)
  assertBool "move: library operation, no command" ("Haskell library" `isInfixOf` moved && "planSlotMoves" `isInfixOf` moved)

v1Tokens :: [TokenRecord]
v1Tokens = [fixtureToken 1 0 "haskoki-demo", fixtureToken 2 1 "haskoki-ops"]

frozen :: [CredentialRecord]
frozen =
  [ CredentialRecord (TokenId 1) "58213946" (Just "12873465")
  , CredentialRecord (TokenId 2) "69324057" (Just "23984576") ]

runOwned :: FilePath -> SQLiteMigration -> MigrationHooks -> IO (Either StoreError ())
runOwned store mig hooks = do
  r <- withOwnedStoreFile False store (\o -> migrateOwned o mig hooks)
  pure $ case r of
    Left e -> Left e
    Right (Left te) -> Left (txnStoreError te)
    Right (Right ()) -> Right ()
  where
    txnStoreError (MigrateTxnUnchanged e) = e
    txnStoreError (MigrateTxnCommitUnknown e) = e

caseOwnedMigratesV1 :: IO ()
caseOwnedMigratesV1 = withScratch "owned" $ \dir -> do
  let store = dir </> "store.db"; fresh = dir </> "fresh.db"
  makeSchemaStore 1 store v1Tokens []
  rawExec store "INSERT INTO store_meta(key, value) VALUES ('p6-migration-marker', 'kept')"
  objBefore <- roTexts store "SELECT object_id FROM objects ORDER BY object_id"
  runOwned store (SQLiteMigration 1 frozen) noMigrationHooks >>= assertEqual "migrated" (Right ())
  roTexts store "SELECT value FROM store_meta WHERE key = 'schema_version'" >>= assertEqual "marker" ["3"]
  roTexts store "SELECT value FROM store_meta WHERE key = 'p6-migration-marker'" >>= assertEqual "meta kept" ["kept"]
  roTexts store "SELECT object_id FROM objects ORDER BY object_id" >>= assertEqual "objects kept" objBefore
  lockLeft <- doesFileExist (store ++ ".lock")
  assertBool "ownership released" (not lockLeft)
  makeSchemaStore 3 fresh [] []
  let ddl p = sort <$> roTexts p "SELECT sql FROM sqlite_master WHERE sql IS NOT NULL"
  m <- ddl store
  f <- ddl fresh
  assertEqual "migrated schema equals fresh" f m
  e <- openSQLiteStore store
  s <- either (assertFailure . show) pure e
  creds <- storeLoadCredentials s
  storeClose s
  assertBool "frozen rows load" (creds == Right frozen)

caseOwnedMigratesV2KeepsRow :: IO ()
caseOwnedMigratesV2KeepsRow = withScratch "owned" $ \dir -> do
  let store = dir </> "store.db"
      kept = CredentialRecord (TokenId 2) "69324057" (Just "34095687")
  makeSchemaStore 2 store v1Tokens [kept]
  docBefore <- roTexts store "SELECT record_json FROM credentials WHERE token_id = '0000000000000002'"
  runOwned store (SQLiteMigration 2 (take 1 frozen)) noMigrationHooks >>= assertEqual "migrated" (Right ())
  docAfter <- roTexts store "SELECT record_json FROM credentials WHERE token_id = '0000000000000002'"
  assertBool "existing row byte-exact" (docBefore == docAfter)
  roTexts store "SELECT token_id FROM credentials ORDER BY token_id"
    >>= assertEqual "both rows" ["0000000000000001", "0000000000000002"]

caseOwnedMigratesAsync :: IO ()
caseOwnedMigratesAsync = withScratch "owned" $ \dir -> do
  let store = dir </> "store.db"
      (label, so, user) = asyncHomeEntry
      row = CredentialRecord (TokenId 1) (BC8.pack so) (Just (BC8.pack user))
  makeSchemaStore 2 store [fixtureToken 1 0 label] []
  runOwned store (SQLiteMigration 2 [row]) noMigrationHooks >>= assertEqual "migrated" (Right ())
  roTexts store "SELECT value FROM store_meta WHERE key = 'schema_version'" >>= assertEqual "marker" ["3"]
  e <- openSQLiteStore store
  s <- either (assertFailure . show) pure e
  creds <- storeLoadCredentials s
  storeClose s
  assertEqual "async home credentials read back" (Right [row]) creds

caseOwnedFreezesAtV3 :: IO ()
caseOwnedFreezesAtV3 = withScratch "owned" $ \dir -> do
  let store = dir </> "store.db"
  makeSchemaStore 3 store v1Tokens []
  runOwned store (SQLiteMigration 3 frozen) noMigrationHooks >>= assertEqual "frozen" (Right ())
  roTexts store "SELECT value FROM store_meta WHERE key = 'schema_version'" >>= assertEqual "marker" ["3"]
  roTexts store "SELECT token_id FROM credentials ORDER BY token_id"
    >>= assertEqual "rows" ["0000000000000001", "0000000000000002"]

caseOwnedRefusesReplacingRow :: IO ()
caseOwnedRefusesReplacingRow = withScratch "owned" $ \dir -> do
  let store = dir </> "store.db"
  makeSchemaStore 2 store v1Tokens [CredentialRecord (TokenId 2) "69324057" (Just "34095687")]
  before <- captureState store
  r <- runOwned store (SQLiteMigration 2 frozen) noMigrationHooks
  case r of
    Left (StoreIO msg) | "UNIQUE" `isInfixOf` msg || "constraint" `isInfixOf` msg -> pure ()
    other -> assertFailure ("not the constraint refusal: " ++ show other)
  assertUnchanged "aborted migration" before store

caseOwnedSchemaMoved :: IO ()
caseOwnedSchemaMoved = withScratch "owned" $ \dir -> do
  let store = dir </> "store.db"
  makeSchemaStore 2 store v1Tokens []
  before <- captureState store
  r <- runOwned store (SQLiteMigration 1 frozen) noMigrationHooks
  case r of
    Left (StoreRevisionConflict _) -> pure ()
    other -> assertFailure ("wrong result: " ++ show other)
  assertUnchanged "schema moved" before store

caseOwnedCrashRollsBack :: IO ()
caseOwnedCrashRollsBack = withScratch "owned" $ \dir -> do
  let store = dir </> "store.db"
  makeSchemaStore 1 store v1Tokens []
  before <- captureState store
  let crash = noMigrationHooks { mgBeforeCommit = \_ -> throwIO (userError "simulated crash") }
  r <- try (runOwned store (SQLiteMigration 1 frozen) crash) :: IO (Either IOException (Either StoreError ()))
  case r of
    Left _ -> pure ()
    Right other -> assertFailure ("crash did not propagate: " ++ show other)
  assertUnchanged "crashed migration" before store
  again <- runOwned store (SQLiteMigration 1 frozen) noMigrationHooks
  assertEqual "ownership was released; retry migrates" (Right ()) again

caseOwnedFullDisk :: IO ()
caseOwnedFullDisk = withScratch "owned" $ \dir -> do
  let store = dir </> "store.db"
  makeSchemaStore 1 store v1Tokens []
  -- the schema-1 fixture dropped a table: compact so the file has no
  -- free pages and any new table must grow it
  rawExec store "VACUUM"
  before <- captureState store
  let full = noMigrationHooks { mgAfterBegin = \db -> do
        n <- pragmaInt db "PRAGMA page_count"
        S.exec db (T.pack ("PRAGMA max_page_count = " ++ show (n + 1))) }
  r <- runOwned store (SQLiteMigration 1 frozen) full
  case r of
    Left (StoreFull _) -> pure ()
    other -> assertFailure ("wrong result: " ++ show other)
  assertUnchanged "full disk" before store

caseOwnedPinsSynchronousExtra :: IO ()
caseOwnedPinsSynchronousExtra = withScratch "owned" $ \dir -> do
  let store = dir </> "store.db"
  makeSchemaStore 1 store v1Tokens []
  seen <- newIORef (0 :: Int)
  let capture = noMigrationHooks { mgAfterBegin = \db ->
        pragmaInt db "PRAGMA synchronous" >>= writeIORef seen }
  runOwned store (SQLiteMigration 1 frozen) capture >>= assertEqual "migrated" (Right ())
  readIORef seen >>= assertEqual "synchronous is EXTRA (3)" 3

caseOwnedRefusesLive :: IO ()
caseOwnedRefusesLive = withScratch "owned" $ \dir -> do
  let store = dir </> "store.db"
  makeSchemaStore 3 store v1Tokens []
  e <- openSQLiteStore store
  s <- either (assertFailure . show) pure e
  r <- withOwnedStoreFile False store (\_ -> pure ())
  storeClose s
  case r of
    Left (StoreSecondWriter _) -> pure ()
    other -> assertFailure ("live owner not refused: " ++ show other)

caseOwnedNeverCreates :: IO ()
caseOwnedNeverCreates = withScratch "owned" $ \dir -> do
  let store = dir </> "absent.db"
  r <- withOwnedStoreFile False store (\_ -> pure ())
  case r of
    Left (StoreIO _) -> pure ()
    other -> assertFailure ("wrong result: " ++ show other)
  created <- (||) <$> doesFileExist store <*> doesFileExist (store ++ ".lock")
  assertBool "nothing created" (not created)

-- | The redaction check counts a PIN only as a whole number: no
-- digit directly before or after it.
caseNoPinsDigitBoundary :: IO ()
caseNoPinsDigitBoundary = do
  r <- try (assertNoPins "self-test" "x1234y") :: IO (Either HUnitFailure ())
  assertBool "a bounded PIN is detected" (either (const True) (const False) r)
  assertNoPins "self-test" "a-512345-b"
  assertNoPins "self-test" "/tmp/migrate-9582139460-0/store.sqlite"
  edge <- try (assertNoPins "self-test" "58213946") :: IO (Either HUnitFailure ())
  assertBool "a PIN filling the text is detected" (either (const True) (const False) edge)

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
  cfgPath <- writeStoreConfig (dir </> "d.toml") store ["haskoki-demo", "haskoki-ops-renamed"] fixtureSo fixtureUser
  cfg <- loadConfigOrFail cfgPath
  before <- captureState store
  r <- migrateStore store cfg backups
  case r of
    Left (MigrateIdentityRefused (RefuseLabelChanged (TokenId 2) _ _ _)) -> pure ()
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

-- Ownership taken through a symlink guards the real file: while the
-- migration holds ownership, the lock sidecar sits beside the
-- target, never beside the link.
caseMigrateSymlinkLocksTarget :: IO ()
caseMigrateSymlinkLocksTarget = withScratch "migrate" $ \dir -> do
  (link, cfgPath, real) <- withSymlinkedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"
  createDirectory backups
  cfg <- loadConfigOrFail cfgPath
  seen <- newIORef (True, False)
  let watch = fixedClock { mhAfterBackup = do
        l <- doesFileExist (link ++ ".lock")
        t <- doesFileExist (real ++ ".lock")
        atomicModifyIORef' seen (const ((l, t), ())) }
  r <- migrateStoreWith watch link cfg backups
  case r of
    Right (Migrated _) -> pure ()
    other -> assertFailure ("migration through a symlink failed: " ++ show other)
  readIORef seen >>= assertEqual "lock beside the target only" (False, True)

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
  (_, _, frozenEnv) <- mkScope
  exe <- getExecutablePath
  (_, _, _, ph) <- createProcess (proc exe ["--reserved-holder", store, ready, go]) { close_fds = True, env = Just frozenEnv }
  pure ph

-- | Wait for a child to create a file, failing fast if the child
-- exits first (a bad config or early crash must not cost a 30s wait).
waitForFileOrExit :: ProcessHandle -> FilePath -> Int -> IO ()
waitForFileOrExit ph p polls = do
  ok <- doesFileExist p
  if ok then pure ()
  else do
    mSt <- getProcessExitCode ph
    case mSt of
      Just st -> assertFailure ("holder child exited early (" ++ show st ++ ") before " ++ p)
      Nothing ->
        if polls <= 0 then assertFailure ("timed out waiting for " ++ p)
        else threadDelay 10000 >> waitForFileOrExit ph p (polls - 1)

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
  (_, _, frozenEnv) <- mkScope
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
      assertEqual "migrate cannot take ownership here" 1 (ceCode m)
      -- A sidecar the owner probe cannot create names the
      -- unwritable lock, never a live owner.
      assertBool "migrate names the unwritable lock"
        ("store-lock-unwritable:" `isPrefixOf` ceErr m)
      assertBool "migrate names the lock path"
        ((store ++ ".lock") `isInfixOf` ceErr m)
      assertBool "no live owner claimed"
        (not ("live owner" `isInfixOf` ceErr m || "in use" `isInfixOf` ceErr m))
  noLock <- not <$> doesFileExist (store ++ ".lock")
  assertBool "no lock created" noLock
  listDirectory backups >>= assertEqual "no backup" []
