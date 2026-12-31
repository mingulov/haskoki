{- | Preflight open/snapshot cases.
-}
{-# LANGUAGE OverloadedStrings #-}
module Preflight.Open
  ( caseSpellingRefused
  , caseSha256Vector
  , caseSha256Empty
  , caseSha256Long
  , caseFixtureManifest
  , caseOldStoreRefuses
  , caseEmptyV1Refuses
  , caseProvisionedV2Refuses
  , caseV1WithCredentialsCorrupt
  , caseUnknownVersionsRefuse
  , caseV3RowlessNamesIds
  , caseServingRefusesForeignWal
  , caseServingRefusesFifoStore
  , caseManifestGenerator
  , caseSnapshotReadsFixture
  , caseSnapshotNeverCreates
  , caseSnapshotReadOnlyDir
  , caseSnapshotRefusesJournal
  , caseSnapshotRefusesNonRegularJournal
  , caseSnapshotDiagnoses
  , caseProbeAbsentAndLive
  ) where

import qualified Data.ByteString as BS
import Data.List (isInfixOf)
import qualified Data.Text as T
import System.Directory (createDirectory, doesFileExist, removeFile)
import System.FilePath ((</>))
import System.Posix.Files (createNamedPipe, createSymbolicLink, getFileStatus, modificationTime)
import System.Timeout (timeout)
import Test.Tasty.HUnit (assertBool, assertEqual, assertFailure)

import Haskoki.FFI.Standard (StdStoreError (..))
import Haskoki.Runtime.Storage
  (CommitResult (..), CredentialRecord (..), StoreError (..), TokenRecord (..), Store (..), emptyDelta)
import Haskoki.Types (TokenId (..))
import Haskoki.Runtime.Config (defaultConfig)

import Haskoki.Runtime.Storage.Preflight
  ( MigrateError (..), MigrateHooks (..), MigrateOutcome (..), MigrationOp (..), MigrationReceipt (..)
  , PlanVerdict (..), PreflightRefusal (..), StoreOpenPlan (..)
  , backupCandidates, checkStoreOpen, configSelectsStore, migrateStore, migrateStoreWith
  , noMigrateHooks, planVerdict, renderMigrateError, renderMigrateErrorAfterClear, renderPlan, renderReceipt, renderStoreRefusal
  , sha256Hex )
import Haskoki.Runtime.Storage.SQLite
  (OwnerState (..), StoreSnapshot (..), openSQLiteStore, probeOwner, readStoreSnapshot)

import StoreFixtures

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
  probeOwner store >>= assertEqual "offline" OwnerAbsent
  e <- openSQLiteStore store
  s <- either (assertFailure . show) pure e
  p <- probeOwner store
  case p of
    OwnerLive _ -> pure ()
    other -> assertFailure ("held store not live: " ++ show other)
  r <- storeCommit s emptyDelta
  assertEqual "owner keeps serving" Committed r
  storeClose s
  probeOwner store >>= assertEqual "offline again" OwnerAbsent
