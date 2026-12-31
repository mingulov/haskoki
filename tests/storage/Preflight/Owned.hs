{- | Preflight owned-migration cases.
-}
{-# LANGUAGE OverloadedStrings #-}
module Preflight.Owned
  ( caseOwnedMigratesV1
  , caseOwnedMigratesV2KeepsRow
  , caseOwnedMigratesAsync
  , caseOwnedFreezesAtV3
  , caseOwnedRefusesReplacingRow
  , caseOwnedSchemaMoved
  , caseOwnedCrashRollsBack
  , caseOwnedFullDisk
  , caseOwnedPinsSynchronousExtra
  , caseOwnedRefusesLive
  , caseOwnedNeverCreates
  ) where

import qualified Data.ByteString.Char8 as BC8
import Control.Exception (IOException, throwIO, try)
import Data.IORef (newIORef, readIORef, writeIORef)
import Data.List (isInfixOf, sort)
import qualified Database.SQLite3 as S
import qualified Data.Text as T
import System.Directory (doesFileExist)
import System.FilePath ((</>))
import Test.Tasty.HUnit (assertBool, assertEqual, assertFailure)

import Haskoki.Runtime.Storage
  (CredentialRecord (..), StoreError (..), TokenRecord (..), Store (..))
import Haskoki.Types (TokenId (..))
import Haskoki.Runtime.Catalog (asyncHomeEntry)

import Haskoki.Runtime.Storage.SQLite
  (MigrateTxnError (..), MigrationHooks (..), SQLiteMigration (..), migrateOwned, noMigrationHooks, openSQLiteStore, withOwnedStoreFile)

import StoreFixtures
import Preflight.Fixtures

v1Tokens :: [TokenRecord]
v1Tokens = [fixtureToken 1 0 "haskoki-demo", fixtureToken 2 1 "haskoki-ops"]

runOwned :: FilePath -> SQLiteMigration -> MigrationHooks -> IO (Either StoreError ())
runOwned store mig hooks = do
  r <- withOwnedStoreFile store (\o -> migrateOwned o mig hooks)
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
  r <- withOwnedStoreFile store (\_ -> pure ())
  storeClose s
  case r of
    Left (StoreSecondWriter _) -> pure ()
    other -> assertFailure ("live owner not refused: " ++ show other)

caseOwnedNeverCreates :: IO ()
caseOwnedNeverCreates = withScratch "owned" $ \dir -> do
  let store = dir </> "absent.db"
  r <- withOwnedStoreFile store (\_ -> pure ())
  case r of
    Left (StoreIO _) -> pure ()
    other -> assertFailure ("wrong result: " ++ show other)
  created <- (||) <$> doesFileExist store <*> doesFileExist (store ++ ".lock")
  assertBool "nothing created" (not created)
