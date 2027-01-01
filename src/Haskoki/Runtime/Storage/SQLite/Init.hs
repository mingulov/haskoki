{- | SQLite store database configuration and schema setup.
-}
{-# LANGUAGE OverloadedStrings #-}
module Haskoki.Runtime.Storage.SQLite.Init
  ( configure
  , verifyPragmas
  , initSchema
  , readSchema
  , verifyExisting
  , schemaStatements
  , createCredentialsTable
  , openAndInit
  ) where

import Control.Exception (SomeException, throwIO, try)
import qualified Data.Text as T
import Data.Text (Text)
import qualified Database.SQLite3 as S
import System.IO.Error (tryIOError)
import System.Posix.Files (setFileMode)
import System.Posix.Types (Fd)
import Haskoki.Runtime.Storage
  ( StoreError (..)
  )
import Haskoki.Runtime.Storage.SQLite.Conn
import Haskoki.Runtime.Storage.SQLite.Statements
import Haskoki.Runtime.Storage.SQLite.Types

-- | Configure one connection: foreign keys, bounded busy timeout,
-- rollback journal, durable sync - then verify the durable modes
-- read back as set. The timeout comes first: another process may be
-- writing already.
configure :: S.Database -> IO (Either StoreError ())
configure db = do
  ePragmas <- trySQLite (mapM_ (S.exec db) pragmaStatements)
  case ePragmas of
    Left err -> pure (Left err)
    Right () -> verifyPragmas db
  where
    pragmaStatements :: [Text]
    pragmaStatements =
      [ "PRAGMA busy_timeout = 5000"
      , "PRAGMA foreign_keys = ON"
      , "PRAGMA journal_mode = DELETE"
      , "PRAGMA synchronous = EXTRA"
      -- Destroyed keys must not stay readable in free pages.
      , "PRAGMA secure_delete = ON"
      ]

-- | Verify the durable modes were honored (a database that
-- silently runs an unsafe mode is a misconfiguration, not a store).
verifyPragmas :: S.Database -> IO (Either StoreError ())
verifyPragmas db = do
  eJournal <- queryRows db "PRAGMA journal_mode" []
  eSync <- queryRows db "PRAGMA synchronous" []
  eFk <- queryRows db "PRAGMA foreign_keys" []
  case (eJournal, eSync, eFk) of
    (Right [[S.SQLText mode]], Right [[S.SQLInteger n]], Right [[S.SQLInteger fk]])
      | T.toLower mode == "delete" && n == 3 && fk == 1 -> pure (Right ())
      | otherwise -> pure (Left (StoreIO ("sqlite pragmas not honored: journal=" ++ show mode ++ " sync=" ++ show n ++ " fk=" ++ show fk)))
    (Left err, _, _) -> pure (Left err)
    (_, Left err, _) -> pure (Left err)
    (_, _, Left err) -> pure (Left err)
    _ -> pure (Left (StoreIO "sqlite pragmas returned unexpected rows"))

-- | Fill an empty database with the schema, in one transaction. When
-- several processes meet on a new store, the first one does it and the
-- others find it done. A creation that failed or was killed leaves an
-- empty file, which the next open fills. Never closes the handle (owned
-- by 'openAndInit').
initSchema :: S.Database -> FilePath -> IO (Either StoreError S.Database)
initSchema db path = do
  eBegin <- trySQLite (S.exec db "BEGIN IMMEDIATE")
  case eBegin of
    Left err -> pure (Left err)
    Right () -> do
      -- The transaction itself makes page one: look for tables.
      eEmpty <- isZero db "SELECT COUNT(*) FROM sqlite_master"
      case eEmpty of
        Left err -> rollbackQuiet db >> pure (Left err)
        Right False -> rollbackQuiet db >> verifyExisting db path
        Right True -> do
          eBody <- trySQLite (mapM_ (S.exec db) schemaStatements >> S.exec db "COMMIT")
          case eBody of
            Left err -> do
              rollbackQuiet db
              pure (Left (case err of
                StoreFull _ -> err
                _ -> StoreIO ("schema init failed: " ++ show err)))
            Right () -> do
              _ <- tryIOError (setFileMode path 0o600)
              pure (Right db)

-- | Whether a query that counts something counts none.
isZero :: S.Database -> T.Text -> IO (Either StoreError Bool)
isZero db query = do
  r <- queryRows db query []
  pure (case r of
    Right [[S.SQLInteger n]] -> Right (n == 0)
    Right _ -> Left (StoreIO "sqlite reports no count")
    Left err -> Left err)

-- | Judge an existing file's schema from its table names and its
-- @schema_version@ rows. Shared by the serving open and the
-- read-only snapshot, so both judge a file identically. 'Right' is
-- 1, 2 or 3 with a matching table shape; never writes.
classifySchema :: FilePath -> [Text] -> Either StoreError [[S.SQLData]] -> Either StoreError Int
classifySchema path names eRows
  | not (all (`elem` names) ["store_meta", "tokens", "objects", "detached_jobs"]) =
      Left (StoreIO (path ++ ": not a haskoki store (missing tables)"))
  | otherwise = do
      rows <- eRows
      case rows of
        [[S.SQLText v]] -> case T.unpack v of
          "1" | hasCreds -> Left (StoreCorrupt (path ++ ": schema version 1 with a credentials table"))
              | otherwise -> Right 1
          "2" | hasCreds -> Right 2
              | otherwise -> Left (StoreCorrupt (path ++ ": schema version 2 without credentials table"))
          "3" | hasCreds -> Right 3
              | otherwise -> Left (StoreCorrupt (path ++ ": schema version 3 without credentials table"))
          other -> Left (StoreSchemaVersion sqliteSchemaVersion other)
        _ -> Left (StoreCorrupt (path ++ ": corrupt store metadata"))
  where
    hasCreds = "credentials" `elem` names

-- | Verify an existing database: only the current schema serves.
-- An older schema refuses as migration-required and anything else
-- refuses as unsupported or corrupt, in every case WITHOUT writing a
-- byte. Never closes the handle (owned by 'openAndInit').
verifyExisting :: S.Database -> FilePath -> IO (Either StoreError S.Database)
verifyExisting db path = (>>= current) <$> readSchema path db
  where
    current v
      | v == sqliteSchemaVersion = Right db
      | otherwise = Left (StoreNeedsMigration v sqliteSchemaVersion)

-- | The schema version of an existing file ('classifySchema').
readSchema :: FilePath -> S.Database -> IO (Either StoreError Int)
readSchema path db = do
  eTables <- queryRows db "SELECT name FROM sqlite_master WHERE type = 'table'" []
  case eTables of
    Left err -> pure (Left err)
    Right rows -> do
      let names = [t | [S.SQLText t] <- rows]
      classifySchema path names <$> if "store_meta" `elem` names
        then queryRows db "SELECT value FROM store_meta WHERE key = 'schema_version'" []
        else pure (Right [])

-- | The schema (mirrors @spec\/storage-schema.sql@).
schemaStatements :: [Text]
schemaStatements =
  [ "CREATE TABLE store_meta (key TEXT PRIMARY KEY NOT NULL, value TEXT NOT NULL)"
  , "CREATE TABLE tokens (token_id TEXT PRIMARY KEY NOT NULL, slot_key BLOB NOT NULL CHECK (typeof(slot_key) = 'blob' AND length(slot_key) = 8), generation_key BLOB NOT NULL CHECK (typeof(generation_key) = 'blob' AND length(generation_key) = 8), record_json TEXT NOT NULL, format_version INTEGER NOT NULL CHECK (format_version = 1), UNIQUE(slot_key))"
  , "CREATE TABLE objects (object_id TEXT PRIMARY KEY NOT NULL, token_id TEXT NOT NULL REFERENCES tokens(token_id) ON DELETE CASCADE, class_key BLOB NOT NULL CHECK (typeof(class_key) = 'blob' AND length(class_key) = 8), key_type_key BLOB CHECK (key_type_key IS NULL OR (typeof(key_type_key) = 'blob' AND length(key_type_key) = 8)), attributes_json TEXT NOT NULL, material_encoding TEXT NOT NULL, material_blob BLOB, revision INTEGER NOT NULL CHECK (revision > 0), format_version INTEGER NOT NULL CHECK (format_version = 1))"
  , "CREATE INDEX objects_by_token ON objects(token_id)"
  , "CREATE TABLE detached_jobs (persistent_id_key BLOB PRIMARY KEY NOT NULL CHECK (typeof(persistent_id_key) = 'blob' AND length(persistent_id_key) = 8), token_id TEXT NOT NULL REFERENCES tokens(token_id) ON DELETE CASCADE, token_generation_key BLOB NOT NULL CHECK (typeof(token_generation_key) = 'blob' AND length(token_generation_key) = 8), function_name TEXT NOT NULL, execution_state TEXT NOT NULL CHECK (execution_state IN ('queued','ready','failed','canceled','delivered')), record_json TEXT NOT NULL, format_version INTEGER NOT NULL CHECK (format_version = 1))"
  , "CREATE INDEX jobs_by_token ON detached_jobs(token_id)"
  , createCredentialsTable
  , "INSERT INTO store_meta(key, value) VALUES ('store_format', 'haskoki-demo-v1')"
  , "INSERT INTO store_meta(key, value) VALUES ('schema_version', '3')"
  , "INSERT INTO store_meta(key, value) VALUES ('next_persistent_job_id', '0000000000000001')"
  ]

-- | The @credentials@ table: one provisioned credential row per
-- token, owned by its token (@ON DELETE CASCADE@, mirroring the
-- object and job tables). Shared by fresh schemas and the explicit
-- migration, so both spell it identically.
createCredentialsTable :: Text
createCredentialsTable =
  "CREATE TABLE credentials (token_id TEXT PRIMARY KEY NOT NULL REFERENCES tokens(token_id) ON DELETE CASCADE, record_json TEXT NOT NULL, format_version INTEGER NOT NULL CHECK (format_version = 1))"

-- ---------------------------------------------------------------------------
-- Init and verify
-- ---------------------------------------------------------------------------
-- | Open the database file, configure it, and initialize or verify
-- the schema. Runs under the caller's mask, whose @restore@ this takes:
-- the only restored section is the inner work, which the exception path
-- below protects with handle cleanup (rollback, then close). Every sync
-- failure is reported as 'Left' with the handle already closed; success
-- returns the handle masked. The caller holds the file for use before
-- this runs. After opening, the path must still name the held inode -
-- otherwise the bytes SQLite would touch are not the held ones and the
-- open aborts.
openAndInit
  :: (IO (Either StoreError S.Database) -> IO (Either StoreError S.Database))
  -> Fd -> FilePath -> IO (Either StoreError S.Database)
openAndInit restore dbFd path = do
  eDb <- trySQLite (S.open (T.pack path))
  case eDb of
    Left err -> pure (Left err)
    Right db -> do
      same <- sameFile dbFd path
      if not same
        then closeQuiet db >> pure (Left (StoreIO ("store database replaced during open: " ++ path)))
        else do
          eRes <- try (restore (openInner db))
          case eRes of
            Left (e :: SomeException) -> rollbackQuiet db >> closeQuiet db >> throwIO e
            Right (Left err) -> closeQuiet db >> pure (Left err)
            Right (Right ok) -> pure (Right ok)
  where
    openInner db = do
      eCfg <- configure db
      eEmpty <- either (pure . Left) (const (isZero db "PRAGMA page_count")) eCfg
      case eEmpty of
        Left err -> pure (Left err)
        Right True -> initSchema db path
        Right False -> verifyExisting db path
