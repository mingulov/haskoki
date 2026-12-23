{- | SQLite store opening.
-}
{-# LANGUAGE OverloadedStrings #-}
module Haskoki.Runtime.Storage.SQLite.Open
  ( openSQLiteStore
  , openSQLiteStoreWith
  , openSQLiteStoreWithHooks
  , openSQLiteStoreResolved
  ) where

import Control.Concurrent.MVar (newMVar)
import Control.Exception (mask, onException)
import Data.IORef (newIORef)
import Haskoki.Runtime.Attach (newClaimAuthority)
import Haskoki.Runtime.Storage
  ( FaultInjector (..)
  , HandleState (..)
  , Store (..)
  , StoreError (..)
  , StoreLimits
  , defaultLimits
  , noFaults
  , zeroStats
  )
import Haskoki.Runtime.Storage.SQLite.Commit
import Haskoki.Runtime.Storage.SQLite.Conn (closeQuietFd)
import Haskoki.Runtime.Storage.SQLite.Init
import Haskoki.Runtime.Storage.SQLite.Ownership
import Haskoki.Runtime.Storage.SQLite.Shared
import Haskoki.Runtime.Storage.SQLite.Snapshot
import Haskoki.Runtime.Storage.SQLite.Statements
import Haskoki.Runtime.Storage.SQLite.Types
import Haskoki.Runtime.Trace (renderSpellingRefusal)

-- ---------------------------------------------------------------------------
-- Open
-- ---------------------------------------------------------------------------
-- | Open the SQLite store at the given path as one of its users.
-- Default limits, no fault injection.
openSQLiteStore :: FilePath -> IO (Either StoreError Store)
openSQLiteStore path = openSQLiteStoreWith path defaultLimits noFaults

-- | Open with explicit limits (always enforced) and an explicit fault
-- injector. The acquisition runs masked; the only restored section is
-- the one inside 'openAndInit', which cleans up its handle. The shared
-- lock on the database file is held before any SQLite work, so no
-- offline command can run beside it, and every failure gives it back.
openSQLiteStoreWith
  :: FilePath -> StoreLimits -> FaultInjector -> IO (Either StoreError Store)
openSQLiteStoreWith path limits inj =
  openSQLiteStoreWithHooks path limits inj noSQLiteTestHooks

-- | 'openSQLiteStoreWith' plus test-only connection hooks
-- ('SQLiteTestHooks'); the storage suites use it to stimulate
-- real statement failures on the store's own connection. The
-- spelling normalizes first (bare @file:@ URIs decode once;
-- query/fragment, undecodable, nested, and empty spellings
-- refuse), then the path is resolved once up front: every
-- sidecar and every open below derives from the real file -
-- under a UTF-8 filesystem encoding (other locales may
-- double-encode non-ASCII names). Spellings that do not
-- round-trip through UTF-8 are out of scope (POSIX uses the
-- original bytes while SQLite opens the replacement spelling).
-- A store path whose own final component is a dangling symlink
-- refuses: no store is created at that link's target. A missing
-- store under a symlinked parent directory is created at the
-- resolved path, as before.
openSQLiteStoreWithHooks
  :: FilePath -> StoreLimits -> FaultInjector -> SQLiteTestHooks
  -> IO (Either StoreError Store)
openSQLiteStoreWithHooks path0 limits inj hooks = do
  eResolved <- resolveStoreSpellingTracked path0
  case eResolved of
    Left r -> pure (Left (StoreIO (renderSpellingRefusal r path0)))
    Right (path, sawLink) -> openAfterResolve path sawLink
  where
    openAfterResolve path sawLink =
      if not sawLink
        then openSQLiteStoreResolved path limits inj hooks
        else do
          -- A final-component link that resolves to a missing target
          -- is dangling (a moved store, an unmounted volume): refuse,
          -- so the target is not created.
          -- Only a proven-missing target refuses; anything else takes
          -- the normal path and fails closed downstream.
          eSt <- lstatOpt path
          case eSt of
            Right Nothing -> pure (Left (StoreIO
              ("dangling symlink " ++ path0 ++ " (target " ++ path
                ++ " is missing); refusing to create a store at a link target")))
            _ -> openSQLiteStoreResolved path limits inj hooks

-- | 'openSQLiteStoreWithHooks' on an already-resolved path.
openSQLiteStoreResolved
  :: FilePath -> StoreLimits -> FaultInjector -> SQLiteTestHooks
  -> IO (Either StoreError Store)
openSQLiteStoreResolved path limits inj hooks = mask $ \restore -> do
  eUse <- openForUse path
  case eUse of
    Left err -> pure (Left err)
    Right dbFd -> do
      r <- opened restore dbFd `onException` closeQuietFd dbFd
      either (const (closeQuietFd dbFd)) (const (pure ())) r
      pure r
  where
    opened restore dbFd = do
      -- A non-empty -wal or -shm sibling refuses before any SQLite
      -- connection opens: the journal-mode switch below would
      -- otherwise checkpoint foreign frames into the store.
      refused <- foreignSidecar path
      case refused of
        Just p -> pure (Left (StoreForeignSidecar p))
        Nothing -> do
          eDb <- openAndInit restore dbFd path
          case eDb of
            Left err -> pure (Left err)
            Right db -> connection dbFd db `onException` closeQuiet db
    connection dbFd db = do
      eVersion <- dataVersion db
      case eVersion of
        Left err -> closeQuiet db >> pure (Left err)
        Right version -> do
          lock <- newMVar ()
          closed <- newMVar HandleOpen
          qVar <- newMVar []
          openTxn <- newIORef Nothing
          sVar <- newIORef zeroStats
          claims <- newClaimAuthority
          turn <- newMVar ()
          writing <- newIORef False
          seen <- newIORef (Nothing, version)
          pure (Right (mkStore SQLiteConn
            { sqDb = db
            , sqLock = lock
            , sqClosed = closed
            , sqPath = path
            , sqDbFd = dbFd
            , sqTurn = turn
            , sqWriting = writing
            , sqSeen = seen
            , sqInjector = inj
            , sqQuarantine = qVar
            , sqOpenTxn = openTxn
            , sqStats = sVar
            , sqLimits = limits
            , sqHooks = hooks
            , sqClaims = claims
            }))
