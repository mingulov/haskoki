{- | SQLite store backend: one local file, any number of processes.

Every user holds a shared @flock(2)@ on the database file from
'openSQLiteStore' to the close; offline commands take the exclusive one
and refuse with 'StoreSecondWriter' while anybody uses the store. The
kernel frees the locks of a process that dies. A second open in one
process is refused.

Processes stay coherent through 'storeBeginWrite' and 'storeNews': a
call that writes holds SQLite's write lock from its first look at the
store to its commit, and every call hears of the commits of others
first. See "Haskoki.Runtime.Storage.SQLite.Shared" and ADR-25.

An empty database initializes transactionally from the schema in
@spec\/storage-schema.sql@ (five tables, indexes, meta rows); an
existing database is verified (tables present, @schema_version@
exactly @3@). Versions 1 and 2 refuse as migration-required and are
never migrated by an open: the open writes nothing, and only the
explicit @haskoki-ctl store migrate@ moves a store to version 3. A foreign or
garbage file is rejected with a diagnosis and left byte-identical.

SQLite configuration (design 08, section 6): foreign keys on, a
bounded 5s busy timeout, rollback-journal mode, extra durable
(EXTRA) synchronization, so a commit followed closely by a power
loss stays committed. WAL is not used; no unsafe journal\/sync
mode is ever selected. Every commit runs as one @BEGIN IMMEDIATE@
transaction, so multi-object deltas are all-or-nothing.

Full-width unsigned quantities travel as 8-byte big-endian blobs
or fixed hex text; only the bounded @revision@ counter uses an
INTEGER column (guarded by @CHECK (revision > 0)@), and every
read-back range-checks before narrowing to 'Int'.

Close serializes with use: the close runs under the same
connection guard as every operation, so it waits for in-flight
uses instead of closing the handle beneath them; later uses of
the closed handle fail closed. A close that cannot complete (an
injected close fault, or a SQLite close error) retains the
handle and the lock, refuses new
operations, reports the failure by throwing, and a later close
retries for real.
-}
module Haskoki.Runtime.Storage.SQLite
  ( openSQLiteStore
  , openSQLiteStoreWith
  , openSQLiteStoreWithHooks
  , SQLiteTestHooks (..)
  , noSQLiteTestHooks
  , sqliteSchemaVersion
  , FileIdentity (..)
  , StoreSnapshot (..)
  , resolveStorePath
  , resolveStorePathTracked
  , resolveStoreSpelling
  , resolveStoreSpellingTracked
  , withStoreSpelling
  , requireRegularStore
  , readStoreSnapshot
  , readStoreSnapshotAllowCold
  , OwnerState (..)
  , probeOwner
  , guardFlags
  , readFileCloexec
  , OwnedStoreFile
  , ownedDbMatches
  , withOwnedStoreFile
  , clearColdJournalOwned
  , SQLiteMigration (..)
  , MigrationHooks (..)
  , noMigrationHooks
  , MigrateTxnError (..)
  , migrateOwned
  , unlockOwned
  ) where

import Haskoki.Runtime.Storage.SQLite.Migrate
import Haskoki.Runtime.Storage.SQLite.Open
import Haskoki.Runtime.Storage.SQLite.Ownership
import Haskoki.Runtime.Storage.SQLite.Snapshot
import Haskoki.Runtime.Storage.SQLite.Types
