{- | Contract fixtures shared across case groups.
-}
{-# LANGUAGE OverloadedStrings #-}
module Store.Contract.Fixtures
  ( expectInspect
  , assertSlotProjection
  , Opener (..)
  , withOpener
  , withStore
  , memoryOpener
  , sqliteOpener
  ) where

import Control.Exception (bracket)
import Data.List (sort)
import System.Directory (removeDirectoryRecursive)
import System.FilePath ( (</>))
import Test.Tasty.HUnit (assertEqual, assertFailure)
import Haskoki.Runtime.Storage
  ( Store (..)
  , StoreError (..)
  , StoredDoc (..)
  , TokenRecord (..)
  )
import StoreFixtures (makeTempDir)
import Haskoki.Runtime.Storage.Memory (newMemoryWorld, openMemoryStore)
import Haskoki.Runtime.Storage.SQLite (openSQLiteStore)
import Haskoki.Types
  ( SlotId (..)
  , TokenId (..)
  )
import Store.Fixtures

-- | Inspect a store, failing the case on an inspection error:
-- inspection is fallible, so every happy-path use unwraps here.
expectInspect :: Store -> IO [StoredDoc]
expectInspect s = storeInspect s >>= expectRight "inspect"

-- | Assert the store holds exactly the given token/slot pairs.
assertSlotProjection :: Store -> [(TokenId, SlotId)] -> IO ()
assertSlotProjection s want = do
  eLoaded <- storeLoadTokens s
  loaded <- either (assertFailure . show) pure eLoaded
  assertEqual "slot projection"
    (sort want) (sort [(trId t, trSlot t) | (t, _) <- loaded])

-- | How to open a store for one contract run: a label, an action
-- that opens the CURRENT identity (the same world/file across the
-- close/reopen boundary of a single test), and a release action.
data Opener = Opener
  { openerLabel :: String
  , openCurrent :: IO (Either StoreError Store)
  , openerClose :: IO ()
  }

-- | Run one case against a freshly made opener, always releasing it.
withOpener :: IO Opener -> (Opener -> IO ()) -> IO ()
withOpener mkOpener = bracket mkOpener openerClose

-- | Open the current identity, closing the handle when the body
-- exits on any path (handle hygiene: a failing assertion mid-case
-- must not leak a live handle into fixture cleanup). Explicit
-- closes inside the body stay - they are the behavior under
-- test - and the bracket close is an idempotent no-op after
-- them.
withStore :: Opener -> (Store -> IO a) -> IO a
withStore o = bracket (openCurrent o >>= either (assertFailure . show) pure) storeClose

-- | Fresh memory identity per case.
memoryOpener :: IO Opener
memoryOpener = do
  world <- newMemoryWorld
  pure (Opener "memory" (openMemoryStore world) (pure ()))

-- | Fresh SQLite file identity per case, cleaned up afterwards.
sqliteOpener :: IO Opener
sqliteOpener = do
  dir <- makeTempDir "haskoki-storage-test"
  let path = dir </> "store.db"
  pure (Opener "sqlite" (openSQLiteStore path) (removeDirectoryRecursive dir))

