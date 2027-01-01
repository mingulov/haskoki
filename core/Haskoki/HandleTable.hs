-- | The object handles that a program holds.
--
-- The table answers both ways: the object of a handle, and the handles of
-- an object, so to destroy or to find an object does not read every handle.
-- An object usually has one handle. Meant to be imported qualified.
module Haskoki.HandleTable
  ( HandleTable
  , empty
  , singleton
  , fromList
  , insert
  , delete
  , dropObject
  , keepObjects
  , lookup
  , member
  , size
  , toList
  , handleOf
  , highest
  ) where

import Prelude hiding (lookup)

import Data.List (foldl')
import Data.Map.Strict (Map)
import qualified Data.Map.Strict as Map
import Data.Set (Set)
import qualified Data.Set as Set

import Haskoki.Types (ExternalHandle, ObjectId)

data HandleTable = HandleTable
  !(Map ExternalHandle ObjectId)
  !(Map ObjectId (Set ExternalHandle))
  -- ^ The same pairs by object; never an empty set.
  deriving (Eq, Show)

empty :: HandleTable
empty = HandleTable Map.empty Map.empty

singleton :: ExternalHandle -> ObjectId -> HandleTable
singleton h oid = insert h oid empty

fromList :: [(ExternalHandle, ObjectId)] -> HandleTable
fromList = foldl' (\t (h, oid) -> insert h oid t) empty

-- | Give a handle to an object; a handle that is in use moves.
insert :: ExternalHandle -> ObjectId -> HandleTable -> HandleTable
insert h oid table = HandleTable
  (Map.insert h oid byHandle)
  (Map.insertWith Set.union oid (Set.singleton h) byObject)
  where
    HandleTable byHandle byObject = delete h table

delete :: ExternalHandle -> HandleTable -> HandleTable
delete h table@(HandleTable byHandle byObject) = case Map.lookup h byHandle of
  Nothing -> table
  Just oid -> HandleTable (Map.delete h byHandle) (Map.update without oid byObject)
  where
    without hs = let rest = Set.delete h hs in if Set.null rest then Nothing else Just rest

-- | Take away every handle of an object.
dropObject :: ObjectId -> HandleTable -> HandleTable
dropObject oid (HandleTable byHandle byObject) = HandleTable
  (foldl' (flip Map.delete) byHandle (foldMap Set.toList (Map.lookup oid byObject)))
  (Map.delete oid byObject)

-- | Keep only the handles of some objects.
keepObjects :: (ObjectId -> Bool) -> HandleTable -> HandleTable
keepObjects keep (HandleTable byHandle byObject) =
  HandleTable (Map.filter keep byHandle) (Map.filterWithKey (const . keep) byObject)

lookup :: ExternalHandle -> HandleTable -> Maybe ObjectId
lookup h (HandleTable byHandle _) = Map.lookup h byHandle

member :: ExternalHandle -> HandleTable -> Bool
member h (HandleTable byHandle _) = Map.member h byHandle

size :: HandleTable -> Int
size (HandleTable byHandle _) = Map.size byHandle

-- | Ascending by handle.
toList :: HandleTable -> [(ExternalHandle, ObjectId)]
toList (HandleTable byHandle _) = Map.toAscList byHandle

-- | The lowest handle of an object.
handleOf :: ObjectId -> HandleTable -> Maybe ExternalHandle
handleOf oid (HandleTable _ byObject) = Set.findMin <$> Map.lookup oid byObject

highest :: HandleTable -> Maybe ExternalHandle
highest (HandleTable byHandle _) = fst <$> Map.lookupMax byHandle
