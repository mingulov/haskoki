{- | Detached model projection.
-}
module Haskoki.Runtime.Storage.Projection
  ( objectToRecord
  , reserveRestoredIds
  , restoredObject
  , counterRows
  , raiseCounters
  , applyNews
  ) where

import Data.ByteString (ByteString)
import Data.Map.Strict (Map)
import qualified Data.Map.Strict as Map
import Data.Word (Word64)
import Haskoki.Attribute (AttributeType (..), AttributeValue (..))
import Data.Maybe (isJust, isNothing)
import Text.Read (readMaybe)
import Haskoki.Model (HandleBinding (..), Model (..), ObjectState (..))
import Haskoki.Session (TokenAuth (..))
import Haskoki.Types
  ( ExternalHandle (..)
  , Generation (..)
  , ObjectId (..)
  , Revision (..)
  , SlotId (..)
  , TokenId (..)
  )
import Haskoki.Runtime.Storage.Contract
import Haskoki.Runtime.Storage.Deltas
import Haskoki.Runtime.Storage.Records

-- ---------------------------------------------------------------------------
-- Model projection
-- ---------------------------------------------------------------------------

-- | Project a live token object onto its storable record. The class
-- and key-type keys derive from the stored attributes (absent or
-- wrongly shaped = 0\/absent, matching the model's lenient reads);
-- the material columns carry the @AttrValue@ payload bytes when
-- present, else the explicit @none@ encoding with no blob.
objectToRecord :: TokenId -> ObjectState -> ObjectRecord
objectToRecord tok ost =
  let attrs = osAttrs ost
  in ObjectRecord
    { orId = osId ost
    , orToken = tok
    , orClass = classOf attrs
    , orKeyType = keyTypeOf attrs
    , orAttrs = attrs
    , orMaterialEncoding = materialEncodingOf attrs
    , orMaterial = materialOf attrs
    , orRevision = osRevision ost
    }
  where
    classOf :: Map AttributeType AttributeValue -> Word64
    classOf attrs = case Map.lookup AttrClass attrs of
      Just (ValULong n) -> n
      _ -> 0
    keyTypeOf :: Map AttributeType AttributeValue -> Maybe Word64
    keyTypeOf attrs = case Map.lookup AttrKeyType attrs of
      Just (ValULong n) -> Just n
      _ -> Nothing
    materialEncodingOf :: Map AttributeType AttributeValue -> String
    materialEncodingOf attrs = case Map.lookup AttrValue attrs of
      Just (ValBytes _) -> "attr-value/v1"
      _ -> "none"
    materialOf :: Map AttributeType AttributeValue -> Maybe ByteString
    materialOf attrs = case Map.lookup AttrValue attrs of
      Just (ValBytes bs) -> Just bs
      _ -> Nothing

-- | Reserve the restored id space in a fresh model: after re-seating
-- persisted objects under their stable 'ObjectId's, advance
-- @mNextObject@ past the restored maximum so later allocations
-- never collide with it. (Handle counters advance on bind; object
-- counters do not advance on explicit-id creates.)
reserveRestoredIds :: [ObjectId] -> Model -> Model
reserveRestoredIds oids m =
  m { mNextObject = max (mNextObject m) (restoredMax + 1) }
  where
    restoredMax = maximum (0 : [n | ObjectId n <- oids])

-- | The counters a store keeps for its next user, as meta rows. Every
-- commit of objects writes them.
counterRows :: Model -> [(String, String)]
counterRows m =
  [ ("handle_counter", show (mNextHandle m))
  , ("revision_counter", show (mNextRevision m))
  , ("object_counter", show (mNextObject m))
  ]

-- | Raise a model's counters past the stored ones and past what the
-- model holds. Not the rows alone: a store of an old version has none.
-- Not the objects alone: a deleted object would give its id or revision
-- free again, and a stale handle or revision check would then meet a
-- different object. A counter that is there but unreadable refuses.
raiseCounters :: [(String, String)] -> Model -> Either StoreError Model
raiseCounters meta m = do
  handle <- counter "handle_counter"
  revision <- counter "revision_counter"
  object <- counter "object_counter"
  let liveMaxH = maximum (0 : [n | ExternalHandle n <- Map.keys (mHandles m)])
      liveMaxR = maximum (0 : [unRevision (osRevision o) | o <- Map.elems (mObjects m)])
      -- Session objects have ids of their own range.
      shared = [o | (o, st) <- Map.toList (mObjects m), isNothing (osOwner st)]
      raised = reserveRestoredIds shared m
  pure raised
    { mNextHandle = maximum [mNextHandle m, liveMaxH + 1, handle]
    , mNextRevision = maximum [mNextRevision m, liveMaxR + 1, revision]
    , mObjectRevHW = maximum [mObjectRevHW m, liveMaxR + 1, revision]
    , mNextObject = max (mNextObject raised) object
    }
  where
    counter key = case lookup key meta of
      Nothing -> Right 0
      Just s -> case readMaybe s of
        Just n | n >= 1 -> Right n
        _ -> Left (StoreCorrupt ("corrupt durable counter: " ++ key))

-- | Bring the token part of a model in line with what other processes
-- committed: the token objects and the durable half of the PIN state are
-- the stored ones. Sessions, logins, session objects and handles stay;
-- the handle of an object that is gone goes too. The
-- map is the layout this process opened with; tokens it does not know
-- are left out.
applyNews :: Map SlotId TokenId -> StoreNews -> Model -> Either StoreError Model
applyNews layout news m = raiseCounters (snMeta news) m
  { mObjects = objects
  , mHandles = Map.filter ((`Map.member` objects) . hbObject) (mHandles m)
  , mTokenAuth = Map.mapWithKey auth (mTokenAuth m)
  }
  where
    objects = Map.union (Map.fromList stored) (Map.filter keep (mObjects m))
    slots = Map.fromList [(tid, slot) | (slot, tid) <- Map.toList layout]
    known = Map.fromList
      [(slot, (t, os)) | (t, os) <- snTokens news, Just slot <- [Map.lookup (trId t) slots]]
    keep o = isJust (osOwner o) || osSlot o `Map.notMember` known
    stored =
      [ (orId o, object { osGeneration = maybe (osGeneration object) osGeneration (Map.lookup (orId o) (mObjects m)) })
      | (slot, (_, os)) <- Map.toList known, o <- os
      , let object = restoredObject slot o
      ]
    auth slot live = case Map.lookup slot known of
      Nothing -> live
      Just (t, _) -> live
        { taUserAttempts = taUserAttempts (trAuth t)
        , taSoAttempts = taSoAttempts (trAuth t)
        , taUserLocked = taUserLocked (trAuth t)
        , taSoLocked = taSoLocked (trAuth t)
        }

-- | A stored object in a model.
restoredObject :: SlotId -> ObjectRecord -> ObjectState
restoredObject slot o = ObjectState
  { osId = orId o
  , osRevision = orRevision o
  , osGeneration = Generation 1
  , osAttrs = orAttrs o
  , osOwner = Nothing
  , osSlot = slot
  }
