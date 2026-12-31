{- | Pure model: provider/token/session/operation state skeletons.

Revision and generation tracking live here so reservation checks
and lifecycle rules share one representation; this module only
needs coherent shapes plus lookup and delta-application helpers.
-}
module Haskoki.Model
  ( SessionState (..)
  , ObjectState (..)
  , HandleBinding (..)
  , Model (..)
  , Switches (..)
  , noSwitches
  , tokenSwitches
  , tokenProtected
  , liveRules
  , pinExpired
  , emptyModel
  , addToken
  , lookupSession
  , lookupObject
  , lookupHandle
  , lookupTokenAuth
  , sessionsOnSlot
  , nextRevision
  , nextObjectId
  , nextObjectIds
  , firstSessionObjectId
  , initialOpRevs
  , slotRevision
  ) where

import Data.List (mapAccumL)
import Data.Map.Strict (Map)
import qualified Data.Map.Strict as Map
import Data.Maybe (fromMaybe)

import Haskoki.Attribute (AttributeType, AttributeValue)
import Haskoki.Operation.State (SessionOps, SlotKind (..))
import Haskoki.Rules (Rules (..))
import Haskoki.Session (SessionLogin (..), TokenAuth (..), tokenAuthNew)
import Haskoki.Types
  ( ExternalHandle
  , Generation (..)
  , ObjectId (..)
  , Revision (..)
  , SessionId
  , SlotId
  )

-- | Session state: identity, slot binding, revision, generation,
-- read-only flag, observed login, the active operation slots, and
-- each slot's own revision. The session revision moves on login
-- changes only; each slot's revision moves when that slot's
-- occupancy changes, so a reservation pins its own slot and
-- unrelated slots do not stale it.
-- Token-level auth lives in 'TokenAuth', keyed by slot in the model.
data SessionState = SessionState
  { ssId :: !SessionId
  , ssSlot :: !SlotId
  , ssRevision :: !Revision
  , ssGeneration :: !Generation
  , ssReadOnly :: !Bool
  , ssLogin :: !SessionLogin
  , ssOps :: !SessionOps
  , ssOpRevs :: !(Map SlotKind Revision)
  } deriving (Eq, Show)

-- | Object state: identity, revision, handle-map generation,
-- attributes, lifetime owner ('Nothing' = token object, 'Just'
-- creator = session object), and home slot. Token/private-ness
-- derives from the stored 'AttrToken'/'AttrPrivate' flags (absent or
-- wrongly shaped = the enforced default, false); see
-- 'Haskoki.Object.objectToken'. The attributes hold only what was
-- stored: the common storage defaults a storage object reports are
-- added at read and find time ('Haskoki.Object.effectiveAttrs').
data ObjectState = ObjectState
  { osId :: !ObjectId
  , osRevision :: !Revision
  , osAttrs :: !(Map AttributeType AttributeValue)
  , osOwner :: !(Maybe SessionId)
  , osSlot :: !SlotId
  } deriving (Eq, Show)

-- | One external-handle binding: the object it names. The binding goes with its object, at the
-- logout that hides the object, and with its token: a program can make any
-- number of handles. Allocation is monotonic, no handle is given twice.
newtype HandleBinding = HandleBinding
  { hbObject :: ObjectId
  } deriving (Eq, Show)

-- | The pure model: sessions, objects, the external-handle map,
-- per-slot token auth, and allocation counters. Counters make id and
-- handle allocation deterministic under test seeds. A slot holds a
-- token exactly when it has a 'TokenAuth' entry.
data Model = Model
  { mSessions :: !(Map SessionId SessionState)
  , mObjects :: !(Map ObjectId ObjectState)
  , mHandles :: !(Map ExternalHandle HandleBinding)
  , mTokenAuth :: !(Map SlotId TokenAuth)
  , mNextSession :: !Int
  , mNextObject :: !Int
  , mNextSessionObject :: !(Maybe Int)
    -- ^ Where session objects take their ids from when other processes
    -- share the token objects ('nextObjectIds').
  , mNextHandle :: !Int
  , mNextRevision :: !Int
  , mObjectRevHW :: !Int
  , mSwitches :: !Switches
  , mSlotSwitches :: !(Map SlotId Switches)
    -- ^ Slots that differ from 'mSwitches'; read both through
    -- 'tokenSwitches'.
  } deriving (Eq, Show)

-- | The settings that the configuration and the live control file give
-- a token. The two bounds count for the whole module: only
-- 'mSwitches' is asked for them.
data Switches = Switches
  { swWriteProtected :: !Bool
    -- ^ What it refuses is decided by 'Haskoki.Session.admitWritable'.
  , swPinChangeRequired :: !Bool
  , swProtectedAuth :: !Bool
  , swMaxSessions :: !(Maybe Int)
    -- ^ Replaces the configured session bound.
  , swMaxObjects :: !(Maybe Int)
    -- ^ Replaces the configured object bound.
  } deriving (Eq, Show)

noSwitches :: Switches
noSwitches = Switches False False False Nothing Nothing

-- | The switches of the token in a slot.
tokenSwitches :: Model -> SlotId -> Switches
tokenSwitches m slot = Map.findWithDefault (mSwitches m) slot (mSlotSwitches m)

-- | Whether the token in a slot is write-protected.
tokenProtected :: Model -> SlotId -> Bool
tokenProtected m = swWriteProtected . tokenSwitches m

-- | The rules with the bounds the switches replace.
liveRules :: Model -> Rules -> Rules
liveRules m rules = rules
  { rulesMaxSessions = fromMaybe (rulesMaxSessions rules) (swMaxSessions (mSwitches m))
  , rulesMaxObjects = fromMaybe (rulesMaxObjects rules) (swMaxObjects (mSwitches m))
  }

-- | Whether the session's user is logged in with a PIN that has to be
-- changed first: then only C_SetPIN serves the login (PKCS #11 3.2,
-- token information flags).
pinExpired :: Model -> SessionState -> Bool
pinExpired m st =
  swPinChangeRequired (tokenSwitches m (ssSlot st))
    && ssLogin st `elem` [LoginUser, LoginContextUser]
    && maybe False (not . taPinChanged) (lookupTokenAuth m (ssSlot st))

-- | The empty model: no sessions, no objects, no handles, no tokens,
-- counters at one so the value zero stays reserved for "no id"
-- sentinels at the FFI layer.
emptyModel :: Model
emptyModel = Model
  { mSessions = Map.empty
  , mObjects = Map.empty
  , mHandles = Map.empty
  , mTokenAuth = Map.empty
  , mNextSession = 1
  , mNextObject = 1
  , mNextSessionObject = Nothing
  , mNextHandle = 1
  , mNextRevision = 1
  , mObjectRevHW = 1
  , mSwitches = noSwitches
  , mSlotSwitches = Map.empty
  }

-- | Seat a fresh token in a slot. Seating an already-seated slot
-- leaves the model unchanged (presence, not reset).
addToken :: Model -> SlotId -> Model
addToken m slot
  | Map.member slot (mTokenAuth m) = m
  | otherwise = m { mTokenAuth = Map.insert slot tokenAuthNew (mTokenAuth m) }

-- | Look up a session by id.
lookupSession :: Model -> SessionId -> Maybe SessionState
lookupSession m sid = Map.lookup sid (mSessions m)

-- | Look up an object by id.
lookupObject :: Model -> ObjectId -> Maybe ObjectState
lookupObject m oid = Map.lookup oid (mObjects m)

-- | Look up a handle binding by handle. A present binding may still
-- be stale (generation mismatch or object gone); use
-- 'Haskoki.Object.resolveHandle' for guarded resolution.
lookupHandle :: Model -> ExternalHandle -> Maybe HandleBinding
lookupHandle m h = Map.lookup h (mHandles m)

-- | Look up a slot's token auth ('Nothing' = no token present).
lookupTokenAuth :: Model -> SlotId -> Maybe TokenAuth
lookupTokenAuth m slot = Map.lookup slot (mTokenAuth m)

-- | All sessions bound to a slot, in session-id order.
sessionsOnSlot :: Model -> SlotId -> [SessionState]
sessionsOnSlot m slot =
  filter ((== slot) . ssSlot) (Map.elems (mSessions m))

-- | Allocate a fresh revision number, returning the revision and the
-- updated model.
nextRevision :: Model -> (Revision, Model)
nextRevision m =
  let r = mNextRevision m
  in (Revision r, m { mNextRevision = r + 1 })

-- | Every slot starts at the session's birth revision; the publish
-- diff moves each slot's own revision from there.
initialOpRevs :: Revision -> Map SlotKind Revision
initialOpRevs rev = Map.fromList [(s, rev) | s <- [minBound .. maxBound]]

-- | One slot's revision, if the session tracks it (sessions always
-- do; a miss fails the caller closed, never a default).
slotRevision :: SessionState -> SlotKind -> Maybe Revision
slotRevision st kind = Map.lookup kind (ssOpRevs st)

-- | The ids for new objects with these owners, in order. All objects
-- count together, except when other processes use the same token: the
-- token objects then follow the counter of the store, and session
-- objects, which the others cannot see, have numbers of their own
-- ('mNextSessionObject').
nextObjectIds :: Model -> [Maybe SessionId] -> [ObjectId]
nextObjectIds m = map ObjectId . snd . mapAccumL step (mNextObject m, mNextSessionObject m)
  where
    step (token, Just session) (Just _) = ((token, Just (session + 1)), session)
    step (token, session) _ = ((token + 1, session), token)

-- | The id for one new object: the first of 'nextObjectIds'.
nextObjectId :: Model -> Maybe SessionId -> ObjectId
nextObjectId m owner = ObjectId $ case (mNextSessionObject m, owner) of
  (Just session, Just _) -> session
  _ -> mNextObject m

-- | Ids from here on are taken by session objects.
firstSessionObjectId :: Int
firstSessionObjectId = 2 ^ (62 :: Int)
