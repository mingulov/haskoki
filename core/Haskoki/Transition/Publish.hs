{- | Transition delta publication: apply a 'StateDelta' to the
'Model' atomically, op by op, aborting the whole delta on the
first fault.

Split child of 'Haskoki.Transition' (the publish leg of plan,
finish, publish); imported by the shell only.
-}
module Haskoki.Transition.Publish
  ( publishDelta
  ) where

import qualified Data.Map.Strict as Map

import Data.Maybe (isJust)
import Haskoki.Model
  ( HandleBinding (..)
  , Model (..)
  , ObjectState (..)
  , SessionState (..)
  , initialOpRevs
  , lookupSession
  , nextRevision
  )
import Haskoki.Object
  ( objectToken
  )
import Haskoki.Operation
  ( lookupSingle
  , emptySessionOps
  )
import Haskoki.Outcome
  ( DeltaOp (..)
  , ModelFault (..)
  , StateDelta (..)
  )
import Haskoki.Session
  ( ActiveLogin (..)
  , SessionLogin (..)
  , TokenAuth (taLogin)
  )
import Haskoki.Types
  ( ExternalHandle (..)
  , Generation (..)
  , ObjectId (..)
  , Revision (..)
  , SessionId (..)
  , SlotId (..)
  )

-- | Publish a state delta: apply every op in order, atomically. Any
-- failure aborts the whole delta and reports the fault; partial
-- application is not observable.
publishDelta :: Model -> StateDelta -> Either ModelFault Model
publishDelta model (StateDelta ops)
  | null [() | DeltaDestroyObject _ <- ops] = go model ops
  | otherwise = dropHandles <$> go model ops
  where
    -- Once for the delta: a close or logout destroys many objects.
    dropHandles m = m
      { mHandles = Map.filter ((`Map.member` mObjects m) . hbObject) (mHandles m) }
    go :: Model -> [DeltaOp] -> Either ModelFault Model
    go m [] = Right m
    go m (op : rest) = case applyOp m op of
      Left fault -> Left fault
      Right m' -> go m' rest

-- | Apply one delta op.
applyOp :: Model -> DeltaOp -> Either ModelFault Model
applyOp m op = case op of
  DeltaTouchSession sid -> case lookupSession m sid of
    Nothing -> Left (FaultUnknownSession sid)
    Just _st -> Right m
  DeltaCloseSession sid -> case Map.lookup sid (mSessions m) of
    Nothing -> Left (FaultUnknownSession sid)
    Just _ -> Right m { mSessions = Map.delete sid (mSessions m) }
  DeltaBumpGeneration sid gen -> case lookupSession m sid of
    Nothing -> Left (FaultUnknownSession sid)
    Just st -> Right m
      { mSessions = Map.insert sid (st { ssGeneration = gen }) (mSessions m) }
  DeltaCreateObject oid -> case Map.lookup oid (mObjects m) of
    Just _ -> Left (FaultDuplicateObject oid)
    Nothing ->
      let ost = ObjectState
            { osId = oid
            , osRevision = Revision 1
            , osAttrs = Map.empty
            , osOwner = Nothing
            , osSlot = SlotId 0
            }
      in Right m { mObjects = Map.insert oid ost (mObjects m) }
  DeltaDestroyObject oid -> case Map.lookup oid (mObjects m) of
    Nothing -> Left (FaultUnknownObject oid)
    -- 'publishDelta' drops the handles.
    Just _ -> Right m { mObjects = Map.delete oid (mObjects m) }
  DeltaCreateObjectFull oid attrs owner slot -> case Map.lookup oid (mObjects m) of
    Just _ -> Left (FaultDuplicateObject oid)
    Nothing ->
      let (rev@(Revision r), m1) = nextRevision m
          ost = ObjectState
            { osId = oid
            , osRevision = rev
            , osAttrs = attrs
            , osOwner = owner
            , osSlot = slot
            }
          ownNumbers = isJust owner && isJust (mNextSessionObject m1)
      in Right m1
        { mObjects = Map.insert oid ost (mObjects m1)
        , mNextObject = if ownNumbers then mNextObject m1
            else max (mNextObject m1) (unObjectId oid + 1)
        , mNextSessionObject = if ownNumbers
            then max (unObjectId oid + 1) <$> mNextSessionObject m1
            else mNextSessionObject m1
        , mObjectRevHW = max (mObjectRevHW m1) (r + 1)
        }
  DeltaSetAttributes oid over -> case Map.lookup oid (mObjects m) of
    Nothing -> Left (FaultUnknownObject oid)
    Just ost ->
      let (rev@(Revision r), m1) = nextRevision m
          merged = Map.union over (osAttrs ost)
          ost' = ost { osAttrs = merged, osRevision = rev }
          -- Token promotion moves ownership off the session; the
          -- planner only ever flips token false->true, so the
          -- owner never moves back here.
          owner' = if objectToken ost' then Nothing else osOwner ost
      in Right m1 { mObjects = Map.insert oid (ost' { osOwner = owner' }) (mObjects m1)
                  , mObjectRevHW = max (mObjectRevHW m1) (r + 1) }
  DeltaBindHandle h oid -> case Map.lookup oid (mObjects m) of
    Nothing -> Left (FaultUnknownObject oid)
    Just _
      | Map.member h (mHandles m) -> Left (FaultDuplicateHandle h)
      | otherwise -> Right m
          { mHandles = Map.insert h (HandleBinding oid) (mHandles m)
          , mNextHandle = max (mNextHandle m) (unExternalHandle h + 1)
          }
  -- Presence retirement and logout permanently delete bindings, while retaining parked
  -- token records and the monotonic allocation counter. Repeated deletion is
  -- harmless.
  DeltaUnbindHandle h -> Right m { mHandles = Map.delete h (mHandles m) }
  DeltaOpenSession sid slot readOnly
    | Map.member sid (mSessions m) -> Left (FaultDuplicateSession sid)
    | otherwise -> case Map.lookup slot (mTokenAuth m) of
        Nothing -> Left (FaultUnknownSlot slot)
        Just auth ->
          -- Login state is per token: a session opened after login
          -- observes the token login, not a public snapshot.
          let (rev, m1) = nextRevision m
              st = SessionState
                { ssId = sid
                , ssSlot = slot
                , ssRevision = rev
                , ssGeneration = Generation 1
                , ssReadOnly = readOnly
                , ssLogin = case taLogin auth of
                    Just AuthUser -> LoginUser
                    Just AuthSO -> LoginSO
                    Nothing -> LoginPublic
                , ssOps = emptySessionOps
                , ssOpRevs = initialOpRevs rev
                }
          in Right m1
            { mSessions = Map.insert sid st (mSessions m1)
            , mNextSession = max (mNextSession m1) (unSessionId sid + 1)
            }
  DeltaSetSessionLogin sid login -> case lookupSession m sid of
    Nothing -> Left (FaultUnknownSession sid)
    Just st ->
      -- A login change re-contexts the session like an ops change:
      -- reservations pinned against the old revision go stale, so an
      -- async completion can neither deliver into a logged-out
      -- session nor restore the login it pinned at submit (#123).
      let (rev, m1) = nextRevision m
      in Right m1
        { mSessions = Map.insert sid
            (st { ssLogin = login, ssRevision = rev }) (mSessions m1)
        }
  DeltaSetTokenAuth slot auth -> case Map.lookup slot (mTokenAuth m) of
    Nothing -> Left (FaultUnknownSlot slot)
    Just _ -> Right m
      { mTokenAuth = Map.insert slot auth (mTokenAuth m) }
  DeltaSetSessionOps sid ops -> case lookupSession m sid of
    Nothing -> Left (FaultUnknownSession sid)
    Just st ->
      -- Only slots whose occupancy changed move: the session
      -- revision is the login's, so unrelated slots do not stale
      -- a reservation pinned on its own slot.
      let (rev, m1) = nextRevision m
          changed = [s | s <- [minBound .. maxBound]
                       , lookupSingle (ssOps st) s /= lookupSingle ops s]
          revs = foldr (\s r -> Map.insert s rev r) (ssOpRevs st) changed
      in Right m1
        { mSessions = Map.insert sid
            (st { ssOps = ops, ssOpRevs = revs }) (mSessions m1)
        }
