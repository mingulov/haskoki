{- | Commit-protocol fixtures shared across groups.
-}
{-# LANGUAGE OverloadedStrings #-}
module Commit.Fixtures
  ( planObject
  , planObjectOn
  , countObjects
  , objectPresent
  , demoToken
  , demoObject
  , OpenWith
  ) where

import qualified Data.Map.Strict as Map
import Test.Tasty.HUnit (assertFailure)

import Haskoki.Attribute (AttributeType (..), AttributeValue (..))
import Haskoki.Model (Model (..), SessionState, addToken, emptyModel, lookupObject)
import Haskoki.Object (planCreateObject)
import Haskoki.Outcome (DeltaOp (..), PlanResult (..), PreparedCommit (..), StateDelta (..))
import Haskoki.Runtime.Storage
  ( FaultInjector (..)
  , ObjectPut (..)
  , ObjectRecord (..)
  , Store (..)
  , StoreDelta (..)
  , StoreError (..)
  , StoreLimits (..)
  , TokenRecord (..)
  , emptyDelta
  , objectToRecord
  , reserveRestoredIds
  )
import Haskoki.Session (tokenAuthNew)
import Haskoki.Transition (publishDelta)
import Haskoki.Types
  ( Generation (..)
  , ObjectId (..)
  , Revision (..)
  , SessionId (..)
  , SlotId (..)
  , TokenId (..)
  )
import StoreSpec (expectJust, expectRight)

-- ---------------------------------------------------------------------------
-- Runtime simulation helpers
-- ---------------------------------------------------------------------------

-- | Plan one object creation against a scratch model seated like the
-- store: return the pre-publish model, the store delta, the model
-- delta, and the fresh id.
planObject :: Store -> TokenId -> IO (Model, StoreDelta, StateDelta, ObjectId)
planObject store tok = do
  mSeeded <- seedModel store
  planObjectOn tok mSeeded

-- | Plan one object creation against a given model.
planObjectOn :: TokenId -> Model -> IO (Model, StoreDelta, StateDelta, ObjectId)
planObjectOn tok model = do
  let tmpl =
        [ (AttrClass, ValULong 3)
        , (AttrKeyType, ValULong 5)
        , (AttrToken, ValBool True)
        , (AttrLabel, ValBytes "commit-case")
        , (AttrValue, ValBytes "commit-bytes")
        ]
  st <- expectJust "case session" (lookupSessionOf model)
  case planCreateObject model st tmpl of
    Immediate pc -> do
      let oid = ObjectId (mNextObject model)
      mScratch <- expectRight "scratch publish" (publishDelta model (pcDelta pc))
      ost <- expectJust "fresh object" (lookupObject mScratch oid)
      let sdelta = emptyDelta
            { sdPutObjects = [ObjectPut Nothing (objectToRecord tok ost)] }
      pure (model, sdelta, pcDelta pc, oid)
    other -> assertFailure ("plan did not commit: " ++ show other)

-- | Rebuild a scratch model matching the store: token seated and
-- one session open on slot 0, allocation counters reserved past
-- the stored objects so fresh plans never collide with them.
seedModel :: Store -> IO Model
seedModel store = do
  eLoaded <- storeLoadTokens store
  loaded <- either (assertFailure . show) pure eLoaded
  let slot = SlotId 0
  m0 <- expectRight "seat+open" (publishDelta (addToken emptyModel slot)
    (StateDelta [DeltaOpenSession (SessionId 1) slot False]))
  pure (reserveRestoredIds [orId o | (_, objs) <- loaded, o <- objs] m0)

-- | Look up the case session (session 1).
lookupSessionOf :: Model -> Maybe SessionState
lookupSessionOf m = Map.lookup (SessionId 1) (mSessions m)

-- | Count stored objects across tokens.
countObjects :: [(TokenRecord, [ObjectRecord])] -> Int
countObjects = sum . map (length . snd)

-- | Whether an object id is present in loaded state.
objectPresent :: ObjectId -> [(TokenRecord, [ObjectRecord])] -> Bool
objectPresent oid = any (any ((== oid) . orId) . snd)

-- | Hand-built token fixture.
demoToken :: TokenId -> TokenRecord
demoToken tid = TokenRecord
  { trId = tid
  , trSlot = SlotId 0
  , trGeneration = Generation 1
  , trLabel = "demo"
  , trAuth = tokenAuthNew
  }

-- | Hand-built object fixture.
demoObject :: TokenId -> ObjectId -> ObjectRecord
demoObject tok oid = ObjectRecord
  { orId = oid
  , orToken = tok
  , orClass = 3
  , orKeyType = Nothing
  , orAttrs = Map.fromList [(AttrClass, ValULong 3)]
  , orMaterialEncoding = "none"
  , orMaterial = Nothing
  , orRevision = Revision 1
  }

-- | Open a store on the case identity with the given limits and faults.
type OpenWith = StoreLimits -> FaultInjector -> IO (Either StoreError Store)
