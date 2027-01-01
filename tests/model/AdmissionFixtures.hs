{- | A bounded store filled through the real create path, shared by the
admission suites.
-}
{-# LANGUAGE OverloadedStrings #-}
module AdmissionFixtures
  ( rulesB
  , tmpl
  , openSession
  , createOne
  , fillObjects
  ) where

import Test.Tasty.HUnit (assertFailure)

import Haskoki.Attribute
  ( AttributeType (..)
  , AttributeValue (..)
  )
import Haskoki.Model (Model (..))
import Haskoki.Object (encodeTemplate)
import Haskoki.Outcome
  ( PlanResult (..)
  , PreparedCommit (..)
  , Rejection (..)
  )
import Haskoki.Request
  ( FunctionId (..)
  , Request (..)
  )
import Haskoki.Rules
  ( Rules (..)
  , defaultRules
  )
import Haskoki.Transition
  ( planCall
  , publishDelta
  )
import Haskoki.Types
  ( ExternalHandle
  , SessionId (..)
  )
import ObjectTests.Fixtures (commitHandle, mkRequest)

-- | A store that holds eight objects.
rulesB :: Rules
rulesB = defaultRules { rulesMaxObjects = 8 }

tmpl :: [(AttributeType, AttributeValue)]
tmpl = [(AttrClass, ValULong 0), (AttrLabel, ValBytes "a")]

openSession :: Rules -> Model -> IO (SessionId, Model)
openSession rules model = do
  let req = (mkRequest F_OpenSession Nothing) { reqInput = "slot=0,rw" }
  case planCall rules model req of
    Immediate pc -> case publishDelta model (pcDelta pc) of
      Left fault -> assertFailure ("open delta fault: " ++ show fault)
      Right m' -> pure (SessionId (mNextSession model), m')
    other -> assertFailure ("open failed: " ++ show other)

createOne :: Rules -> Model -> SessionId -> IO (ExternalHandle, Model)
createOne rules model sid = do
  let req = (mkRequest F_CreateObject (Just sid))
        { reqInput = encodeTemplate tmpl }
  case planCall rules model req of
    Immediate pc -> case publishDelta model (pcDelta pc) of
      Left fault -> assertFailure ("create delta fault: " ++ show fault)
      Right m' -> do
        h <- commitHandle pc
        pure (h, m')
    Reject rej -> assertFailure
      ("fill create rejected early: " ++ show (rejCode rej))
    Execute _ _ -> assertFailure "fill create executed (impossible)"

fillObjects :: Rules -> SessionId -> Int -> Model -> IO Model
fillObjects _ _ 0 m = pure m
fillObjects rules sid n m = do
  (_, m') <- createOne rules m sid
  fillObjects rules sid (n - 1) m'
