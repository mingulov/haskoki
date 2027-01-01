{- | A model with one open session, the create and derive steps on it,
and the real backend that answers effects.
-}
{-# LANGUAGE OverloadedStrings #-}
module SeededModel
  ( slot0
  , sid1
  , seedModel
  , getSession
  , expectRight
  , withRealEnv
  , doCreate
  , handleOf
  , storedValue
  , rsaPrivTmpl
  , rsaPubTmpl
  , loginUser
  , plantKey
  , finishCommit
  ) where

import Data.ByteString (ByteString)
import qualified Data.Map.Strict as Map
import Test.Tasty.HUnit
  ( assertEqual
  , assertFailure
  )

import Haskoki.Attribute
  ( AttributeType (..)
  , AttributeValue (..)
  )
import Haskoki.Engine.Backend
  ( CryptoBackend (..)
  , EngineResult (..)
  )
import Haskoki.Engine.OpenSSL4 (OpenSSL4 (..))
import Haskoki.Model
  (Model, ObjectState (..), SessionState, addToken, emptyModel,
   lookupSession)
import Haskoki.Object (decodeHandle, planCreateObject, resolveHandle)
import Haskoki.Operation.KeyManagement (ckoPrivateKey, ckoPublicKey)
import Haskoki.Rules (defaultRules)
import Haskoki.Outcome
  (DeltaOp (..), NativeOutput (..), PlanResult (..),
   PreparedCommit (..), Rejection (..), StateDelta (..))
import Haskoki.Transition (publishDelta)
import Haskoki.Types (ExternalHandle, SessionId (..), SlotId (..))

import Haskoki.Operation.Effect (CryptoResult (..))
import Haskoki.Operation.KeyManagement
  ( PendingObject (..)
  , PendingWork (..)
  , ckkRsa
  , finishWork
  , pendingFromAttrs
  , publishPending
  )
import Haskoki.Session (SessionLogin (..))
import CertImportBattery (rsaD, rsaDp, rsaDq, rsaE, rsaN, rsaP, rsaQ, rsaQinv)

slot0 :: SlotId
slot0 = SlotId 0

sid1 :: SessionId
sid1 = SessionId 1

seedModel :: IO Model
seedModel = do
  let m0 = addToken emptyModel slot0
  expectRight (publishDelta m0 (StateDelta [DeltaOpenSession sid1 slot0 False]))

getSession :: Model -> IO SessionState
getSession m = case lookupSession m sid1 of
  Nothing -> assertFailure "seed session missing" >> undefined
  Just st -> pure st

expectRight :: Show e => Either e a -> IO a
expectRight (Right a) = pure a
expectRight (Left e) = assertFailure ("expected Right, got: " ++ show e) >> undefined

-- | Answer effects against the real OpenSSL4 backend.
withRealEnv :: (BackendEnv OpenSSL4 -> IO a) -> IO a
withRealEnv action = do
  opened <- openBackend "provider=default" :: IO (EngineResult (BackendEnv OpenSSL4))
  case opened of
    EngineFail err -> assertFailure ("openssl4 open failed: " ++ show err) >> undefined
    EngineOk env -> do
      r <- action env
      closeBackend env
      pure r

-- | Create one object, publish it, and return the stored attributes.
doCreate :: Model -> SessionState -> [(AttributeType, AttributeValue)]
  -> IO (Model, ExternalHandle, Map.Map AttributeType AttributeValue)
doCreate m st tmpl = case planCreateObject m st tmpl of
  Immediate c -> do
    m' <- expectRight (publishDelta m (pcDelta c))
    h <- case pcOutputs c of
      [o] -> handleOf o
      _ -> assertFailure "create outputs arity" >> undefined
    case resolveHandle m' h of
      Nothing -> assertFailure "created object unresolvable" >> undefined
      Just ost -> pure (m', h, osAttrs ost)
  Reject rej -> assertFailure ("must create, got: " ++ show (rejCode rej)) >> undefined
  Execute _ _ -> assertFailure "create must not execute" >> undefined

handleOf :: NativeOutput -> IO ExternalHandle
handleOf o = case decodeHandle (outBytes o) of
  Just h -> pure h
  Nothing -> assertFailure "handle output undecodable" >> undefined

storedValue :: Map.Map AttributeType AttributeValue -> IO ByteString
storedValue attrs = case Map.lookup AttrValue attrs of
  Just (ValBytes bs) -> pure bs
  _ -> assertFailure "stored value missing" >> undefined

rsaPrivTmpl :: [(AttributeType, AttributeValue)]
rsaPrivTmpl =
  [ (AttrClass, ValULong ckoPrivateKey)
  , (AttrKeyType, ValULong ckkRsa)
  , (AttrToken, ValBool False)
  , (AttrModulus, ValBytes rsaN)
  , (AttrPublicExponent, ValBytes rsaE)
  , (AttrPrivateExponent, ValBytes rsaD)
  , (AttrPrime1, ValBytes rsaP)
  , (AttrPrime2, ValBytes rsaQ)
  , (AttrExponent1, ValBytes rsaDp)
  , (AttrExponent2, ValBytes rsaDq)
  , (AttrCoefficient, ValBytes rsaQinv)
  ]

rsaPubTmpl :: [(AttributeType, AttributeValue)]
rsaPubTmpl =
  [ (AttrClass, ValULong ckoPublicKey)
  , (AttrKeyType, ValULong ckkRsa)
  , (AttrToken, ValBool False)
  , (AttrModulus, ValBytes rsaN)
  , (AttrPublicExponent, ValBytes rsaE)
  ]

-- | Log the seed session in as a normal user (derive bases are
-- only visible past a login).
loginUser :: Model -> IO Model
loginUser m =
  expectRight (publishDelta m (StateDelta [DeltaSetSessionLogin sid1 LoginUser]))

-- | Plant one key object with fixed material.
plantKey :: Model -> SessionState -> [(AttributeType, AttributeValue)] -> ByteString
  -> IO (Model, ExternalHandle)
plantKey m st tmpl mat = do
  let attrs = Map.fromList tmpl
      base = pendingFromAttrs st attrs
      po = base { poAttrs = Map.insert AttrValue (ValBytes mat) (poAttrs base) }
  case publishPending m st [po] of
    Left deny -> assertFailure ("plant must publish: " ++ show deny) >> undefined
    Right (delta, [h]) -> do
      m' <- expectRight (publishDelta m delta)
      pure (m', h)
    Right _ -> assertFailure "plant arity" >> undefined

-- | Finish planned work and demand an Immediate commit publishing
-- exactly @n@ objects.
finishCommit :: Model -> SessionState -> PendingWork -> CryptoResult -> Int -> IO PreparedCommit
finishCommit m st pw res n = case finishWork defaultRules m st pw res of
  Immediate c -> do
    let StateDelta ops = pcDelta c
        created = length [() | DeltaCreateObjectFull {} <- ops]
    assertEqual "published object count" n created
    pure c
  other -> assertFailure ("finish is not Immediate: " ++ show other) >> undefined
