{- | An initialized runtime with one seated token and one open
session, and the real planned digest init on top of it.
-}
{-# LANGUAGE OverloadedStrings #-}
module SessionEnv
  ( openEnvSession
  , seatDigest
  ) where

import qualified Data.ByteString as BS
import Test.Tasty.HUnit
  ( assertEqual
  , assertFailure
  )

import Haskoki.Model
  ( Model (..)
  , SessionState
  , lookupSession
  )
import Haskoki.Operation (CryptoResult (..))
import Haskoki.Operation.Codec (encodeInitInput)
import Haskoki.Outcome
  ( EffectRequest (..)
  , PlanResult (..)
  , PreparedCommit (..)
  , StateDelta
  )
import Haskoki.Registry (MechanismId)
import Haskoki.Request
  ( FunctionId (..)
  , Request (..)
  )
import Haskoki.Rules (defaultRules)
import Haskoki.Runtime.Lifecycle
  ( Env
  , defaultInitArgs
  , initialize
  , newEnv
  , publish
  , seatToken
  , snapshotModel
  )
import Haskoki.Transition (finishEffect, planCall)
import Haskoki.Types
  ( EngineResourceId
  , Outcome (..)
  , Pkcs11Version (..)
  , SessionId (..)
  , SlotId (..)
  )

openEnvSession :: IO (Env, Model, SessionState)
openEnvSession = do
  env <- newEnv defaultRules
  ini <- initialize env defaultInitArgs
  case ini of
    OutcomeOk () -> pure ()
    OutcomeErr c -> assertFailure ("init failed: " ++ show c)
  seatToken env (SlotId 0) >>= assertEqual "seat ok" (Right ())
  m0 <- snapshotModel env
  let sid = SessionId (mNextSession m0)
      req = Request Pkcs11_3_2 F_OpenSession Nothing Nothing "slot=0,rw" []
  case planCall defaultRules m0 req of
    Immediate pc -> publishOk "open" env (pcDelta pc)
    other -> assertFailure ("open did not plan immediate: " ++ show other)
  m1 <- snapshotModel env
  case lookupSession m1 sid of
    Just st -> pure (env, m1, st)
    Nothing -> assertFailure "seed session missing"

-- | A live digest stream: the init plans an effect, the given engine
-- resource answers it by hand, and the publish seats it.
seatDigest :: Env -> SessionId -> MechanismId -> EngineResourceId -> IO ()
seatDigest env sid mech rid = do
  m <- snapshotModel env
  let req = Request Pkcs11_3_2 F_DigestInit (Just sid) Nothing
        (encodeInitInput mech [] False BS.empty) []
  case planCall defaultRules m req of
    Execute res (EffectCrypto _) -> do
      m2 <- snapshotModel env
      case finishEffect defaultRules m2 res (GotResource rid) of
        Left rej -> assertFailure ("digest-init finish rejected: " ++ show rej)
        Right pc -> publishOk "digest-init" env (pcDelta pc)
    other -> assertFailure ("digest-init did not plan execute: " ++ show other)

publishOk :: String -> Env -> StateDelta -> IO ()
publishOk what env delta = do
  pr <- publish env delta
  case pr of
    Right () -> pure ()
    Left f -> assertFailure (what ++ " publish failed: " ++ show f)
