{- | Routed-test harness shared by shapes and families.
-}
{-# LANGUAGE OverloadedStrings #-}
module RoutingTests.Fixtures
  ( ecdhMech
  , withBackend
  , expectBytes
  ) where

import Data.ByteString (ByteString)
import Test.Tasty.HUnit (assertFailure)

import Haskoki.Engine.Backend
  ( BackendEnv
  , CryptoBackend (..)
  , EngineResult (..)
  )
import Haskoki.Operation
  ( CryptoResult (..)
  )
import Haskoki.Registry (MechanismId (..))
import Haskoki.Engine.OpenSSL4 (OpenSSL4 (..))

ecdhMech :: MechanismId
ecdhMech = MechanismId 0x1050

withBackend :: (BackendEnv OpenSSL4 -> IO ()) -> IO ()
withBackend action = do
  r <- openBackend "provider=default" :: IO (EngineResult (BackendEnv OpenSSL4))
  case r of
    EngineFail err -> assertFailure ("openBackend failed: " ++ show err)
    EngineOk env -> action env >> closeBackend env

expectBytes :: CryptoResult -> IO ByteString
expectBytes (GotBytes b) = pure b
expectBytes other = assertFailure ("expected bytes, got " ++ show other)
