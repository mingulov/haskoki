{- | Both backends, opened for the prop laws, and the one-key resolver.
-}
module Backends
  ( keyOid
  , keyResolver
  , openSynth
  , openOssl
  , withBackends
  ) where

import Data.ByteString (ByteString)
import Test.Tasty.HUnit (assertFailure)

import Haskoki.Engine.Backend
  ( BackendEnv
  , CryptoBackend (..)
  , EngineResult (..)
  , KeyMaterial (..)
  )
import Haskoki.Engine.OpenSSL4 (OpenSSL4)
import Haskoki.Engine.Synthetic (Synthetic)
import Haskoki.Types (ObjectId (..))

keyOid :: ObjectId
keyOid = ObjectId 101

keyResolver :: ByteString -> ObjectId -> Maybe KeyMaterial
keyResolver key oid
  | oid == keyOid = Just (KeyBytes key)
  | otherwise = Nothing

openSynth :: IO (BackendEnv Synthetic)
openSynth = do
  res <- openBackend "0" :: IO (EngineResult (BackendEnv Synthetic))
  case res of
    EngineOk env -> pure env
    EngineFail err -> assertFailure ("synth open: " ++ show err) >> undefined

openOssl :: IO (BackendEnv OpenSSL4)
openOssl = do
  res <- openBackend "provider=default" :: IO (EngineResult (BackendEnv OpenSSL4))
  case res of
    EngineOk env -> pure env
    EngineFail err -> assertFailure ("ossl4 open: " ++ show err) >> undefined

withBackends :: (BackendEnv Synthetic -> BackendEnv OpenSSL4 -> IO ()) -> IO ()
withBackends action = do
  synth <- openSynth
  ossl <- openOssl
  action synth ossl
  closeBackend synth
  closeBackend ossl
