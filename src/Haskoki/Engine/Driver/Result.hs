-- | Backend results as driver answers, and the release of resources.
{-# LANGUAGE OverloadedStrings #-}
module Haskoki.Engine.Driver.Result
  ( toBytes
  , toResource
  , toUnit
  , toVerifyBool
  , toVerifyUnit
  , toKemPair
  , drainReleases
  ) where

import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import qualified Haskoki.Outcome as O

import Haskoki.Engine.Backend
  ( BackendEnv
  , CryptoError (..)
  , CryptoBackend (..)
  , EngineResult (..)
  )
import Haskoki.Operation.Effect (CryptoResult (..))
import Haskoki.Types (EngineResourceId)

-- | Bytes-shaped answers: backend failures map onto the typed
-- crypto errors.
toBytes :: EngineResult ByteString -> CryptoResult
toBytes (EngineOk b) = GotBytes b
toBytes (EngineFail err) = GotCryptoError err

-- | Allocation answers: the resource id crosses to the finisher,
-- which records it on the slot.
toResource :: EngineResult EngineResourceId -> CryptoResult
toResource (EngineOk rid) = GotResource rid
toResource (EngineFail err) = GotCryptoError err

-- | A step that only feeds a stream answers with no bytes.
toUnit :: EngineResult () -> CryptoResult
toUnit (EngineOk ()) = GotBytes BS.empty
toUnit (EngineFail err) = GotCryptoError err

-- | A signature or tag that does not match is a verdict, not a failure.
toVerifyBool :: EngineResult Bool -> CryptoResult
toVerifyBool (EngineOk v) = GotValid v
toVerifyBool (EngineFail (CryptoAuthFailed _)) = GotValid False
toVerifyBool (EngineFail err) = GotCryptoError err

toVerifyUnit :: EngineResult () -> CryptoResult
toVerifyUnit (EngineOk ()) = GotValid True
toVerifyUnit (EngineFail (CryptoAuthFailed _)) = GotValid False
toVerifyUnit (EngineFail err) = GotCryptoError err

-- | Encapsulation answers: @ciphertext || secret@ for the finisher
-- to split at the mechanism's ciphertext length.
toKemPair :: EngineResult (ByteString, ByteString) -> CryptoResult
toKemPair (EngineOk (ct, ss)) = GotBytes (ct <> ss)
toKemPair (EngineFail err) = GotCryptoError err

-- | Drain committed releases through the backend: every
-- 'O.ReleaseEngineResource' runs 'releaseResource', so a commit
-- that frees a multipart context cannot leak it. The fold over an
-- empty list is a no-op for the release-free commits.
drainReleases :: CryptoBackend b => BackendEnv b -> [O.ResourceRelease] -> IO ()
drainReleases be = mapM_ drain
  where
    drain (O.ReleaseEngineResource rid) = releaseResource be rid
