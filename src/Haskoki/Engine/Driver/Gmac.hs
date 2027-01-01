{- | Driver GMAC dispatch and execution.
-}
{-# LANGUAGE OverloadedStrings #-}
module Haskoki.Engine.Driver.Gmac
  ( gmacSpecFor
  , gmacFor
  ) where
import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import Control.Monad (guard)
import Data.Maybe (isJust)

import Haskoki.Engine.Backend
  ( AeadSpec (..)
  , BackendEnv
  , CryptoBackend (..)
  , EngineResult (..)
  , KeyMaterial (..)
  )
import Haskoki.Engine.Driver.Common (Tagger, tagWithKeyBytes)
import Haskoki.Engine.Driver.Result (toCryptoError)
import Haskoki.Operation.Effect (CryptoError (..), CryptoResult (..))
import Haskoki.Recipe.Gcm (decodeGcmParams)
import Haskoki.Recipe.Gmac (gmacParamsValid, gmacRecipeFor)
import Haskoki.Registry (MechanismId (..))


-- | GMAC dispatch: covered (mechanism, params, key length) triples
-- map to the backend AES-GCM spec plus the IV. The tag width is
-- fixed at 16 (GMAC has no truncation variant); the key binds by
-- length (AES-128\/192\/256). 'Nothing' means uncovered
-- (non-GMAC mechanism), malformed parameters, or an off-geometry
-- key length.
gmacSpecFor :: MechanismId -> ByteString -> Int -> Maybe (AeadSpec, ByteString)
gmacSpecFor mech params keyLen = do
  r <- gmacRecipeFor mech
  guard (gmacParamsValid r params)
  (iv, _, tagLen) <- decodeGcmParams params
  alg <- case keyLen of
    16 -> Just "AES-128-GCM"
    24 -> Just "AES-192-GCM"
    32 -> Just "AES-256-GCM"
    _ -> Nothing
  pure (AeadSpec alg (BS.length iv) tagLen, iv)

-- | GMAC: the tag of an AES-GCM encryption that has the message as its
-- additional data and no plaintext.
gmacFor :: CryptoBackend b => BackendEnv b -> MechanismId -> ByteString -> Maybe Tagger
gmacFor env mech params
  | isJust (gmacRecipeFor mech) = Just $
      tagWithKeyBytes "GMAC" (gmacSpecFor mech params . BS.length) $ \(spec, iv) key input ->
        fmap snd <$> aeadEncrypt env spec key iv input BS.empty
  | otherwise = Nothing
