{- | Driver ECDH dispatch and execution.
-}
{-# LANGUAGE OverloadedStrings #-}
module Haskoki.Engine.Driver.Ecdh
  ( ecdhParamsFor
  , ecdhKdfFor
  , isEcdhMech
  , runEcdh
  ) where
import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import Control.Monad (guard)
import Data.Maybe (isJust)

import Haskoki.Engine.Backend
  ( BackendEnv
  , CryptoBackend (..)
  , DigestAlg
  , EcdhSpec (..)
  , EngineResult (..)
  , KeyMaterial (..)
  )
import Haskoki.Engine.Driver.Common (digestOfStem, x963Kdf)
import Haskoki.Engine.Driver.Result (toCryptoError)
import Haskoki.Operation.Effect (CryptoError (..), CryptoResult (..))
import Haskoki.Recipe.Ecdh
  ( EcdhRecipe (..)
  , decodeEcdhParams
  , ecdhKdfStem
  , ecdhParamsValid
  , ecdhRecipeFor
  )
import Haskoki.Registry (MechanismId (..))


-- | ECDH dispatch: the covered (mechanism, params) pair to the
-- backend agreement shape plus the peer public key (pinned
-- against 'Haskoki.Recipe.Ecdh' by RecipeEcdhSpec). The cofactor
-- flag comes from the mechanism row. 'Nothing' means uncovered
-- (non-ECDH mechanism) or malformed parameters (an unserved KDF
-- selector included).
ecdhParamsFor :: MechanismId -> ByteString -> Maybe (EcdhSpec, ByteString)
ecdhParamsFor mech params = do
  r <- ecdhRecipeFor mech
  guard (ecdhParamsValid r params)
  (_, _, peer) <- decodeEcdhParams params
  pure (if rhCofactor r then EcdhCofactor else EcdhPlain, peer)

-- | The X9.63 digest and shared info of covered parameters;
-- 'Nothing' under the null KDF.
ecdhKdfFor :: ByteString -> Maybe (DigestAlg, ByteString)
ecdhKdfFor params = do
  (kdf, shared, _) <- decodeEcdhParams params
  alg <- ecdhKdfStem kdf >>= digestOfStem
  pure (alg, shared)

-- | An ECDH mechanism regardless of parameter validity (drives the
-- parameter-refusal branch: malformed ECDH params are
-- 'CryptoFailed', never 'CryptoUnsupported').
isEcdhMech :: MechanismId -> Bool
isEcdhMech mech = isJust (ecdhRecipeFor mech)

-- | ECDH agreement effects: the backend agrees the full raw
-- secret over (base key, peer public key). Under the null KDF the
-- driver truncates it to the planned length, and a planned length
-- past the secret is 'CryptoFailed' (the planner caps honestly, so
-- this fires only for hand-built effects); with a KDF the planned
-- length comes out of 'x963Kdf'. Backend key-shape refusals keep
-- their taxonomy.
runEcdh
  :: CryptoBackend b
  => BackendEnv b -> EcdhSpec -> Maybe (DigestAlg, ByteString) -> KeyMaterial
  -> ByteString -> Int -> IO CryptoResult
runEcdh env spec mKdf key peer outLen
  | outLen < 1 = pure (GotCryptoError (CryptoFailed
      "driver: derive length out of range"))
  | otherwise = do
      r <- ecdhDerive env spec key (KeyDer peer)
      case (r, mKdf) of
        (EngineOk secret, Just (alg, shared)) -> do
          k <- x963Kdf env alg secret shared outLen
          pure $ case k of
            EngineFail err -> GotCryptoError (toCryptoError err)
            EngineOk out -> GotBytes out
        _ -> pure $ case r of
          EngineFail err -> GotCryptoError (toCryptoError err)
          EngineOk secret
            | BS.length secret < outLen -> GotCryptoError (CryptoFailed
                "driver: derive length exceeds the agreement secret")
            -- Truncation drops leading bytes (PKCS#11 v3.2 ECDH:
            -- "removes bytes from the leading end"); full width
            -- drops nothing.
            | otherwise -> GotBytes
                (BS.drop (BS.length secret - outLen) secret)
