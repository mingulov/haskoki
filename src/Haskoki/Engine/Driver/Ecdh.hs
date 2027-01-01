{- | Driver ECDH dispatch and execution.
-}
{-# LANGUAGE OverloadedStrings #-}
module Haskoki.Engine.Driver.Ecdh
  ( ecdhParamsFor
  , ecdhKdfFor
  , isEcdhMech
  , runEcdh
  ) where
import Data.ByteString (ByteString)
import Control.Monad (guard)
import Data.Maybe (isJust)

import Haskoki.Engine.Backend
  ( BackendEnv
  , CryptoBackend (..)
  , DigestAlg
  , EcdhSpec (..)
  , KeyMaterial (..)
  )
import Haskoki.Engine.Driver.Common (agreedBytes, digestOfStem)
import Haskoki.Operation.Effect (CryptoResult)
import Haskoki.Recipe.Ecdh
  ( EcdhRecipe (..)
  , decodeEcdhParams
  , KdfLayout
  , ecdhKdf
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

-- | The KDF and shared info of covered parameters; 'Nothing' under the
-- null KDF.
ecdhKdfFor :: ByteString -> Maybe ((KdfLayout, DigestAlg), ByteString)
ecdhKdfFor params = do
  (kdf, shared, _) <- decodeEcdhParams params
  fn <- ecdhKdf kdf >>= traverse digestOfStem
  pure (fn, shared)

-- | An ECDH mechanism regardless of parameter validity (drives the
-- parameter-refusal branch: malformed ECDH params are
-- 'CryptoFailed', never 'CryptoUnsupported').
isEcdhMech :: MechanismId -> Bool
isEcdhMech mech = isJust (ecdhRecipeFor mech)

-- | ECDH agreement effects: the backend agrees the full raw
-- secret over (base key, peer public key), and 'agreedBytes' makes the
-- output of it. Backend key-shape refusals keep their taxonomy.
runEcdh
  :: CryptoBackend b
  => BackendEnv b -> EcdhSpec -> Maybe ((KdfLayout, DigestAlg), ByteString) -> KeyMaterial
  -> ByteString -> Int -> IO CryptoResult
runEcdh env spec mKdf key peer =
  agreedBytes env mKdf (ecdhDerive env spec key (KeyDer peer))
