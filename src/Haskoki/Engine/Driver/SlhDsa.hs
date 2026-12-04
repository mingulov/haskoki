{- | Driver SLH-DSA dispatch.
-}
{-# LANGUAGE OverloadedStrings #-}
module Haskoki.Engine.Driver.SlhDsa
  ( slhdsaSpecFor
  , isSlhdsaMech
  , slhdsaLevelOfKey
  , slhdsaRefusal
  , slhdsaRefusalFor
  ) where
import Data.ByteString (ByteString)
import Control.Monad (guard)
import Data.Maybe (fromMaybe, isJust)

import Haskoki.Engine.Backend
  ( KeyMaterial (..)
  , PqcSigAlg (..)
  , SigSpec (..)
  )
import Haskoki.Engine.Driver.Common (levelOfName)
import Haskoki.Operation.Effect (CryptoError (..), CryptoResult (..))
import Haskoki.Operation.Prehash (prehashOfCkm)
import Haskoki.Recipe.SlhDsa
  ( SlhdsaHedge (..)
  , SlhdsaMode (..)
  , SlhdsaRecipe (..)
  , decodeSlhdsaParams
  , decodeSlhdsaPrehashParams
  , slhdsaLevelOfDer
  , slhdsaParamsValid
  , slhdsaRecipeFor
  )
import Haskoki.Registry (MechanismId (..))


-- | SLH-DSA dispatch: the covered (mechanism, params, key) triple
-- to its backend spec (pinned against 'Haskoki.Recipe.SlhDsa' by
-- RecipeSlhDsaSpec). The recipe validates the hedge/context
-- parameters (empty defaults to preferred, empty context on
-- pure and hash-specific rows; the generic row requires its
-- struct); the set label is a dispatch hint from the DER key
-- ('slhdsaLevelOfKey'), defaulting to SLH-DSA-SHA2-128s when the
-- key is unscannable (the backends execute against the key's
-- actual material and refuse bad keys themselves - the driver
-- never refuses a key). Deterministic hedge clears the hedged
-- flag. Pre-hash rows map onto 'SigSLHDSA_PH': hash-specific
-- variants hash the message first, the generic row takes
-- caller-hashed input. 'Nothing' means uncovered (non-SLH-DSA
-- mechanism) or refused parameters.
slhdsaSpecFor :: MechanismId -> ByteString -> KeyMaterial -> Maybe SigSpec
slhdsaSpecFor mech params key = do
  r <- slhdsaRecipeFor mech
  guard (slhdsaParamsValid r params)
  let alg = fromMaybe SLH_DSA_SHA2_128s (slhdsaLevelOfKey key)
  case rslMode r of
    SlhDsaPure -> do
      (hedge, ctx) <- decodeSlhdsaParams params
      pure (SigSLHDSA alg ctx (hedge /= SlhDeterministic))
    SlhDsaHash digest -> do
      (hedge, ctx) <- decodeSlhdsaParams params
      pure (SigSLHDSA_PH alg digest False ctx
        (hedge /= SlhDeterministic))
    SlhDsaGeneric -> do
      (hedge, ctx, hashId) <- decodeSlhdsaPrehashParams params
      digest <- prehashOfCkm hashId
      pure (SigSLHDSA_PH alg digest True ctx
        (hedge /= SlhDeterministic))

-- | An SLH-DSA mechanism regardless of parameter validity (drives
-- the parameter-refusal branch: refused SLH-DSA params are
-- 'CryptoFailed', never 'CryptoUnsupported').
isSlhdsaMech :: MechanismId -> Bool
isSlhdsaMech mech = isJust (slhdsaRecipeFor mech)

-- | The SLH-DSA set named by a key's algorithm OID, via the
-- recipe's 'slhdsaLevelOfDer'. Both constructors sniff: production
-- resolves every stored key as 'KeyBytes' ('stdResolver'), so a
-- 'KeyDer'-only sniff would miss every production key and
-- misdispatch it as SLH-DSA-SHA2-128s (the shim's type-name check
-- then refuses with BADKEY). 'Nothing' for references, symmetric
-- bytes, RSA, garbage, or a foreign curve. The marker is
-- advisory for dispatch only: 'slhdsaSpecFor' defaults it to
-- SLH-DSA-SHA2-128s and the backends always execute against the
-- key's actual material, so a miss can refuse downstream but never
-- mis-sign.
slhdsaLevelOfKey :: KeyMaterial -> Maybe PqcSigAlg
slhdsaLevelOfKey (KeyDer der) = slhdsaLevelOfDer der >>= levelOfName
slhdsaLevelOfKey (KeyBytes bs) = slhdsaLevelOfDer bs >>= levelOfName
slhdsaLevelOfKey _ = Nothing

-- | SLH-DSA dispatch refusal: 'slhdsaSpecFor' only fails on
-- refused parameters, so the refusal is unconditionally a
-- 'CryptoFailed' parameter refusal.
slhdsaRefusal :: CryptoResult
slhdsaRefusal = GotCryptoError (CryptoFailed "SLH-DSA: params must be slhdsa-params/1 (hedge 0..2, context 0..255 bytes) or empty")

-- | The refusal for one SLH-DSA mechanism: pure and
-- hash-specific rows keep 'slhdsaRefusal' byte for byte; the
-- generic row names its required struct (a wrong-shape
-- diagnostic must not point at the pure codec).
slhdsaRefusalFor :: MechanismId -> CryptoResult
slhdsaRefusalFor mech = case slhdsaRecipeFor mech of
  Just r | rslMode r == SlhDsaGeneric -> GotCryptoError (CryptoFailed
    "SLH-DSA: generic pre-hash params must be slhdsa-prehash-params/1 (hedge 0..2, context 0..255 bytes, hash id of Table 294)")
  _ -> slhdsaRefusal
