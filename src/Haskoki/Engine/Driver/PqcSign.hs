-- | ML-DSA and SLH-DSA dispatch.
{-# LANGUAGE OverloadedStrings #-}
module Haskoki.Engine.Driver.PqcSign
  ( pqcSignSpecFor
  , isPqcSignMech
  , pqcLevelOfKey
  , pqcSignRefusalFor
  ) where

import Control.Monad (guard)
import Data.ByteString (ByteString)
import Data.Maybe (fromMaybe, isJust)
import qualified Data.Text as T

import Haskoki.Engine.Backend
  ( KeyMaterial
  , PqcSigAlg (..)
  , SigSpec (..)
  , keyMaterialBytes
  )
import Haskoki.Engine.Driver.Common (levelOfName)
import Haskoki.Operation.Effect (CryptoError (..), CryptoResult (..))
import Haskoki.Operation.Prehash (prehashOfCkm)
import Haskoki.Recipe.PqcSign
import Haskoki.Registry (MechanismId (..), ParameterCodec (..))

-- | The backend spec of a mechanism, its parameters and a key. 'Nothing'
-- means another mechanism or refused parameters.
--
-- The parameter set is only a hint from the key. A key that does not show
-- one gets the smallest set of the family: the backend checks the key
-- itself, so a wrong hint can refuse but never mis-sign.
pqcSignSpecFor :: MechanismId -> ByteString -> KeyMaterial -> Maybe SigSpec
pqcSignSpecFor mech params key = do
  r <- pqcSignRecipeFor mech
  guard (pqcSignParamsValid r params)
  let hinted smallest = fromMaybe smallest (pqcLevelOfKey (psFamily r) key)
      (plain, prehashed) = case psFamily r of
        MlDsa ->
          let alg = hinted ML_DSA_44
          in (SigMLDSA alg (psMode r == PqcMu), SigMLDSA_PH alg)
        SlhDsa ->
          let alg = hinted SLH_DSA_SHA2_128s
          in (SigSLHDSA alg, SigSLHDSA_PH alg)
      hedged = (/= HedgeDeterministic)
  case psMode r of
    PqcHash digest -> do
      (hedge, ctx) <- decodeSignContext params
      pure (prehashed digest False ctx (hedged hedge))
    PqcGeneric -> do
      (hedge, ctx, hashId) <- decodeHashSignContext params
      digest <- prehashOfCkm hashId
      pure (prehashed digest True ctx (hedged hedge))
    _ -> do
      (hedge, ctx) <- decodeSignContext params
      pure (plain ctx (hedged hedge))

isPqcSignMech :: MechanismId -> Bool
isPqcSignMech = isJust . pqcSignRecipeFor

-- | The parameter set that the algorithm OID of a key names.
pqcLevelOfKey :: PqcFamily -> KeyMaterial -> Maybe PqcSigAlg
pqcLevelOfKey family key = pqcLevelOfDer family (keyMaterialBytes key) >>= levelOfName

-- | The refusal of parameters that 'pqcSignSpecFor' does not take.
pqcSignRefusalFor :: MechanismId -> CryptoResult
pqcSignRefusalFor mech = GotCryptoError . CryptoFailed $ case pqcSignRecipeFor mech of
  Just r -> T.unpack (family <> ": " <> shape)
    where
      codec = codecName (pqcSignCodecFor r)
      (family, table) = case psFamily r of
        MlDsa -> ("ML-DSA", "284")
        SlhDsa -> ("SLH-DSA", "294")
      shape
        | psMode r == PqcGeneric = "generic pre-hash params must be " <> codec
            <> "/1 (hedge 0..2, context 0..255 bytes, hash id of Table " <> table <> ")"
        | otherwise = "params must be " <> codec
            <> "/1 (hedge 0..2, context 0..255 bytes) or empty"
  Nothing -> "not an ML-DSA or SLH-DSA mechanism"
