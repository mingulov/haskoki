{- | Keygen and KEM answer adapters: symmetric labels, parity and
prefix shaping, key-pair joining, and the PQC keygen-alg numbers.

Imports 'Haskoki.Engine.Driver.Result' for the failure collapse and
'Haskoki.Operation.KeyManagement' for the keygen mechanism ids and
the pair encoding. Used by the 'runEffect' keygen arms.
-}
{-# LANGUAGE OverloadedStrings #-}
module Haskoki.Engine.Driver.KeyGen
  ( toParityPair
  , toPrefixedPair
  , toKeyPair
  , mlKemAlg
  , mlDsaAlg
  , slhDsaAlg
  ) where

import Data.Bits (popCount, xor)
import qualified Data.ByteString as BS
import qualified Data.ByteString.Char8 as BC8
import Data.ByteString (ByteString)
import Data.List (find)

import Haskoki.Engine.Backend
  ( EngineResult (..)
  , KeyMaterial (..)
  , PqcSigAlg (..)
  , keyMaterialBytes
  )
import Haskoki.Der (mldsaTable, slhdsaTable)
import Haskoki.Engine.Driver.Result (toCryptoError)
import Haskoki.Operation.Effect (CryptoResult (..))
import Haskoki.Operation.Kem (KemAlg, kemAlgNum, parameterSetName)
import Haskoki.Operation.KeyManagement (encodeKeyPair)

-- | Parity keygen answers: the backend mints random bytes and the
-- driver sets odd DES parity on the private half (FIPS 46-3),
-- so both backends share one parity home.
toParityPair :: EngineResult (KeyMaterial, Maybe KeyMaterial) -> CryptoResult
toParityPair (EngineOk (priv, mPub)) = toKeyPair (EngineOk (parityMat priv, mPub))
  where
    parityMat (KeyBytes bs) = KeyBytes (setOddParity bs)
    parityMat other = other
toParityPair (EngineFail err) = GotCryptoError (toCryptoError err)

-- | Set odd parity on every byte (DES key material).
setOddParity :: ByteString -> ByteString
setOddParity = BS.map setByte
  where
    setByte b
      | odd (popCount b) = b
      | otherwise = b `xor` 1

-- | Prefixed keygen answers: the version bytes lead the
-- backend-minted random tail (TLS/SSL3 pre-master).
toPrefixedPair :: ByteString -> EngineResult (KeyMaterial, Maybe KeyMaterial) -> CryptoResult
toPrefixedPair prefix (EngineOk (priv, mPub)) = toKeyPair (EngineOk (prefixMat priv, mPub))
  where
    prefixMat (KeyBytes bs) = KeyBytes (prefix <> bs)
    prefixMat other = other
toPrefixedPair _ (EngineFail err) = GotCryptoError (toCryptoError err)

-- | Keygen answers: the framed private half plus the optional public
-- half.
toKeyPair :: EngineResult (KeyMaterial, Maybe KeyMaterial) -> CryptoResult
toKeyPair (EngineFail err) = GotCryptoError (toCryptoError err)
toKeyPair (EngineOk (priv, mPub)) =
  GotBytes (encodeKeyPair (keyMaterialBytes priv) (fmap keyMaterialBytes mPub))

-- | The ML-KEM set of a parameter-set number.
mlKemAlg :: Int -> Maybe KemAlg
mlKemAlg n = find ((== n) . kemAlgNum) [minBound .. maxBound]

-- | The ML-DSA and SLH-DSA sets of a @CKA_PARAMETER_SET@ value.
mlDsaAlg, slhDsaAlg :: Int -> Maybe PqcSigAlg
mlDsaAlg = setOfCkp mldsaTable
slhDsaAlg = setOfCkp slhdsaTable

setOfCkp :: [(ByteString, ByteString, Int, Int, Int, Int)] -> Int -> Maybe PqcSigAlg
setOfCkp table n =
  find (\alg -> BC8.pack (parameterSetName alg) `elem` [ name | (name, _, _, _, _, ckp) <- table, ckp == n ])
    [minBound .. maxBound]
