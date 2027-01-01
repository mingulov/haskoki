{- | ML-DSA and SLH-DSA recipe (PKCS #11 v3.2, the sections on ML-DSA,
HashML-DSA, SLH-DSA and HashSLH-DSA).

Both families have the same mechanism shapes and the same parameters, so
they share one recipe type, one codec and one validation:

* the pure row and the ten rows that hash the message take an optional
  @CK_SIGN_ADDITIONAL_CONTEXT@: a hedge word and a context of 0..255
  bytes. No parameter means "hedge preferred" and an empty context;
* the generic pre-hash row signs a hash that the caller computed. It
  requires @CK_HASH_SIGN_ADDITIONAL_CONTEXT@, which adds the hash
  mechanism. It is single part only;
* @CKM_ML_DSA_EXTERNAL_MU@ (0x403c, a number from the working draft; not
  in the 3.2 header) signs the 64-byte @mu@ that the caller computed (FIPS
  204 algorithms 7 and 8), single part only. The context is part of
  @mu@, so it must be empty here.

"Hedge required" and "hedge preferred" both use the hedged default of the
provider, which has no switch to force it.

The parameter set is not in the parameters. It belongs to the key:
@CKA_PARAMETER_SET@ on the object, the algorithm OID in the DER.
-}
{-# LANGUAGE OverloadedStrings #-}
module Haskoki.Recipe.PqcSign
  ( PqcFamily (..)
  , PqcSignMode (..)
  , PqcSignRecipe (..)
  , mldsaRecipes
  , slhdsaRecipes
  , pqcSignRecipeFor
  , pqcSignCodecFor
  , Hedge (..)
  , hedgeOfWord
  , encodeSignContext
  , decodeSignContext
  , encodeHashSignContext
  , decodeHashSignContext
  , pqcSignParamsValid
  , pqcLevelOfDer
  ) where

import Control.Monad (guard)
import Data.ByteString (ByteString)
import qualified Data.ByteString as BS
import Data.List (find)
import Data.Maybe (isJust, listToMaybe)
import Data.Text (Text)
import qualified Data.Text.Encoding as TE
import Data.Word (Word64)

import Haskoki.Bytes (exactU64be, u64be)
import Haskoki.Der (mldsaTable, slhdsaTable)
import Haskoki.Operation.Prehash (PrehashDigest (..), prehashOfCkm)
import Haskoki.Recipe.Lookup (recipeLookup)
import Haskoki.Registry.Generated (mustGeneratedId)
import Haskoki.Registry.Types (MechanismId (..), MechanismName, ParameterCodec (..))

data PqcFamily = MlDsa | SlhDsa
  deriving (Eq, Show, Enum, Bounded)

-- | How a mechanism treats its input.
data PqcSignMode
  = PqcPure
  | PqcGeneric -- ^ the input is a hash; its mechanism is in the parameters
  | PqcHash !PrehashDigest -- ^ the token hashes the message
  | PqcMu -- ^ the input is mu
  deriving (Eq, Show)

data PqcSignRecipe = PqcSignRecipe
  { psName :: !MechanismName
  , psFamily :: !PqcFamily
  , psMode :: !PqcSignMode
  } deriving (Eq, Show)

-- | The rows in the order of spec tables 284 and 294.
mldsaRecipes, slhdsaRecipes :: [PqcSignRecipe]
mldsaRecipes = familyRows "ML_DSA" MlDsa
  ++ [PqcSignRecipe "CKM_ML_DSA_EXTERNAL_MU" MlDsa PqcMu]
slhdsaRecipes = familyRows "SLH_DSA" SlhDsa

familyRows :: Text -> PqcFamily -> [PqcSignRecipe]
familyRows stem family =
  PqcSignRecipe ("CKM_" <> stem) family PqcPure
    : PqcSignRecipe ("CKM_HASH_" <> stem) family PqcGeneric
    : [ PqcSignRecipe ("CKM_HASH_" <> stem <> "_" <> suffix) family (PqcHash digest)
      | (suffix, digest) <-
          [ ("SHA224", PH_SHA224), ("SHA256", PH_SHA256)
          , ("SHA384", PH_SHA384), ("SHA512", PH_SHA512)
          , ("SHA3_224", PH_SHA3_224), ("SHA3_256", PH_SHA3_256)
          , ("SHA3_384", PH_SHA3_384), ("SHA3_512", PH_SHA3_512)
          , ("SHAKE128", PH_SHAKE128), ("SHAKE256", PH_SHAKE256)
          ]
      ]

pqcSignRecipeFor :: MechanismId -> Maybe PqcSignRecipe
pqcSignRecipeFor = recipeLookup mustGeneratedId psName (mldsaRecipes ++ slhdsaRecipes)

pqcSignCodecFor :: PqcSignRecipe -> ParameterCodec
pqcSignCodecFor r = ParameterCodec (stem <> shape) 1
  where
    stem = case psFamily r of
      MlDsa -> "mldsa"
      SlhDsa -> "slhdsa"
    shape = if psMode r == PqcGeneric then "-prehash-params" else "-params"

-- | @CK_HEDGE_TYPE@, in the order of its values 0, 1 and 2.
data Hedge
  = HedgePreferred
  | HedgeRequired
  | HedgeDeterministic
  deriving (Eq, Ord, Show, Enum, Bounded)

hedgeOfWord :: Word64 -> Maybe Hedge
hedgeOfWord w = find ((== w) . fromIntegral . fromEnum) [minBound ..]

-- | The canonical image: the hedge word, then the context with its
-- length.
encodeSignContext :: Hedge -> ByteString -> ByteString
encodeSignContext hedge ctx = u64be (fromEnum hedge) <> u64be (BS.length ctx) <> ctx

-- | No parameters mean the default. Anything else must be one whole
-- image.
decodeSignContext :: ByteString -> Maybe (Hedge, ByteString)
decodeSignContext bs
  | BS.null bs = Just (HedgePreferred, BS.empty)
  | otherwise = do
      (hedge, ctx, rest) <- splitSignContext bs
      (hedge, ctx) <$ guard (BS.null rest)

-- | The image of the generic row: a sign context, then the id of the hash
-- mechanism.
encodeHashSignContext :: Hedge -> ByteString -> Word64 -> ByteString
encodeHashSignContext hedge ctx hashId =
  encodeSignContext hedge ctx <> u64be (fromIntegral hashId)

-- | Any hash id decodes; 'pqcSignParamsValid' checks it.
decodeHashSignContext :: ByteString -> Maybe (Hedge, ByteString, Word64)
decodeHashSignContext bs = do
  (hedge, ctx, rest) <- splitSignContext bs
  hashId <- exactU64be rest
  pure (hedge, ctx, fromIntegral hashId)

splitSignContext :: ByteString -> Maybe (Hedge, ByteString, ByteString)
splitSignContext bs = do
  let (w0, r0) = BS.splitAt 8 bs
      (w1, r1) = BS.splitAt 8 r0
  hedge <- hedgeOfWord . fromIntegral =<< exactU64be w0
  len <- exactU64be w1
  let (ctx, rest) = BS.splitAt len r1
  (hedge, ctx, rest) <$ guard (BS.length ctx == len)

-- | Whether the parameters fit the mechanism. The 255-byte bound of the
-- context is that of FIPS 204 and 205.
pqcSignParamsValid :: PqcSignRecipe -> ByteString -> Bool
pqcSignParamsValid r params = case psMode r of
  PqcGeneric -> case decodeHashSignContext params of
    Just (_, ctx, hashId) -> BS.length ctx <= 255 && isJust (prehashOfCkm hashId)
    Nothing -> False
  PqcMu -> contextWithin 0
  _ -> contextWithin 255
  where
    contextWithin bound =
      maybe False ((<= bound) . BS.length . snd) (decodeSignContext params)

-- | The name of the parameter set of DER key bytes: the first OID of the
-- family that they contain.
pqcLevelOfDer :: PqcFamily -> ByteString -> Maybe Text
pqcLevelOfDer family der = listToMaybe
  [ TE.decodeUtf8 name | (name, oid, _, _, _, _) <- table, oid `BS.isInfixOf` der ]
  where
    table = case family of
      MlDsa -> mldsaTable
      SlhDsa -> slhdsaTable
