{- | RSA-PSS recipe: the fifth shape-group recipe.

Ten header mechanisms share the salted parameter shape -
@pss-params\/1@: the hash code, the MGF1 hash code, and the salt
length, three 8-byte big-endian words (the width honors @CK_ULONG@
on the pinned LP64 platform, the byte order honors the codebase
length-encoding convention; RecipePssSpec pins the encoding
byte-for-byte). Digest-bound rows (@CKM_*_RSA_PKCS_PSS@) fix the
hash through the recipe; the generic @CKM_RSA_PKCS_PSS@ row takes
any recipe digest. Salt lengths cover @0..64@ (every digest-length
salt for the bound digests; larger salts are a named gap, never
silently accepted).

The digest codes are a codebase wire convention (documented here,
pinned by the golden test), not PKCS#11 numeric ids: MD5 = 1,
SHA_1 = 2, SHA224 = 3, SHA256 = 4, SHA384 = 5, SHA512 = 6,
SHA3_224 = 7, SHA3_256 = 8, SHA3_384 = 9, SHA3_512 = 10,
RIPEMD160 = 11.

This module owns the group's canonical codec, parameter
validation, digest bindings, and mechanism table. Pure core only.

Consumers:

* 'Haskoki.Registry' builds the group's behavior descriptors from
  'rsaPssCodecFor' (never a re-typed codec literal);
* 'Haskoki.Operation.validateInit' enforces PSS parameters via
  'rsaPssRecipeFor' + 'rsaPssParamsValid';
* 'Haskoki.Engine.Driver.rsaPssSpecFor' maps covered (mechanism,
  params) pairs to backend 'Haskoki.Engine.Backend.SigSpec's;
  RecipePssSpec pins the mapping against this table;
* the synthetic backend's per-digest constructions and the
  libcrypto interop vectors execute the bindings pinned here
  (SyntheticSpec, OpenSSLSpec).
-}
{-# LANGUAGE OverloadedStrings #-}
module Haskoki.Recipe.RsaPss
  ( RsaPssRecipe (..)
  , rsaPssRecipes
  , rsaPssRecipeFor
  , rsaPssCodec
  , rsaPssCodecFor
  , encodePssParams
  , decodePssParams
  , rsaPssParamsValid
  , rsaPssSaltFits
  , rsaPssMinBits
  , rsaPssRawInputLen
  ) where

import Data.ByteString (ByteString)
import qualified Data.ByteString as BS
import Data.Text (Text)

import Haskoki.Bytes (exactU64be, u64be)
import Haskoki.Recipe.Digest (digestWidth, rsaHashCode, rsaHashOfCode)
import Haskoki.Recipe.Lookup (recipeLookup)
import Haskoki.Registry.Generated (mustGeneratedId)
import Haskoki.Registry.Types (MechanismId (..), MechanismName, ParameterCodec (..))

-- | One PSS recipe: the mechanism name and the bound digest stem
-- (@Nothing@ for the generic @CKM_RSA_PKCS_PSS@ row).
data RsaPssRecipe = RsaPssRecipe
  { rpName :: !MechanismName
  , rpDigestStem :: !(Maybe Text)
  } deriving (Eq, Show)

-- | The group's canonical parameter codec.
rsaPssCodec :: ParameterCodec
rsaPssCodec = ParameterCodec "pss-params" 1

-- | The codec for one recipe row (uniform across the group).
rsaPssCodecFor :: RsaPssRecipe -> ParameterCodec
rsaPssCodecFor _ = rsaPssCodec

-- | Encode PSS parameters (unknown stems encode as code 0, which
-- never validates: encoding is total, validation is strict).
encodePssParams :: Text -> Text -> Int -> ByteString
encodePssParams digest mgf salt =
  u64be (code digest) <> u64be (code mgf) <> u64be salt
  where
    code stem = case rsaHashCode stem of
      Just c -> c
      Nothing -> 0

-- | Strict decode: exactly 24 bytes, table codes only. The salt
-- length decodes unbounded here; the recipe bounds it.
decodePssParams :: ByteString -> Maybe (Text, Text, Int)
decodePssParams bs = do
  let (w1, r1) = BS.splitAt 8 bs
      (w2, w3) = BS.splitAt 8 r1
  c1 <- exactU64be w1
  c2 <- exactU64be w2
  salt <- exactU64be w3
  d <- rsaHashOfCode c1
  m <- rsaHashOfCode c2
  pure (d, m, salt)

-- | Whether the salt fits a key with a modulus of this many bits:
-- at most @k* - 2 - hLen@ bytes, where @k*@ is the byte length of the
-- encoded message (@modBits - 1@ bits). Parameters that do not decode
-- are the business of 'rsaPssParamsValid'.
rsaPssSaltFits :: Int -> ByteString -> Bool
rsaPssSaltFits modBits params = case decodePssParams params of
  Just (d, _, salt) | Just hLen <- digestWidth d ->
    salt <= (modBits + 6) `div` 8 - 2 - hLen
  _ -> True

-- | The smallest modulus in bits: the one that takes the hash of the
-- row without a salt ('rsaPssSaltFits').
rsaPssMinBits :: Num a => RsaPssRecipe -> a
rsaPssMinBits r = fromIntegral $ case rpDigestStem r >>= digestWidth of
  Just hLen -> max 512 ((hLen + 2) * 8 - 6)
  Nothing -> 512

-- | PSS parameter validation: strict 24-byte decoding, the bound
-- digest (generic rows take any recipe digest) and a table MGF. The
-- key bounds the salt ('rsaPssSaltFits').
rsaPssParamsValid :: RsaPssRecipe -> ByteString -> Bool
rsaPssParamsValid r params = case decodePssParams params of
  Just (d, _m, salt) ->
    salt >= 0 && case rpDigestStem r of
      Nothing -> True
      Just stem -> d == stem
  Nothing -> False

-- | All ten covered mechanisms with their digest bindings.
rsaPssRecipes :: [RsaPssRecipe]
rsaPssRecipes =
  [ RsaPssRecipe "CKM_RSA_PKCS_PSS" Nothing
  , RsaPssRecipe "CKM_SHA1_RSA_PKCS_PSS" (Just "SHA_1")
  , RsaPssRecipe "CKM_SHA224_RSA_PKCS_PSS" (Just "SHA224")
  , RsaPssRecipe "CKM_SHA256_RSA_PKCS_PSS" (Just "SHA256")
  , RsaPssRecipe "CKM_SHA384_RSA_PKCS_PSS" (Just "SHA384")
  , RsaPssRecipe "CKM_SHA512_RSA_PKCS_PSS" (Just "SHA512")
  , RsaPssRecipe "CKM_SHA3_224_RSA_PKCS_PSS" (Just "SHA3_224")
  , RsaPssRecipe "CKM_SHA3_256_RSA_PKCS_PSS" (Just "SHA3_256")
  , RsaPssRecipe "CKM_SHA3_384_RSA_PKCS_PSS" (Just "SHA3_384")
  , RsaPssRecipe "CKM_SHA3_512_RSA_PKCS_PSS" (Just "SHA3_512")
  ]

-- | Resolve a mechanism id to its PSS recipe, if covered.
rsaPssRecipeFor :: MechanismId -> Maybe RsaPssRecipe
rsaPssRecipeFor = recipeLookup mustGeneratedId rpName rsaPssRecipes

-- | The exact input width of the raw row (@CKM_RSA_PKCS_PSS@ signs a
-- caller-computed digest of the parameter's hash). 'Nothing' for the
-- hashing rows and for parameters that do not decode.
rsaPssRawInputLen :: MechanismId -> ByteString -> Maybe Int
rsaPssRawInputLen mech params = do
  r <- rsaPssRecipeFor mech
  case rpDigestStem r of
    Just _ -> Nothing
    Nothing -> do
      (hashStem, _, _) <- decodePssParams params
      digestWidth hashStem
