{- | RSA-OAEP recipe: the sixth shape-group recipe.

One header mechanism (@CKM_RSA_PKCS_OAEP@) with the labeled
parameter shape - @oaep-params\/1@: the hash code, the MGF1 hash
code (two 8-byte big-endian words, same width and byte order
convention as the PSS codec), and the trailing label bytes
(possibly empty). The digest codes are the same codebase wire
convention as 'Haskoki.Recipe.RsaPss' (MD5 = 1 through
RIPEMD160 = 11).

This module owns the group's canonical codec, parameter
validation, and mechanism table. Pure core only.

Consumers:

* 'Haskoki.Registry' builds the behavior descriptor from
  'rsaOaepCodecFor' (never a re-typed codec literal);
* 'Haskoki.Operation.validateInit' enforces OAEP parameters via
  'rsaOaepRecipeFor' + 'rsaOaepParamsValid' and refuses padded
  cipher specs for the RSA row (PKCS#7 framing must never cover an
  asymmetric operation);
* 'Haskoki.Engine.Driver.rsaOaepParamsFor' maps the covered
  (mechanism, params) pair to backend 'Haskoki.Engine.Backend.OaepParams';
  RecipeOaepSpec pins the mapping;
* the synthetic backend's labeled construction and the libcrypto
  interop vectors execute the params pinned here (SyntheticSpec,
  OpenSSLSpec).
-}
{-# LANGUAGE OverloadedStrings #-}
module Haskoki.Recipe.RsaOaep
  ( RsaOaepRecipe (..)
  , rsaOaepRecipes
  , rsaOaepRecipeFor
  , rsaOaepCodec
  , rsaOaepCodecFor
  , encodeOaepParams
  , decodeOaepParams
  , rsaOaepParamsValid
  , rsaHashCode
  , rsaHashOfCode
  ) where

import Data.ByteString (ByteString)
import qualified Data.ByteString as BS
import Data.Text (Text)

import Haskoki.Bytes (exactU64be, u64be)
import Haskoki.Recipe.Digest (rsaHashCode, rsaHashOfCode)
import Haskoki.Recipe.Lookup (recipeLookup)
import Haskoki.Registry.Generated (mustGeneratedId)
import Haskoki.Registry.Types (MechanismId (..), MechanismName, ParameterCodec (..))

-- | The single OAEP recipe row.
data RsaOaepRecipe = RsaOaepRecipe
  { roName :: !MechanismName
  } deriving (Eq, Show)

-- | The group's canonical parameter codec.
rsaOaepCodec :: ParameterCodec
rsaOaepCodec = ParameterCodec "oaep-params" 1

-- | The codec for one recipe row (uniform across the group).
rsaOaepCodecFor :: RsaOaepRecipe -> ParameterCodec
rsaOaepCodecFor _ = rsaOaepCodec

-- | Encode OAEP parameters (unknown stems encode as code 0, which
-- never validates: encoding is total, validation is strict).
encodeOaepParams :: Text -> Text -> ByteString -> ByteString
encodeOaepParams digest mgf label =
  u64be (code digest) <> u64be (code mgf) <> label
  where
    code stem = case rsaHashCode stem of
      Just c -> c
      Nothing -> 0

-- | Strict decode: at least the 16-byte header, table codes only,
-- the remainder is the label (possibly empty).
decodeOaepParams :: ByteString -> Maybe (Text, Text, ByteString)
decodeOaepParams bs = do
  let (w1, r1) = BS.splitAt 8 bs
      (w2, label) = BS.splitAt 8 r1
  c1 <- exactU64be w1
  c2 <- exactU64be w2
  d <- rsaHashOfCode c1
  m <- rsaHashOfCode c2
  pure (d, m, label)

-- | OAEP parameter validation: strict decoding with table codes.
rsaOaepParamsValid :: RsaOaepRecipe -> ByteString -> Bool
rsaOaepParamsValid _ params = case decodeOaepParams params of
  Just _ -> True
  Nothing -> False

-- | The single covered mechanism.
rsaOaepRecipes :: [RsaOaepRecipe]
rsaOaepRecipes = [RsaOaepRecipe "CKM_RSA_PKCS_OAEP"]

-- | Resolve a mechanism id to its OAEP recipe, if covered.
rsaOaepRecipeFor :: MechanismId -> Maybe RsaOaepRecipe
rsaOaepRecipeFor = recipeLookup mustGeneratedId roName rsaOaepRecipes
