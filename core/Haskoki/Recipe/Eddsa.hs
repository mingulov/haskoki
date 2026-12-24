{- | EdDSA recipe: the ninth shape-group recipe.

One header mechanism, @CKM_EDDSA@, with the parameter shape
@eddsa-params\/1@: a prehash flag plus a context string. The key
decides what the parameter may be (v3.2 section 6.3.14):

* @CKA_EC_PARAMS@ as a curveName: an RFC 8032 key, and Table 73 maps
  the parameter to Ed25519, Ed25519ctx, Ed25519ph, Ed448 or Ed448ph;
* as an OID: an RFC 8410 key, "implicitly given by the curve, which is
  EdDSA in pure mode".

@CKM_XEDDSA@ is not a recipe (absent from both pinned providers --
a named gap, see mechanisms.json honesty notes).

This module owns the group's canonical codec, parameter
validation, and mechanism table. Pure core only.

Consumers:

* 'Haskoki.Registry' builds the group's behavior descriptors from
  'eddsaCodecFor' (never a re-typed codec literal);
* 'Haskoki.Operation.validateInit' enforces EdDSA parameters via
  'eddsaRecipeFor' + 'eddsaParamsValid' + 'eddsaParamsFitKey';
* 'Haskoki.FFI.NativeParams' translates caller-native
  @CK_EDDSA_PARAMS@ images onto 'encodeEddsaParams';
* 'Haskoki.Engine.Driver.eddsaSpecFor' maps the covered
  (mechanism, params, key) triple to its backend
  'Haskoki.Engine.Backend.SigSpec' (the curve label comes
  from 'eddsaCurveOfDer', defaulting like ECDSA - the RSA
  precedent: the driver checks (mechanism, params), key
  shape is the backend's call); RecipeEddsaSpec pins the
  mapping against this table;
* the synthetic backend's per-curve constructions and the
  libcrypto interop vectors execute the bindings pinned here
  (SyntheticSpec, OpenSSLSpec).

Deferred family members (not recipes, named gaps):
@CKM_XEDDSA@ (absent from both pinned providers) -- see
mechanisms.json honesty notes.
-}
{-# LANGUAGE OverloadedStrings #-}
module Haskoki.Recipe.Eddsa
  ( EddsaRecipe (..)
  , eddsaRecipes
  , eddsaRecipeFor
  , eddsaCodec
  , eddsaCodecFor
  , encodeEddsaParams
  , decodeEddsaParams
  , eddsaParamsValid
  , eddsaParamsFitKey
  , eddsaCurveOfDer
  ) where

import Data.ByteString (ByteString)
import qualified Data.ByteString as BS
import Data.List (find)
import Data.Text (Text)
import qualified Data.Text.Encoding as TE

import Haskoki.Bytes (takeU64be, u64be)
import Haskoki.Der (curveNameOf, edwardsTable)
import Haskoki.Registry.Generated (mustGeneratedId)
import Haskoki.Registry.Types (MechanismId (..), MechanismName, ParameterCodec (..))

-- | One EdDSA recipe: the mechanism name (the curve implies the
-- hash, also for prehash).
data EddsaRecipe = EddsaRecipe
  { redName :: !MechanismName
  } deriving (Eq, Show)

-- | The group's canonical parameter codec: the prehash flag plus
-- the context string.
eddsaCodec :: ParameterCodec
eddsaCodec = ParameterCodec "eddsa-params" 1

-- | The codec for one recipe row (uniform across the group).
eddsaCodecFor :: EddsaRecipe -> ParameterCodec
eddsaCodecFor _ = eddsaCodec

-- | Encode one 8-byte big-endian word.
encodeWord64 :: Int -> ByteString
encodeWord64 = u64be

-- | Decode one 8-byte big-endian word.
decodeWord64 :: ByteString -> Maybe Int
decodeWord64 bs = case takeU64be bs of
  Just (n, rest) | BS.null rest -> Just n
  _ -> Nothing

-- | Encode EdDSA parameters (total; validation is strict): the
-- prehash flag word (0 pure, 1 prehash) plus the
-- length-prefixed context string.
encodeEddsaParams :: Bool -> ByteString -> ByteString
encodeEddsaParams ph ctx =
  encodeWord64 (if ph then 1 else 0)
    <> encodeWord64 (BS.length ctx) <> ctx

-- | Decode EdDSA parameters: no parameter decodes to no prehash and
-- no context ('eddsaParamsFitKey' tells the two apart); truncation,
-- overrun lengths, non-0/1 flag words, and trailing bytes all fail
-- (never a crash, never a partial read).
decodeEddsaParams :: ByteString -> Maybe (Bool, ByteString)
decodeEddsaParams bs
  | BS.null bs = Just (False, BS.empty)
  | otherwise = do
      let (w0, r0) = BS.splitAt 8 bs
          (w1, r1) = BS.splitAt 8 r0
      ph <- decodeWord64 w0
      cLen <- decodeWord64 w1
      if ph /= 0 && ph /= 1
        then Nothing
        else do
          let (ctx, rest) = BS.splitAt cLen r1
          if BS.length ctx /= cLen || not (BS.null rest)
            then Nothing
            else pure (ph == 1, ctx)

-- | EdDSA parameter validation without the key: a well-formed image
-- with a context of at most 255 bytes.
eddsaParamsValid :: EddsaRecipe -> ByteString -> Bool
eddsaParamsValid _ params = case decodeEddsaParams params of
  Just (_, ctx) -> BS.length ctx <= 255
  Nothing -> False

-- | Whether a key with this @CKA_EC_PARAMS@ takes the (valid)
-- parameters. An RFC 8032 Ed448 key needs a parameter. For Ed25519 a
-- parameter without prehash means Ed25519ctx, which libcrypto refuses
-- to run with an empty context (RFC 8032 section 8.3: SHOULD NOT). A
-- key named by OID takes nothing but pure mode.
eddsaParamsFitKey :: Maybe ByteString -> ByteString -> Bool
eddsaParamsFitKey ecParams params = case ecParams >>= curveNameOf of
  Just "Ed448" -> not (BS.null params)
  Just _ -> BS.null params || not pure'
  Nothing -> pure'
  where
    pure' = decodeEddsaParams params == Just (False, BS.empty)

-- | The single covered mechanism.
eddsaRecipes :: [EddsaRecipe]
eddsaRecipes =
  [ EddsaRecipe "CKM_EDDSA"
  ]

-- | Resolve a mechanism id to its EdDSA recipe, if covered.
eddsaRecipeFor :: MechanismId -> Maybe EddsaRecipe
eddsaRecipeFor mid =
  case [ r | r <- eddsaRecipes
           , MechanismId (mustGeneratedId (redName r)) == mid ] of
    (r : _) -> Just r
    [] -> Nothing

-- | The Edwards curve for DER key bytes: the first
-- 'Haskoki.Der.edwardsTable' OID found as a substring, table order
-- (the ECDSA precedent: 'ecdsaCurveOfDer').
eddsaCurveOfDer :: ByteString -> Maybe Text
eddsaCurveOfDer der = case find hit edwardsTable of
  Just (name, _, _, _) -> Just (TE.decodeUtf8 name)
  Nothing -> Nothing
  where
    hit (_, oid, _, _) = oid `BS.isInfixOf` der
