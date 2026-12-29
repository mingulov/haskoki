{- | ML-DSA recipe: the tenth shape-group recipe.

One header mechanism, @CKM_ML_DSA@, with the optional
@CK_SIGN_ADDITIONAL_CONTEXT@ parameter shape -
@mldsa-params\/1@: a hedge word plus a context string. The
struct is OPTIONAL (PKCS #11 v3.2 section ML-DSA Signature: no
parameter means @CKH_HEDGE_PREFERRED@ with an empty context -
the opposite of EdDSA): missing parameters decode to the
default and validate. All three hedge variants serve
(preferred and required ride the provider default, proven
hedged by probe - the provider exposes no force-hedge
param; deterministic sets the provider @deterministic@ int
param), and contexts of 0..255 bytes serve (the FIPS 204
bound); hedge words past 2 and longer contexts refuse at the
recipe (@CKR_MECHANISM_PARAM_INVALID@ at init).

The parameter set is NOT in the mechanism parameters: it
rides the key (@CKA_PARAMETER_SET@ on the object, the
algorithm OID in the DER), and keygen
(@CKM_ML_DSA_KEY_PAIR_GEN@) takes no parameter - the set
comes from the public-key template (PKCS #11 v3.2
section ML-DSA key pair generation).

Pre-hash members (PKCS #11 v3.2 sections HashML-DSA
Signature + HashML-DSA Signature with hashing): the generic
@CKM_HASH_ML_DSA@ (single-part only; the input is an
already-hashed @PH(M)@; the REQUIRED
@CK_HASH_SIGN_ADDITIONAL_CONTEXT@ parameter carries the hedge
word, the context, and the hash function id -
@mldsa-prehash-params\/1@) plus the 10 hash-specific
variants (the token hashes the message itself, single- and
multiple-part; the OPTIONAL @CK_SIGN_ADDITIONAL_CONTEXT@
parameter rides @mldsa-params\/1@ like pure). Execution
forms the external encoding M' and signs/verifies it with
provider encoding disabled (message-encoding 0 -
'Haskoki.Operation.Prehash').

This module owns the group's canonical codecs, parameter
validation, and mechanism table. Pure core only.

Consumers:

* 'Haskoki.Registry' builds the group's behavior descriptors from
  'mldsaCodecFor' (never a re-typed codec literal);
* 'Haskoki.Operation.validateInit' enforces ML-DSA parameters via
  'mldsaRecipeFor' + 'mldsaParamsValid' (empty passes on pure
  and hash-specific rows; the generic row requires its struct);
* 'Haskoki.Operation.Signature' enforces the generic
  digest-length check (sign input must be the hash width);
* 'Haskoki.FFI.NativeParams' translates caller-native
  @CK_SIGN_ADDITIONAL_CONTEXT@ images onto 'encodeMldsaParams'
  and @CK_HASH_SIGN_ADDITIONAL_CONTEXT@ images onto
  'encodeMldsaPrehashParams';
* 'Haskoki.Engine.Driver.mldsaSpecFor' maps the covered
  (mechanism, params, key) triple to its backend
  'Haskoki.Engine.Backend.SigSpec' (the level label comes
  from 'mldsaLevelOfDer', defaulting to ML-DSA-44 - key
  shape is the backend's call); RecipeMlDsaSpec pins the
  mapping against this table;
* the synthetic backend's per-level constructions and the
  libcrypto interop vectors execute the bindings pinned here
  (SyntheticSpec, OpenSSLSpec).

@CKM_ML_DSA_EXTERNAL_MU@ (0x403c, a working-allocated stable
number; not in the 3.2 header) signs and verifies the 64-byte
@mu@ that the caller computed (FIPS 204 algorithms 7 and 8),
single part only. It takes the parameter of pure ML-DSA for
the hedge; the context is part of @mu@, so it must be empty.
@CKM_ML_DSA_EXTERNAL_MU_GEN@ is not served.
-}
{-# LANGUAGE OverloadedStrings #-}
module Haskoki.Recipe.MlDsa
  ( MldsaHedge (..)
  , MldsaMode (..)
  , MldsaRecipe (..)
  , mldsaRecipes
  , mldsaRecipeFor
  , mldsaCodec
  , mldsaPrehashCodec
  , mldsaCodecFor
  , encodeMldsaParams
  , decodeMldsaParams
  , encodeMldsaPrehashParams
  , decodeMldsaPrehashParams
  , mldsaParamsValid
  , mldsaLevelOfDer
  , hedgeOfWord
  , wordOfHedge
  ) where

import Data.ByteString (ByteString)
import qualified Data.ByteString as BS
import Data.List (find)
import Data.Maybe (isJust)
import Data.Text (Text)
import qualified Data.Text.Encoding as TE
import Data.Word (Word64)

import Haskoki.Bytes (takeU64be, u64be)
import Haskoki.Der (mldsaTable)
import Haskoki.Operation.Prehash
  ( PrehashDigest (..)
  , prehashOfCkm
  )
import Haskoki.Registry.Generated (mustGeneratedId)
import Haskoki.Registry.Types (MechanismId (..), MechanismName, ParameterCodec (..))

-- | The ML-DSA hedge variants (@CK_HEDGE_TYPE@: 0 preferred, 1
-- required, 2 deterministic-required).
data MldsaHedge
  = HedgePreferred
  | HedgeRequired
  | HedgeDeterministic
  deriving (Eq, Ord, Show, Enum, Bounded)

-- | The ML-DSA mechanism modes: pure (no pre-hash), the
-- generic pre-hash row (caller-hashed input, hash id in the
-- parameters), or one hash-specific variant (the token hashes;
-- the digest rides the mechanism name).
data MldsaMode
  = MlDsaPure
  | MlDsaGeneric
  | MlDsaHash !PrehashDigest
  | MlDsaMu
  deriving (Eq, Show)

-- | One ML-DSA recipe: the mechanism name plus its mode (pure
-- ML-DSA binds no digest - the level implies the parameters).
data MldsaRecipe = MldsaRecipe
  { rmlName :: !MechanismName
  , rmlMode :: !MldsaMode
  } deriving (Eq, Show)

-- | The group's canonical parameter codec: the hedge word plus
-- the context string (pure + hash-specific rows).
mldsaCodec :: ParameterCodec
mldsaCodec = ParameterCodec "mldsa-params" 1

-- | The generic pre-hash parameter codec: the hedge word, the
-- context string, plus the hash-function CKM id
-- (@CK_HASH_SIGN_ADDITIONAL_CONTEXT.hash@).
mldsaPrehashCodec :: ParameterCodec
mldsaPrehashCodec = ParameterCodec "mldsa-prehash-params" 1

-- | The codec for one recipe row (generic rows carry the hash
-- word; pure and hash-specific rows share 'mldsaCodec').
mldsaCodecFor :: MldsaRecipe -> ParameterCodec
mldsaCodecFor r = case rmlMode r of
  MlDsaGeneric -> mldsaPrehashCodec
  _ -> mldsaCodec

-- | Encode one 8-byte big-endian word.
encodeWord64 :: Int -> ByteString
encodeWord64 = u64be

-- | Decode one 8-byte big-endian word.
decodeWord64 :: ByteString -> Maybe Int
decodeWord64 bs = case takeU64be bs of
  Just (n, rest) | BS.null rest -> Just n
  _ -> Nothing

-- | The hedge variant for a canonical word (0/1/2); anything
-- else is unmapped ('Nothing').
hedgeOfWord :: Int -> Maybe MldsaHedge
hedgeOfWord 0 = Just HedgePreferred
hedgeOfWord 1 = Just HedgeRequired
hedgeOfWord 2 = Just HedgeDeterministic
hedgeOfWord _ = Nothing

-- | The canonical word for a hedge variant.
wordOfHedge :: MldsaHedge -> Int
wordOfHedge HedgePreferred = 0
wordOfHedge HedgeRequired = 1
wordOfHedge HedgeDeterministic = 2

-- | Encode ML-DSA parameters (total; validation is strict): the
-- hedge word (0/1/2) plus the length-prefixed context string.
encodeMldsaParams :: MldsaHedge -> ByteString -> ByteString
encodeMldsaParams hedge ctx =
  encodeWord64 (wordOfHedge hedge)
    <> encodeWord64 (BS.length ctx) <> ctx

-- | Decode ML-DSA parameters: empty decodes to the default
-- (preferred, empty context - the struct is optional, so
-- missing parameters mean pure, never refusal); truncation,
-- overrun lengths, non-0/1/2 hedge words, and trailing bytes
-- all fail (never a crash, never a partial read).
decodeMldsaParams :: ByteString -> Maybe (MldsaHedge, ByteString)
decodeMldsaParams bs
  | BS.null bs = Just (HedgePreferred, BS.empty)
  | otherwise = do
      let (w0, r0) = BS.splitAt 8 bs
          (w1, r1) = BS.splitAt 8 r0
      hw <- decodeWord64 w0
      cLen <- decodeWord64 w1
      hedge <- hedgeOfWord hw
      let (ctx, rest) = BS.splitAt cLen r1
      if BS.length ctx /= cLen || not (BS.null rest)
        then Nothing
        else pure (hedge, ctx)

-- | Encode generic pre-hash parameters (total; validation is
-- strict): the hedge word (0/1/2), the length-prefixed context
-- string, plus the hash-function CKM id word. The CKM ids are
-- small (< 0x400), so the 'Word64'/'Int' word conversion is
-- lossless.
encodeMldsaPrehashParams :: MldsaHedge -> ByteString -> Word64 -> ByteString
encodeMldsaPrehashParams hedge ctx hashId =
  encodeMldsaParams hedge ctx <> encodeWord64 (fromIntegral hashId)

-- | Decode generic pre-hash parameters: the struct is REQUIRED
-- (no parameter means no hash function, so empty never
-- decodes); truncation, overrun lengths, non-0/1/2 hedge
-- words, and trailing bytes all fail (never a crash, never a
-- partial read). Unknown hash ids decode structurally (the
-- 'Word64' rides through) and refuse at 'mldsaParamsValid',
-- so the decoder stays total over well-formed images.
decodeMldsaPrehashParams :: ByteString -> Maybe (MldsaHedge, ByteString, Word64)
decodeMldsaPrehashParams bs
  | BS.length bs < 24 = Nothing
  | otherwise = do
      let (w0, r0) = BS.splitAt 8 bs
          (w1, r1) = BS.splitAt 8 r0
      hw <- decodeWord64 w0
      cLen <- decodeWord64 w1
      hedge <- hedgeOfWord hw
      let (ctx, r2) = BS.splitAt cLen r1
      if BS.length ctx /= cLen || BS.length r2 /= 8
        then Nothing
        else do
          hashId <- decodeWord64 r2
          pure (hedge, ctx, fromIntegral hashId)

-- | ML-DSA parameter validation: any hedge variant with a
-- context of at most 255 bytes (the FIPS 204 bound). Pure and
-- hash-specific rows accept missing parameters (empty decodes
-- to the default); the generic row requires its struct and a
-- hash id naming one of the ten pre-hash digests. Overlong
-- contexts, unmapped hedge words, and off-table hash ids are
-- honest refusals -- validated here, never reaching the provider.
mldsaParamsValid :: MldsaRecipe -> ByteString -> Bool
mldsaParamsValid r params = case rmlMode r of
  MlDsaGeneric -> case decodeMldsaPrehashParams params of
    Just (_, ctx, hashId) ->
      BS.length ctx <= 255 && isJust (prehashOfCkm hashId)
    Nothing -> False
  MlDsaMu -> case decodeMldsaParams params of
    Just (_, ctx) -> BS.null ctx
    Nothing -> False
  _ -> case decodeMldsaParams params of
    Just (_, ctx) -> BS.length ctx <= 255
    Nothing -> False

-- | The covered mechanisms: pure, the generic pre-hash row,
-- and the 10 hash-specific variants (spec Table 284 order).
mldsaRecipes :: [MldsaRecipe]
mldsaRecipes =
  [ MldsaRecipe "CKM_ML_DSA" MlDsaPure
  , MldsaRecipe "CKM_HASH_ML_DSA" MlDsaGeneric
  , MldsaRecipe "CKM_HASH_ML_DSA_SHA224" (MlDsaHash PH_SHA224)
  , MldsaRecipe "CKM_HASH_ML_DSA_SHA256" (MlDsaHash PH_SHA256)
  , MldsaRecipe "CKM_HASH_ML_DSA_SHA384" (MlDsaHash PH_SHA384)
  , MldsaRecipe "CKM_HASH_ML_DSA_SHA512" (MlDsaHash PH_SHA512)
  , MldsaRecipe "CKM_HASH_ML_DSA_SHA3_224" (MlDsaHash PH_SHA3_224)
  , MldsaRecipe "CKM_HASH_ML_DSA_SHA3_256" (MlDsaHash PH_SHA3_256)
  , MldsaRecipe "CKM_HASH_ML_DSA_SHA3_384" (MlDsaHash PH_SHA3_384)
  , MldsaRecipe "CKM_HASH_ML_DSA_SHA3_512" (MlDsaHash PH_SHA3_512)
  , MldsaRecipe "CKM_HASH_ML_DSA_SHAKE128" (MlDsaHash PH_SHAKE128)
  , MldsaRecipe "CKM_HASH_ML_DSA_SHAKE256" (MlDsaHash PH_SHAKE256)
  , MldsaRecipe "CKM_ML_DSA_EXTERNAL_MU" MlDsaMu
  ]

-- | Resolve a mechanism id to its ML-DSA recipe, if covered.
mldsaRecipeFor :: MechanismId -> Maybe MldsaRecipe
mldsaRecipeFor mid =
  case [ r | r <- mldsaRecipes
           , MechanismId (mustGeneratedId (rmlName r)) == mid ] of
    (r : _) -> Just r
    [] -> Nothing

-- | The ML-DSA level for DER key bytes: the first
-- 'Haskoki.Der.mldsaTable' OID found as a substring, table order
-- (the ECDSA precedent: 'ecdsaCurveOfDer').
mldsaLevelOfDer :: ByteString -> Maybe Text
mldsaLevelOfDer der = case find hit mldsaTable of
  Just (name, _, _, _, _, _) -> Just (TE.decodeUtf8 name)
  Nothing -> Nothing
  where
    hit (_, oid, _, _, _, _) = oid `BS.isInfixOf` der
