{- | SLH-DSA recipe: the eleventh shape-group recipe.

One header mechanism, @CKM_SLH_DSA@, with the optional
@CK_SIGN_ADDITIONAL_CONTEXT@ parameter shape -
@slhdsa-params\/1@: a hedge word plus a context string. The
struct is OPTIONAL (PKCS #11 v3.2 section SLH-DSA Signature: no
parameter means an empty context; haskoki's decoder supplies
@CKH_HEDGE_PREFERRED@ -- the ML-DSA mirror): missing parameters
decode to the default
and validate. All three hedge variants serve (preferred and
required ride the provider default, proven hedged by probe -
the provider exposes no force-hedge param; deterministic sets
the provider @deterministic@ int param), and contexts of
0..255 bytes serve (the FIPS 205 bound); hedge words past 2
and longer contexts refuse at the recipe
(@CKR_MECHANISM_PARAM_INVALID@ at init).

The parameter set is NOT in the mechanism parameters: it
rides the key (@CKA_PARAMETER_SET@ on the object, the
algorithm OID in the DER), and keygen
(@CKM_SLH_DSA_KEY_PAIR_GEN@) takes no parameter - the set
comes from the public-key template (PKCS #11 v3.2
section SLH-DSA key pair generation).

Pre-hash members (PKCS #11 v3.2 sections HashSLH-DSA
Signature + HashSLH-DSA Signature with hashing): the generic
@CKM_HASH_SLH_DSA@ (single-part only; the input is an
already-hashed @PH(M)@; the REQUIRED
@CK_HASH_SIGN_ADDITIONAL_CONTEXT@ parameter carries the hedge
word, the context, and the hash function id -
@slhdsa-prehash-params\/1@) plus the 10 hash-specific
variants (the token hashes the message itself, single- and
multiple-part; the OPTIONAL @CK_SIGN_ADDITIONAL_CONTEXT@
parameter rides @slhdsa-params\/1@ like pure). Execution
forms the external encoding M' and signs/verifies it with
provider encoding disabled (message-encoding 0 -
'Haskoki.Operation.Prehash').

This module owns the group's canonical codecs, parameter
validation, and mechanism table. Pure core only.

Consumers:

* 'Haskoki.Registry' builds the group's behavior descriptors from
  'slhdsaCodecFor' (never a re-typed codec literal);
* 'Haskoki.Operation.validateInit' enforces SLH-DSA parameters via
  'slhdsaRecipeFor' + 'slhdsaParamsValid' (empty passes on pure
  and hash-specific rows; the generic row requires its struct);
* 'Haskoki.Operation.Signature' enforces the generic
  digest-length check (sign input must be the hash width);
* 'Haskoki.FFI.NativeParams' translates caller-native
  @CK_SIGN_ADDITIONAL_CONTEXT@ images onto 'encodeSlhdsaParams'
  and @CK_HASH_SIGN_ADDITIONAL_CONTEXT@ images onto
  'encodeSlhdsaPrehashParams';
* 'Haskoki.Engine.Driver.slhdsaSpecFor' maps the covered
  (mechanism, params, key) triple to its backend
  'Haskoki.Engine.Backend.SigSpec' (the set label comes
  from 'slhdsaLevelOfDer', defaulting to SLH-DSA-SHA2-128s -
  key shape is the backend's call); RecipeSlhDsaSpec pins the
  mapping against this table;
* the synthetic backend's per-set constructions and the
  libcrypto interop vectors execute the bindings pinned here
  (SyntheticSpec, OpenSSLSpec).
-}
{-# LANGUAGE OverloadedStrings #-}
module Haskoki.Recipe.SlhDsa
  ( SlhdsaHedge (..)
  , SlhdsaMode (..)
  , SlhdsaRecipe (..)
  , slhdsaRecipes
  , slhdsaRecipeFor
  , slhdsaCodec
  , slhdsaPrehashCodec
  , slhdsaCodecFor
  , encodeSlhdsaParams
  , decodeSlhdsaParams
  , encodeSlhdsaPrehashParams
  , decodeSlhdsaPrehashParams
  , slhdsaParamsValid
  , slhdsaLevelOfDer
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
import Haskoki.Der (slhdsaTable)
import Haskoki.Operation.Prehash
  ( PrehashDigest (..)
  , prehashOfCkm
  )
import Haskoki.Registry.Generated (mustGeneratedId)
import Haskoki.Registry.Types (MechanismId (..), MechanismName, ParameterCodec (..))

-- | The SLH-DSA hedge variants (@CK_HEDGE_TYPE@: 0 preferred, 1
-- required, 2 deterministic-required).
data SlhdsaHedge
  = SlhPreferred
  | SlhRequired
  | SlhDeterministic
  deriving (Eq, Ord, Show, Enum, Bounded)

-- | The SLH-DSA mechanism modes: pure (no pre-hash), the
-- generic pre-hash row (caller-hashed input, hash id in the
-- parameters), or one hash-specific variant (the token hashes;
-- the digest rides the mechanism name).
data SlhdsaMode
  = SlhDsaPure
  | SlhDsaGeneric
  | SlhDsaHash !PrehashDigest
  deriving (Eq, Show)

-- | One SLH-DSA recipe: the mechanism name plus its mode (pure
-- SLH-DSA binds no digest - the set implies the parameters).
data SlhdsaRecipe = SlhdsaRecipe
  { rslName :: !MechanismName
  , rslMode :: !SlhdsaMode
  } deriving (Eq, Show)

-- | The group's canonical parameter codec: the hedge word plus
-- the context string (pure + hash-specific rows).
slhdsaCodec :: ParameterCodec
slhdsaCodec = ParameterCodec "slhdsa-params" 1

-- | The generic pre-hash parameter codec: the hedge word, the
-- context string, plus the hash-function CKM id
-- (@CK_HASH_SIGN_ADDITIONAL_CONTEXT.hash@).
slhdsaPrehashCodec :: ParameterCodec
slhdsaPrehashCodec = ParameterCodec "slhdsa-prehash-params" 1

-- | The codec for one recipe row (generic rows carry the hash
-- word; pure and hash-specific rows share 'slhdsaCodec').
slhdsaCodecFor :: SlhdsaRecipe -> ParameterCodec
slhdsaCodecFor r = case rslMode r of
  SlhDsaGeneric -> slhdsaPrehashCodec
  _ -> slhdsaCodec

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
hedgeOfWord :: Int -> Maybe SlhdsaHedge
hedgeOfWord 0 = Just SlhPreferred
hedgeOfWord 1 = Just SlhRequired
hedgeOfWord 2 = Just SlhDeterministic
hedgeOfWord _ = Nothing

-- | The canonical word for a hedge variant.
wordOfHedge :: SlhdsaHedge -> Int
wordOfHedge SlhPreferred = 0
wordOfHedge SlhRequired = 1
wordOfHedge SlhDeterministic = 2

-- | Encode SLH-DSA parameters (total; validation is strict): the
-- hedge word (0/1/2) plus the length-prefixed context string.
encodeSlhdsaParams :: SlhdsaHedge -> ByteString -> ByteString
encodeSlhdsaParams hedge ctx =
  encodeWord64 (wordOfHedge hedge)
    <> encodeWord64 (BS.length ctx) <> ctx

-- | Decode SLH-DSA parameters: empty decodes to the default
-- (preferred, empty context - the struct is optional, so
-- missing parameters mean pure, never refusal); truncation,
-- overrun lengths, non-0/1/2 hedge words, and trailing bytes
-- all fail (never a crash, never a partial read).
decodeSlhdsaParams :: ByteString -> Maybe (SlhdsaHedge, ByteString)
decodeSlhdsaParams bs
  | BS.null bs = Just (SlhPreferred, BS.empty)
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
encodeSlhdsaPrehashParams :: SlhdsaHedge -> ByteString -> Word64 -> ByteString
encodeSlhdsaPrehashParams hedge ctx hashId =
  encodeSlhdsaParams hedge ctx <> encodeWord64 (fromIntegral hashId)

-- | Decode generic pre-hash parameters: the struct is REQUIRED
-- (no parameter means no hash function, so empty never
-- decodes); truncation, overrun lengths, non-0/1/2 hedge
-- words, and trailing bytes all fail (never a crash, never a
-- partial read). Unknown hash ids decode structurally (the
-- 'Word64' rides through) and refuse at 'slhdsaParamsValid',
-- so the decoder stays total over well-formed images.
decodeSlhdsaPrehashParams :: ByteString -> Maybe (SlhdsaHedge, ByteString, Word64)
decodeSlhdsaPrehashParams bs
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

-- | SLH-DSA parameter validation: any hedge variant with a
-- context of at most 255 bytes (the FIPS 205 bound). Pure and
-- hash-specific rows accept missing parameters (empty decodes
-- to the default); the generic row requires its struct and a
-- hash id naming one of the ten pre-hash digests. Overlong
-- contexts, unmapped hedge words, and off-table hash ids are
-- honest refusals -- validated here, never reaching the provider.
slhdsaParamsValid :: SlhdsaRecipe -> ByteString -> Bool
slhdsaParamsValid r params = case rslMode r of
  SlhDsaGeneric -> case decodeSlhdsaPrehashParams params of
    Just (_, ctx, hashId) ->
      BS.length ctx <= 255 && isJust (prehashOfCkm hashId)
    Nothing -> False
  _ -> case decodeSlhdsaParams params of
    Just (_, ctx) -> BS.length ctx <= 255
    Nothing -> False

-- | The covered mechanisms: pure, the generic pre-hash row,
-- and the 10 hash-specific variants (spec Table 294 order).
slhdsaRecipes :: [SlhdsaRecipe]
slhdsaRecipes =
  [ SlhdsaRecipe "CKM_SLH_DSA" SlhDsaPure
  , SlhdsaRecipe "CKM_HASH_SLH_DSA" SlhDsaGeneric
  , SlhdsaRecipe "CKM_HASH_SLH_DSA_SHA224" (SlhDsaHash PH_SHA224)
  , SlhdsaRecipe "CKM_HASH_SLH_DSA_SHA256" (SlhDsaHash PH_SHA256)
  , SlhdsaRecipe "CKM_HASH_SLH_DSA_SHA384" (SlhDsaHash PH_SHA384)
  , SlhdsaRecipe "CKM_HASH_SLH_DSA_SHA512" (SlhDsaHash PH_SHA512)
  , SlhdsaRecipe "CKM_HASH_SLH_DSA_SHA3_224" (SlhDsaHash PH_SHA3_224)
  , SlhdsaRecipe "CKM_HASH_SLH_DSA_SHA3_256" (SlhDsaHash PH_SHA3_256)
  , SlhdsaRecipe "CKM_HASH_SLH_DSA_SHA3_384" (SlhDsaHash PH_SHA3_384)
  , SlhdsaRecipe "CKM_HASH_SLH_DSA_SHA3_512" (SlhDsaHash PH_SHA3_512)
  , SlhdsaRecipe "CKM_HASH_SLH_DSA_SHAKE128" (SlhDsaHash PH_SHAKE128)
  , SlhdsaRecipe "CKM_HASH_SLH_DSA_SHAKE256" (SlhDsaHash PH_SHAKE256)
  ]

-- | Resolve a mechanism id to its SLH-DSA recipe, if covered.
slhdsaRecipeFor :: MechanismId -> Maybe SlhdsaRecipe
slhdsaRecipeFor mid =
  case [ r | r <- slhdsaRecipes
           , MechanismId (mustGeneratedId (rslName r)) == mid ] of
    (r : _) -> Just r
    [] -> Nothing

-- | The SLH-DSA set for DER key bytes: the first
-- 'Haskoki.Der.slhdsaTable' OID found as a substring, table order
-- (the ECDSA precedent: 'ecdsaCurveOfDer').
slhdsaLevelOfDer :: ByteString -> Maybe Text
slhdsaLevelOfDer der = case find hit slhdsaTable of
  Just (name, _, _, _, _, _) -> Just (TE.decodeUtf8 name)
  Nothing -> Nothing
  where
    hit (_, oid, _, _, _, _) = oid `BS.isInfixOf` der
