{- | RSA-X9.31 recipe: the X9.31-padding shape-group recipe.

Two header mechanisms with the empty parameter shape -
@no-params\/1@:

* @CKM_RSA_X9_31@ signs caller-hashed digests, bare or followed
  by the hash identifier byte as the standard describes the input
  (the digest length selects the hash: 20\/32\/48\/64 bytes map
  to SHA-1\/SHA-256\/SHA-384\/SHA-512; anything else refuses -
  the pinned provider has no hash id for it, proven by probe);
* @CKM_SHA1_RSA_X9_31@ hashes the message with SHA-1, then
  signs with X9.31 padding.

The provider needs the digest set before the pad mode
(@invalid x931 digest@ otherwise - the driver orders the
parameters accordingly). Signatures are deterministic
full-modulus blocks.

This module owns the group's canonical codec, parameter
validation, digest-length rule, and mechanism table. Pure core
only.

Consumers:

* 'Haskoki.Registry' builds the behavior descriptors from
  'rsaX931CodecFor' (never a re-typed codec literal);
* 'Haskoki.Operation.validateInit' enforces empty X9.31 parameters
  via 'rsaX931RecipeFor' + 'rsaX931ParamsValid';
* 'Haskoki.Engine.Driver.rsaX931SigFor' maps the covered
  (mechanism, params) pair to the backend
  'Haskoki.Engine.Backend.SigSpec'; RecipeRsaX931Spec pins the
  mapping;
* the synthetic backend's labeled construction and the libcrypto
  KATs execute the rule pinned here (SyntheticSpec,
  OpenSSLSpec).
-}
{-# LANGUAGE OverloadedStrings #-}
module Haskoki.Recipe.RsaX931
  ( RsaX931Recipe (..)
  , rsaX931Recipes
  , rsaX931RecipeFor
  , rsaX931Codec
  , rsaX931CodecFor
  , rsaX931ParamsValid
  , rsaX931DigestOfLen
  , x931Digests
  , rsaX931BareDigest
  , X931Refusal (..)
  , rsaX931RawRefusal
  ) where

import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import Data.Text (Text)

import Haskoki.Registry.Generated (mustGeneratedId)
import Haskoki.Registry.Types (MechanismId (..), MechanismName, ParameterCodec (..))

-- | One X9.31 recipe: the mechanism name (raw binds no digest -
-- the input length selects it; the SHA-1 row digests).
data RsaX931Recipe = RsaX931Recipe
  { rx931Name :: !MechanismName
  } deriving (Eq, Show)

-- | The group's canonical parameter codec: X9.31 takes NULL
-- mechanism parameters.
rsaX931Codec :: ParameterCodec
rsaX931Codec = ParameterCodec "no-params" 1

-- | The codec for one recipe row (uniform across the group).
rsaX931CodecFor :: RsaX931Recipe -> ParameterCodec
rsaX931CodecFor _ = rsaX931Codec

-- | X9.31 parameter validation: empty-only, every row.
rsaX931ParamsValid :: RsaX931Recipe -> ByteString -> Bool
rsaX931ParamsValid _ params = BS.null params

-- | Raw-input digest rule: the (length, stem) pairs the pinned
-- provider accepts (its X9.31 hash-id set, proven by probe;
-- SHA-224 and MD5 lengths are absent - they refuse).
x931Digests :: [(Int, Text)]
x931Digests =
  [ (20, "SHA1")
  , (32, "SHA256")
  , (48, "SHA384")
  , (64, "SHA512")
  ]

-- | The digest stem for a raw-input length, if servable.
rsaX931DigestOfLen :: Int -> Maybe Text
rsaX931DigestOfLen n = lookup n x931Digests

-- | Drop the hash identifier byte from a raw input that carries
-- the one matching its digest length (the provider appends it
-- again while padding). Anything else passes through untouched.
rsaX931BareDigest :: ByteString -> ByteString
rsaX931BareDigest input = case BS.unsnoc input of
  Just (digest, hashId)
    | lookup (BS.length digest) hashIds == Just hashId -> digest
  _ -> input
  where
    hashIds = [(20, 0x33), (32, 0x34), (48, 0x36), (64, 0x35)]

-- | Why the raw row cannot take an input.
data X931Refusal
  = X931BadLength
  | X931BadHashId
  deriving (Eq, Show)

-- | Judge a caller's input to @CKM_RSA_X9_31@: a digest of a served
-- width, bare or followed by its hash identifier. 'Nothing' for a
-- servable input and for every other mechanism.
rsaX931RawRefusal :: MechanismId -> ByteString -> Maybe X931Refusal
rsaX931RawRefusal mech input
  | fmap rx931Name (rsaX931RecipeFor mech) /= Just "CKM_RSA_X9_31" = Nothing
  | BS.length (rsaX931BareDigest input) `elem` widths = Nothing
  | (BS.length input - 1) `elem` widths = Just X931BadHashId
  | otherwise = Just X931BadLength
  where
    widths = [20, 32, 48, 64] :: [Int]

-- | The two covered mechanisms.
rsaX931Recipes :: [RsaX931Recipe]
rsaX931Recipes =
  [ RsaX931Recipe "CKM_RSA_X9_31"
  , RsaX931Recipe "CKM_SHA1_RSA_X9_31"
  ]

-- | Resolve a mechanism id to its X9.31 recipe, if covered.
rsaX931RecipeFor :: MechanismId -> Maybe RsaX931Recipe
rsaX931RecipeFor mid =
  case [ r | r <- rsaX931Recipes
           , MechanismId (mustGeneratedId (rx931Name r)) == mid ] of
    (r : _) -> Just r
    [] -> Nothing
