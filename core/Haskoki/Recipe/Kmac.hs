{- | KMAC-shape recipe: the experimental fixed-output group.

The two enabled experimental mechanisms (@CKM_KMAC128@/@CKM_KMAC256@,
NIST SP 800-185 over cSHAKE) share one parameter shape over
@CK_KMAC_PARAMS@: the params-carried key handle, the exact tag
length in bytes, and the customization string. This module owns
the group's canonical codec, parameter validation, output
lengths, and mechanism table. Pure core only.

The @kmac-params\/1@ codec frames @(hKey, macLength, customization)@
as big-endian words over a length-prefixed customization blob.
Validation enforces the reconciled contract
(@spec/experimental.json@: params handle equals the init handle,
checked by the operation planner against the call's key, which
this pure frame cannot see; length @1..256@; customization at
most 'maxKmacCustom' bytes). Zero length selects XOF mode and is
refused: no XOF calls exist. The key-length recommendation (at
least the strength) stays advisory; eligibility is the key type
(@CKK_KMAC@ or @CKK_GENERIC_SECRET@, see the key matrix).

Consumers:

* 'Haskoki.Registry.Experimental' builds the group's behavior
  descriptors from 'kmacCodecFor' (never a re-typed codec literal);
* 'Haskoki.Operation.validateInit' enforces per-mechanism KMAC
  parameters via 'kmacRecipeFor' + 'kmacParamsValid' and the
  params/init handle equality via 'kmacParamsKey';
* 'Haskoki.Engine.Driver.kmacSpecFor' maps covered (mechanism,
  params) pairs to backend 'Haskoki.Engine.Backend.MacSpec's;
  RecipeKmacSpec pins the mapping against this table;
* the synthetic backend's per-row widths and the libcrypto KATs
  execute the lengths pinned here (SyntheticSpec, OpenSSLSpec).

Deferred family members (not recipes, named gaps):
@CKM_SHAKE_128@/@CKM_SHAKE_256@ (XOF calls only, no length carrier
on classic calls) and variable-output KMAC (zero length).
-}
{-# LANGUAGE OverloadedStrings #-}
module Haskoki.Recipe.Kmac
  ( KmacRecipe (..)
  , kmacRecipes
  , kmacRecipeFor
  , kmacCodec
  , kmacCodecFor
  , encodeKmacParams
  , decodeKmacParams
  , kmacParamsValid
  , kmacParamsKey
  , minKmacOut
  , maxKmacOut
  , maxKmacCustom
  , minKmacKey
  , maxKmacKey
  , kmacKeyLenValid
  ) where

import Data.ByteString (ByteString)
import qualified Data.ByteString as BS
import Data.Word (Word64)

import Haskoki.Bytes (takeU64be, u64be)
import Haskoki.Registry.Experimental.Generated (mustExperimentalId)
import Haskoki.Registry.Types (MechanismId (..), MechanismName, ParameterCodec (..))

-- | One KMAC recipe: the mechanism name and its strength in bits.
data KmacRecipe = KmacRecipe
  { krName :: !MechanismName
  , krStrength :: !Int
  } deriving (Eq, Show)

-- | Output-length bounds in bytes: 1..256. Zero selects XOF mode
-- (refused); above 256 is the token restriction (the chapter
-- requires at least 16..256 and lets the token restrict the rest).
minKmacOut :: Int
minKmacOut = 1

maxKmacOut :: Int
maxKmacOut = 256

-- | Customization-string ceiling in bytes: the pinned backend
-- (OpenSSL 4.1.1 EVP_MAC) refuses more at init time.
maxKmacCustom :: Int
maxKmacCustom = 512

-- | Key-length bounds in bytes: the pinned backend serves only
-- this range (probed: 3 fails, 4 works, 512 works, 513 fails).
minKmacKey :: Int
minKmacKey = 4

maxKmacKey :: Int
maxKmacKey = 512

-- | Whether a key of this byte length runs on the pinned backend.
kmacKeyLenValid :: Int -> Bool
kmacKeyLenValid n = n >= minKmacKey && n <= maxKmacKey

-- | The KMAC frame codec.
kmacCodec :: ParameterCodec
kmacCodec = ParameterCodec "kmac-params" 1

-- | The codec rides every recipe row.
kmacCodecFor :: KmacRecipe -> ParameterCodec
kmacCodecFor _ = kmacCodec

-- | Encode the canonical frame: the params-carried key handle, the
-- exact tag length, and the length-prefixed customization string.
encodeKmacParams :: Word64 -> Int -> ByteString -> ByteString
encodeKmacParams hKey macLen custom =
  u64be (fromIntegral hKey)
    <> u64be macLen
    <> u64be (BS.length custom)
    <> custom

-- | Decode the canonical frame ('Nothing' on truncation, trailing
-- bytes, or over-ceiling material).
decodeKmacParams :: ByteString -> Maybe (Word64, Int, ByteString)
decodeKmacParams bs = do
  (hKeyN, r0) <- takeU64be bs
  (macLen, r1) <- takeU64be r0
  (customLen, r2) <- takeU64be r1
  if customLen < 0 || customLen > BS.length r2
    then Nothing
    else
      let (custom, rest) = BS.splitAt customLen r2
      in if not (BS.null rest)
        then Nothing
        else if BS.length custom > maxKmacCustom
          then Nothing
          else Just (fromIntegral hKeyN, macLen, custom)

-- | Frame validation: the length matrix (@1..256@; zero and
-- over-max refuse) over a well-formed frame. The params/init
-- handle equality is judged by the operation planner (which sees
-- the call's key) via 'kmacParamsKey', never here.
kmacParamsValid :: KmacRecipe -> ByteString -> Bool
kmacParamsValid _ bs = case decodeKmacParams bs of
  Nothing -> False
  Just (_, macLen, _)
    | macLen < minKmacOut -> False
    | macLen > maxKmacOut -> False
    | otherwise -> True

-- | The params-carried key handle ('Nothing' on a malformed frame).
kmacParamsKey :: ByteString -> Maybe Word64
kmacParamsKey bs = case decodeKmacParams bs of
  Nothing -> Nothing
  Just (hKey, _, _) -> Just hKey

-- | The two covered mechanisms.
kmacRecipes :: [KmacRecipe]
kmacRecipes =
  [ KmacRecipe "CKM_KMAC128" 128
  , KmacRecipe "CKM_KMAC256" 256
  ]

-- | Resolve a mechanism id to its KMAC recipe, if covered.
kmacRecipeFor :: MechanismId -> Maybe KmacRecipe
kmacRecipeFor mid =
  case [ r | r <- kmacRecipes
           , MechanismId (mustExperimentalId (krName r)) == mid ] of
    (r : _) -> Just r
    [] -> Nothing
