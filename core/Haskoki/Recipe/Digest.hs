{- | Digest-shape recipe: the first shape-group recipe.

Seventeen header mechanisms share the no-params digest shape: empty
mechanism parameters, one-shot plus multipart init\/update\/final,
and a fixed output width per algorithm. This module owns the group's
canonical codec, parameter validation, output widths, and mechanism
table. Pure core only.

Consumers:

* 'Haskoki.Registry' builds the group's behavior descriptors from
  'digestCodec' (never a re-typed codec literal);
* 'Haskoki.Operation.validateInit' refuses non-empty digest
  mechanism parameters via 'digestParamsValid';
* 'Haskoki.Engine.Driver.digestAlgFor' maps covered mechanisms to
  backend algorithms; RecipeDigestSpec pins the mapping against
  this table;
* the synthetic backend's per-algorithm widths and the libcrypto
  KATs execute the widths pinned here (SyntheticSpec, OpenSSLSpec).

Deferred family members (not recipes, named gaps): @CKM_SHA512_T@
(no general-t digest in either pinned provider, unsupported --
see mechanisms.json honesty notes), @CKM_MD2@ and
@CKM_RIPEMD128@ (no EVP in either pinned provider),
@CKM_GOSTR3411@ (absent from the pinned default and legacy
providers), @CKM_FASTHASH@ (vendor mechanism, no
public algorithm). The @CKM_BLAKE2B_*@ widths are covered as native
nn-parameterized BLAKE2b (the provider's @size@ context parameter;
GAP-BLAKE2B closed: slicing is never used).
-}
{-# LANGUAGE OverloadedStrings #-}
module Haskoki.Recipe.Digest
  ( DigestRecipe (..)
  , digestRecipes
  , digestRecipeFor
  , digestCodec
  , digestParamsValid
  , digestStem
  , digestWidth
  , rsaHashes
  , rsaHashCode
  , rsaHashOfCode
  ) where

import Data.ByteString (ByteString)
import qualified Data.ByteString as BS
import qualified Data.Map.Strict as Map
import Data.Text (Text)
import qualified Data.Text as T
import Data.Tuple (swap)

import Haskoki.Recipe.Lookup (recipeLookup)
import Haskoki.Registry.Generated (mustGeneratedId)
import Haskoki.Registry.Types (MechanismId (..), MechanismName, ParameterCodec (..))

-- | One digest recipe: the mechanism name and its fixed output width
-- in bytes. Ids resolve through the generated table, never hand-typed.
data DigestRecipe = DigestRecipe
  { drName :: !MechanismName
  , drOutLen :: !Int
  } deriving (Eq, Show)

-- | The group's canonical parameter codec: digest mechanisms take
-- empty mechanism parameters.
digestCodec :: ParameterCodec
digestCodec = ParameterCodec "no-params" 1

-- | Digest parameter validation: only empty parameters are valid.
digestParamsValid :: ByteString -> Bool
digestParamsValid = BS.null

-- | All seventeen covered mechanisms with their output widths.
-- The BLAKE2B-160\/256\/384 rows are native nn-parameterized
-- BLAKE2b (nn = 20\/32\/48), never truncated BLAKE2b-512.
digestRecipes :: [DigestRecipe]
digestRecipes =
  [ DigestRecipe "CKM_BLAKE2B_512" 64
  , DigestRecipe "CKM_BLAKE2B_160" 20
  , DigestRecipe "CKM_BLAKE2B_256" 32
  , DigestRecipe "CKM_BLAKE2B_384" 48
  , DigestRecipe "CKM_SHA224" 28
  , DigestRecipe "CKM_SHA256" 32
  , DigestRecipe "CKM_SHA384" 48
  , DigestRecipe "CKM_SHA512" 64
  , DigestRecipe "CKM_SHA512_224" 28
  , DigestRecipe "CKM_SHA512_256" 32
  , DigestRecipe "CKM_SHA3_224" 28
  , DigestRecipe "CKM_SHA3_256" 32
  , DigestRecipe "CKM_SHA3_384" 48
  , DigestRecipe "CKM_SHA3_512" 64
  , DigestRecipe "CKM_SHA_1" 20
  , DigestRecipe "CKM_MD5" 16
  , DigestRecipe "CKM_RIPEMD160" 20
  ]

-- | Resolve a mechanism id to its digest recipe, if covered.
digestRecipeFor :: MechanismId -> Maybe DigestRecipe
digestRecipeFor = recipeLookup mustGeneratedId drName digestRecipes

-- | The short name of a digest (@SHA3_256@): what the other recipes, the
-- parameter frames and the engine driver call it.
digestStem :: DigestRecipe -> Text
digestStem = T.drop 4 . drName

-- | The output width in bytes of the digest with this short name, for
-- everything that is as long as a digest: HMAC tags, derived keys, salts
-- and message representatives.
digestWidth :: Text -> Maybe Int
digestWidth = (`Map.lookup` widths)
  where widths = Map.fromList [(digestStem r, drOutLen r) | r <- digestRecipes]

-- | The codes that the OAEP and PSS parameter frames use for a hash.
rsaHashes :: [(Text, Int)]
rsaHashes = zip
  [ "MD5", "SHA_1", "SHA224", "SHA256", "SHA384", "SHA512"
  , "SHA3_224", "SHA3_256", "SHA3_384", "SHA3_512", "RIPEMD160"
  , "SHA512_224", "SHA512_256" ] [1 ..]

rsaHashCode :: Text -> Maybe Int
rsaHashCode = (`lookup` rsaHashes)

rsaHashOfCode :: Int -> Maybe Text
rsaHashOfCode = (`lookup` map swap rsaHashes)
