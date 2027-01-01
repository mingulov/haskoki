{- | Finite-field Diffie-Hellman recipe: the agreement shape-group recipe.

Two header mechanisms share the agreement parameter shape -
@dh-params\/1@: @kdf:u64be peerLen:u64be peer otherInfo@. The null-KDF
selector (code 0, @CKD_NULL@ semantics) gives the raw shared secret at
the prime's byte width and takes no other info; the X9.42 row also
serves the two functions of that standard, both with SHA-1.
The peer arrives as the bare big-endian public value (no DER
framing); range membership (@1 < y < p - 1@) is enforced by the
executing backend, which owns the prime.

This module owns the group's canonical codec, parameter
validation, secret-width rule, and mechanism table. Pure core only.

Consumers:

* 'Haskoki.Registry' builds the group's behavior descriptors from
  'dhCodecFor' (never a re-typed codec literal);
* 'Haskoki.Operation.Derive.planDerive' accepts DH frames via
  'dhRecipeFor' + 'dhParamsValid', capped by
  'dhSecretWidth';
* 'Haskoki.Engine.Driver.dhParamsFor' maps covered (mechanism,
  params) pairs to the backend 'DhSpec' plus the peer key;
  RecipeDhSpec pins the mapping against this table;
* the synthetic backend's per-agreement constructions and the
  libcrypto interop vectors execute the bindings pinned here
  (SyntheticSpec, OpenSSLSpec).

Family members without a recipe:
@CKM_X9_42_DH_HYBRID_DERIVE@ and @CKM_X9_42_MQV_DERIVE@
(multi-key agreements, no planner shape).
(Both DH parameter-generation rows are served.)
-}
{-# LANGUAGE OverloadedStrings #-}
module Haskoki.Recipe.Dh
  ( DhRecipe (..)
  , dhRecipes
  , dhRecipeFor
  , dhCodec
  , dhCodecFor
  , encodeDhParams
  , encodeDhKdfParams
  , dhKdf
  , decodeDhParams
  , dhParamsValid
  , dhSecretWidth
  , dhSecretWidthMax
  , dhPrimeWidthOfDer
  ) where

import Control.Applicative ((<|>))
import Control.Monad (guard)
import Data.ByteString (ByteString)
import qualified Data.ByteString as BS
import Data.Maybe (isJust)
import Data.Text (Text)
import Data.Word (Word64)

import Haskoki.Bytes (exactU64be, u64be)
import Haskoki.Attribute.Generated (mustKeyTypeId)
import Haskoki.Der (dhPkcs8Fields, dhSpkiFields, x942CounterAt)
import Haskoki.Recipe.Ecdh (KdfLayout (..))
import Haskoki.Recipe.Lookup (recipeLookup)
import Haskoki.Registry.Generated (mustGeneratedId)
import Haskoki.Registry.Types (MechanismId (..), MechanismName, ParameterCodec (..))

-- | One DH recipe: the mechanism name and its base key-type id
-- (@CKK_DH@ for the PKCS#3 row, @CKK_X9_42_DH@ for X9.42).
data DhRecipe = DhRecipe
  { dhName :: !MechanismName
  , dhKeyType :: !Word64
  } deriving (Eq, Show)

-- | The group's canonical parameter codec: the agreement frame
-- (KDF selector, peer public value).
dhCodec :: ParameterCodec
dhCodec = ParameterCodec "dh-params" 1

-- | The codec for one recipe row (uniform across the group).
dhCodecFor :: DhRecipe -> ParameterCodec
dhCodecFor _ = dhCodec

-- | Encode DH parameters (total; validation is strict).
encodeDhParams :: Int -> ByteString -> ByteString
encodeDhParams kdf peer = encodeDhKdfParams kdf peer BS.empty

-- | The same with the other info of a key derivation function.
encodeDhKdfParams :: Int -> ByteString -> ByteString -> ByteString
encodeDhKdfParams kdf peer other =
  u64be kdf <> u64be (BS.length peer) <> peer <> other

-- | Decode DH parameters: the selector, the peer and the other info.
-- Truncation and overrun lengths fail (never a crash, never a partial
-- read).
decodeDhParams :: ByteString -> Maybe (Int, ByteString, ByteString)
decodeDhParams bs = do
  let (w0, r0) = BS.splitAt 8 bs
      (w1, r1) = BS.splitAt 8 r0
  kdf <- exactU64be w0
  pLen <- exactU64be w1
  let (peer, other) = BS.splitAt pLen r1
  guard (pLen >= 0 && BS.length peer == pLen)
  pure (kdf, peer, other)

-- | The layout and the digest of an X9.42 function: @CKD_SHA1_KDF_ASN1@
-- with its @OtherInfo@ in DER, whose counter field it counts up, and
-- @CKD_SHA1_KDF_CONCATENATE@ with any bytes or none.
dhKdf :: Int -> ByteString -> Maybe (KdfLayout, Text)
dhKdf 0x03 other = (\at -> (CounterInInfo at, "SHA_1")) <$> x942CounterAt other
dhKdf 0x04 _ = Just (SecretFirst, "SHA_1")
dhKdf _ _ = Nothing

-- | DH parameter validation: a non-empty peer public value, and either
-- no function and no other info or, on the X9.42 row, one of 'dhKdf'.
dhParamsValid :: DhRecipe -> ByteString -> Bool
dhParamsValid r params = case decodeDhParams params of
  Just (kdf, peer, other) -> not (BS.null peer)
    && if kdf == 0 then BS.null other
       else dhName r == "CKM_X9_42_DH_DERIVE" && isJust (dhKdf kdf other)
  _ -> False

-- | Prime byte width of a DH key (PKCS#8 or SPKI), 'Nothing' for any
-- other DER. Serves the planner's width cap; the backend re-parses
-- authoritatively at execution.
dhPrimeWidthOfDer :: ByteString -> Maybe Int
dhPrimeWidthOfDer der = do
  (p, _, _, _) <- dhPkcs8Fields der <|> dhSpkiFields der
  pure (BS.length p)

-- | The maximum served prime width in bytes (4096 bits): the
-- planner cap for unscannable base material (synthetic opaque
-- bytes), so the planner never caps it lower; the real backend
-- refuses out-of-window primes itself.
dhSecretWidthMax :: Int
dhSecretWidthMax = 512

-- | Raw-secret width in bytes for a base-key material: the prime
-- width when the DER parameters scan, else the maximum (see
-- 'dhSecretWidthMax').
dhSecretWidth :: ByteString -> Int
dhSecretWidth mat = case dhPrimeWidthOfDer mat of
  Just w -> w
  Nothing -> dhSecretWidthMax

-- | Both covered mechanisms with their base key types.
dhRecipes :: [DhRecipe]
dhRecipes =
  [ DhRecipe "CKM_DH_PKCS_DERIVE" (mustKeyTypeId "CKK_DH")
  , DhRecipe "CKM_X9_42_DH_DERIVE" (mustKeyTypeId "CKK_X9_42_DH")
  ]

-- | Resolve a mechanism id to its DH recipe, if covered.
dhRecipeFor :: MechanismId -> Maybe DhRecipe
dhRecipeFor = recipeLookup mustGeneratedId dhName dhRecipes
