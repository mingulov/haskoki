{- | Finite-field Diffie-Hellman recipe: the agreement shape-group recipe.

Two header mechanisms share the agreement parameter shape -
@dh-params\/1@: @kdf:u64be peerLen:u64be peer@. Only the null-KDF
selector (code 0, @CKD_NULL@ semantics: the raw shared secret at
the prime's byte width) is served; every other KDF selector names
a deferred dimension and is refused, never silently downgraded.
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

Deferred family members (not recipes, named gaps):
@CKM_X9_42_DH_HYBRID_DERIVE@ and @CKM_X9_42_MQV_DERIVE@
(multi-key agreements, no planner shape), and every non-null
DH KDF selector -- see mechanisms.json honesty notes.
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
  , decodeDhParams
  , dhParamsValid
  , dhSecretWidth
  , dhSecretWidthMax
  , dhPrimeWidthOfDer
  ) where

import Control.Applicative ((<|>))
import Data.ByteString (ByteString)
import qualified Data.ByteString as BS
import Data.Word (Word64)

import Haskoki.Bytes (exactU64be, u64be)
import Haskoki.Attribute.Generated (mustKeyTypeId)
import Haskoki.Der (dhPkcs8Fields, dhSpkiFields)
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
encodeDhParams kdf peer =
  u64be kdf <> u64be (BS.length peer) <> peer

-- | Decode DH parameters: truncation, overrun lengths, and
-- trailing bytes all fail (never a crash, never a partial read).
decodeDhParams :: ByteString -> Maybe (Int, ByteString)
decodeDhParams bs = do
  let (w0, r0) = BS.splitAt 8 bs
      (w1, r1) = BS.splitAt 8 r0
  kdf <- exactU64be w0
  pLen <- exactU64be w1
  let (peer, rest) = BS.splitAt pLen r1
  if BS.length peer /= pLen || not (BS.null rest)
    then Nothing
    else pure (kdf, peer)

-- | DH parameter validation: the null-KDF selector (code 0) with
-- a non-empty peer public value. Every nonzero KDF selector is
-- refused (deferred dimension, named in the mechanisms.json
-- honesty notes).
dhParamsValid :: DhRecipe -> ByteString -> Bool
dhParamsValid _ params = case decodeDhParams params of
  Just (0, peer) -> not (BS.null peer)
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
dhRecipeFor mid =
  case [ r | r <- dhRecipes
           , MechanismId (mustGeneratedId (dhName r)) == mid ] of
    (r : _) -> Just r
    [] -> Nothing
