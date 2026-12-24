{- | ECDH recipe: the eighth shape-group recipe.

Two header mechanisms share the agreement parameter shape -
@ecdh-params\/1@: @kdf:u64be sharedLen:u64be shared pubLen:u64be
pub@. Only the null-KDF selector (code 0, @CKD_NULL@ semantics:
the raw x-coordinate secret at the curve's coordinate width) is
served; every other KDF selector names a deferred dimension and is
refused, never silently downgraded. Shared data is accepted and
ignored under the null KDF (documented). The cofactor flag comes
from the mechanism row, not the parameters.

Montgomery bases (@CKK_EC_MONTGOMERY@, X25519/X448) agree under
the plain mechanism only: the peer is the raw RFC 7748
u-coordinate at exactly the curve width, and the secret is the
curve-width agreement output. Cofactor derive over Montgomery
curves is a named gap (clamping already clears the cofactor and
the composed operation has no PKCS#11 definition).

This module owns the group's canonical codec, parameter
validation, secret-width rule, and mechanism table. Pure core only.

Consumers:

* 'Haskoki.Registry' builds the group's behavior descriptors from
  'ecdhCodecFor' (never a re-typed codec literal);
* 'Haskoki.Operation.Derive.planDerive' accepts ECDH frames via
  'ecdhRecipeFor' + 'ecdhParamsValid', capped by
  'ecdhSecretWidth';
* 'Haskoki.Engine.Driver.ecdhParamsFor' maps covered (mechanism,
  params) pairs to the backend 'EcdhSpec' plus the peer key;
  RecipeEcdhSpec pins the mapping against this table;
* the synthetic backend's per-agreement constructions and the
  libcrypto interop vectors execute the bindings pinned here
  (SyntheticSpec, OpenSSLSpec).

Deferred family members (not recipes, named gaps):
@CKM_ECMQV_DERIVE@ (absent from both pinned providers), and every
non-null ECDH KDF selector -- see mechanisms.json honesty notes.
(The three ECDH AES-wrap compositions are served:
'Haskoki.Recipe.WrapComp'.)
-}
{-# LANGUAGE OverloadedStrings #-}
module Haskoki.Recipe.Ecdh
  ( EcdhRecipe (..)
  , ecdhRecipes
  , ecdhRecipeFor
  , ecdhCodec
  , ecdhCodecFor
  , encodeEcdhParams
  , decodeEcdhParams
  , ecdhParamsValid
  , ecdhKdfStem
  , ecdhKdfServed
  , ecdhSecretWidth
  , ecdhSecretWidthMax
  , ecdhPeerWidth
  , ecdhBarePoint
  , curveWidthOfName
  , xdhCurveOfDer
  , xdhSecretWidth
  ) where

import Data.ByteString (ByteString)
import qualified Data.ByteString as BS
import Data.List (find)
import Data.Maybe (isJust)
import Data.Text (Text)
import qualified Data.Text.Encoding as TE

import Haskoki.Bytes (takeU64be, u64be)
import Haskoki.Der (curveTable, montgomeryTable, whole)
import Haskoki.Recipe.Ecdsa (ecdsaCurveOfDer)
import Haskoki.Registry.Generated (mustGeneratedId)
import Haskoki.Registry.Types (MechanismId (..), MechanismName, ParameterCodec (..))

-- | One ECDH recipe: the mechanism name and the cofactor flag
-- (@True@ for @CKM_ECDH1_COFACTOR_DERIVE@).
data EcdhRecipe = EcdhRecipe
  { rhName :: !MechanismName
  , rhCofactor :: !Bool
  } deriving (Eq, Show)

-- | The group's canonical parameter codec: the agreement frame
-- (KDF selector, shared data, peer public key).
ecdhCodec :: ParameterCodec
ecdhCodec = ParameterCodec "ecdh-params" 1

-- | The codec for one recipe row (uniform across the group).
ecdhCodecFor :: EcdhRecipe -> ParameterCodec
ecdhCodecFor _ = ecdhCodec

-- | Encode one 8-byte big-endian word.
encodeWord64 :: Int -> ByteString
encodeWord64 = u64be

-- | Decode one 8-byte big-endian word.
decodeWord64 :: ByteString -> Maybe Int
decodeWord64 bs = case takeU64be bs of
  Just (n, rest) | BS.null rest -> Just n
  _ -> Nothing

-- | Encode ECDH parameters (total; validation is strict).
encodeEcdhParams :: Int -> ByteString -> ByteString -> ByteString
encodeEcdhParams kdf shared peer =
  encodeWord64 kdf
    <> encodeWord64 (BS.length shared) <> shared
    <> encodeWord64 (BS.length peer) <> peer

-- | Decode ECDH parameters: truncation, overrun lengths, and
-- trailing bytes all fail (never a crash, never a partial read).
decodeEcdhParams :: ByteString -> Maybe (Int, ByteString, ByteString)
decodeEcdhParams bs = do
  let (w0, r0) = BS.splitAt 8 bs
      (w1, r1) = BS.splitAt 8 r0
  kdf <- decodeWord64 w0
  sLen <- decodeWord64 w1
  let (shared, r2) = BS.splitAt sLen r1
  if BS.length shared /= sLen
    then Nothing
    else do
      let (w3, r3) = BS.splitAt 8 r2
      pLen <- decodeWord64 w3
      let (peer, rest) = BS.splitAt pLen r3
      if BS.length peer /= pLen || not (BS.null rest)
        then Nothing
        else pure (kdf, shared, peer)

-- | The digest of an X9.63 KDF selector. The selector in the
-- frame is the @CKD_*@ value (@CKD_SHA*_KDF@ and
-- @CKD_SHA3_*_KDF@); code 0 is @CKD_NULL@ and has no digest.
ecdhKdfStem :: Int -> Maybe Text
ecdhKdfStem code = lookup code
  [ (0x02, "SHA_1"), (0x05, "SHA224"), (0x06, "SHA256")
  , (0x07, "SHA384"), (0x08, "SHA512"), (0x0a, "SHA3_224")
  , (0x0b, "SHA3_256"), (0x0c, "SHA3_384"), (0x0d, "SHA3_512")
  ]

-- | Is this KDF selector served?
ecdhKdfServed :: Int -> Bool
ecdhKdfServed code = code == 0 || isJust (ecdhKdfStem code)

-- | ECDH parameter validation: a served KDF selector with a
-- non-empty peer key. Shared data goes into the X9.63 KDF; under
-- the null KDF it is accepted and ignored. Every other selector is
-- refused.
ecdhParamsValid :: EcdhRecipe -> ByteString -> Bool
ecdhParamsValid _ params = case decodeEcdhParams params of
  Just (kdf, _, peer) -> ecdhKdfServed kdf && not (BS.null peer)
  _ -> False

-- | Coordinate width in bytes for a covered curve name
-- ('Nothing' for anything off-table).
curveWidthOfName :: Text -> Maybe Int
curveWidthOfName name = case find hit curveTable of
  Just (_, _, w, _) -> Just w
  Nothing -> Nothing
  where
    hit (n, _, _, _) = TE.encodeUtf8 name == n

-- | The maximum coordinate width over the covered curves (the
-- sect571 width): unscannable base material (synthetic opaque
-- bytes) plans against this so the planner never caps it lower;
-- the real backend refuses unscannable keys itself.
ecdhSecretWidthMax :: Int
ecdhSecretWidthMax = maximum [w | (_, _, w, _) <- curveTable]

-- | The Montgomery curve for DER key bytes: the first
-- 'Haskoki.Der.montgomeryTable' OID found as a substring, table
-- order (the ECDSA precedent: 'ecdsaCurveOfDer'). 'Nothing' for
-- Weierstrass, Edwards, opaque, or garbage bytes.
xdhCurveOfDer :: ByteString -> Maybe Text
xdhCurveOfDer der = case find hit montgomeryTable of
  Just (name, _, _) -> Just (TE.decodeUtf8 name)
  Nothing -> Nothing
  where
    hit (_, oid, _) = oid `BS.isInfixOf` der

-- | Coordinate width in bytes for a Montgomery curve name
-- ('Nothing' for anything off-table).
xdhWidthOfName :: Text -> Maybe Int
xdhWidthOfName name = case find hit montgomeryTable of
  Just (_, _, w) -> Just w
  Nothing -> Nothing
  where
    hit (n, _, _) = TE.encodeUtf8 name == n

-- | Raw-secret width in bytes for a Montgomery base-key
-- material: the curve's coordinate width when the DER curve OID
-- scans, else 'Nothing' (the caller falls back to the maximum
-- for unscannable opaque doubles - see 'ecdhSecretWidth').
xdhSecretWidth :: ByteString -> Maybe Int
xdhSecretWidth mat = xdhCurveOfDer mat >>= xdhWidthOfName

-- | Raw-secret width in bytes for a base-key material: the
-- Montgomery width when a Montgomery OID scans, else the
-- Weierstrass curve's coordinate width when its DER curve OID
-- scans, else the maximum (see 'ecdhSecretWidthMax').
ecdhSecretWidth :: ByteString -> Int
ecdhSecretWidth mat = case xdhSecretWidth mat of
  Just w -> w
  Nothing -> case ecdsaCurveOfDer mat >>= curveWidthOfName of
    Just w -> w
    Nothing -> ecdhSecretWidthMax

-- | Peer width for the agreement: the DER OID scan first (SPKI
-- peers resolve exactly), else the length of a raw point, either
-- uncompressed (@0x04 \|\| X \|\| Y@) or compressed
-- (@0x02@\/@0x03 \|\| X@). A bare length resolves a WIDTH, never a
-- curve: lengths collide across curves (65 bytes is P-256,
-- secp256k1, or brainpoolP256r1), so exact peer labels from bare
-- points are unknowable and the agreement gates on width equality
-- instead (the backend arbitrates on-curve membership natively).
ecdhPeerWidth :: ByteString -> Maybe Int
ecdhPeerWidth bs = case ecdsaCurveOfDer bs >>= curveWidthOfName of
  Just w -> Just w
  Nothing -> find (`isPointOfWidth` bs) [w | (_, _, w, _) <- curveTable]

-- | Is this a raw point of a curve with coordinate width @w@?
isPointOfWidth :: Int -> ByteString -> Bool
isPointOfWidth w bs = case BS.uncons bs of
  Just (0x04, rest) -> BS.length rest == 2 * w
  Just (form, rest) -> (form == 0x02 || form == 0x03) && BS.length rest == w
  Nothing -> False

-- | The peer value without its DER OCTET STRING wrapper (the form
-- @CKA_EC_POINT@ reads back), for a base of coordinate width @w@.
-- A raw point of that width stays as it is, since it also starts
-- with the OCTET STRING tag; so does everything else.
ecdhBarePoint :: Int -> ByteString -> ByteString
ecdhBarePoint w bs
  | isPointOfWidth w bs = bs
  | Just point <- whole 0x04 bs, isPointOfWidth w point = point
  | otherwise = bs

-- | Both covered mechanisms with their cofactor flags.
ecdhRecipes :: [EcdhRecipe]
ecdhRecipes =
  [ EcdhRecipe "CKM_ECDH1_DERIVE" False
  , EcdhRecipe "CKM_ECDH1_COFACTOR_DERIVE" True
  ]

-- | Resolve a mechanism id to its ECDH recipe, if covered.
ecdhRecipeFor :: MechanismId -> Maybe EcdhRecipe
ecdhRecipeFor mid =
  case [ r | r <- ecdhRecipes
           , MechanismId (mustGeneratedId (rhName r)) == mid ] of
    (r : _) -> Just r
    [] -> Nothing
