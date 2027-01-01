{- | Haskoki.Der.Classical: RSA, EC, DSA, DH, EdDSA and Montgomery DER codecs.
-}
{-# LANGUAGE OverloadedStrings #-}
module Haskoki.Der.Classical
  ( rsaPrivateDer
  , rsaPublicDer
  , rsaSpkiFields
  , ecPrivateDer
  , ecPublicDer
  , dsaParamsDer
  , dsaPrivateDer
  , dsaPublicDer
  , parseDsaParams
  , dsaSpkiFields
  , dsaPkcs8Fields
  , dhParamsDer
  , dhParamsDerQ
  , dhPrivateDer
  , dhPublicDer
  , dhPrivateDerQ
  , dhPublicDerQ
  , parseDhParams
  , dhSpkiFields
  , dhPkcs8Fields
  , eddsaPrivateDer
  , eddsaPublicDer
  , eddsaSpkiFields
  , eddsaPkcs8Fields
  , unwrapEcPoint
  , otherEcPointForm
  , unwrapEdwardsPoint
  , edwardsPointOnCurve
  , unwrapMontgomeryPoint
  , curveOidOfParams
  , curveCoordLen
  , curveOrderLen
  , curveOrderOfOid
  , curveNameOfOid
  , curveTable
  , namesCurve
  , edwardsTable
  , edwardsOidOfParams
  , edwardsNameOfOid
  , edwardsWidthsOfParams
  , montgomeryTable
  , montgomeryOidOfParams
  , montgomeryNameOfOid
  , ecParamsNameOfOid
  , curveNameOf
  , montgomeryWidthOfParams
  , montgomeryPrivateDer
  , montgomeryPublicDer
  , montgomerySpkiFields
  , montgomeryPkcs8Fields
  , coveredCurveNames
  , edwardsCurveNames
  , montgomeryCurveNames
  , primeCurveBits
  , RsaCrt (..)
  , parseRsaPrivate
  , parseRsaPublic
  , rsaDerModulusBytes
  , spkiPoint
  , ecSpkiFields
  , ecPkcs8HasPub
  , ecPkcs8Fields
  , ecSec1HasPub
  , sec1Scalar
  ) where


import Control.Monad (guard)
import Data.ByteString (ByteString)
import qualified Data.ByteString as BS
import qualified Data.ByteString.Char8 as BC8
import Data.List (find)
import Data.Maybe (isJust)

import Haskoki.Der.Primitives

-- Curves

-- | The covered curve table: engine name, DER OID (tag included),
-- coordinate width in bytes. The single source of truth both
-- lookups below derive from (pinned against the oracle's OID table
-- by KeyImportSpec, and against the FFI wire mapping).
--
-- Coverage is deliberately maximal: every curve the oracle collects
-- legs for, including the groups below that production deployments
-- should treat with suspicion. Sub-224-bit curves offer below
-- 112-bit security and binary curves are legacy-only; both ride
-- here exactly so the oracle's wycheproof legs execute instead of
-- skipping, never as a recommendation to deploy them.
-- | (name, DER OID, coordinate width, group-order width), all in
-- bytes. The two widths differ on five curves: the wider-order
-- secp160r1/r2/k1 (21 against 20) and secp224k1 (29 against 28),
-- and the narrower-order sect409k1 (51 against 52). Coordinate
-- width sizes field elements (points, ECDH secrets); order width
-- sizes scalars and raw signatures (SEC1 section 2.3.6, PKCS#11 section 6.3.1
-- nLen). Order widths are provider-witnessed: the sign-width
-- battery emits them against the pinned libcrypto.
curveTable :: [(ByteString, ByteString, Int, Int)]
curveTable =
  -- NIST prime curves (the original set).
  [ ("P-256", BS.pack [0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07], 32, 32)
  , ("P-384", BS.pack [0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x22], 48, 48)
  , ("P-521", BS.pack [0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x23], 66, 66)
  -- SEC prime curves at 224 bits and above.
  , ("secp224r1", BS.pack [0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x21], 28, 28)
  , ("secp224k1", BS.pack [0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x20], 28, 29)
  , ("secp256k1", BS.pack [0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x0A], 32, 32)
  -- Weak sub-224-bit curves: maximal-coverage rows only (see above).
  , ("secp192r1", BS.pack [0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x01], 24, 24)
  , ("secp192k1", BS.pack [0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x1F], 24, 24)
  , ("secp160r1", BS.pack [0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x08], 20, 21)
  , ("secp160r2", BS.pack [0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x1E], 20, 21)
  , ("secp160k1", BS.pack [0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x09], 20, 21)
  -- Brainpool prime curves (RFC 5639; the P224r1 tail byte is 0x05 -
  -- 0x0C would be the twisted variant, which is NOT covered).
  , ("brainpoolP224r1", BS.pack [0x06, 0x09, 0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x05], 28, 28)
  , ("brainpoolP256r1", BS.pack [0x06, 0x09, 0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x07], 32, 32)
  , ("brainpoolP320r1", BS.pack [0x06, 0x09, 0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x09], 40, 40)
  , ("brainpoolP384r1", BS.pack [0x06, 0x09, 0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0B], 48, 48)
  , ("brainpoolP512r1", BS.pack [0x06, 0x09, 0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0D], 64, 64)
  -- Binary curves: maximal-coverage rows only (see above).
  , ("sect283k1", BS.pack [0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x10], 36, 36)
  , ("sect283r1", BS.pack [0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x11], 36, 36)
  , ("sect409k1", BS.pack [0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x24], 52, 51)
  , ("sect409r1", BS.pack [0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x25], 52, 52)
  , ("sect571k1", BS.pack [0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x26], 72, 72)
  , ("sect571r1", BS.pack [0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x27], 72, 72)
  ]

-- | Edwards curves served by the EdDSA recipe: (name, DER OID,
-- seed width, signature width). Kept separate from 'curveTable'
-- (Weierstrass ECDSA/ECDH must never resolve an Edwards OID).
edwardsTable :: [(ByteString, ByteString, Int, Int)]
edwardsTable =
  [ ("Ed25519", BS.pack [0x06, 0x03, 0x2B, 0x65, 0x70], 32, 64)
  , ("Ed448", BS.pack [0x06, 0x03, 0x2B, 0x65, 0x71], 57, 114)
  ]

-- | Montgomery curves served by the ECDH recipe: (name, DER OID,
-- coordinate width). Kept separate from 'curveTable' and
-- 'edwardsTable' (Weierstrass ECDSA/ECDH and EdDSA must never
-- resolve a Montgomery OID). OIDs are RFC 8410 1.3.101.110/111.
montgomeryTable :: [(ByteString, ByteString, Int)]
montgomeryTable =
  [ ("X25519", BS.pack [0x06, 0x03, 0x2B, 0x65, 0x6E], 32)
  , ("X448", BS.pack [0x06, 0x03, 0x2B, 0x65, 0x6F], 56)
  ]

-- | Covered engine curve names (the 'curveTable' name column).
coveredCurveNames :: [String]
coveredCurveNames = [BC8.unpack n | (n, _, _, _) <- curveTable]

-- | Served Edwards engine names (the 'edwardsTable' name column).
edwardsCurveNames :: [String]
edwardsCurveNames = [BC8.unpack n | (n, _, _, _) <- edwardsTable]

-- | Served Montgomery engine names (the 'montgomeryTable' name column).
montgomeryCurveNames :: [String]
montgomeryCurveNames = [BC8.unpack n | (n, _, _) <- montgomeryTable]

-- | The prime curves of 'curveTable' as (engine name, field size in
-- bits): everything but the binary @sect*@ rows, in table order. A
-- device simulation allows generation on a subset of these (the live
-- @gen_ec_curves@ setting); the field size is what
-- @C_GetMechanismInfo@ reports. The sizes are not derivable from the
-- table widths (P-521 spans 66 bytes for 521 bits), so they are
-- written out; the name set is pinned against 'curveTable' by
-- LiveSpec.
primeCurveBits :: [(ByteString, Int)]
primeCurveBits =
  [ ("P-256", 256)
  , ("P-384", 384)
  , ("P-521", 521)
  , ("secp224r1", 224)
  , ("secp224k1", 224)
  , ("secp256k1", 256)
  , ("secp192r1", 192)
  , ("secp192k1", 192)
  , ("secp160r1", 160)
  , ("secp160r2", 160)
  , ("secp160k1", 160)
  , ("brainpoolP224r1", 224)
  , ("brainpoolP256r1", 256)
  , ("brainpoolP320r1", 320)
  , ("brainpoolP384r1", 384)
  , ("brainpoolP512r1", 512)
  ]

-- | Resolve engine curve names (@"P-256"@, ...) or raw DER OIDs to the
-- DER OID. Anything else is unsupported ('Nothing'). The OID table
-- must agree with 'ecParamsToWire' (pinned by KeyImportSpec).
curveOidOfParams :: ByteString -> Maybe ByteString
curveOidOfParams bs = case find hit curveTable of
  Just (_, oid, _, _) -> Just oid
  Nothing -> Nothing
  where
    hit (name, oid, _, _) = bs == name || bs == oid

-- | Coordinate length in bytes for a DER curve OID.
curveCoordLen :: ByteString -> Maybe Int
curveCoordLen oid = case find hit curveTable of
  Just (_, _, w, _) -> Just w
  Nothing -> Nothing
  where
    hit (_, o, _, _) = oid == o

-- | Group-order length in bytes for a DER curve OID (scalar and
-- raw-signature width; SEC1 section 2.3.6, PKCS#11 section 6.3.1 nLen).
curveOrderLen :: ByteString -> Maybe Int
curveOrderLen oid = case find hit curveTable of
  Just (_, _, _, w) -> Just w
  Nothing -> Nothing
  where
    hit (_, o, _, _) = oid == o

-- | Group-order values by DER curve OID (big-endian, exact
-- order-byte length, no leading zeros except the width the order
-- needs). Measured from the pinned libcrypto
-- (EC_GROUP_get_order per curveTable name; re-measure on every
-- OpenSSL repin -- re-measured identical 4.0.2 to 4.1.0 on
-- 2026-11-24; see the sign-width battery, which emits these
-- widths). Used only for scalar range validation (1 <= d < n);
-- widths stay in 'curveTable'.
curveOrderValues :: [(ByteString, ByteString)]
curveOrderValues =
  [ (BS.pack [0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07], BS.pack [0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51])
  , (BS.pack [0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x22], BS.pack [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xC7, 0x63, 0x4D, 0x81, 0xF4, 0x37, 0x2D, 0xDF, 0x58, 0x1A, 0x0D, 0xB2, 0x48, 0xB0, 0xA7, 0x7A, 0xEC, 0xEC, 0x19, 0x6A, 0xCC, 0xC5, 0x29, 0x73])
  , (BS.pack [0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x23], BS.pack [0x01, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFA, 0x51, 0x86, 0x87, 0x83, 0xBF, 0x2F, 0x96, 0x6B, 0x7F, 0xCC, 0x01, 0x48, 0xF7, 0x09, 0xA5, 0xD0, 0x3B, 0xB5, 0xC9, 0xB8, 0x89, 0x9C, 0x47, 0xAE, 0xBB, 0x6F, 0xB7, 0x1E, 0x91, 0x38, 0x64, 0x09])
  , (BS.pack [0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x21], BS.pack [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x16, 0xA2, 0xE0, 0xB8, 0xF0, 0x3E, 0x13, 0xDD, 0x29, 0x45, 0x5C, 0x5C, 0x2A, 0x3D])
  , (BS.pack [0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x20], BS.pack [0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0xDC, 0xE8, 0xD2, 0xEC, 0x61, 0x84, 0xCA, 0xF0, 0xA9, 0x71, 0x76, 0x9F, 0xB1, 0xF7])
  , (BS.pack [0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x0A], BS.pack [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE, 0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B, 0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36, 0x41, 0x41])
  , (BS.pack [0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x01], BS.pack [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x99, 0xDE, 0xF8, 0x36, 0x14, 0x6B, 0xC9, 0xB1, 0xB4, 0xD2, 0x28, 0x31])
  , (BS.pack [0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x1F], BS.pack [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE, 0x26, 0xF2, 0xFC, 0x17, 0x0F, 0x69, 0x46, 0x6A, 0x74, 0xDE, 0xFD, 0x8D])
  , (BS.pack [0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x08], BS.pack [0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0xF4, 0xC8, 0xF9, 0x27, 0xAE, 0xD3, 0xCA, 0x75, 0x22, 0x57])
  , (BS.pack [0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x1E], BS.pack [0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x35, 0x1E, 0xE7, 0x86, 0xA8, 0x18, 0xF3, 0xA1, 0xA1, 0x6B])
  , (BS.pack [0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x09], BS.pack [0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0xB8, 0xFA, 0x16, 0xDF, 0xAB, 0x9A, 0xCA, 0x16, 0xB6, 0xB3])
  , (BS.pack [0x06, 0x09, 0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x05], BS.pack [0xD7, 0xC1, 0x34, 0xAA, 0x26, 0x43, 0x66, 0x86, 0x2A, 0x18, 0x30, 0x25, 0x75, 0xD0, 0xFB, 0x98, 0xD1, 0x16, 0xBC, 0x4B, 0x6D, 0xDE, 0xBC, 0xA3, 0xA5, 0xA7, 0x93, 0x9F])
  , (BS.pack [0x06, 0x09, 0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x07], BS.pack [0xA9, 0xFB, 0x57, 0xDB, 0xA1, 0xEE, 0xA9, 0xBC, 0x3E, 0x66, 0x0A, 0x90, 0x9D, 0x83, 0x8D, 0x71, 0x8C, 0x39, 0x7A, 0xA3, 0xB5, 0x61, 0xA6, 0xF7, 0x90, 0x1E, 0x0E, 0x82, 0x97, 0x48, 0x56, 0xA7])
  , (BS.pack [0x06, 0x09, 0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x09], BS.pack [0xD3, 0x5E, 0x47, 0x20, 0x36, 0xBC, 0x4F, 0xB7, 0xE1, 0x3C, 0x78, 0x5E, 0xD2, 0x01, 0xE0, 0x65, 0xF9, 0x8F, 0xCF, 0xA5, 0xB6, 0x8F, 0x12, 0xA3, 0x2D, 0x48, 0x2E, 0xC7, 0xEE, 0x86, 0x58, 0xE9, 0x86, 0x91, 0x55, 0x5B, 0x44, 0xC5, 0x93, 0x11])
  , (BS.pack [0x06, 0x09, 0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0B], BS.pack [0x8C, 0xB9, 0x1E, 0x82, 0xA3, 0x38, 0x6D, 0x28, 0x0F, 0x5D, 0x6F, 0x7E, 0x50, 0xE6, 0x41, 0xDF, 0x15, 0x2F, 0x71, 0x09, 0xED, 0x54, 0x56, 0xB3, 0x1F, 0x16, 0x6E, 0x6C, 0xAC, 0x04, 0x25, 0xA7, 0xCF, 0x3A, 0xB6, 0xAF, 0x6B, 0x7F, 0xC3, 0x10, 0x3B, 0x88, 0x32, 0x02, 0xE9, 0x04, 0x65, 0x65])
  , (BS.pack [0x06, 0x09, 0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0D], BS.pack [0xAA, 0xDD, 0x9D, 0xB8, 0xDB, 0xE9, 0xC4, 0x8B, 0x3F, 0xD4, 0xE6, 0xAE, 0x33, 0xC9, 0xFC, 0x07, 0xCB, 0x30, 0x8D, 0xB3, 0xB3, 0xC9, 0xD2, 0x0E, 0xD6, 0x63, 0x9C, 0xCA, 0x70, 0x33, 0x08, 0x70, 0x55, 0x3E, 0x5C, 0x41, 0x4C, 0xA9, 0x26, 0x19, 0x41, 0x86, 0x61, 0x19, 0x7F, 0xAC, 0x10, 0x47, 0x1D, 0xB1, 0xD3, 0x81, 0x08, 0x5D, 0xDA, 0xDD, 0xB5, 0x87, 0x96, 0x82, 0x9C, 0xA9, 0x00, 0x69])
  , (BS.pack [0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x10], BS.pack [0x01, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xE9, 0xAE, 0x2E, 0xD0, 0x75, 0x77, 0x26, 0x5D, 0xFF, 0x7F, 0x94, 0x45, 0x1E, 0x06, 0x1E, 0x16, 0x3C, 0x61])
  , (BS.pack [0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x11], BS.pack [0x03, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xEF, 0x90, 0x39, 0x96, 0x60, 0xFC, 0x93, 0x8A, 0x90, 0x16, 0x5B, 0x04, 0x2A, 0x7C, 0xEF, 0xAD, 0xB3, 0x07])
  , (BS.pack [0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x24], BS.pack [0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE, 0x5F, 0x83, 0xB2, 0xD4, 0xEA, 0x20, 0x40, 0x0E, 0xC4, 0x55, 0x7D, 0x5E, 0xD3, 0xE3, 0xE7, 0xCA, 0x5B, 0x4B, 0x5C, 0x83, 0xB8, 0xE0, 0x1E, 0x5F, 0xCF])
  , (BS.pack [0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x25], BS.pack [0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0xE2, 0xAA, 0xD6, 0xA6, 0x12, 0xF3, 0x33, 0x07, 0xBE, 0x5F, 0xA4, 0x7C, 0x3C, 0x9E, 0x05, 0x2F, 0x83, 0x81, 0x64, 0xCD, 0x37, 0xD9, 0xA2, 0x11, 0x73])
  , (BS.pack [0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x26], BS.pack [0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x13, 0x18, 0x50, 0xE1, 0xF1, 0x9A, 0x63, 0xE4, 0xB3, 0x91, 0xA8, 0xDB, 0x91, 0x7F, 0x41, 0x38, 0xB6, 0x30, 0xD8, 0x4B, 0xE5, 0xD6, 0x39, 0x38, 0x1E, 0x91, 0xDE, 0xB4, 0x5C, 0xFE, 0x77, 0x8F, 0x63, 0x7C, 0x10, 0x01])
  , (BS.pack [0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x27], BS.pack [0x03, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xE6, 0x61, 0xCE, 0x18, 0xFF, 0x55, 0x98, 0x73, 0x08, 0x05, 0x9B, 0x18, 0x68, 0x23, 0x85, 0x1E, 0xC7, 0xDD, 0x9C, 0xA1, 0x16, 0x1D, 0xE9, 0x3D, 0x51, 0x74, 0xD6, 0x6E, 0x83, 0x82, 0xE9, 0xBB, 0x2F, 0xE8, 0x4E, 0x47])
  ]

-- | Group-order value for a DER curve OID ('Nothing' for foreign
-- OIDs). See 'curveOrderValues' for provenance.
curveOrderOfOid :: ByteString -> Maybe ByteString
curveOrderOfOid oid = lookup oid curveOrderValues

-- | The engine curve name for a DER OID ('Nothing' for foreign
-- OIDs). The Weierstrass counterpart of 'edwardsNameOfOid'.
curveNameOfOid :: ByteString -> Maybe ByteString
curveNameOfOid oid = case find hit curveTable of
  Just (name, _, _, _) -> Just name
  Nothing -> Nothing
  where
    hit (_, o, _, _) = oid == o

-- | Resolve engine Edwards names (@"Ed25519"@, ...) or raw DER
-- OIDs to the DER OID (the 'curveOidOfParams' precedent).
edwardsOidOfParams :: ByteString -> Maybe ByteString
edwardsOidOfParams bs = case find hit edwardsTable of
  Just (_, oid, _, _) -> Just oid
  Nothing -> Nothing
  where
    hit (name, oid, _, _) = bs == name || bs == oid || curveNameOf bs == Just name

-- | Whether @CKA_EC_PARAMS@ names some curve: a served name (of the
-- engine or as a curveName), or a
-- well-formed DER OID. Malformed bytes and the representations that
-- are not served (other names, explicit domains) do not.
namesCurve :: ByteString -> Bool
namesCurve params = known || wellFormed
  where
    known = params `elem`
      ([n | (n, _, _, _) <- curveTable] ++ [n | (n, _, _, _) <- edwardsTable]
        ++ [n | (n, _, _) <- montgomeryTable] ++ map fst curveNameForms)
    wellFormed = case BS.unpack (BS.take 2 params) of
      [tag, len]
        | tag == 0x06 -> derLength len (BS.drop 2 params)
            && oidNumbers (BS.drop (if len < 0x80 then 2 else 2 + fromIntegral (len - 0x80)) params)
      _ -> False
    -- Every number of an OID ends in an octet below 0x80 and has no
    -- leading 0x80 octet.
    oidNumbers body = not (BS.null body) && BS.last body < 0x80
      && and [next /= 0x80 | (b, next) <- BS.zip (BS.cons 0 body) body, b < 0x80]
    derLength len body
      | len > 0, len < 0x80 = BS.length body == fromIntegral len
      | len == 0x81, Just (n, rest) <- BS.uncons body =
          n >= 0x80 && BS.length rest == fromIntegral n
      | len == 0x82, [hi, lo] <- BS.unpack (BS.take 2 body) =
          BS.length body - 2 == fromIntegral hi * 256 + fromIntegral lo
      | otherwise = False

-- | The engine Edwards name for a DER OID ('Nothing' for
-- foreign OIDs).
edwardsNameOfOid :: ByteString -> Maybe ByteString
edwardsNameOfOid oid = case find hit edwardsTable of
  Just (name, _, _, _) -> Just name
  Nothing -> Nothing
  where
    hit (_, o, _, _) = oid == o

-- | Seed and signature widths in bytes for a DER Edwards OID.
edwardsWidthsOfParams :: ByteString -> Maybe (Int, Int)
edwardsWidthsOfParams oid = case find hit edwardsTable of
  Just (_, _, seedW, sigW) -> Just (seedW, sigW)
  Nothing -> Nothing
  where
    hit (_, o, _, _) = oid == o

-- | Resolve engine Montgomery names (@"X25519"@, ...), curveNames or
-- raw DER OIDs to the DER OID (the 'curveOidOfParams' precedent).
montgomeryOidOfParams :: ByteString -> Maybe ByteString
montgomeryOidOfParams bs = case find hit montgomeryTable of
  Just (_, oid, _) -> Just oid
  Nothing -> Nothing
  where
    hit (name, oid, _) = bs == name || bs == oid || curveNameOf bs == Just name

-- | The engine Montgomery name for a DER OID ('Nothing' for
-- foreign OIDs).
montgomeryNameOfOid :: ByteString -> Maybe ByteString
montgomeryNameOfOid oid = case find hit montgomeryTable of
  Just (name, _, _) -> Just name
  Nothing -> Nothing
  where
    hit (_, o, _) = oid == o

-- | The engine name for a DER OID in @CKA_EC_PARAMS@ across the
-- Weierstrass, Edwards and Montgomery tables ('Nothing' for anything
-- else). The single source shared by the core read view and the FFI
-- wire decoder.
--
-- Keys named by OID are stored under this name. A curveName is stored as
-- the client gave it, so that it reads back and, for Edwards curves,
-- marks an RFC 8032 key ('curveNameOf').
ecParamsNameOfOid :: ByteString -> Maybe ByteString
ecParamsNameOfOid oid = case curveNameOfOid oid of
  Just name -> Just name
  Nothing -> case edwardsNameOfOid oid of
    Just name -> Just name
    Nothing -> montgomeryNameOfOid oid

-- | The engine name for a curveName (a DER PrintableString), the other
-- form that PKCS#11 defines for Edwards and Montgomery curves.
curveNameOf :: ByteString -> Maybe ByteString
curveNameOf params = lookup params curveNameForms

-- | The curveName values as DER PrintableStrings.
curveNameForms :: [(ByteString, ByteString)]
curveNameForms =
  [ (BS.pack [0x13, fromIntegral (BC8.length curveName)] <> curveName, name)
  | (curveName, name) <-
      [ ("edwards25519", "Ed25519"), ("edwards448", "Ed448")
      , ("curve25519", "X25519"), ("curve448", "X448")
      ]
  ]

-- | Coordinate width in bytes for a DER Montgomery OID.
montgomeryWidthOfParams :: ByteString -> Maybe Int
montgomeryWidthOfParams oid = case find hit montgomeryTable of
  Just (_, _, w) -> Just w
  Nothing -> Nothing
  where
    hit (_, o, _) = oid == o

-- | Unwrap a @CKA_EC_POINT@ value (DER OCTET STRING around the X9.62
-- point) against the expected coordinate length. Only uncompressed
-- points (@0x04 \|\| X \|\| Y@) are accepted.
unwrapEcPoint :: Int -> ByteString -> Maybe ByteString
unwrapEcPoint coordLen bs = case BS.uncons bs of
  Just (0x04, rest) -> do
    (n, body) <- splitLen rest
    let point = (BS.take n body)
    if BS.length body == n
       && BS.length point == 2 * coordLen + 1
       && BS.index point 0 == 0x04
      then Just point
      else Nothing
  _ -> Nothing
  where
    splitLen :: ByteString -> Maybe (Int, ByteString)
    splitLen s = case BS.uncons s of
      Just (h, rest)
        | h < 0x80 -> Just (fromIntegral h, rest)
        | h == 0x81 -> case BS.uncons rest of
            Just (b, r) -> Just (fromIntegral b, r)
            Nothing -> Nothing
        | h == 0x82 -> case BS.unpack (BS.take 2 rest) of
            [b1, b2] -> Just (fromIntegral b1 * 256 + fromIntegral b2, BS.drop 2 rest)
            _ -> Nothing
        | otherwise -> Nothing
      Nothing -> Nothing

-- | Whether a @CKA_EC_POINT@ is a whole point of the curve's width in
-- a form that we do not serve: compressed (02, 03) or hybrid (06, 07).
otherEcPointForm :: Int -> ByteString -> Bool
otherEcPointForm coordLen bs = case whole 0x04 bs >>= BS.uncons of
  Just (form, rest)
    | form == 0x02 || form == 0x03 -> BS.length rest == coordLen
    | form == 0x06 || form == 0x07 -> BS.length rest == 2 * coordLen
  _ -> False

-- | Unwrap a @CKA_EC_POINT@ value for a @CKK_EC_EDWARDS@ key
-- against the expected seed width. Raw RFC 8032 bytes
-- (width-exact) pass through; a DER OCTET STRING wrapper
-- unwraps (some providers emit it). The length decides -
-- unambiguous, since a wrapped point is always longer than the
-- seed width.
unwrapEdwardsPoint :: Int -> ByteString -> Maybe ByteString
unwrapEdwardsPoint seedW bs
  | BS.length bs == seedW = Just bs
  | otherwise = do
      body <- whole 0x04 bs
      if BS.length body == seedW then Just body else Nothing

-- | Whether raw point bytes decode to a point on the Edwards curve
-- of the given DER OID (RFC 8032 sections 5.1.3 and 5.2.3): the
-- y-coordinate is reduced and a matching x exists. The engine loads
-- any bytes of the right width, so the check is made here.
edwardsPointOnCurve :: ByteString -> ByteString -> Bool
edwardsPointOnCurve oid bs = case edwardsNameOfOid oid of
  Just "Ed25519" -> onCurve (2 ^ (255 :: Int) - 19) 255 (\p y2 ->
    -- d = -121665/121666; both sides scaled by the denominator.
    ((y2 - 1) * 121666 `mod` p, (121666 - 121665 * y2) `mod` p))
  Just "Ed448" -> onCurve (2 ^ (448 :: Int) - 2 ^ (224 :: Int) - 1) 455 (\p y2 ->
    ((1 - y2) `mod` p, (1 + 39081 * y2) `mod` p))
  _ -> False
  where
    encoded = BS.foldr (\b acc -> toInteger b + 256 * acc) 0 bs :: Integer
    onCurve p signBit xSquared =
      let (sign, y) = encoded `divMod` (2 ^ (signBit :: Int))
          (u, v) = xSquared p (y * y `mod` p)
          euler = powMod p (u * v `mod` p) ((p - 1) `div` 2)
      in y < p && (if u == 0 then sign == 0 else euler == 1)
    powMod :: Integer -> Integer -> Integer -> Integer
    powMod m = go 1
      where
        go acc _ 0 = acc
        go acc b e =
          go (if odd e then acc * b `mod` m else acc) (b * b `mod` m) (e `div` 2)

-- | Unwrap a @CKA_EC_POINT@ value for a @CKK_EC_MONTGOMERY@ key
-- against the expected coordinate width. Raw RFC 7748 bytes
-- (width-exact) pass through; a DER OCTET STRING wrapper
-- unwraps (the Edwards precedent). The length decides -
-- unambiguous, since a wrapped point is always longer than the
-- coordinate width.
unwrapMontgomeryPoint :: Int -> ByteString -> Maybe ByteString
unwrapMontgomeryPoint w bs
  | BS.length bs == w = Just bs
  | otherwise = do
      body <- whole 0x04 bs
      if BS.length body == w then Just body else Nothing

-- | RSA CRT components in 'rsaPrivateDer' order.
data RsaCrt = RsaCrt
  { crtN :: !ByteString
  , crtE :: !ByteString
  , crtD :: !ByteString
  , crtP :: !ByteString
  , crtQ :: !ByteString
  , crtDp :: !ByteString
  , crtDq :: !ByteString
  , crtQinv :: !ByteString
  } deriving (Eq, Show)

-- Assembly (total over any input bytes; validation is the caller's)

-- | PKCS#8 for an RSA private key from CRT components
-- (n, e, d, p, q, dp, dq, qinv).
rsaPrivateDer :: ByteString -> ByteString -> ByteString -> ByteString
  -> ByteString -> ByteString -> ByteString -> ByteString -> ByteString
rsaPrivateDer n e d p q dp dq qinv =
  let pkcs1 = derSeq
        [ derSmallInt 0
        , derInteger n
        , derInteger e
        , derInteger d
        , derInteger p
        , derInteger q
        , derInteger dp
        , derInteger dq
        , derInteger qinv
        ]
  in derSeq [derSmallInt 0, derSeq [oidRsaEncryption, derNull], derOctet pkcs1]

-- | SPKI for an RSA public key from (n, e).
rsaPublicDer :: ByteString -> ByteString -> ByteString
rsaPublicDer n e =
  let pkcs1pub = derSeq [derInteger n, derInteger e]
  in derSeq [derSeq [oidRsaEncryption, derNull], derBitString pkcs1pub]

-- | The modulus plus the public exponent from an RSA SPKI: outer
-- SEQ of [algId, BIT STRING] where the algorithm is
-- rsaEncryption with NULL parameters and the bit string (past
-- its zero unused-bits octet) is the PKCS#1 SEQ of
-- [INTEGER n, INTEGER e]. 'Nothing' on any framing, tag, or OID
-- mismatch.
rsaSpkiFields :: ByteString -> Maybe (ByteString, ByteString)
rsaSpkiFields der = do
  outer <- whole 0x30 der
  parts0 <- seqTop outer
  case parts0 of
    [algId, bits] -> do
      algParts <- whole 0x30 algId >>= seqTop
      case algParts of
        [oid, nullp] | oid == oidRsaEncryption && nullp == derNull -> do
          content <- whole 0x03 bits
          case BS.uncons content of
            Just (0, pkcs1) -> do
              body <- whole 0x30 pkcs1
              parts1 <- seqTop body
              case parts1 of
                [nder, eder] -> do
                  n <- derInt nder
                  e <- derInt eder
                  pure (n, e)
                _ -> Nothing
            _ -> Nothing
        _ -> Nothing
    _ -> Nothing

-- | PKCS#8 for an EC private key from the DER curve OID and the
-- scalar. The SEC1 carries version + scalar only (no public point:
-- scalar-only input cannot produce one; the curve rides the outer
-- algorithm identifier, matching OpenSSL's own SEC1 shape minus the
-- public half). OpenSSL-backed sign/derive paths consume this
-- shape (pinned by CLI interop: @pkeyutl -sign@ accepts it).
ecPrivateDer :: ByteString -> ByteString -> ByteString
ecPrivateDer curveOid scalar =
  let sec1 = derSeq [derSmallInt 1, derOctet scalar]
  in derSeq [derSmallInt 0, derSeq [oidEcPublicKey, curveOid], derOctet sec1]

-- | SPKI for an EC public key from the DER curve OID and the raw
-- (unwrapped) X9.62 point.
ecPublicDer :: ByteString -> ByteString -> ByteString
ecPublicDer curveOid point =
  derSeq [derSeq [oidEcPublicKey, curveOid], derBitString point]

-- | DER DSS-Parms: the SEQUENCE of p, q, g INTEGERs (minimal
-- encoding, leading zeros stripped, sign pad when the top bit is
-- set). Shared by SPKI/PKCS#8 assembly, keypair-gen input
-- assembly, and paramgen-answer parsing.
dsaParamsDer :: ByteString -> ByteString -> ByteString -> ByteString
dsaParamsDer p q g = derSeq [derInteger p, derInteger q, derInteger g]

-- | PKCS#8 (version 0, dsaEncryption OID 1.2.840.10040.4.1) for a
-- DSA private key: parameters plus the OCTET-wrapped INTEGER x.
dsaPrivateDer :: ByteString -> ByteString -> ByteString -> ByteString -> ByteString
dsaPrivateDer p q g x =
  derSeq [derSmallInt 0, derSeq [oidDsa, dsaParamsDer p q g], derOctet (derInteger x)]

-- | SPKI for a DSA public key: parameters plus the BIT-wrapped
-- INTEGER y.
dsaPublicDer :: ByteString -> ByteString -> ByteString -> ByteString -> ByteString
dsaPublicDer p q g y =
  derSeq [derSeq [oidDsa, dsaParamsDer p q g], derBitString (derInteger y)]

-- | DER PKCS#3 DH parameters: the SEQUENCE of p, g INTEGERs
-- (minimal encoding). Shared by keypair-gen input assembly and
-- SPKI/PKCS#8 assembly.
dhParamsDer :: ByteString -> ByteString -> ByteString
dhParamsDer p g = derSeq [derInteger p, derInteger g]

-- | DER X9.42 DH domain parameters: the SEQUENCE of p, g, q
-- INTEGERs (no cofactor/validation fields - the pinned decoder
-- accepts the 3-field form, proven by probe).
dhParamsDerQ :: ByteString -> ByteString -> ByteString -> ByteString
dhParamsDerQ p g q = derSeq [derInteger p, derInteger g, derInteger q]

-- | PKCS#8 (version 0, dhKeyAgreement OID 1.2.840.113549.1.3.1)
-- for a PKCS#3 DH private key: parameters plus the OCTET-wrapped
-- INTEGER x.
dhPrivateDer :: ByteString -> ByteString -> ByteString -> ByteString
dhPrivateDer p g x =
  derSeq [derSmallInt 0, derSeq [oidDhKeyAgreement, dhParamsDer p g], derOctet (derInteger x)]

-- | SPKI for a PKCS#3 DH public key: parameters plus the
-- BIT-wrapped INTEGER y.
dhPublicDer :: ByteString -> ByteString -> ByteString -> ByteString
dhPublicDer p g y =
  derSeq [derSeq [oidDhKeyAgreement, dhParamsDer p g], derBitString (derInteger y)]

-- | PKCS#8 (version 0, dhpublicnumber OID 1.2.840.10046.2.1) for
-- an X9.42 DH private key: parameters plus the OCTET-wrapped
-- INTEGER x.
dhPrivateDerQ :: ByteString -> ByteString -> ByteString -> ByteString -> ByteString
dhPrivateDerQ p g q x =
  derSeq [derSmallInt 0, derSeq [oidDhPublicNumber, dhParamsDerQ p g q], derOctet (derInteger x)]

-- | SPKI for an X9.42 DH public key: parameters plus the
-- BIT-wrapped INTEGER y.
dhPublicDerQ :: ByteString -> ByteString -> ByteString -> ByteString -> ByteString
dhPublicDerQ p g q y =
  derSeq [derSeq [oidDhPublicNumber, dhParamsDerQ p g q], derBitString (derInteger y)]

-- | PKCS#8 for an Edwards private key from the DER curve OID and
-- the seed (RFC 8410 @OneAsymmetricKey@: the inner OCTET STRING
-- carries the seed directly).
eddsaPrivateDer :: ByteString -> ByteString -> ByteString
eddsaPrivateDer oid seed =
  derSeq [derSmallInt 0, derSeq [oid], derOctet (derOctet seed)]

-- | SPKI for an Edwards public key from the DER curve OID and the
-- raw point (the algorithm identifier is the bare OID - Edwards
-- SPKIs carry no parameters).
eddsaPublicDer :: ByteString -> ByteString -> ByteString
eddsaPublicDer oid point =
  derSeq [derSeq [oid], derBitString point]

-- | PKCS#8 for a Montgomery private key from the DER curve OID and
-- the scalar (RFC 8410 @OneAsymmetricKey@: the inner OCTET STRING
-- carries the scalar directly - the Edwards shape).
montgomeryPrivateDer :: ByteString -> ByteString -> ByteString
montgomeryPrivateDer oid scalar =
  derSeq [derSmallInt 0, derSeq [oid], derOctet (derOctet scalar)]

-- | SPKI for a Montgomery public key from the DER curve OID and
-- the raw u-coordinate (the algorithm identifier is the bare OID -
-- Montgomery SPKIs carry no parameters).
montgomeryPublicDer :: ByteString -> ByteString -> ByteString
montgomeryPublicDer oid point =
  derSeq [derSeq [oid], derBitString point]

-- | Parse PKCS#8 RSA private DER into CRT components: outer SEQ of
-- [version, algId, OCTET STRING], inner RSAPrivateKey SEQ of
-- [version, n, e, d, p, q, dp, dq, qinv]. Versions and the
-- algorithm identifier are shape-checked, not value-checked.
parseRsaPrivate :: ByteString -> Maybe RsaCrt
parseRsaPrivate der = do
  outer <- whole 0x30 der
  parts0 <- seqTop outer
  case parts0 of
    [_, _, privOct] -> do
      pkcs1 <- whole 0x04 privOct
      inner <- whole 0x30 pkcs1
      parts <- seqTop inner
      case parts of
        [_v, n, e, d, p, q, dp, dq, qi] -> RsaCrt
          <$> derInt n <*> derInt e <*> derInt d <*> derInt p
          <*> derInt q <*> derInt dp <*> derInt dq <*> derInt qi
        _ -> Nothing
    _ -> Nothing

-- | The RSA modulus and public exponent from an RSA SPKI:
-- outer SEQ of [algId, BIT STRING]; the bit string (past its
-- zero unused-bits octet) is a PKCS#1 RSAPublicKey, a SEQ of
-- exactly two INTEGERs. 'Nothing' on any framing or tag
-- mismatch.
parseRsaPublic :: ByteString -> Maybe (ByteString, ByteString)
parseRsaPublic der = do
  outer <- whole 0x30 der
  parts0 <- seqTop outer
  case parts0 of
    [_, bits] -> do
      content <- whole 0x03 bits
      case BS.uncons content of
        Just (0, pkcs1der) -> do
          inner <- whole 0x30 pkcs1der
          parts <- seqTop inner
          case parts of
            [n, e] -> (,) <$> derInt n <*> derInt e
            _ -> Nothing
        _ -> Nothing
    _ -> Nothing

-- | The modulus width in bytes of an RSA key, public or private. The
-- integers parse minimal and a modulus sets its top bit, so the parsed
-- length is the width. 'Nothing' for material that is no RSA DER.
rsaDerModulusBytes :: ByteString -> Maybe Int
rsaDerModulusBytes der = case parseRsaPublic der of
  Just (n, _) -> Just (BS.length n)
  Nothing -> BS.length . crtN <$> parseRsaPrivate der

-- | The raw X9.62 point from an EC SPKI: outer SEQ of [algId, BIT
-- STRING]; the bit string's leading unused-bits octet must be 0.
spkiPoint :: ByteString -> Maybe ByteString
spkiPoint der = do
  outer <- whole 0x30 der
  parts <- seqTop outer
  case parts of
    [_, bits] -> do
      content <- whole 0x03 bits
      case BS.uncons content of
        Just (0, point) -> Just point
        _ -> Nothing
    _ -> Nothing

-- | EC parameters plus the raw point from an SPKI: outer SEQ
-- of [algId, BIT STRING] where the algorithm is
-- @id-ecPublicKey@ with parameters (a named-curve OID for
-- provider halves), and the bit string (past its zero
-- unused-bits octet) is the X9.62 point. 'Nothing' on any
-- framing, tag, or OID mismatch.
ecSpkiFields :: ByteString -> Maybe (ByteString, ByteString)
ecSpkiFields der = do
  outer <- whole 0x30 der
  parts0 <- seqTop outer
  case parts0 of
    [algId, bits] -> do
      algParts <- whole 0x30 algId >>= seqTop
      case algParts of
        [oid, params] | oid == oidEcPublicKey -> do
          content <- whole 0x03 bits
          case BS.uncons content of
            Just (0, point) -> pure (params, point)
            _ -> Nothing
        _ -> Nothing
    _ -> Nothing

-- | Whether EC PKCS#8 private material embeds its public point:
-- the SEC1 @ECPrivateKey@ carries @[1] publicKey@ (tag @0xA1@).
-- Import halves built by 'ecPrivateDer' (scalar-only) do not;
-- keygen halves ride raw SEC1 ('ecSec1HasPub'), not this
-- framing. Structural parse only - never curve math. 'False'
-- on any framing mismatch (garbage, truncation, non-EC
-- PKCS#8).
ecPkcs8HasPub :: ByteString -> Bool
ecPkcs8HasPub der = isJust $ do
  body <- whole 0x30 der
  [_ver, _alg, privOct] <- seqTop body
  sec1 <- whole 0x04 privOct
  sec1Body <- whole 0x30 sec1
  parts <- seqTop sec1Body
  guard (any isA1 parts)

-- | EC parameters plus the private scalar from a PKCS#8. 'Nothing'
-- on any framing, tag, or OID mismatch.
ecPkcs8Fields :: ByteString -> Maybe (ByteString, ByteString)
ecPkcs8Fields der = do
  [_ver, algId, oct] <- whole 0x30 der >>= seqTop
  [oid, params] <- whole 0x30 algId >>= seqTop
  guard (oid == oidEcPublicKey)
  scalar <- whole 0x04 oct >>= sec1Scalar
  pure (params, scalar)

-- | Whether raw-SEC1 EC private material embeds its public
-- point: @ECPrivateKey@ version 1, an OCTET scalar, and @[1]@
-- anywhere after. The keygen finisher stores this shape (the
-- live P-256 @CKA_VALUE@ is 121 bytes of it); scalar-only
-- SEC1 (version + scalar, no @[1]@) refuses. Structural
-- parse only - never curve math.
ecSec1HasPub :: ByteString -> Bool
ecSec1HasPub der = isJust $ do
  parts <- whole 0x30 der >>= seqTop
  (ver : oct : rest) <- pure parts
  guard (ver == derSmallInt 1)
  _ <- whole 0x04 oct
  guard (any isA1 rest)

-- | The private scalar of a raw SEC1 @ECPrivateKey@: version 1, then
-- the scalar octets at the group order width.
sec1Scalar :: ByteString -> Maybe ByteString
sec1Scalar der = do
  parts <- whole 0x30 der >>= seqTop
  case parts of
    (ver : oct : _) | ver == derSmallInt 1 -> whole 0x04 oct
    _ -> Nothing

isA1 :: ByteString -> Bool
isA1 el = case BS.uncons el of
  Just (0xA1, _) -> True
  _ -> False

-- | DSS-Parms from DER: a SEQUENCE of exactly three INTEGERs
-- (p, q, g), values unsigned-stripped. 'Nothing' on any framing
-- or tag mismatch.
parseDsaParams :: ByteString -> Maybe (ByteString, ByteString, ByteString)
parseDsaParams der = do
  body <- whole 0x30 der
  parts <- seqTop body
  case parts of
    [p, q, g] -> (,,) <$> derInt p <*> derInt q <*> derInt g
    _ -> Nothing

-- | DSA parameters plus the public value from an SPKI: outer SEQ
-- of [algId, BIT STRING] where the algorithm is dsaEncryption,
-- the parameters are DSS-Parms, and the bit string (past its zero
-- unused-bits octet) is the INTEGER y. 'Nothing' on any framing,
-- tag, or OID mismatch.
dsaSpkiFields :: ByteString -> Maybe (ByteString, ByteString, ByteString, ByteString)
dsaSpkiFields der = do
  outer <- whole 0x30 der
  parts0 <- seqTop outer
  case parts0 of
    [algId, bits] -> do
      algParts <- whole 0x30 algId >>= seqTop
      case algParts of
        [oid, params] | oid == oidDsa -> do
          (p, q, g) <- parseDsaParams params
          content <- whole 0x03 bits
          case BS.uncons content of
            Just (0, yder) -> do
              y <- derInt yder
              pure (p, q, g, y)
            _ -> Nothing
        _ -> Nothing
    _ -> Nothing

-- | DSA parameters plus the private scalar from a PKCS#8: outer SEQ
-- of [version INTEGER 0, algId, OCTET STRING] where the algorithm
-- is dsaEncryption, the parameters are DSS-Parms, and the octet
-- string wraps the INTEGER x. 'Nothing' on any framing, tag,
-- version, or OID mismatch.
dsaPkcs8Fields :: ByteString -> Maybe (ByteString, ByteString, ByteString, ByteString)
dsaPkcs8Fields der = do
  outer <- whole 0x30 der
  parts0 <- seqTop outer
  case parts0 of
    [ver, algId, oct] -> do
      v <- derInt ver
      case BS.uncons v of
        Just (0, rest) | BS.null rest -> do
          algParts <- whole 0x30 algId >>= seqTop
          case algParts of
            [oid, params] | oid == oidDsa -> do
              (p, q, g) <- parseDsaParams params
              xder <- whole 0x04 oct
              x <- derInt xder
              pure (p, q, g, x)
            _ -> Nothing
        _ -> Nothing
    _ -> Nothing

-- | DH domain parameters: the SEQUENCE of exactly two (PKCS#3
-- p, g) or three (X9.42 p, g, q) INTEGERs. Anything else is
-- 'Nothing'.
parseDhParams :: ByteString -> Maybe (ByteString, ByteString, Maybe ByteString)
parseDhParams der = do
  body <- whole 0x30 der
  parts <- seqTop body
  case parts of
    [p, g] -> (,,) <$> derInt p <*> derInt g <*> pure Nothing
    [p, g, q] -> (,,) <$> derInt p <*> derInt g <*> (Just <$> derInt q)
    _ -> Nothing

-- | DH domain plus the public value from an SPKI: outer SEQ of
-- [algId, BIT STRING] where the algorithm is dhKeyAgreement
-- with PKCS#3 parameters or dhpublicnumber with X9.42
-- parameters, and the bit string (past its zero unused-bits
-- octet) is the INTEGER y. 'Nothing' on any framing, tag, or
-- OID mismatch.
dhSpkiFields :: ByteString -> Maybe (ByteString, ByteString, Maybe ByteString, ByteString)
dhSpkiFields der = do
  outer <- whole 0x30 der
  parts0 <- seqTop outer
  case parts0 of
    [algId, bits] -> do
      algParts <- whole 0x30 algId >>= seqTop
      case algParts of
        [oid, params]
          | oid == oidDhKeyAgreement || oid == oidDhPublicNumber -> do
              (p, g, q) <- parseDhParams params
              content <- whole 0x03 bits
              case BS.uncons content of
                Just (0, yder) -> do
                  y <- derInt yder
                  pure (p, g, q, y)
                _ -> Nothing
        _ -> Nothing
    _ -> Nothing

-- | DH domain plus the private scalar from a PKCS#8: outer SEQ
-- of [version INTEGER 0, algId, OCTET STRING] where the
-- algorithm is dhKeyAgreement with PKCS#3 parameters or
-- dhpublicnumber with X9.42 parameters, and the octet string
-- wraps the INTEGER x. 'Nothing' on any framing, tag, version,
-- or OID mismatch.
dhPkcs8Fields :: ByteString -> Maybe (ByteString, ByteString, Maybe ByteString, ByteString)
dhPkcs8Fields der = do
  outer <- whole 0x30 der
  parts0 <- seqTop outer
  case parts0 of
    [ver, algId, oct] -> do
      v <- derInt ver
      case BS.uncons v of
        Just (0, rest) | BS.null rest -> do
          algParts <- whole 0x30 algId >>= seqTop
          case algParts of
            [oid, params]
              | oid == oidDhKeyAgreement || oid == oidDhPublicNumber -> do
                  (p, g, q) <- parseDhParams params
                  xder <- whole 0x04 oct
                  x <- derInt xder
                  pure (p, g, q, x)
            _ -> Nothing
        _ -> Nothing
    _ -> Nothing

-- | The curve OID plus the raw point from an Edwards SPKI: outer
-- SEQ of [algId, BIT STRING] where the algorithm identifier is
-- the bare OID (a served 'edwardsTable' row) and the bit string
-- (past its zero unused-bits octet) is the width-exact point.
-- 'Nothing' on any framing, tag, OID, or width mismatch.
eddsaSpkiFields :: ByteString -> Maybe (ByteString, ByteString)
eddsaSpkiFields der = do
  outer <- whole 0x30 der
  parts0 <- seqTop outer
  case parts0 of
    [algId, bits] -> do
      algParts <- whole 0x30 algId >>= seqTop
      case algParts of
        [oid] -> do
          (seedW, _) <- edwardsWidthsOfParams oid
          content <- whole 0x03 bits
          case BS.uncons content of
            Just (0, point)
              | BS.length point == seedW -> pure (oid, point)
            _ -> Nothing
        _ -> Nothing
    _ -> Nothing

-- | The curve OID plus the seed from an Edwards PKCS#8: outer SEQ
-- of [version INTEGER 0, algId, OCTET STRING] where the
-- algorithm identifier is the bare OID (a served 'edwardsTable'
-- row) and the octet string wraps the width-exact seed (RFC 8410
-- nested OCTET STRING). 'Nothing' on any framing, tag, version,
-- OID, or width mismatch.
eddsaPkcs8Fields :: ByteString -> Maybe (ByteString, ByteString)
eddsaPkcs8Fields der = do
  outer <- whole 0x30 der
  parts0 <- seqTop outer
  case parts0 of
    [ver, algId, oct] -> do
      v <- derInt ver
      case BS.uncons v of
        Just (0, rest) | BS.null rest -> do
          algParts <- whole 0x30 algId >>= seqTop
          case algParts of
            [oid] -> do
              (seedW, _) <- edwardsWidthsOfParams oid
              inner <- whole 0x04 oct
              seed <- whole 0x04 inner
              if BS.length seed == seedW
                then pure (oid, seed)
                else Nothing
            _ -> Nothing
        _ -> Nothing
    _ -> Nothing

-- | The curve OID plus the raw u-coordinate from a Montgomery
-- SPKI: outer SEQ of [algId, BIT STRING] where the algorithm
-- identifier is the bare OID (a served 'montgomeryTable' row)
-- and the bit string (past its zero unused-bits octet) is the
-- width-exact coordinate. 'Nothing' on any framing, tag, OID, or
-- width mismatch.
montgomerySpkiFields :: ByteString -> Maybe (ByteString, ByteString)
montgomerySpkiFields der = do
  outer <- whole 0x30 der
  parts0 <- seqTop outer
  case parts0 of
    [algId, bits] -> do
      algParts <- whole 0x30 algId >>= seqTop
      case algParts of
        [oid] -> do
          w <- montgomeryWidthOfParams oid
          content <- whole 0x03 bits
          case BS.uncons content of
            Just (0, point)
              | BS.length point == w -> pure (oid, point)
            _ -> Nothing
        _ -> Nothing
    _ -> Nothing

-- | The curve OID plus the scalar from a Montgomery PKCS#8: outer
-- SEQ of [version INTEGER 0, algId, OCTET STRING] where the
-- algorithm identifier is the bare OID (a served
-- 'montgomeryTable' row) and the octet string wraps the
-- width-exact scalar (RFC 8410 nested OCTET STRING - the Edwards
-- shape). 'Nothing' on any framing, tag, version, OID, or width
-- mismatch.
montgomeryPkcs8Fields :: ByteString -> Maybe (ByteString, ByteString)
montgomeryPkcs8Fields der = do
  outer <- whole 0x30 der
  parts0 <- seqTop outer
  case parts0 of
    [ver, algId, oct] -> do
      v <- derInt ver
      case BS.uncons v of
        Just (0, rest) | BS.null rest -> do
          algParts <- whole 0x30 algId >>= seqTop
          case algParts of
            [oid] -> do
              w <- montgomeryWidthOfParams oid
              inner <- whole 0x04 oct
              scalar <- whole 0x04 inner
              if BS.length scalar == w
                then pure (oid, scalar)
                else Nothing
            _ -> Nothing
        _ -> Nothing
    _ -> Nothing
