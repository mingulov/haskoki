{- | Crypto backend abstraction: shared types plus the 'CryptoBackend' class.

Pure types only. This module must never import @Foreign.*@, declare
foreign imports, or touch OpenSSL headers (enforced by
@scripts/check-ossl4-surface.py@): all inputs and outputs are strict
owned values ('ByteString', numbers, enums, descriptors). Native
contexts live behind opaque 'EngineResourceId' handles owned by the
backend instance.

Laws (see Backend-design.md section 4):

* Every execute path checks its capability predicate first; on a miss
  it returns 'BackendUnsupported' -- never substitutes another
  algorithm or parameter set, never retries on another engine.
* Failures are typed 'BackendError'; native codes are preserved in
  'BackendNative' for traces.
* Multipart state lives behind 'EngineResourceId'; 'snapshotResource'
  reports @Left "unsaveable..."@ honestly where the provider cannot
  serialize.
* Lifetime gate (backends with native state, implemented by
  OpenSSL4): every stateful\/native method runs under the backend's
  exclusive environment lifetime gate, and 'closeBackend' takes the
  same gate - close waits for in-flight native borrowers, and every
  post-close stateful execute path answers 'BackendInvalidState'
  without touching native state. Guards still answer first (even
  when closed); lock order is environment-then-registry; composite
  entries split into unleased private workers (one lease per call,
  never nested); no caller-supplied callback runs under the gate.
  Pure\/total operations (key-reference passthrough, cached
  capability reads) stay total, even post-close.
-}
{-# LANGUAGE TypeFamilies #-}
module Haskoki.Engine.Backend
  ( -- * Errors and results
    BackendError (..)
  , EngineResult (..)
    -- * Saveability declarations
  , UnsaveableReason (..)
  , ResourceSaveability (..)
    -- * Capabilities
  , BackendCaps (..)
  , forceCaps
  , DigestCaps (..)
  , CipherCaps (..)
  , MacCaps (..)
  , SigCaps (..)
  , KemCaps (..)
  , KdfCaps (..)
    -- * Parameter descriptors (explicit, no defaults-by-magic)
  , DigestAlg (..)
  , digestOutLen
  , digestSizedOut
  , isXofAlg
  , xofFetchName
  , xofServable
  , digestMacStem
  , prehashDigestAlg
  , hmacSpecCap
  , kmacSpecCap
  , poly1305SpecCap
  , rsaSigCap
  , rsaPssCap
  , rsaX931Cap
  , ecdsaSigCap
  , dsaSigCap
  , eddsaSigCap
  , mldsaSigCap
  , slhdsaSigCap
  , slhdsaSets
  , ecdhCap
  , dhCap
  , MacSpec (..)
  , CipherSpec (..)
  , cipherKeyLens
  , cipherIvLen
  , cipherIvLenOk
  , cipherSpecCanon
  , rc2BitsOf
  , isKwSpec
  , isKwpSpec
  , isWrapSpec
  , isXtsSpec
  , AeadSpec (..)
  , SigSpec (..)
  , PssParams (..)
  , OaepParams (..)
  , RsaCipherParams (..)
  , EcSpec (..)
  , PqcKemAlg (..)
  , PqcSigAlg (..)
  , KemSpec (..)
  , EcdhSpec (..)
  , DhSpec (..)
  , KeyGenSpec (..)
  , KeyMaterial (..)
  , KeyHalf (..)
  , KeyRef (..)
  , SymLenBound (..)
  , symKeygenBounds
  , symLenBoundOk
    -- * Class
  , CryptoBackend (..)
    -- * Random reseed bound
  , seedRandomMaxBytes
    -- * Random output bound
  , generateRandomMaxBytes
  ) where

import Data.ByteString (ByteString)
import qualified Data.ByteString as BS
import Data.Map.Strict (Map)
import qualified Data.Map.Strict as Map
import Data.Maybe (isJust)
import Data.Set (Set)
import qualified Data.Set as Set

import Haskoki.Der (coveredCurveNames, edwardsCurveNames)
import Haskoki.Operation.Prehash (PrehashDigest (..))
import Haskoki.Types (EngineResourceId (..), redactShown)

-- | Opaque backend-side key reference (registry id + public fingerprint).
data KeyRef = KeyRef
  { keyRefId :: !EngineResourceId
  , keyRefFamily :: !String -- e.g. "RSA", "EC", "ML-KEM-768"
  } deriving (Eq, Ord, Show)

-- | Normalized owned key material crossing the boundary.
data KeyMaterial
  = KeyBytes !ByteString -- ^ symmetric / seed material
  | KeyDer !ByteString -- ^ DER SubjectPublicKeyInfo / PKCS#8
  | KeyRefMaterial !KeyRef -- ^ already-imported backend key
  deriving (Eq)

-- | 'Show' redacts owned key bytes: material renders its
-- kind and length only ('redactShown'); backend references (id
-- plus public fingerprint) render normally. Explicit inspection
-- pattern-matches the exported constructors (never 'Show').
instance Show KeyMaterial where
  show (KeyBytes bs) = "KeyBytes " ++ redactShown "key" (BS.length bs)
  show (KeyDer bs) = "KeyDer " ++ redactShown "key-der" (BS.length bs)
  show (KeyRefMaterial ref) = "KeyRefMaterial " ++ show ref

-- | Typed backend failure. The function-specific error adapter
-- translates this to CKR; traces keep the detail string.
data BackendError
  = BackendUnsupported { beOp :: !String, beWhy :: !String }
    -- ^ Capability or parameter combination not offered; the caller
    -- must NOT retry on another engine/mode (no silent fallback).
  | BackendBadParam { beOp :: !String, beWhy :: !String }
  | BackendBadKey { beOp :: !String, beWhy :: !String }
  | BackendMechParamInvalid { beOp :: !String, beWhy :: !String }
    -- ^ The backend rejected mechanism parameters it alone can
    -- validate (an ECDH peer point off the base curve); the edge
    -- answers CKR_MECHANISM_PARAM_INVALID.
  | BackendAuthFailed { beOp :: !String } -- ^ verify/tag mismatch only
  | BackendSigLenRange { beOp :: !String } -- ^ signature length alone disproves it
  | BackendInvalidState { beOp :: !String, beWhy :: !String }
  | BackendNative { beOp :: !String, beCode :: !Int, beWhy :: !String }
  | BackendResourceGone { beOp :: !String, beId :: !EngineResourceId }
  deriving (Eq, Show)

-- | Which half of a key pair some key DER holds.
data KeyHalf = KeyHalfPublic | KeyHalfPrivate
  deriving (Eq, Show)

-- | Owned-bytes-or-failure result.
data EngineResult a
  = EngineOk !a
  | EngineFail !BackendError
  deriving (Eq, Show)

-- | Why a backend resource cannot be snapshotted. Typed so callers can
-- distinguish "the provider cannot serialize this" from "no such
-- resource" without parsing strings.
data UnsaveableReason
  = UnsaveableNative !String
    -- ^ The provider cannot serialize this live resource (e.g. an
    -- OpenSSL EVP context); the detail names the cause.
  | UnsaveableGone !EngineResourceId
    -- ^ Unknown or already-released resource id.
  deriving (Eq, Show)

-- | Per-resource saveability declaration. 'ResourceSaveable' resources
-- snapshot via 'snapshotResource'; 'ResourceUnsaveable' is never a
-- silent drop and never a crash - the reason names the cause.
data ResourceSaveability
  = ResourceSaveable
  | ResourceUnsaveable !UnsaveableReason
  deriving (Eq, Show)

-- ---------------------------------------------------------------------------
-- Parameter descriptors (all explicit)
-- ---------------------------------------------------------------------------

data DigestAlg
  = D_MD5 | D_SHA1 | D_SHA224 | D_SHA256 | D_SHA384 | D_SHA512
  | D_SHA512_224 | D_SHA512_256
  | D_SHA3_224 | D_SHA3_256 | D_SHA3_384 | D_SHA3_512
  | D_RIPEMD160 | D_SHAKE128 | D_SHAKE256
  | D_BLAKE2B512
  | D_BLAKE2B160 | D_BLAKE2B256 | D_BLAKE2B384
  deriving (Eq, Ord, Show, Enum, Bounded)

-- | Fixed output width in bytes of a digest algorithm. 'Nothing'
-- for the SHAKE XOFs (variable output; never a fixed-width tag).
-- RecipeHmacSpec pins this against the HMAC recipe widths, so the
-- engine truncation guards and the recipe can never drift silently.
digestOutLen :: DigestAlg -> Maybe Int
digestOutLen alg = case alg of
  D_MD5 -> Just 16
  D_SHA1 -> Just 20
  D_SHA224 -> Just 28
  D_SHA256 -> Just 32
  D_SHA384 -> Just 48
  D_SHA512 -> Just 64
  D_SHA512_224 -> Just 28
  D_SHA512_256 -> Just 32
  D_SHA3_224 -> Just 28
  D_SHA3_256 -> Just 32
  D_SHA3_384 -> Just 48
  D_SHA3_512 -> Just 64
  D_RIPEMD160 -> Just 20
  D_SHAKE128 -> Nothing
  D_SHAKE256 -> Nothing
  D_BLAKE2B512 -> Just 64
  D_BLAKE2B160 -> Just 20
  D_BLAKE2B256 -> Just 32
  D_BLAKE2B384 -> Just 48

-- | The SHAKE XOF algorithms (variable output; the only
-- 'digestXof' inputs).
isXofAlg :: DigestAlg -> Bool
isXofAlg D_SHAKE128 = True
isXofAlg D_SHAKE256 = True
isXofAlg _ = False

-- | Provider fetch names for the XOF algorithms ('Nothing' for
-- every fixed-width digest, which fetches through
-- 'digestFetchName' instead).
xofFetchName :: DigestAlg -> Maybe String
xofFetchName D_SHAKE128 = Just "SHAKE-128"
xofFetchName D_SHAKE256 = Just "SHAKE-256"
xofFetchName _ = Nothing

-- | XOF guard over advertised capabilities: 'Nothing' serves (the
-- backend advertises 'dcXof' and the algorithm is an XOF),
-- 'Just' names the refusal. Both engines guard 'digestXof'
-- through this, so the advertised flag and the entry point can
-- never disagree.
xofServable :: BackendCaps -> DigestAlg -> Maybe String
xofServable caps alg
  | not (dcXof (bcDigests caps)) = Just "backend does not serve XOF output"
  | not (isXofAlg alg) = Just ("not an XOF algorithm: " ++ show alg)
  | otherwise = Nothing

-- | The native output-size parameter for sized digests: 'Just' nn
-- for the nn-parameterized BLAKE2b rows (the provider's
-- OSSL_DIGEST_PARAM_SIZE value), 'Nothing' for full-width digests
-- (and the XOFs, which never take a fixed size). The OpenSSL4
-- entry points branch on this: sized algorithms run the sized
-- shim calls, never a truncated full-width digest.
digestSizedOut :: DigestAlg -> Maybe Int
digestSizedOut alg = case alg of
  D_BLAKE2B160 -> Just 20
  D_BLAKE2B256 -> Just 32
  D_BLAKE2B384 -> Just 48
  _ -> Nothing

-- | Short MAC capability stem per digest algorithm ('Nothing' for
-- the XOFs, which never make fixed-width tags). Both engines derive
-- the @HMAC-\<stem\>@ and @HMAC-\<stem\>-GENERAL@ capability strings
-- from this; the engine specs pin the full advertised sets.
digestMacStem :: DigestAlg -> Maybe String
digestMacStem alg = case alg of
  D_MD5 -> Just "MD5"
  D_SHA1 -> Just "SHA1"
  D_SHA224 -> Just "SHA224"
  D_SHA256 -> Just "SHA256"
  D_SHA384 -> Just "SHA384"
  D_SHA512 -> Just "SHA512"
  D_SHA512_224 -> Just "SHA512-224"
  D_SHA512_256 -> Just "SHA512-256"
  D_SHA3_224 -> Just "SHA3-224"
  D_SHA3_256 -> Just "SHA3-256"
  D_SHA3_384 -> Just "SHA3-384"
  D_SHA3_512 -> Just "SHA3-512"
  D_RIPEMD160 -> Just "RIPEMD160"
  D_SHAKE128 -> Nothing
  D_SHAKE256 -> Nothing
  D_BLAKE2B512 -> Just "BLAKE2B-512"
  D_BLAKE2B160 -> Just "BLAKE2B-160"
  D_BLAKE2B256 -> Just "BLAKE2B-256"
  D_BLAKE2B384 -> Just "BLAKE2B-384"

-- | The engine digest algorithm for one pre-hash digest (the
-- ten PKCS #11 v3.2 pre-hash digests, spec Tables 284/294).
-- Engines hash through this; the spec itself carries the
-- 'PrehashDigest', so off-table digests are unrepresentable.
prehashDigestAlg :: PrehashDigest -> DigestAlg
prehashDigestAlg d = case d of
  PH_SHA224 -> D_SHA224
  PH_SHA256 -> D_SHA256
  PH_SHA384 -> D_SHA384
  PH_SHA512 -> D_SHA512
  PH_SHA3_224 -> D_SHA3_224
  PH_SHA3_256 -> D_SHA3_256
  PH_SHA3_384 -> D_SHA3_384
  PH_SHA3_512 -> D_SHA3_512
  PH_SHAKE128 -> D_SHAKE128
  PH_SHAKE256 -> D_SHAKE256

-- | Capability string required by one MAC spec. 'Nothing' means the
-- spec is never servable: a non-HMAC family, an XOF digest, or a
-- truncation outside @1..width@ (zero and over-width are guard
-- misses, never silent slices).
hmacSpecCap :: MacSpec -> Maybe String
hmacSpecCap (MacHMAC alg trunc) = do
  stem <- digestMacStem alg
  w <- digestOutLen alg
  case trunc of
    Nothing -> pure ("HMAC-" ++ stem)
    Just n
      | n >= 1 && n <= w -> pure ("HMAC-" ++ stem ++ "-GENERAL")
      | otherwise -> Nothing
hmacSpecCap _ = Nothing

-- | Capability string required by standalone Poly1305: the single
-- @POLY1305@ name. 'Nothing' means a non-Poly1305 family.
poly1305SpecCap :: MacSpec -> Maybe String
poly1305SpecCap MacPoly1305 = Just "POLY1305"
poly1305SpecCap _ = Nothing

-- | Capability string required by one KMAC spec: @KMAC128@ or
-- @KMAC256@. 'Nothing' means the spec is never servable: a
-- non-KMAC family, an output length outside 1..256 (zero selects
-- XOF mode), or an over-ceiling customization string.
kmacSpecCap :: MacSpec -> Maybe String
kmacSpecCap (MacKMAC128 n c)
  | n >= 1 && n <= 256 && BS.length c <= 65536 = Just "KMAC128"
  | otherwise = Nothing
kmacSpecCap (MacKMAC256 n c)
  | n >= 1 && n <= 256 && BS.length c <= 65536 = Just "KMAC256"
  | otherwise = Nothing
kmacSpecCap _ = Nothing

-- | Capability string required by one RSA PKCS#1 v1.5 spec.
-- 'Nothing' means the spec is never servable: a non-RSA family or
-- an XOF digest (v1.5 needs a fixed-width hash). Reuses the digest
-- stems ('digestMacStem' names digests, not just MACs).
rsaSigCap :: SigSpec -> Maybe String
rsaSigCap (SigRSA_PKCS1v15 alg) = ("RSA-PKCS1v15-" ++) <$> digestMacStem alg
rsaSigCap SigRSA_Raw = Just "RSA-RAW"
rsaSigCap SigRSA_X509 = Just "RSA-X509"
rsaSigCap _ = Nothing

-- | Capability string required by one RSA-PSS spec: the single
-- @RSA-PSS@ name when the hash and MGF are fixed-width digests and
-- the salt length is not negative (init bounds it by the key).
-- 'Nothing' means the spec is never servable.
rsaPssCap :: SigSpec -> Maybe String
rsaPssCap (SigRSA_PSS_Raw p) = rsaPssCap (SigRSA_PSS p)
rsaPssCap (SigRSA_PSS (PssParams h m s))
  | Just _ <- digestMacStem h
  , Just _ <- digestMacStem m
  , s >= 0 = Just "RSA-PSS"
rsaPssCap _ = Nothing

-- | Capability string required by one RSA-X9.31 spec: the single
-- @RSA-X931@ name for the raw row (the input length gates at op
-- time) and for fixed-width digests. 'Nothing' means the spec is
-- never servable (an XOF digest).
rsaX931Cap :: SigSpec -> Maybe String
rsaX931Cap (SigRSA_X931 Nothing) = Just "RSA-X931"
rsaX931Cap (SigRSA_X931 (Just alg)) = "RSA-X931" <$ digestMacStem alg
rsaX931Cap _ = Nothing

-- | Capability string required by one ECDSA spec:
-- @ECDSA-<curve>-<digest stem>@ for hash-and-sign,
-- @ECDSA-<curve>-RAW@ for the raw row. Curves cover the full
-- 'Haskoki.Der.curveTable' set, encodings DER/RAW, digests the
-- fixed-width set. 'Nothing' means the spec is never servable
-- (non-ECDSA family, off-set curve/encoding, or an XOF digest).
ecdsaSigCap :: SigSpec -> Maybe String
ecdsaSigCap (SigECDSA (EcSpec curve enc) digest)
  | curve `elem` coveredCurveNames
  , enc == "DER" || enc == "RAW" = case digest of
      Nothing -> Just ("ECDSA-" ++ curve ++ "-RAW")
      -- Sized digests are never ECDSA hash-and-sign rows: the
      -- native ECDSA call takes no output-size parameter, so a
      -- sized row would hash full-width behind a sized label.
      Just alg
        | isJust (digestSizedOut alg) -> Nothing
        | otherwise -> (("ECDSA-" ++ curve ++ "-") ++) <$> digestMacStem alg
ecdsaSigCap _ = Nothing

-- | Capability string required by one DSA spec: @DSA-RAW@ for the
-- raw row, @DSA-<digest stem>@ for hash-and-sign. No curve
-- dimension (the key carries p/q/g); encodings DER/RAW, digests
-- the fixed-width set. 'Nothing' means the spec is never servable
-- (non-DSA family, off-set encoding, or an XOF digest).
dsaSigCap :: SigSpec -> Maybe String
dsaSigCap (SigDSA enc digest)
  | enc == "DER" || enc == "RAW" = case digest of
      Nothing -> Just "DSA-RAW"
      Just alg -> ("DSA-" ++) <$> digestMacStem alg
dsaSigCap _ = Nothing

-- | Capability string required by one EdDSA spec:
-- @EDDSA-<curve>@ for all schemes of the curve (RAW encoding).
-- 'Nothing' means the spec is never servable (non-EdDSA family,
-- off-set curve, or a non-RAW encoding).
eddsaSigCap :: SigSpec -> Maybe String
eddsaSigCap (SigEdDSA (EcSpec curve enc) _ _)
  | curve `elem` edwardsCurveNames
  , enc == "RAW" = Just ("EDDSA-" ++ curve)
eddsaSigCap _ = Nothing

-- | Capability string required by one ML-DSA spec:
-- @ML-DSA-44\/65\/87@, either hedge, contexts to 255 bytes (the
-- FIPS 204 bound). Pre-hash specs ride the same level names
-- (the R-11 probe proved message-encoding 0 for every digest,
-- so no per-digest cap dimension exists; the spec carries the
-- 'PrehashDigest' itself, so off-table digests are
-- unrepresentable). 'Nothing' means the spec is never servable
-- (non-ML-DSA family - SLH-DSA levels included - a context
-- with an external mu, or an overlong context).
mldsaSigCap :: SigSpec -> Maybe String
mldsaSigCap (SigMLDSA alg mu ctx _)
  -- The context of an external mu is inside the mu.
  | not mu || BS.null ctx = mldsaLevelCap alg ctx
mldsaSigCap (SigMLDSA_PH alg _ _ ctx _) = mldsaLevelCap alg ctx
mldsaSigCap _ = Nothing

-- | The level capability name for one ML-DSA level + context
-- ('Nothing' for off-family levels or overlong contexts).
mldsaLevelCap :: PqcSigAlg -> ByteString -> Maybe String
mldsaLevelCap alg ctx
  | BS.length ctx <= 255 = ("ML-DSA-" ++) <$> levelSuffix alg
  | otherwise = Nothing
  where
    levelSuffix ML_DSA_44 = Just "44"
    levelSuffix ML_DSA_65 = Just "65"
    levelSuffix ML_DSA_87 = Just "87"
    levelSuffix _ = Nothing

-- | The twelve served SLH-DSA parameter sets (the single list
-- both engines advertise from, so capabilities cannot drift).
slhdsaSets :: [PqcSigAlg]
slhdsaSets =
  [ SLH_DSA_SHA2_128s, SLH_DSA_SHA2_128f
  , SLH_DSA_SHA2_192s, SLH_DSA_SHA2_192f
  , SLH_DSA_SHA2_256s, SLH_DSA_SHA2_256f
  , SLH_DSA_SHAKE_128s, SLH_DSA_SHAKE_128f
  , SLH_DSA_SHAKE_192s, SLH_DSA_SHAKE_192f
  , SLH_DSA_SHAKE_256s, SLH_DSA_SHAKE_256f
  ]

-- | Capability string required by one SLH-DSA spec: the engine
-- set name (@SLH-DSA-SHA2-128s@, ...), either hedge, contexts to
-- 255 bytes (the FIPS 205 bound). Pre-hash specs ride the same
-- set names (the R-11 probe proved message-encoding 0 for
-- every digest, so no per-digest cap dimension exists; the
-- spec carries the 'PrehashDigest' itself, so off-table
-- digests are unrepresentable). 'Nothing' means the spec is
-- never servable (non-SLH-DSA family or an overlong context).
slhdsaSigCap :: SigSpec -> Maybe String
slhdsaSigCap (SigSLHDSA alg ctx _) = slhdsaSetCap alg ctx
slhdsaSigCap (SigSLHDSA_PH alg _ _ ctx _) = slhdsaSetCap alg ctx
slhdsaSigCap _ = Nothing

-- | The set capability name for one SLH-DSA set + context
-- ('Nothing' for off-family sets or overlong contexts).
slhdsaSetCap :: PqcSigAlg -> ByteString -> Maybe String
slhdsaSetCap alg ctx
  | BS.length ctx <= 255 = slhName alg
  | otherwise = Nothing
  where
    slhName SLH_DSA_SHA2_128s = Just "SLH-DSA-SHA2-128s"
    slhName SLH_DSA_SHA2_128f = Just "SLH-DSA-SHA2-128f"
    slhName SLH_DSA_SHA2_192s = Just "SLH-DSA-SHA2-192s"
    slhName SLH_DSA_SHA2_192f = Just "SLH-DSA-SHA2-192f"
    slhName SLH_DSA_SHA2_256s = Just "SLH-DSA-SHA2-256s"
    slhName SLH_DSA_SHA2_256f = Just "SLH-DSA-SHA2-256f"
    slhName SLH_DSA_SHAKE_128s = Just "SLH-DSA-SHAKE-128s"
    slhName SLH_DSA_SHAKE_128f = Just "SLH-DSA-SHAKE-128f"
    slhName SLH_DSA_SHAKE_192s = Just "SLH-DSA-SHAKE-192s"
    slhName SLH_DSA_SHAKE_192f = Just "SLH-DSA-SHAKE-192f"
    slhName SLH_DSA_SHAKE_256s = Just "SLH-DSA-SHAKE-256s"
    slhName SLH_DSA_SHAKE_256f = Just "SLH-DSA-SHAKE-256f"
    slhName _ = Nothing

-- | Capability string required by one ECDH spec: @ECDH@ for plain
-- agreement, @ECDH-COFACTOR@ for cofactor-multiplied.
ecdhCap :: EcdhSpec -> String
ecdhCap EcdhPlain = "ECDH"
ecdhCap EcdhCofactor = "ECDH-COFACTOR"

-- | Capability string required by one DH spec: @DH@ (raw finite-field
-- agreement; both rows agree identically).
dhCap :: DhSpec -> String
dhCap DhPlain = "DH"

data MacSpec
  = MacHMAC { macDigest :: !DigestAlg, macTruncLen :: !(Maybe Int) }
  | MacCMAC { macCipher :: !CipherSpec }
  | MacPoly1305
    -- ^ Standalone Poly1305 (CKM_POLY1305): 32-byte one-time key,
    -- 16-byte tag, no parameters.
  | MacKMAC128 { macOutLen :: !Int, macCustom :: !ByteString }
  | MacKMAC256 { macOutLen :: !Int, macCustom :: !ByteString }
  deriving (Eq, Show)

data CipherSpec
  = C_AES128_CBC | C_AES192_CBC | C_AES256_CBC
  | C_AES128_CTR | C_AES192_CTR | C_AES256_CTR
  | C_AES128_ECB | C_AES192_ECB | C_AES256_ECB
  | C_AES128_CTS | C_AES192_CTS | C_AES256_CTS
  | C_AES128_CFB128 | C_AES192_CFB128 | C_AES256_CFB128
  | C_AES128_CFB8 | C_AES192_CFB8 | C_AES256_CFB8
  | C_AES128_CFB1 | C_AES192_CFB1 | C_AES256_CFB1
  | C_AES128_OFB | C_AES192_OFB | C_AES256_OFB
  | C_AES128_KW | C_AES192_KW | C_AES256_KW
  | C_AES128_KWP | C_AES192_KWP | C_AES256_KWP
  | C_AES128_XTS | C_AES256_XTS
  | C_DES3_CBC | C_DES3_ECB
  | C_DES_ECB | C_DES_CBC | C_DES_OFB64 | C_DES_CFB64 | C_DES_CFB8
  | C_CAST128_ECB | C_CAST128_CBC
  | C_CAST_ECB | C_CAST_CBC
  | C_CAST3_ECB | C_CAST3_CBC
  | C_IDEA_ECB | C_IDEA_CBC
  | C_SEED_ECB | C_SEED_CBC
  | C_BLOWFISH_CBC
  | C_RC2_ECB Int | C_RC2_CBC Int
  | C_RC4
  | C_ARIA128_CBC | C_ARIA192_CBC | C_ARIA256_CBC
  | C_ARIA128_ECB | C_ARIA192_ECB | C_ARIA256_ECB
  | C_CAMELLIA128_CBC | C_CAMELLIA192_CBC | C_CAMELLIA256_CBC
  | C_CAMELLIA128_ECB | C_CAMELLIA192_ECB | C_CAMELLIA256_ECB
  | C_CAMELLIA128_CTR | C_CAMELLIA192_CTR | C_CAMELLIA256_CTR
  | C_CHACHA20
  deriving (Eq, Ord, Show)

-- | The AES key-wrap specs: KW runs RFC 3394 (input a multiple
-- of 8 bytes, minimum 16; output expands by the 8-byte IV), KWP
-- runs RFC 5649 (any input length >= 1; output pads to a multiple
-- of 8 plus the 8-byte IV). Both take no IV.
isKwSpec :: CipherSpec -> Bool
isKwSpec C_AES128_KW = True
isKwSpec C_AES192_KW = True
isKwSpec C_AES256_KW = True
isKwSpec _ = False

isKwpSpec :: CipherSpec -> Bool
isKwpSpec C_AES128_KWP = True
isKwpSpec C_AES192_KWP = True
isKwpSpec C_AES256_KWP = True
isKwpSpec _ = False

isWrapSpec :: CipherSpec -> Bool
isWrapSpec spec = isKwSpec spec || isKwpSpec spec

-- | The AES-XTS specs: IEEE 1619 tweakable encryption over data
-- units of >= 16 bytes (any length above; ciphertext stealing
-- covers ragged tails, length-preserving). Keys are double-width
-- (data key + tweak key: 32 bytes under AES-128, 64 under
-- AES-256); there is no 192 width (the provider has no
-- AES-192-XTS). The 16-byte tweak rides as the IV.
isXtsSpec :: CipherSpec -> Bool
isXtsSpec C_AES128_XTS = True
isXtsSpec C_AES256_XTS = True
isXtsSpec _ = False

-- | Accepted raw key lengths in bytes per cipher. Triple-DES takes
-- 16 two-key (@K1||K2@, expanded to @K1||K2||K1@) or 24 three-key
-- bytes; every other spec takes exactly its width. Both engines
-- enforce this; RecipeCipherSpec pins it against the recipe.
-- | Capability-canonical form: RC2 specs carry per-operation
-- effective bits, but capability sets are keyed by constructor.
-- The canonical 0-bits form never escapes: membership checks
-- normalize both sides, and execution always sees the original
-- spec (the recipe gates 1..1024 before the driver builds it).
cipherSpecCanon :: CipherSpec -> CipherSpec
cipherSpecCanon (C_RC2_ECB _) = C_RC2_ECB 0
cipherSpecCanon (C_RC2_CBC _) = C_RC2_CBC 0
cipherSpecCanon spec = spec

-- | The RC2 effective bits carried by a spec, if it is an RC2
-- spec. Both engines refuse 0 (the recipe's R2 fail-closed: no
-- silent provider default) and anything above 1024 before FFI.
rc2BitsOf :: CipherSpec -> Maybe Int
rc2BitsOf (C_RC2_ECB bits) = Just bits
rc2BitsOf (C_RC2_CBC bits) = Just bits
rc2BitsOf _ = Nothing

cipherKeyLens :: CipherSpec -> [Int]
cipherKeyLens spec = case spec of
  C_AES128_CBC -> [16]
  C_AES192_CBC -> [24]
  C_AES256_CBC -> [32]
  C_AES128_CTR -> [16]
  C_AES192_CTR -> [24]
  C_AES256_CTR -> [32]
  C_AES128_ECB -> [16]
  C_AES192_ECB -> [24]
  C_AES256_ECB -> [32]
  C_AES128_CTS -> [16]
  C_AES192_CTS -> [24]
  C_AES256_CTS -> [32]
  C_AES128_CFB128 -> [16]
  C_AES192_CFB128 -> [24]
  C_AES256_CFB128 -> [32]
  C_AES128_CFB8 -> [16]
  C_AES192_CFB8 -> [24]
  C_AES256_CFB8 -> [32]
  C_AES128_CFB1 -> [16]
  C_AES192_CFB1 -> [24]
  C_AES256_CFB1 -> [32]
  C_AES128_OFB -> [16]
  C_AES192_OFB -> [24]
  C_AES256_OFB -> [32]
  C_AES128_KW -> [16]
  C_AES192_KW -> [24]
  C_AES256_KW -> [32]
  C_AES128_KWP -> [16]
  C_AES192_KWP -> [24]
  C_AES256_KWP -> [32]
  C_AES128_XTS -> [32]
  C_AES256_XTS -> [64]
  C_DES3_CBC -> [16, 24]
  C_DES3_ECB -> [16, 24]
  C_DES_ECB -> [8]
  C_DES_CBC -> [8]
  C_DES_OFB64 -> [8]
  C_DES_CFB64 -> [8]
  C_DES_CFB8 -> [8]
  C_CAST128_ECB -> [1 .. 16]
  C_CAST128_CBC -> [1 .. 16]
  C_CAST_ECB -> [1 .. 8]
  C_CAST_CBC -> [1 .. 8]
  C_CAST3_ECB -> [1 .. 8]
  C_CAST3_CBC -> [1 .. 8]
  C_IDEA_ECB -> [16]
  C_IDEA_CBC -> [16]
  C_SEED_ECB -> [16]
  C_SEED_CBC -> [16]
  C_BLOWFISH_CBC -> [4 .. 56]
  C_RC2_ECB _ -> [1 .. 128]
  C_RC2_CBC _ -> [1 .. 128]
  C_RC4 -> [1 .. 255]
  C_ARIA128_CBC -> [16]
  C_ARIA192_CBC -> [24]
  C_ARIA256_CBC -> [32]
  C_ARIA128_ECB -> [16]
  C_ARIA192_ECB -> [24]
  C_ARIA256_ECB -> [32]
  C_CAMELLIA128_CBC -> [16]
  C_CAMELLIA192_CBC -> [24]
  C_CAMELLIA256_CBC -> [32]
  C_CAMELLIA128_ECB -> [16]
  C_CAMELLIA192_ECB -> [24]
  C_CAMELLIA256_ECB -> [32]
  C_CAMELLIA128_CTR -> [16]
  C_CAMELLIA192_CTR -> [24]
  C_CAMELLIA256_CTR -> [32]
  C_CHACHA20 -> [32]

-- | IV length in bytes per cipher: the block width for CBC, CTS,
-- CFB128, CFB8, CFB1 and OFB, 16 for CTR, 16 for the XTS tweak,
-- 0 for ECB, KW and KWP (wraps default to the fixed AIV; the
-- caller-IV widths ride 'cipherIvLenOk'), 16 for ChaCha20 (the
-- 4-byte little-endian initial block counter plus the 12-byte
-- nonce - exactly the IV layout @EVP_chacha20@ takes; the driver
-- splits the canonical image into this framing). Both
-- engines enforce this; RecipeCipherSpec pins it
-- against the recipe.
cipherIvLen :: CipherSpec -> Int
cipherIvLen spec = case spec of
  C_AES128_CBC -> 16
  C_AES192_CBC -> 16
  C_AES256_CBC -> 16
  C_AES128_CTR -> 16
  C_AES192_CTR -> 16
  C_AES256_CTR -> 16
  C_AES128_ECB -> 0
  C_AES192_ECB -> 0
  C_AES256_ECB -> 0
  C_AES128_CTS -> 16
  C_AES192_CTS -> 16
  C_AES256_CTS -> 16
  C_AES128_CFB128 -> 16
  C_AES192_CFB128 -> 16
  C_AES256_CFB128 -> 16
  C_AES128_CFB8 -> 16
  C_AES192_CFB8 -> 16
  C_AES256_CFB8 -> 16
  C_AES128_CFB1 -> 16
  C_AES192_CFB1 -> 16
  C_AES256_CFB1 -> 16
  C_AES128_OFB -> 16
  C_AES192_OFB -> 16
  C_AES256_OFB -> 16
  C_AES128_KW -> 0
  C_AES192_KW -> 0
  C_AES256_KW -> 0
  C_AES128_KWP -> 0
  C_AES192_KWP -> 0
  C_AES256_KWP -> 0
  C_AES128_XTS -> 16
  C_AES256_XTS -> 16
  C_DES3_CBC -> 8
  C_DES3_ECB -> 0
  C_DES_ECB -> 0
  C_DES_CBC -> 8
  C_DES_OFB64 -> 8
  C_DES_CFB64 -> 8
  C_DES_CFB8 -> 8
  C_CAST128_ECB -> 0
  C_CAST128_CBC -> 8
  C_CAST_ECB -> 0
  C_CAST_CBC -> 8
  C_CAST3_ECB -> 0
  C_CAST3_CBC -> 8
  C_IDEA_ECB -> 0
  C_IDEA_CBC -> 8
  C_SEED_ECB -> 0
  C_SEED_CBC -> 16
  C_BLOWFISH_CBC -> 8
  C_RC2_ECB _ -> 0
  C_RC2_CBC _ -> 8
  C_RC4 -> 0
  C_ARIA128_CBC -> 16
  C_ARIA192_CBC -> 16
  C_ARIA256_CBC -> 16
  C_ARIA128_ECB -> 0
  C_ARIA192_ECB -> 0
  C_ARIA256_ECB -> 0
  C_CAMELLIA128_CBC -> 16
  C_CAMELLIA192_CBC -> 16
  C_CAMELLIA256_CBC -> 16
  C_CAMELLIA128_ECB -> 0
  C_CAMELLIA192_ECB -> 0
  C_CAMELLIA256_ECB -> 0
  C_CAMELLIA128_CTR -> 16
  C_CAMELLIA192_CTR -> 16
  C_CAMELLIA256_CTR -> 16
  C_CHACHA20 -> 16

-- | Accepted IV widths per spec: 'cipherIvLen' everywhere except
-- the wraps, where the caller may pass the alternate initial
-- value (KW: 0/8, KWP: 0/4 - spec geometry, provider-proven).
-- Both engines gate on this; OpenSSLSpec pins the wrap widths.
cipherIvLenOk :: CipherSpec -> Int -> Bool
cipherIvLenOk spec n
  | isKwSpec spec = n == 0 || n == 8
  | isKwpSpec spec = n == 0 || n == 4
  | otherwise = n == cipherIvLen spec

-- | AEAD carries its own nonce/tag lengths; padding is never implicit.
data AeadSpec = AeadSpec
  { aeadAlg :: !String -- "AES-128-GCM" | "AES-192-GCM" | "AES-256-GCM" | "ChaCha20-Poly1305"
  , aeadNonceLen :: !Int
  , aeadTagLen :: !Int
  } deriving (Eq, Show)

data PssParams = PssParams
  { pssHash :: !DigestAlg, pssMgf :: !DigestAlg, pssSaltLen :: !Int }
  deriving (Eq, Show)

data OaepParams = OaepParams
  { oaepHash :: !DigestAlg, oaepMgf :: !DigestAlg, oaepLabel :: !ByteString }
  deriving (Eq, Show)

-- | RSA cipher padding selector: OAEP with explicit parameters,
-- PKCS#1 v1.5 (no parameters; the typed input bound is k - 11), or
-- X.509 raw (no parameters; inputs left-pad to the modulus width k
-- and outputs are full k-blocks).
data RsaCipherParams = RsaOaep OaepParams | RsaPkcs1 | RsaX509
  deriving (Eq, Show)

data EcSpec = EcSpec
  { ecCurve :: !String -- coveredCurveNames | "Ed25519" | ...
  , ecEncoding :: !String -- "DER" | "RAW" | "COMPRESSED" | "UNCOMPRESSED"
  } deriving (Eq, Show)

-- | PQC KEM algorithms: explicit parameter set, no bare "ML-KEM".
data PqcKemAlg = ML_KEM_512 | ML_KEM_768 | ML_KEM_1024
  deriving (Eq, Ord, Show, Enum, Bounded)

data KemSpec = KemSpec
  { kemAlg :: !PqcKemAlg
  } deriving (Eq, Show)

-- | ECDH agreement shape: plain or cofactor-multiplied.
-- The KDF dimension is not modeled: only raw (@CKD_NULL@) secrets
-- are served, and the recipe refuses every other selector.
data EcdhSpec = EcdhPlain | EcdhCofactor
  deriving (Eq, Ord, Show, Enum, Bounded)

-- | Finite-field DH agreement shape: raw (@CKD_NULL@) secrets only.
-- Both rows (PKCS#3, X9.42) agree identically; the row distinction
-- gates the base key type at the planner, not the math here.
data DhSpec = DhPlain
  deriving (Eq, Ord, Show, Enum, Bounded)

-- | PQC signatures: explicit parameter set incl. prehash/mu/context knobs.
data PqcSigAlg
  = ML_DSA_44 | ML_DSA_65 | ML_DSA_87
  | SLH_DSA_SHA2_128s | SLH_DSA_SHA2_128f | SLH_DSA_SHA2_192s
  | SLH_DSA_SHA2_192f | SLH_DSA_SHA2_256s | SLH_DSA_SHA2_256f
  | SLH_DSA_SHAKE_128s | SLH_DSA_SHAKE_128f | SLH_DSA_SHAKE_192s
  | SLH_DSA_SHAKE_192f | SLH_DSA_SHAKE_256s | SLH_DSA_SHAKE_256f
  deriving (Eq, Ord, Show)

data SigSpec
  = SigRSA_PKCS1v15 { sigDigest :: !DigestAlg }
  | SigRSA_Raw
    -- ^ Raw PKCS#1 v1.5 private operation (CKM_RSA_PKCS): the input
    -- is signed directly with block-type-1 padding, no hashing.
  | SigRSA_X509
    -- ^ Raw RSA (CKM_RSA_X_509): short inputs left-pad with zero
    -- bytes to the modulus width, no padding, no hashing.
  | SigRSA_PSS { sigPss :: !PssParams }
  | SigRSA_PSS_Raw { sigPss :: !PssParams }
    -- ^ PSS over a caller-computed digest (CKM_RSA_PKCS_PSS); the
    -- input is exactly the hash width.
  | SigRSA_X931 { sigX931Digest :: !(Maybe DigestAlg) }
    -- ^ X9.31 padding (ANSI X9.31): Nothing = raw (caller hashed;
    -- the input length selects the hash id - 20/32/48/64 bytes map
    -- to SHA-1/SHA-256/SHA-384/SHA-512, anything else refuses);
    -- Just d = digest-then-sign with d.
  | SigECDSA { sigEc :: !EcSpec, sigEcDigest :: !(Maybe DigestAlg) }
    -- ^ Nothing = raw (caller hashed); Just d = digested input.
  | SigDSA { sigDsaEncoding :: !String, sigDsaDigest :: !(Maybe DigestAlg) }
    -- ^ DSA (FIPS 186): Nothing = raw (caller hashed, >= 20 bytes);
    -- Just d = digested input. Encoding is "RAW" (r||s) or "DER".
    -- No curve label (unlike ECDSA): the key carries p/q/g.
  | SigEdDSA { sigEc :: !EcSpec, sigEdPrehash :: !Bool, sigContext :: !ByteString }
    -- ^ RFC 8032: Ed25519 with a context is Ed25519ctx. The input is
    -- the message, also with prehash.
  | SigMLDSA
      { sigPqcAlg :: !PqcSigAlg
      , sigMu :: !Bool -- ^ ML-DSA-MU external-mu mode
      , sigContext :: !ByteString
      , sigHedge :: !Bool -- ^ hedged vs deterministic
      }
  | SigMLDSA_PH
      { sigPqcAlg :: !PqcSigAlg
      , sigPhDigest :: !PrehashDigest -- ^ the pre-hash function (one of the ten)
      , sigPhPrehashed :: !Bool -- ^ True: the input is PH(M) (generic row);
                                -- False: hash the message first (variants)
      , sigContext :: !ByteString
      , sigHedge :: !Bool -- ^ hedged vs deterministic
      }
  | SigSLHDSA
      { sigPqcAlg :: !PqcSigAlg
      , sigContext :: !ByteString
      , sigHedge :: !Bool
      }
  | SigSLHDSA_PH
      { sigPqcAlg :: !PqcSigAlg
      , sigPhDigest :: !PrehashDigest -- ^ the pre-hash function (one of the ten)
      , sigPhPrehashed :: !Bool -- ^ True: the input is PH(M) (generic row);
                                -- False: hash the message first (variants)
      , sigContext :: !ByteString
      , sigHedge :: !Bool -- ^ hedged vs deterministic
      }
  deriving (Eq, Show)

data KeyGenSpec
  = GenRSA { genBits :: !Int, genExponent :: !Integer }
  | GenEC { genEc :: !EcSpec }
  | GenDSAParams { genDsaPBits :: !Int, genDsaQBits :: !Int }
    -- ^ DSA domain parameters ((L, N) pair; the OpenSSL backend
    -- runs 186-2 at 1024/160, 186-4 above and answers lone DER
    -- params; synthetic emits opaque test bytes).
  | GenDSAKeypair { genDsaParams :: !ByteString }
    -- ^ DSA keypair from DER domain parameters; answers the
    -- PKCS#8/SPKI DER halves.
  | GenDHKeypair { genDhParams :: !ByteString }
    -- ^ DH keypair from DER domain parameters (PKCS#3 or X9.42);
    -- answers the PKCS#8/SPKI DER halves.
  | GenDHKeypairSized { genDhPrivBits :: !Int, genDhParams :: !ByteString }
    -- ^ The same with a private value of exactly that many bits
    -- (CKA_VALUE_BITS).
  | GenEdDSAKeypair { genEdwardsName :: !ByteString }
    -- ^ Edwards keypair from the engine curve name; answers the
    -- PKCS#8/SPKI DER halves.
  | GenXDHKeypair { genMontgomeryName :: !ByteString }
    -- ^ Montgomery (XDH) keypair from the engine curve name;
    -- answers the PKCS#8/SPKI DER halves.
  | GenSym { genAlg :: !String, genLen :: !Int } -- "AES", "ChaCha20", "HMAC", "HOTP", "GENERIC"
  | GenMLKEM { genKem :: !PqcKemAlg }
  | GenMLDSA { genSigAlg :: !PqcSigAlg }
  | GenSLHDSA { genSigAlg :: !PqcSigAlg }
  deriving (Eq, Show)

-- | Sweep 'GenSym' label bounds (slice 11a): mirrors the planner
-- table ('Haskoki.Operation.KeyManagement.keygenSweepSpecs') so
-- both backends re-check lengths as defense in depth.
data SymLenBound
  = SymRange !Int !Int
  | SymDiscrete ![Int]
  deriving (Eq, Show)

-- | Admit one symmetric length (bytes) against its bound.
symLenBoundOk :: SymLenBound -> Int -> Bool
symLenBoundOk (SymRange lo hi) n = n >= lo && n <= hi
symLenBoundOk (SymDiscrete ns) n = n `elem` ns

-- | Label bounds for the sweep keygens (fixed sizes are
-- single-element discrete sets).
symKeygenBounds :: [(String, SymLenBound)]
symKeygenBounds =
  [ ("DES", SymDiscrete [8])
  , ("DES2", SymDiscrete [16])
  , ("IDEA", SymDiscrete [16])
  , ("SEED", SymDiscrete [16])
  , ("POLY1305", SymDiscrete [32])
  , ("ARIA", SymDiscrete [16, 24, 32])
  , ("CAMELLIA", SymDiscrete [16, 24, 32])
  , ("AES-XTS", SymDiscrete [32, 64])
  , ("CAST", SymRange 1 8)
  , ("CAST3", SymRange 1 8)
  , ("CAST128", SymRange 1 16)
  , ("RC2", SymRange 1 128)
  , ("RC4", SymRange 1 255)
  , ("BLOWFISH", SymRange 4 56)
  , ("HKDF", SymRange 1 255)
  , ("SHA-1-HMAC", SymRange 1 1024)
  , ("SHA224-HMAC", SymRange 1 1024)
  , ("SHA256-HMAC", SymRange 1 1024)
  , ("SHA384-HMAC", SymRange 1 1024)
  , ("SHA512-HMAC", SymRange 1 1024)
  , ("SHA512-224-HMAC", SymRange 1 1024)
  , ("SHA512-256-HMAC", SymRange 1 1024)
  , ("SHA3-224-HMAC", SymRange 1 1024)
  , ("SHA3-256-HMAC", SymRange 1 1024)
  , ("SHA3-384-HMAC", SymRange 1 1024)
  , ("SHA3-512-HMAC", SymRange 1 1024)
  , ("BLAKE2B-160-HMAC", SymRange 1 1024)
  , ("BLAKE2B-256-HMAC", SymRange 1 1024)
  , ("BLAKE2B-384-HMAC", SymRange 1 1024)
  , ("TLS-PRE-MASTER", SymDiscrete [46])
  ]

-- ---------------------------------------------------------------------------
-- Capability reports
-- ---------------------------------------------------------------------------

data DigestCaps = DigestCaps
  { dcAlgs :: !(Set DigestAlg), dcMultipart :: !Bool, dcXof :: !Bool }
  deriving (Eq, Show)

data CipherCaps = CipherCaps
  { ccCiphers :: !(Set CipherSpec), ccAead :: !(Set String) }
  deriving (Eq, Show)

data MacCaps = MacCaps { mcSpecs :: !(Set String) } deriving (Eq, Show)

data SigCaps = SigCaps
  { scSpecs :: !(Set String) -- ^ canonical names incl. param sets
  , scCurves :: !(Set String)
  , scPqcSign :: !(Set PqcSigAlg)
  } deriving (Eq, Show)

data KemCaps = KemCaps { kcAlgs :: !(Set PqcKemAlg) } deriving (Eq, Show)

data KdfCaps = KdfCaps { kcKdfs :: !(Set String) } deriving (Eq, Show)

data BackendCaps = BackendCaps
  { bcName :: !String -- ^ "openssl4" | "synthetic"
  , bcVersion :: !String -- ^ libcrypto version string
  , bcDigests :: !DigestCaps
  , bcCiphers :: !CipherCaps
  , bcMacs :: !MacCaps
  , bcSigs :: !SigCaps
  , bcKems :: !KemCaps
  , bcKdfs :: !KdfCaps
  , bcParamNotes :: !(Map String String) -- ^ secondary report: padding/hash-MGF
    -- pairs, saveability
  } deriving (Eq, Show)

-- | Fully evaluate a capability record (every name, set element,
-- note and integer field) and return it.
--
-- Why: GHC's RTS (seen on 9.10.3, 9.12.4 and 9.14.1; open upstream
-- as GHC #27272, a relative of #26324) can orphan the black hole of
-- a string literal CAF when two threads dup-evaluate the same lazily
-- black-holed thunk and that thunk's evaluation first-enters the
-- literal: the owner loses the continuation that would update it,
-- and every thread needing the literal deadlocks. Capability
-- records are shared by every concurrent open and every capability
-- reader, so a record that is published holds no thunk for two
-- threads to race on. When the provider starts the RTS itself it
-- pins one RTS capability and ignores GHCRTS, so those hosts no
-- longer reach multi-capability mode; the forcing stays because
-- the test suites run multi-capability and a published record must
-- hold no raceable thunk regardless.
--
-- Every 'String' and 'Int' reachable from 'BackendCaps' is forced
-- here: names, the cipher, AEAD, MAC, signature, curve and KDF name
-- sets, the RC2 bit counts and the note map. The digest, PQC and
-- KEM sets hold nullary constructors, and the Bool fields are
-- strict, so those are already in normal form. A new field of
-- another shape must be added here (the engine tests walk the
-- published records and fail on any reachable thunk).
forceCaps :: BackendCaps -> BackendCaps
forceCaps c =
  strs [bcName c, bcVersion c]
    `seq` Set.foldr (\spec r -> maybe () (`seq` ()) (rc2BitsOf spec) `seq` r) () (ccCiphers (bcCiphers c))
    `seq` strSet (ccAead (bcCiphers c))
    `seq` strSet (mcSpecs (bcMacs c))
    `seq` strSet (scSpecs (bcSigs c))
    `seq` strSet (scCurves (bcSigs c))
    `seq` strSet (kcKdfs (bcKdfs c))
    `seq` Map.foldrWithKey (\k v r -> str k `seq` str v `seq` r) () (bcParamNotes c)
    `seq` c
  where
    str :: String -> ()
    str = foldr seq ()
    strs = foldr (\x r -> str x `seq` r) ()
    strSet = Set.foldr (\x r -> str x `seq` r) ()


-- ---------------------------------------------------------------------------
-- The class
-- ---------------------------------------------------------------------------

-- | Largest 'seedRandom' seed in bytes (1 MiB, mirroring the
-- 1048576 native @RAND_bytes_ex@ window in @cbits/ossl4_ctx.h@).
-- Longer seeds are 'BackendBadParam' on every backend.
seedRandomMaxBytes :: Int
seedRandomMaxBytes = 1048576

-- | Largest single 'randomBytes' request in bytes (1 MiB, the same
-- window as 'seedRandomMaxBytes'). Longer requests are
-- 'BackendBadParam' on every backend: an unbounded request lets a
-- caller amplify one call into gigabytes of allocator pressure
-- (the oracle's 4 GiB probe OOM-killed the process pre-bound).
generateRandomMaxBytes :: Int
generateRandomMaxBytes = 1048576

-- | Crypto backend contract. Laws:
--
-- * All inputs/outputs are owned strict values; no Ptr/ForeignPtr crosses.
-- * Every execute path first checks its capability predicate; on miss it
--   returns 'BackendUnsupported' -- never substitutes another alg/param set.
-- * Failures are typed 'BackendError'; native codes are preserved in
--   'BackendNative' for traces, translated per-function to CKR by the
--   caller.
-- * Multipart state lives behind 'EngineResourceId' in the backend
--   registry; 'snapshotResource' reports @Left "unsaveable..."@ honestly
--   where the provider cannot serialize.
-- * Lifetime gate (backends with native state, implemented by
--   OpenSSL4): every stateful\/native method runs under the
--   backend's exclusive environment gate and 'closeBackend' takes
--   the same gate, so close waits for in-flight borrowers and
--   post-close stateful execute paths answer 'BackendInvalidState'.
--   Lock order is environment-then-registry; no caller callback
--   runs under the gate. Pure\/total operations stay total.
class CryptoBackend b where
  -- | Opaque backend handle (owns libctx/registry refs internally).
  data BackendEnv b

  backendName :: proxy b -> String

  -- | Open with a PRIVATE OSSL_LIB_CTX + explicit provider/property query.
  -- OpenSSL4: loads e.g. "default", never auto-loads a PKCS#11 provider.
  openBackend :: String -> IO (EngineResult (BackendEnv b))
  -- | Close drains registries and releases backend state exactly
  -- once. Backends with native state (OpenSSL4) take their
  -- exclusive lifetime gate first, waiting out in-flight native
  -- borrowers; concurrent and repeat closes serialize into the
  -- single drain. Every later stateful execute path answers
  -- 'BackendInvalidState' (capability guards still answer first;
  -- pure\/total operations stay total).
  closeBackend :: BackendEnv b -> IO ()

  -- | Full capability report.
  queryCapabilities :: BackendEnv b -> IO BackendCaps

  -- Digest (one-shot + multipart via resource id).
  digestOneShot :: BackendEnv b -> DigestAlg -> ByteString -> IO (EngineResult ByteString)
  digestInit :: BackendEnv b -> DigestAlg -> IO (EngineResult EngineResourceId)
  digestUpdate :: BackendEnv b -> EngineResourceId -> ByteString -> IO (EngineResult ())
  digestFinal :: BackendEnv b -> EngineResourceId -> IO (EngineResult ByteString)
  -- XOF one-shot with an explicit output length (the SHAKE
  -- key-derivation rows; guarded by 'xofServable').
  digestXof :: BackendEnv b -> DigestAlg -> ByteString -> Int -> IO (EngineResult ByteString)

  -- MAC authenticate / verify (constant-time compare inside backend).
  macSign :: BackendEnv b -> MacSpec -> KeyMaterial -> ByteString -> IO (EngineResult ByteString)
  macVerify :: BackendEnv b -> MacSpec -> KeyMaterial -> ByteString -> ByteString -> IO (EngineResult Bool)
  -- ^ 'EngineOk True/False' only for well-formed comparisons; a wrong
  -- tag surfaces as 'EngineFail (BackendAuthFailed ...)' so callers
  -- cannot confuse "no" with "broken".

  -- HMAC multipart via resource id: the init binds the key (oversized
  -- keys hash down per RFC 2104 section 2) and answers the context,
  -- each update feeds one part, and the final consumes the context
  -- and answers the tag (truncated per the init spec, exactly as
  -- 'macSign' truncates). 'hmacVerify' consumes the context and
  -- compares like 'macVerify'. Non-HMAC specs answer
  -- 'BackendUnsupported'; unknown ids answer 'BackendResourceGone'.
  -- Live HMAC contexts hold key bytes and are never saveable.
  hmacInit :: BackendEnv b -> MacSpec -> KeyMaterial -> IO (EngineResult EngineResourceId)
  hmacUpdate :: BackendEnv b -> EngineResourceId -> ByteString -> IO (EngineResult ())
  hmacFinal :: BackendEnv b -> EngineResourceId -> IO (EngineResult ByteString)
  hmacVerify :: BackendEnv b -> EngineResourceId -> ByteString -> IO (EngineResult Bool)

  -- Sign / verify with explicit spec (incl. PQC sign ops).
  sign :: BackendEnv b -> SigSpec -> KeyMaterial -> ByteString -> IO (EngineResult ByteString)
  verify :: BackendEnv b -> SigSpec -> KeyMaterial -> ByteString -> ByteString -> IO (EngineResult ())

  -- Symmetric encrypt / decrypt (+ AEAD with explicit AAD/nonce/tag split).
  cipherEncrypt :: BackendEnv b -> CipherSpec -> KeyMaterial -> ByteString -> ByteString -> IO (EngineResult ByteString)
  cipherDecrypt :: BackendEnv b -> CipherSpec -> KeyMaterial -> ByteString -> ByteString -> IO (EngineResult ByteString)
  aeadEncrypt :: BackendEnv b -> AeadSpec -> KeyMaterial -> ByteString -> ByteString -> ByteString -> IO (EngineResult (ByteString, ByteString))
  aeadDecrypt :: BackendEnv b -> AeadSpec -> KeyMaterial -> ByteString -> ByteString -> ByteString -> ByteString -> IO (EngineResult ByteString)

  -- Asymmetric encrypt / decrypt (padding explicit).
  pkeyEncrypt :: BackendEnv b -> RsaCipherParams -> KeyMaterial -> ByteString -> IO (EngineResult ByteString)
  pkeyDecrypt :: BackendEnv b -> RsaCipherParams -> KeyMaterial -> ByteString -> IO (EngineResult ByteString)

  -- Key generation (returns owned material or registry ref; never a Ptr).
  generateKey :: BackendEnv b -> KeyGenSpec -> IO (EngineResult (KeyMaterial, Maybe KeyMaterial))
  -- ^ (private-or-only, public-if-asymmetric)
  -- Random bytes: n >= 1 bytes from the backend RNG
  -- (libctx DRBG on OpenSSL4; seeded stream on synthetic).
  -- Requests longer than 'generateRandomMaxBytes' are
  -- 'BackendBadParam'.
  randomBytes :: BackendEnv b -> Int -> IO (EngineResult ByteString)
  -- Random reseed: mix @seed@ into the backend RNG.
  -- Synthetic REPLACES the stream origin (new seed plus counter
  -- reset, so the same seed plus the same subsequent call sequence
  -- replays byte-identical bytes); OpenSSL mixes via @RAND_add@
  -- (never replacing the DRBG state) with entropy estimate 0.0.
  -- Empty seeds are a vacuous 'EngineOk'; seeds longer than
  -- 'seedRandomMaxBytes' are 'BackendBadParam'.
  seedRandom :: BackendEnv b -> ByteString -> IO (EngineResult ())
  importKey :: BackendEnv b -> KeyMaterial -> IO (EngineResult KeyRef)
  exportKey :: BackendEnv b -> KeyRef -> IO (EngineResult KeyMaterial)
  destroyKey :: BackendEnv b -> KeyRef -> IO ()

  -- PQC KEM: encapsulate -> (ciphertext, sharedSecret); decapsulate ->
  -- sharedSecret. Implicit-rejection behavior is the REAL provider's.
  kemEncapsulate :: BackendEnv b -> KemSpec -> KeyMaterial -> IO (EngineResult (ByteString, ByteString))
  kemDecapsulate :: BackendEnv b -> KemSpec -> KeyMaterial -> ByteString -> IO (EngineResult ByteString)

  -- ECDH agreement: the raw x-coordinate secret at the
  -- curve's coordinate width (@CKD_NULL@ only - the recipe refuses
  -- every KDF selector). The real backend returns 32/48/66 bytes
  -- per the base curve; synthetic always returns the 72-byte max
  -- width. The driver truncates to the planned length.
  ecdhDerive :: BackendEnv b -> EcdhSpec -> KeyMaterial -> KeyMaterial -> IO (EngineResult ByteString)
  -- ^ (base private, peer public) -> full secret.

  -- DH agreement: the raw shared secret at
  -- the prime byte width, left-padded (PKCS #3; the shim sets DH padding;
  -- @CKD_NULL@ only - the recipe refuses every KDF selector). The
  -- peer rides as bare big-endian bytes ('KeyDer'); the real
  -- backend range-checks @1 < y < p - 1@ natively and refuses
  -- out-of-range peers as parameter faults. Synthetic answers the
  -- 512-byte max width deterministically. The driver truncates to
  -- the planned length.
  dhDerive :: BackendEnv b -> DhSpec -> KeyMaterial -> KeyMaterial -> IO (EngineResult ByteString)
  -- ^ (base private, peer public value) -> full secret.

  -- | Public key from private (CKM_PUB_KEY_FROM_PRIV_KEY):
  -- the DER SubjectPublicKeyInfo for a PKCS#8 private half of
  -- a served family (RSA, EC, Montgomery, Edwards). Type scope
  -- and the EC embedded-point stance are the planner's; the
  -- backends answer bytes or refuse malformed halves. The real
  -- backend loads and re-exports via the provider; synthetic
  -- answers a deterministic labeled double (the finisher
  -- passes unparseable halves through unstamped).
  pubFromPriv :: BackendEnv b -> KeyMaterial -> IO (EngineResult ByteString)
  -- ^ base private half -> DER SPKI.

  -- | Load key DER the way later operations will and answer the
  -- provider's own encoding of it. 'KeyHalfPublic' (SPKI) also runs
  -- the provider's public-key check; 'KeyHalfPrivate' (PKCS#8)
  -- expands a seed-only ML-DSA or ML-KEM key. A key the provider
  -- refuses is 'BackendBadKey'. Synthetic keys have no DER, so that
  -- backend answers 'BackendUnsupported'.
  checkKey :: BackendEnv b -> KeyHalf -> ByteString -> IO (EngineResult ByteString)

  -- Resource lifecycle for multipart/streaming contexts.
  snapshotResource :: BackendEnv b -> EngineResourceId -> IO (Either String ByteString)
  -- ^ 'Left "unsaveable:..."' where the provider cannot serialize.
  restoreResource :: BackendEnv b -> ByteString -> IO (EngineResult EngineResourceId)
  releaseResource :: BackendEnv b -> EngineResourceId -> IO ()
  resourceSaveability :: BackendEnv b -> EngineResourceId -> IO ResourceSaveability
  -- ^ Per-resource saveability declaration: saveable resources snapshot
  -- via 'snapshotResource'; unsaveable ones answer the typed reason.
