{-# LANGUAGE OverloadedStrings #-}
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
* Multipart state lives behind 'EngineResourceId'.
* Lifetime gate (backends with native state, implemented by
  OpenSSL4): every stateful\/native method runs under the backend's
  exclusive environment lifetime gate, and 'closeBackend' takes the
  same gate - close waits for in-flight native borrowers, and every
  post-close stateful execute path answers 'BackendInvalidState'
  without touching native state. Guards still answer first (even
  when closed); lock order is environment-then-registry; no call nests
  the gate and no caller-supplied callback runs under it. Cached
  capability reads stay total, even post-close.
-}
{-# LANGUAGE TypeFamilies #-}
module Haskoki.Engine.Backend
  ( -- * Errors and results
    BackendError (..)
  , EngineResult (..)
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
  , digestOfStem
  , digestSizedOut
  , isXofAlg
  , xofFetchName
  , xofServable
  , digestMacStem
  , prehashDigestAlg
  , macCap
  , sigCap
  , parameterSetName
  , slhdsaSets
  , ecdhCap
  , dhCap
  , MacSpec (..)
  , CipherSpec (..)
  , CipherFacts (..)
  , CipherWay (..)
  , cipherFacts
  , cipherSpecs
  , cipherKeyLens
  , cipherIvLen
  , cipherIvLenOk
  , cipherSpecCanon
  , rc2BitsOf
  , AeadSpec (..)
  , SigSpec (..)
  , PssParams (..)
  , OaepParams (..)
  , RsaCipherParams (..)
  , EcSpec (..)
  , KemAlg (..)
  , PqcSigAlg (..)
  , KemSpec (..)
  , EcdhSpec (..)
  , DhSpec (..)
  , KeyGenSpec (..)
  , KeyMaterial (..)
  , keyMaterialBytes
  , KeyHalf (..)
    -- * Class
  , CryptoBackend (..)
    -- * Random reseed bound
  , seedRandomMaxBytes
    -- * Random output bound
  , generateRandomMaxBytes
  ) where

import Data.ByteString (ByteString)
import qualified Data.ByteString as BS
import qualified Data.Map.Strict as Map
import Data.Maybe (isJust, isNothing)
import Data.Set (Set)
import qualified Data.Set as Set
import Data.Text (Text)
import qualified Data.Text as T

import Haskoki.Recipe.Digest (digestWidth)
import Haskoki.Der (coveredCurveNames, edwardsCurveNames)
import Haskoki.Operation.Kem (KemAlg (..), parameterSetName)
import Haskoki.Operation.Prehash (PrehashDigest (..))
import Haskoki.Types (EngineResourceId (..), redactShown)

-- | Normalized owned key material crossing the boundary.
data KeyMaterial
  = KeyBytes !ByteString -- ^ symmetric / seed material
  | KeyDer !ByteString -- ^ DER SubjectPublicKeyInfo / PKCS#8
  deriving (Eq)

-- | 'Show' redacts the bytes: material renders its kind and length only
-- ('redactShown'). Explicit inspection pattern-matches the constructors.
instance Show KeyMaterial where
  show (KeyBytes bs) = "KeyBytes " ++ redactShown "key" (BS.length bs)
  show (KeyDer bs) = "KeyDer " ++ redactShown "key-der" (BS.length bs)

keyMaterialBytes :: KeyMaterial -> ByteString
keyMaterialBytes (KeyBytes bs) = bs
keyMaterialBytes (KeyDer bs) = bs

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
  deriving (Eq, Functor, Show)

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

-- | The short name of a digest, as in the digest recipes. 'Nothing' for
-- the SHAKE XOFs, which are no digests there.
stemOfDigest :: DigestAlg -> Maybe Text
stemOfDigest alg = case alg of
  D_MD5 -> Just "MD5"
  D_SHA1 -> Just "SHA_1"
  D_SHA224 -> Just "SHA224"
  D_SHA256 -> Just "SHA256"
  D_SHA384 -> Just "SHA384"
  D_SHA512 -> Just "SHA512"
  D_SHA512_224 -> Just "SHA512_224"
  D_SHA512_256 -> Just "SHA512_256"
  D_SHA3_224 -> Just "SHA3_224"
  D_SHA3_256 -> Just "SHA3_256"
  D_SHA3_384 -> Just "SHA3_384"
  D_SHA3_512 -> Just "SHA3_512"
  D_RIPEMD160 -> Just "RIPEMD160"
  D_SHAKE128 -> Nothing
  D_SHAKE256 -> Nothing
  D_BLAKE2B512 -> Just "BLAKE2B_512"
  D_BLAKE2B160 -> Just "BLAKE2B_160"
  D_BLAKE2B256 -> Just "BLAKE2B_256"
  D_BLAKE2B384 -> Just "BLAKE2B_384"

-- | The digest with this short name.
digestOfStem :: Text -> Maybe DigestAlg
digestOfStem = (`Map.lookup` Map.fromList
  [(stem, alg) | alg <- [minBound ..], Just stem <- [stemOfDigest alg]])

-- | Fixed output width in bytes of a digest algorithm. 'Nothing'
-- for the SHAKE XOFs (variable output; never a fixed-width tag).
digestOutLen :: DigestAlg -> Maybe Int
digestOutLen alg = stemOfDigest alg >>= digestWidth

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
digestSizedOut alg
  | alg `elem` [D_BLAKE2B160, D_BLAKE2B256, D_BLAKE2B384] = digestOutLen alg
  | otherwise = Nothing

-- | Short MAC capability stem per digest algorithm ('Nothing' for
-- the XOFs, which never make fixed-width tags). Both engines derive
-- the @HMAC-\<stem\>@ and @HMAC-\<stem\>-GENERAL@ capability strings
-- from this; the engine specs pin the full advertised sets.
digestMacStem :: DigestAlg -> Maybe String
digestMacStem alg
  | alg == D_SHA1 = Just "SHA1"
  | otherwise = map dash . T.unpack <$> stemOfDigest alg
  where
    dash '_' = '-'
    dash c = c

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

-- | The capability name one MAC spec needs. 'Nothing' means the spec is
-- never served: an XOF digest, a truncation outside @1..width@ (zero
-- and over-width are guard misses, never silent slices), or a KMAC
-- output length outside 1..256 (zero selects XOF mode) or
-- customization string over the ceiling.
macCap :: MacSpec -> Maybe String
macCap spec = case spec of
  MacHMAC alg trunc -> do
    stem <- digestMacStem alg
    width <- digestOutLen alg
    case trunc of
      Nothing -> pure ("HMAC-" ++ stem)
      Just n | n >= 1 && n <= width -> pure ("HMAC-" ++ stem ++ "-GENERAL")
      _ -> Nothing
  MacPoly1305 -> Just "POLY1305"
  MacKMAC128 n custom -> kmac "KMAC128" n custom
  MacKMAC256 n custom -> kmac "KMAC256" n custom
  MacCMAC _ -> Nothing
  where
    kmac name n custom
      | n >= 1 && n <= 256 && BS.length custom <= 65536 = Just name
      | otherwise = Nothing

-- | The capability name one signature spec needs. 'Nothing' means the
-- spec is never served: an XOF digest, a curve or encoding outside the
-- set, a parameter set of the other family, or a context over the 255
-- bytes of FIPS 204 and 205.
sigCap :: SigSpec -> Maybe String
sigCap spec = case spec of
  SigRSA_PKCS1v15 alg -> ("RSA-PKCS1v15-" ++) <$> digestMacStem alg
  SigRSA_Raw -> Just "RSA-RAW"
  SigRSA_X509 -> Just "RSA-X509"
  -- Init bounds the salt by the key.
  SigRSA_PSS p -> pss p
  SigRSA_PSS_Raw p -> pss p
  -- The input length of the raw row is checked with the input.
  SigRSA_X931 hash -> "RSA-X931" <$ traverse digestMacStem hash
  SigECDSA (EcSpec curve enc) hash
    | curve `notElem` coveredCurveNames || enc `notElem` ["DER", "RAW"] -> Nothing
    -- The native ECDSA call takes no output size, so a sized digest
    -- would hash full-width behind a sized label.
    | maybe False (isJust . digestSizedOut) hash -> Nothing
    | otherwise -> (("ECDSA-" ++ curve ++ "-") ++) <$> hashOrRaw hash
  SigDSA enc hash
    | enc `notElem` ["DER", "RAW"] -> Nothing
    | otherwise -> ("DSA-" ++) <$> hashOrRaw hash
  SigEdDSA (EcSpec curve enc) _ _
    | curve `elem` edwardsCurveNames && enc == "RAW" -> Just ("EDDSA-" ++ curve)
    | otherwise -> Nothing
  -- The context of an external mu is inside the mu.
  SigMLDSA _ True context _ | not (BS.null context) -> Nothing
  SigMLDSA alg _ context _ -> parameterSet (alg `notElem` slhdsaSets) alg context
  SigMLDSA_PH alg _ _ context _ -> parameterSet (alg `notElem` slhdsaSets) alg context
  SigSLHDSA alg context _ -> parameterSet (alg `elem` slhdsaSets) alg context
  SigSLHDSA_PH alg _ _ context _ -> parameterSet (alg `elem` slhdsaSets) alg context
  where
    hashOrRaw = maybe (Just "RAW") digestMacStem
    pss (PssParams hash mgf salt)
      | salt < 0 || any (isNothing . digestMacStem) [hash, mgf] = Nothing
      | otherwise = Just "RSA-PSS"
    parameterSet ofFamily alg context
      | ofFamily && BS.length context <= 255 = Just (parameterSetName alg)
      | otherwise = Nothing

-- | The twelve SLH-DSA parameter sets.
slhdsaSets :: [PqcSigAlg]
slhdsaSets = [SLH_DSA_SHA2_128s ..]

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

-- | How a cipher is run.
data CipherWay
  = CipherPlain -- ^ one provider mode
  | CipherCts
    -- ^ CBC with ciphertext stealing (CS1), built over the provider's ECB
  | CipherKw
    -- ^ RFC 3394 key wrap: 8 bytes longer than the input, which has at
    -- least 16
  | CipherKwp
    -- ^ RFC 5649 key wrap with padding: any input from 1 byte
  | CipherXts
    -- ^ IEEE 1619: any input from 16 bytes, two keys in one, the tweak
    -- as the IV
  | CipherLegacy -- ^ one mode of the legacy provider
  deriving (Eq, Show)

-- | What is fixed for each cipher.
data CipherFacts = CipherFacts
  { cfName :: !String -- ^ the provider name that is fetched
  , cfWay :: !CipherWay
  , cfKeyLens :: ![Int] -- ^ accepted key lengths in bytes
  , cfIvLen :: !Int
    -- ^ IV length in bytes; for ChaCha20 the little-endian block counter
    -- and the nonce
  , cfUnit :: !Int -- ^ the input is a multiple of this many bytes
  }

-- | The one table of the ciphers, verified by executing the OpenSSLSpec
-- KATs against the pinned libcrypto.
cipherFacts :: CipherSpec -> CipherFacts
cipherFacts spec = case spec of
  C_AES128_CBC      -> CipherFacts "AES-128-CBC"      CipherPlain  [16] 16 16
  C_AES192_CBC      -> CipherFacts "AES-192-CBC"      CipherPlain  [24] 16 16
  C_AES256_CBC      -> CipherFacts "AES-256-CBC"      CipherPlain  [32] 16 16
  C_AES128_CTR      -> CipherFacts "AES-128-CTR"      CipherPlain  [16] 16 1
  C_AES192_CTR      -> CipherFacts "AES-192-CTR"      CipherPlain  [24] 16 1
  C_AES256_CTR      -> CipherFacts "AES-256-CTR"      CipherPlain  [32] 16 1
  C_AES128_ECB      -> CipherFacts "AES-128-ECB"      CipherPlain  [16] 0 16
  C_AES192_ECB      -> CipherFacts "AES-192-ECB"      CipherPlain  [24] 0 16
  C_AES256_ECB      -> CipherFacts "AES-256-ECB"      CipherPlain  [32] 0 16
  C_AES128_CTS      -> CipherFacts "AES-128-ECB"      CipherCts    [16] 16 1
  C_AES192_CTS      -> CipherFacts "AES-192-ECB"      CipherCts    [24] 16 1
  C_AES256_CTS      -> CipherFacts "AES-256-ECB"      CipherCts    [32] 16 1
  C_AES128_CFB128   -> CipherFacts "AES-128-CFB"      CipherPlain  [16] 16 1
  C_AES192_CFB128   -> CipherFacts "AES-192-CFB"      CipherPlain  [24] 16 1
  C_AES256_CFB128   -> CipherFacts "AES-256-CFB"      CipherPlain  [32] 16 1
  C_AES128_CFB8     -> CipherFacts "AES-128-CFB8"     CipherPlain  [16] 16 1
  C_AES192_CFB8     -> CipherFacts "AES-192-CFB8"     CipherPlain  [24] 16 1
  C_AES256_CFB8     -> CipherFacts "AES-256-CFB8"     CipherPlain  [32] 16 1
  C_AES128_CFB1     -> CipherFacts "AES-128-CFB1"     CipherPlain  [16] 16 1
  C_AES192_CFB1     -> CipherFacts "AES-192-CFB1"     CipherPlain  [24] 16 1
  C_AES256_CFB1     -> CipherFacts "AES-256-CFB1"     CipherPlain  [32] 16 1
  C_AES128_OFB      -> CipherFacts "AES-128-OFB"      CipherPlain  [16] 16 1
  C_AES192_OFB      -> CipherFacts "AES-192-OFB"      CipherPlain  [24] 16 1
  C_AES256_OFB      -> CipherFacts "AES-256-OFB"      CipherPlain  [32] 16 1
  C_AES128_KW       -> CipherFacts "AES-128-WRAP"     CipherKw     [16] 0 8
  C_AES192_KW       -> CipherFacts "AES-192-WRAP"     CipherKw     [24] 0 8
  C_AES256_KW       -> CipherFacts "AES-256-WRAP"     CipherKw     [32] 0 8
  C_AES128_KWP      -> CipherFacts "AES-128-WRAP-PAD" CipherKwp    [16] 0 1
  C_AES192_KWP      -> CipherFacts "AES-192-WRAP-PAD" CipherKwp    [24] 0 1
  C_AES256_KWP      -> CipherFacts "AES-256-WRAP-PAD" CipherKwp    [32] 0 1
  C_AES128_XTS      -> CipherFacts "AES-128-XTS"      CipherXts    [32] 16 1
  C_AES256_XTS      -> CipherFacts "AES-256-XTS"      CipherXts    [64] 16 1
  C_DES3_CBC        -> CipherFacts "DES-EDE3-CBC"     CipherPlain  [16, 24] 8 8
  C_DES3_ECB        -> CipherFacts "DES-EDE3"         CipherPlain  [16, 24] 0 8
  C_DES_ECB         -> CipherFacts "DES-ECB"          CipherLegacy [8] 0 8
  C_DES_CBC         -> CipherFacts "DES-CBC"          CipherLegacy [8] 8 8
  C_DES_OFB64       -> CipherFacts "DES-OFB"          CipherLegacy [8] 8 1
  C_DES_CFB64       -> CipherFacts "DES-CFB"          CipherLegacy [8] 8 1
  C_DES_CFB8        -> CipherFacts "DES-CFB8"         CipherLegacy [8] 8 1
  C_CAST128_ECB     -> CipherFacts "CAST5-ECB"        CipherLegacy [1 .. 16] 0 8
  C_CAST128_CBC     -> CipherFacts "CAST5-CBC"        CipherLegacy [1 .. 16] 8 8
  C_CAST_ECB        -> CipherFacts "CAST5-ECB"        CipherLegacy [1 .. 8] 0 8
  C_CAST_CBC        -> CipherFacts "CAST5-CBC"        CipherLegacy [1 .. 8] 8 8
  C_CAST3_ECB       -> CipherFacts "CAST5-ECB"        CipherLegacy [1 .. 8] 0 8
  C_CAST3_CBC       -> CipherFacts "CAST5-CBC"        CipherLegacy [1 .. 8] 8 8
  C_IDEA_ECB        -> CipherFacts "IDEA-ECB"         CipherLegacy [16] 0 8
  C_IDEA_CBC        -> CipherFacts "IDEA-CBC"         CipherLegacy [16] 8 8
  C_SEED_ECB        -> CipherFacts "SEED-ECB"         CipherLegacy [16] 0 16
  C_SEED_CBC        -> CipherFacts "SEED-CBC"         CipherLegacy [16] 16 16
  C_BLOWFISH_CBC    -> CipherFacts "BF-CBC"           CipherLegacy [4 .. 56] 8 8
  C_RC2_ECB _       -> CipherFacts "RC2-ECB"          CipherLegacy [1 .. 128] 0 8
  C_RC2_CBC _       -> CipherFacts "RC2-CBC"          CipherLegacy [1 .. 128] 8 8
  C_RC4             -> CipherFacts "RC4"              CipherLegacy [1 .. 255] 0 1
  C_ARIA128_CBC     -> CipherFacts "ARIA-128-CBC"     CipherPlain  [16] 16 16
  C_ARIA192_CBC     -> CipherFacts "ARIA-192-CBC"     CipherPlain  [24] 16 16
  C_ARIA256_CBC     -> CipherFacts "ARIA-256-CBC"     CipherPlain  [32] 16 16
  C_ARIA128_ECB     -> CipherFacts "ARIA-128-ECB"     CipherPlain  [16] 0 16
  C_ARIA192_ECB     -> CipherFacts "ARIA-192-ECB"     CipherPlain  [24] 0 16
  C_ARIA256_ECB     -> CipherFacts "ARIA-256-ECB"     CipherPlain  [32] 0 16
  C_CAMELLIA128_CBC -> CipherFacts "CAMELLIA-128-CBC" CipherPlain  [16] 16 16
  C_CAMELLIA192_CBC -> CipherFacts "CAMELLIA-192-CBC" CipherPlain  [24] 16 16
  C_CAMELLIA256_CBC -> CipherFacts "CAMELLIA-256-CBC" CipherPlain  [32] 16 16
  C_CAMELLIA128_ECB -> CipherFacts "CAMELLIA-128-ECB" CipherPlain  [16] 0 16
  C_CAMELLIA192_ECB -> CipherFacts "CAMELLIA-192-ECB" CipherPlain  [24] 0 16
  C_CAMELLIA256_ECB -> CipherFacts "CAMELLIA-256-ECB" CipherPlain  [32] 0 16
  C_CAMELLIA128_CTR -> CipherFacts "CAMELLIA-128-CTR" CipherPlain  [16] 16 1
  C_CAMELLIA192_CTR -> CipherFacts "CAMELLIA-192-CTR" CipherPlain  [24] 16 1
  C_CAMELLIA256_CTR -> CipherFacts "CAMELLIA-256-CTR" CipherPlain  [32] 16 1
  C_CHACHA20        -> CipherFacts "ChaCha20"         CipherPlain  [32] 16 1

-- | Every cipher, RC2 in its canonical form.
cipherSpecs :: [CipherSpec]
cipherSpecs =
  [ C_AES128_CBC, C_AES192_CBC, C_AES256_CBC
  , C_AES128_CTR, C_AES192_CTR, C_AES256_CTR
  , C_AES128_ECB, C_AES192_ECB, C_AES256_ECB
  , C_AES128_CTS, C_AES192_CTS, C_AES256_CTS
  , C_AES128_CFB128, C_AES192_CFB128, C_AES256_CFB128
  , C_AES128_CFB8, C_AES192_CFB8, C_AES256_CFB8
  , C_AES128_CFB1, C_AES192_CFB1, C_AES256_CFB1
  , C_AES128_OFB, C_AES192_OFB, C_AES256_OFB
  , C_AES128_KW, C_AES192_KW, C_AES256_KW
  , C_AES128_KWP, C_AES192_KWP, C_AES256_KWP
  , C_AES128_XTS, C_AES256_XTS
  , C_DES3_CBC, C_DES3_ECB
  , C_ARIA128_CBC, C_ARIA192_CBC, C_ARIA256_CBC
  , C_ARIA128_ECB, C_ARIA192_ECB, C_ARIA256_ECB
  , C_CAMELLIA128_CBC, C_CAMELLIA192_CBC, C_CAMELLIA256_CBC
  , C_CAMELLIA128_ECB, C_CAMELLIA192_ECB, C_CAMELLIA256_ECB
  , C_CAMELLIA128_CTR, C_CAMELLIA192_CTR, C_CAMELLIA256_CTR
  , C_CHACHA20
  , C_DES_ECB, C_DES_CBC, C_DES_OFB64, C_DES_CFB64, C_DES_CFB8
  , C_CAST128_ECB, C_CAST128_CBC
  , C_CAST_ECB, C_CAST_CBC
  , C_CAST3_ECB, C_CAST3_CBC
  , C_IDEA_ECB, C_IDEA_CBC
  , C_SEED_ECB, C_SEED_CBC
  , C_BLOWFISH_CBC
  , C_RC2_ECB 0, C_RC2_CBC 0
  , C_RC4
  ]

cipherKeyLens :: CipherSpec -> [Int]
cipherKeyLens = cfKeyLens . cipherFacts

cipherIvLen :: CipherSpec -> Int
cipherIvLen = cfIvLen . cipherFacts

-- | A wrap also takes the caller's alternate initial value.
cipherIvLenOk :: CipherSpec -> Int -> Bool
cipherIvLenOk spec n = n == cipherIvLen spec || case cfWay (cipherFacts spec) of
  CipherKw -> n == 8
  CipherKwp -> n == 4
  _ -> False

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

data KemSpec = KemSpec
  { kemAlg :: !KemAlg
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
  deriving (Eq, Ord, Show, Enum, Bounded)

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
  | GenMLKEM { genKem :: !KemAlg }
  | GenMLDSA { genSigAlg :: !PqcSigAlg }
  | GenSLHDSA { genSigAlg :: !PqcSigAlg }
  deriving (Eq, Show)

-- ---------------------------------------------------------------------------
-- Capability reports
-- ---------------------------------------------------------------------------

data DigestCaps = DigestCaps
  { dcAlgs :: !(Set DigestAlg), dcXof :: !Bool }
  deriving (Eq, Show)

data CipherCaps = CipherCaps { ccCiphers :: !(Set CipherSpec) } deriving (Eq, Show)

data MacCaps = MacCaps { mcSpecs :: !(Set String) } deriving (Eq, Show)

data SigCaps = SigCaps
  { scSpecs :: !(Set String) -- ^ canonical names incl. param sets
  , scCurves :: !(Set String)
  } deriving (Eq, Show)

data KemCaps = KemCaps { kcAlgs :: !(Set KemAlg) } deriving (Eq, Show)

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
  } deriving (Eq, Show)

-- | Fully evaluate a capability record (every name, set element
-- and integer field) and return it.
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
-- here: names, the MAC, signature, curve and KDF name sets and the
-- RC2 bit counts. The digest and KEM sets hold nullary constructors, and the Bool fields are
-- strict, so those are already in normal form. A new field of
-- another shape must be added here (the engine tests walk the
-- published records and fail on any reachable thunk).
forceCaps :: BackendCaps -> BackendCaps
forceCaps c =
  strs [bcName c, bcVersion c]
    `seq` Set.foldr (\spec r -> maybe () (`seq` ()) (rc2BitsOf spec) `seq` r) () (ccCiphers (bcCiphers c))
    `seq` strSet (mcSpecs (bcMacs c))
    `seq` strSet (scSpecs (bcSigs c))
    `seq` strSet (scCurves (bcSigs c))
    `seq` strSet (kcKdfs (bcKdfs c))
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
--   registry.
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

  -- Key generation (returns owned material; never a Ptr).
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

  -- | Drop a multipart context; nothing happens when it is gone.
  releaseResource :: BackendEnv b -> EngineResourceId -> IO ()
