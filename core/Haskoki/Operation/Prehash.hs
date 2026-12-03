{- | Pre-hash (HashML-DSA/HashSLH-DSA) message-encoding-0 table.

The ten PKCS #11 v3.2 pre-hash digests (Tables 284/294: SHA-224,
SHA-256, SHA-384, SHA-512, SHA3-224, SHA3-256, SHA3-384,
SHA3-512, SHAKE128, SHAKE256) with their FIPS 204/205
outer-encoding parameters: the DER algorithm OID carried in M'
and the pre-hash output width. The SHAKE widths are the R-11
calibrated rule (SHAKE-128: 32 bytes, SHAKE-256: 64 bytes),
proven against ACVP sigVer ground truth
(@spec/pqc-prehash-probe-receipt.json@).

M' = @0x01 || len(ctx) || ctx || DER-OID(PH) || PH(message)@:
the caller-formed external encoding the provider signs and
verifies with internal encoding disabled
(@OSSL_SIGNATURE_PARAM_MESSAGE_ENCODING=0@). The context rides
inside M' only (calibrated ctx_mode=embed: no context-string
provider param at encoding 0; the pure-encoding negative
control proves the paths are domain-separated).

The generic mechanisms (@CKM_HASH_ML_DSA@, @CKM_HASH_SLH_DSA@)
name their hash through @CK_HASH_SIGN_ADDITIONAL_CONTEXT.hash@
as a @CK_MECHANISM_TYPE@: the eight digest CKMs plus the two
SHAKE key-derive CKMs (no bare SHAKE digest CKM exists in the
3.2 header, so @CKM_SHAKE_128_KEY_DERIVATION@/@CKM_SHAKE_256_KEY_DERIVATION@
name the SHAKE functions; the calibrated widths resolve the
XOF length, matching the named variants).

Consumers:

* 'Haskoki.Recipe.MlDsa' + 'Haskoki.Recipe.SlhDsa' (variant
  tables, generic hash validation);
* 'Haskoki.Operation.Signature' (generic digest-length check);
* 'Haskoki.Engine.Driver.MlDsa' + 'Haskoki.Engine.Driver.SlhDsa'
  (spec mapping onto 'Haskoki.Engine.Backend.DigestAlg');
* 'Haskoki.Engine.OpenSSL4' (M' assembly + message hashing).

Pure core only.
-}
{-# LANGUAGE OverloadedStrings #-}
module Haskoki.Operation.Prehash
  ( PrehashDigest (..)
  , prehashDigests
  , prehashOid
  , prehashOutLen
  , prehashCkm
  , prehashOfCkm
  , encodePrehashOuter
  ) where

import Data.ByteString (ByteString)
import qualified Data.ByteString as BS
import Data.Word (Word64)

import Haskoki.Registry.Generated (mustGeneratedId)

-- | The ten PKCS #11 v3.2 pre-hash digests (spec Tables
-- 284/294), in mechanism-numeric order per family.
data PrehashDigest
  = PH_SHA224
  | PH_SHA256
  | PH_SHA384
  | PH_SHA512
  | PH_SHA3_224
  | PH_SHA3_256
  | PH_SHA3_384
  | PH_SHA3_512
  | PH_SHAKE128
  | PH_SHAKE256
  deriving (Eq, Ord, Show, Enum, Bounded)

-- | All ten digests, 'minBound' to 'maxBound'.
prehashDigests :: [PrehashDigest]
prehashDigests = [minBound .. maxBound]

-- | The DER algorithm OID for one digest: @2.16.840.1.101.3.4.2.*@
-- (SHA-224/256/384/512 are .4/.1/.2/.3, SHA3-224/256/384/512
-- are .7/.8/.9/.10, SHAKE128/256 are .11/.12), DER-encoded, 9
-- bytes each (the R-11 probe OID table, byte for byte).
prehashOid :: PrehashDigest -> ByteString
prehashOid d = BS.pack
  [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, oidLast d]
  where
    oidLast PH_SHA224 = 0x04
    oidLast PH_SHA256 = 0x01
    oidLast PH_SHA384 = 0x02
    oidLast PH_SHA512 = 0x03
    oidLast PH_SHA3_224 = 0x07
    oidLast PH_SHA3_256 = 0x08
    oidLast PH_SHA3_384 = 0x09
    oidLast PH_SHA3_512 = 0x0a
    oidLast PH_SHAKE128 = 0x0b
    oidLast PH_SHAKE256 = 0x0c

-- | The pre-hash output width in bytes: the fixed digest
-- widths, plus the calibrated SHAKE rule (128: 32, 256: 64).
prehashOutLen :: PrehashDigest -> Int
prehashOutLen d = case d of
  PH_SHA224 -> 28
  PH_SHA256 -> 32
  PH_SHA384 -> 48
  PH_SHA512 -> 64
  PH_SHA3_224 -> 28
  PH_SHA3_256 -> 32
  PH_SHA3_384 -> 48
  PH_SHA3_512 -> 64
  PH_SHAKE128 -> 32
  PH_SHAKE256 -> 64

-- | The @CK_MECHANISM_TYPE@ naming one digest in a generic
-- @CK_HASH_SIGN_ADDITIONAL_CONTEXT.hash@ word: the eight
-- digest CKMs, plus the two SHAKE key-derive CKMs (the only
-- SHAKE function ids in the 3.2 header).
prehashCkm :: PrehashDigest -> Word64
prehashCkm d = case d of
  PH_SHA224 -> mustGeneratedId "CKM_SHA224"
  PH_SHA256 -> mustGeneratedId "CKM_SHA256"
  PH_SHA384 -> mustGeneratedId "CKM_SHA384"
  PH_SHA512 -> mustGeneratedId "CKM_SHA512"
  PH_SHA3_224 -> mustGeneratedId "CKM_SHA3_224"
  PH_SHA3_256 -> mustGeneratedId "CKM_SHA3_256"
  PH_SHA3_384 -> mustGeneratedId "CKM_SHA3_384"
  PH_SHA3_512 -> mustGeneratedId "CKM_SHA3_512"
  PH_SHAKE128 -> mustGeneratedId "CKM_SHAKE_128_KEY_DERIVATION"
  PH_SHAKE256 -> mustGeneratedId "CKM_SHAKE_256_KEY_DERIVATION"

-- | The digest named by a generic hash word, if it names one
-- of the ten ('Nothing' for every other CKM id, including
-- MD5/SHA-1: outside spec Tables 284/294, refused).
prehashOfCkm :: Word64 -> Maybe PrehashDigest
prehashOfCkm w = lookup w [(prehashCkm d, d) | d <- prehashDigests]

-- | The external pre-hash encoding M' = @0x01 || len(ctx) ||
-- ctx || DER-OID(PH) || PH@: total over the validated domain
-- (contexts of at most 255 bytes, width-exact digests - every
-- caller validates first: the recipe bounds the context, the
-- planner and engines check generic digest lengths, and
-- variant digests are exact by construction).
encodePrehashOuter :: ByteString -> PrehashDigest -> ByteString -> ByteString
encodePrehashOuter ctx digest ph =
  BS.singleton 0x01
    <> BS.singleton (fromIntegral (BS.length ctx))
    <> ctx
    <> prehashOid digest
    <> ph
