{- | Hand-written behavior descriptors.

One-off rows with no recipe table behind them: the digest cluster,
keygen singletons and sweeps, keypair/parameter singletons, and the
HKDF/ML-KEM rows. Consumed by 'Haskoki.Registry.curatedRegistry'
(which imports, but does not re-export, this module); recipe-derived
groups live in 'Haskoki.Registry.Tables', shared combinators in
'Haskoki.Registry.TableBuilders'.
-}
{-# LANGUAGE OverloadedStrings #-}
module Haskoki.Registry.ExplicitTables
  ( dSHA256
  , dSHA224
  , dSHA384
  , dSHA512
  , dSHA512_224
  , dSHA512_256
  , dSHA3_224
  , dSHA3_256
  , dSHA3_384
  , dSHA3_512
  , dSHA1
  , dMD5
  , dRIPEMD160
  , dBLAKE2B_512
  , dBLAKE2B_160
  , dBLAKE2B_256
  , dBLAKE2B_384
  , dAESKeyGen
  , dHotpKeyGen
  , dDES3KeyGen
  , dBlake2b512KeyGen
  , dChacha20KeyGen
  , dGenericSecretKeyGen
  , keygenSweepDescs
  , premasterDescs
  , dECKeyPairGen
  , dECExtraBitsKeyPairGen
  , dRsaPkcsKeyPairGen
  , dMlKemKeyPairGen
  , dDsaKeyPairGen
  , dDhKeyPairGen
  , dX9_42DhKeyPairGen
  , dEdwardsKeyPairGen
  , dMontgomeryKeyPairGen
  , dMlDsaKeyPairGen
  , dSlhDsaKeyPairGen
  , dDsaParameterGen
  , dX9_42DhParameterGen
  , dDhPkcsParameterGen
  , dHkdfDerive
  , dHkdfData
  , dMlKem
  ) where

import Haskoki.Recipe.Digest (digestCodec)
import Haskoki.Registry.TableBuilders
import Haskoki.Registry.Types
import Haskoki.Types (Pkcs11Version (..))

dSHA256 :: Descriptor
dSHA256 = Descriptor
  { descId = MechanismId 0x250
  , descCanonical = "CKM_SHA256"
  , descAliases = []
  , descBaseline = allBaselines
  , descFamily = FamilyDigest
  , descCodec = Just digestCodec
  -- The verified multipart (A16) and real-KAT (A39) cases
  -- join synthetic A37 (the codec value is unchanged: no-params/1).
  , descRoutes = [mechRoute OpDigest "CKM_SHA256" ["A16", "A37", "A39"]]
  , descKeyUnit = NotApplicable
  , descMinKey = 0
  , descMaxKey = 0
  }

-- | One digest behavior descriptor: codec and shape from the digest
-- recipe, acceptance from the verified group cases (multipart A16,
-- synthetic A37, real-KAT A39). Baselines follow the header span
-- (SHA-3 arrived in 3.0; the rest are 2.40).
digestDesc :: MechanismName -> [Pkcs11Version] -> Descriptor
digestDesc name baseline = promotedDesc name baseline FamilyDigest
  digestCodec [mechRoute OpDigest name ["A16", "A37", "A39"]]
  NotApplicable 0 0

dSHA224, dSHA384, dSHA512, dSHA512_224, dSHA512_256 :: Descriptor
dSHA224 = digestDesc "CKM_SHA224" allBaselines
dSHA384 = digestDesc "CKM_SHA384" allBaselines
dSHA512 = digestDesc "CKM_SHA512" allBaselines
dSHA512_224 = digestDesc "CKM_SHA512_224" allBaselines
dSHA512_256 = digestDesc "CKM_SHA512_256" allBaselines

dSHA3_224, dSHA3_256, dSHA3_384, dSHA3_512 :: Descriptor
dSHA3_224 = digestDesc "CKM_SHA3_224" [Pkcs11_3_0, Pkcs11_3_1, Pkcs11_3_2]
dSHA3_256 = digestDesc "CKM_SHA3_256" [Pkcs11_3_0, Pkcs11_3_1, Pkcs11_3_2]
dSHA3_384 = digestDesc "CKM_SHA3_384" [Pkcs11_3_0, Pkcs11_3_1, Pkcs11_3_2]
dSHA3_512 = digestDesc "CKM_SHA3_512" [Pkcs11_3_0, Pkcs11_3_1, Pkcs11_3_2]

dSHA1, dMD5, dRIPEMD160 :: Descriptor
dSHA1 = digestDesc "CKM_SHA_1" allBaselines
dMD5 = digestDesc "CKM_MD5" allBaselines
dRIPEMD160 = digestDesc "CKM_RIPEMD160" allBaselines

dBLAKE2B_512 :: Descriptor
dBLAKE2B_512 = digestDesc "CKM_BLAKE2B_512" [Pkcs11_3_0, Pkcs11_3_1, Pkcs11_3_2]

dBLAKE2B_160, dBLAKE2B_256, dBLAKE2B_384 :: Descriptor
dBLAKE2B_160 = digestDesc "CKM_BLAKE2B_160" [Pkcs11_3_0, Pkcs11_3_1, Pkcs11_3_2]
dBLAKE2B_256 = digestDesc "CKM_BLAKE2B_256" [Pkcs11_3_0, Pkcs11_3_1, Pkcs11_3_2]
dBLAKE2B_384 = digestDesc "CKM_BLAKE2B_384" [Pkcs11_3_0, Pkcs11_3_1, Pkcs11_3_2]

dAESKeyGen :: Descriptor
dAESKeyGen = Descriptor
  { descId = MechanismId 0x1080
  , descCanonical = "CKM_AES_KEY_GEN"
  , descAliases = []
  , descBaseline = allBaselines
  , descFamily = FamilyKeyGen
  -- Mechanism parameters are NULL; the length arrives via the
  -- CKA_VALUE_LEN template attribute, not via pParameter.
  , descCodec = Just noParams
  , descRoutes = [synthRoute OpGenerateKey "CKM_AES_KEY_GEN"]
  , descKeyUnit = KeyBytes
  , descMinKey = 16
  , descMaxKey = 32
  }

-- | @CKM_HOTP_KEY_GEN@: mechanism parameters are NULL;
-- the length arrives via the @CKA_VALUE_LEN@ template attribute
-- (16-64 bytes), not via pParameter. Synthetic-only (the AES
-- keygen precedent).
dHotpKeyGen :: Descriptor
dHotpKeyGen = promotedDesc "CKM_HOTP_KEY_GEN" allBaselines FamilyKeyGen
  noParams [synthRoute OpGenerateKey "CKM_HOTP_KEY_GEN"]
  KeyBytes 16 64

-- | @CKM_DES3_KEY_GEN@: mechanism parameters are NULL;
-- the length arrives via the @CKA_VALUE_LEN@ template attribute
-- (16/24 bytes, two-key/three-key), not via pParameter.
dDES3KeyGen :: Descriptor
dDES3KeyGen = promotedDesc "CKM_DES3_KEY_GEN" allBaselines FamilyKeyGen
  noParams [synthRoute OpGenerateKey "CKM_DES3_KEY_GEN"]
  KeyBytes 16 24

-- | @CKM_BLAKE2B_512_KEY_GEN@: mechanism parameters are NULL;
-- the length arrives via the @CKA_VALUE_LEN@ template attribute
-- (1-255 bytes: HMAC keygens take a VALUE_LEN-sized key per the
-- standard, not the digest width). Arrived in 3.0.
dBlake2b512KeyGen :: Descriptor
dBlake2b512KeyGen = promotedDesc "CKM_BLAKE2B_512_KEY_GEN"
  [Pkcs11_3_0, Pkcs11_3_1, Pkcs11_3_2] FamilyKeyGen
  noParams [synthRoute OpGenerateKey "CKM_BLAKE2B_512_KEY_GEN"]
  KeyBytes 1 255

-- | @CKM_CHACHA20_KEY_GEN@: mechanism parameters are NULL; the
-- length arrives via the @CKA_VALUE_LEN@ template attribute
-- (exactly 32 bytes). Arrived in 3.0.
dChacha20KeyGen :: Descriptor
dChacha20KeyGen = promotedDesc "CKM_CHACHA20_KEY_GEN"
  [Pkcs11_3_0, Pkcs11_3_1, Pkcs11_3_2] FamilyKeyGen
  noParams [synthRoute OpGenerateKey "CKM_CHACHA20_KEY_GEN"]
  KeyBytes 32 32

-- | @CKM_GENERIC_SECRET_KEY_GEN@: mechanism parameters are NULL;
-- the length arrives via the @CKA_VALUE_LEN@ template attribute
-- (1-255 bytes: the floor refuses empty secrets, the ceiling is
-- the one-byte 'GenBytes' planner-driver frame).
dGenericSecretKeyGen :: Descriptor
dGenericSecretKeyGen = promotedDesc "CKM_GENERIC_SECRET_KEY_GEN" allBaselines FamilyKeyGen
  noParams [synthRoute OpGenerateKey "CKM_GENERIC_SECRET_KEY_GEN"]
  KeyBits 8 2040

-- | The keygen sweep (slice 11a): one descriptor per reviewed
-- fixed, discrete and ranged symmetric keygen. Mechanism
-- parameters are NULL throughout; the length arrives via
-- @CKA_VALUE_LEN@ (fixed sizes default when absent). Bounds mirror
-- the planner table, in the unit each mechanism's section of the
-- standard names (bits for RC2 and RC4, bytes otherwise).
keygenSweepDescs :: [Descriptor]
keygenSweepDescs = map mkSweep keygenSweepRows
  where
    mkSweep (name, baseline, unit, lo, hi) = promotedDesc name baseline FamilyKeyGen
      noParams [synthRoute OpGenerateKey name]
      unit lo hi
    v3 = [Pkcs11_3_0, Pkcs11_3_1, Pkcs11_3_2]
    keygenSweepRows =
      [ ("CKM_DES_KEY_GEN", allBaselines, KeyBytes, 8, 8)
      , ("CKM_DES2_KEY_GEN", allBaselines, KeyBytes, 16, 16)
      , ("CKM_CDMF_KEY_GEN", allBaselines, KeyBytes, 8, 8)
      , ("CKM_IDEA_KEY_GEN", allBaselines, KeyBytes, 16, 16)
      , ("CKM_SEED_KEY_GEN", allBaselines, KeyBytes, 16, 16)
      , ("CKM_SKIPJACK_KEY_GEN", allBaselines, KeyBytes, 12, 12)
      , ("CKM_BATON_KEY_GEN", allBaselines, KeyBytes, 40, 40)
      , ("CKM_JUNIPER_KEY_GEN", allBaselines, KeyBytes, 40, 40)
      , ("CKM_GOST28147_KEY_GEN", allBaselines, KeyBytes, 32, 32)
      , ("CKM_SALSA20_KEY_GEN", v3, KeyBytes, 32, 32)
      , ("CKM_POLY1305_KEY_GEN", v3, KeyBytes, 32, 32)
      , ("CKM_ARIA_KEY_GEN", allBaselines, KeyBytes, 16, 32)
      , ("CKM_CAMELLIA_KEY_GEN", allBaselines, KeyBytes, 16, 32)
      , ("CKM_TWOFISH_KEY_GEN", allBaselines, KeyBytes, 16, 32)
      , ("CKM_AES_XTS_KEY_GEN", allBaselines, KeyBytes, 32, 64)
      , ("CKM_CAST_KEY_GEN", allBaselines, KeyBytes, 1, 8)
      , ("CKM_CAST3_KEY_GEN", allBaselines, KeyBytes, 1, 8)
      , ("CKM_CAST128_KEY_GEN", allBaselines, KeyBytes, 1, 16)
      , ("CKM_RC2_KEY_GEN", allBaselines, KeyBits, 8, 1024)
      , ("CKM_RC4_KEY_GEN", allBaselines, KeyBits, 8, 2040)
      , ("CKM_RC5_KEY_GEN", allBaselines, KeyBytes, 1, 255)
      , ("CKM_BLOWFISH_KEY_GEN", allBaselines, KeyBytes, 4, 56)
      , ("CKM_HKDF_KEY_GEN", v3, KeyBytes, 1, 255)
      , ("CKM_SHA_1_KEY_GEN", v3, KeyBytes, 1, 255)
      , ("CKM_SHA224_KEY_GEN", v3, KeyBytes, 1, 255)
      , ("CKM_SHA256_KEY_GEN", v3, KeyBytes, 1, 255)
      , ("CKM_SHA384_KEY_GEN", v3, KeyBytes, 1, 255)
      , ("CKM_SHA512_KEY_GEN", v3, KeyBytes, 1, 255)
      , ("CKM_SHA512_224_KEY_GEN", v3, KeyBytes, 1, 255)
      , ("CKM_SHA512_256_KEY_GEN", v3, KeyBytes, 1, 255)
      , ("CKM_SHA512_T_KEY_GEN", v3, KeyBytes, 1, 255)
      , ("CKM_SHA3_224_KEY_GEN", v3, KeyBytes, 1, 255)
      , ("CKM_SHA3_256_KEY_GEN", v3, KeyBytes, 1, 255)
      , ("CKM_SHA3_384_KEY_GEN", v3, KeyBytes, 1, 255)
      , ("CKM_SHA3_512_KEY_GEN", v3, KeyBytes, 1, 255)
      , ("CKM_BLAKE2B_160_KEY_GEN", v3, KeyBytes, 1, 255)
      , ("CKM_BLAKE2B_256_KEY_GEN", v3, KeyBytes, 1, 255)
      , ("CKM_BLAKE2B_384_KEY_GEN", v3, KeyBytes, 1, 255)
      ]

-- | The pre-master keygens (slice 11a, phase 2): unlike the
-- sweep, these take mechanism parameters (the client version:
-- @CK_VERSION@ for TLS/SSL3, one @CK_BYTE@ for WTLS), and the
-- version bytes lead the generic secret.
premasterDescs :: [Descriptor]
premasterDescs =
  [ (promotedDesc "CKM_TLS_PRE_MASTER_KEY_GEN" allBaselines FamilyKeyGen
      (ParameterCodec "ck-version" 1) [synthRoute OpGenerateKey "CKM_TLS_PRE_MASTER_KEY_GEN"]
      KeyBytes 48 48)
  , (promotedDesc "CKM_SSL3_PRE_MASTER_KEY_GEN" allBaselines FamilyKeyGen
      (ParameterCodec "ck-version" 1) [synthRoute OpGenerateKey "CKM_SSL3_PRE_MASTER_KEY_GEN"]
      KeyBytes 48 48)
  , (promotedDesc "CKM_WTLS_PRE_MASTER_KEY_GEN" allBaselines FamilyKeyGen
      (ParameterCodec "ck-byte" 1) [synthRoute OpGenerateKey "CKM_WTLS_PRE_MASTER_KEY_GEN"]
      KeyBytes 20 255)
  ]

dECKeyPairGen :: Descriptor
dECKeyPairGen = promotedDesc "CKM_EC_KEY_PAIR_GEN" allBaselines FamilyKeyPair
  noParams [mechRoute OpGenerateKeyPair "CKM_EC_KEY_PAIR_GEN" ["A20", "A37"]]
  KeyBits 160 571

dECExtraBitsKeyPairGen :: Descriptor
dECExtraBitsKeyPairGen = promotedDesc "CKM_EC_KEY_PAIR_GEN_W_EXTRA_BITS"
  [Pkcs11_3_0, Pkcs11_3_1, Pkcs11_3_2] FamilyKeyPair
  noParams [mechRoute OpGenerateKeyPair "CKM_EC_KEY_PAIR_GEN_W_EXTRA_BITS" ["A20", "A37"]]
  KeyBits 160 571

dRsaPkcsKeyPairGen :: Descriptor
dRsaPkcsKeyPairGen = promotedDesc "CKM_RSA_PKCS_KEY_PAIR_GEN" allBaselines FamilyKeyPair
  noParams [mechRoute OpGenerateKeyPair "CKM_RSA_PKCS_KEY_PAIR_GEN" ["A20", "A37"]]
  KeyBits 1024 4096

dMlKemKeyPairGen :: Descriptor
dMlKemKeyPairGen = promotedDesc "CKM_ML_KEM_KEY_PAIR_GEN" [Pkcs11_3_2] FamilyKeyPair
  noParams [mechRoute OpGenerateKeyPair "CKM_ML_KEM_KEY_PAIR_GEN" ["A20", "A37"]]
  KeyBytes 800 1568

dDsaKeyPairGen :: Descriptor
dDsaKeyPairGen = promotedDesc "CKM_DSA_KEY_PAIR_GEN" allBaselines FamilyKeyPair
  noParams [mechRoute OpGenerateKeyPair "CKM_DSA_KEY_PAIR_GEN" ["A20", "A37"]]
  KeyBits 1024 3072

dDhKeyPairGen :: Descriptor
dDhKeyPairGen = promotedDesc "CKM_DH_PKCS_KEY_PAIR_GEN" allBaselines FamilyKeyPair
  noParams [mechRoute OpGenerateKeyPair "CKM_DH_PKCS_KEY_PAIR_GEN" ["A20", "A37"]]
  KeyBits 1024 4096

dX9_42DhKeyPairGen :: Descriptor
dX9_42DhKeyPairGen = promotedDesc "CKM_X9_42_DH_KEY_PAIR_GEN" allBaselines FamilyKeyPair
  noParams [mechRoute OpGenerateKeyPair "CKM_X9_42_DH_KEY_PAIR_GEN" ["A20", "A37"]]
  KeyBits 1024 4096

dEdwardsKeyPairGen :: Descriptor
dEdwardsKeyPairGen = promotedDesc "CKM_EC_EDWARDS_KEY_PAIR_GEN" [Pkcs11_3_0, Pkcs11_3_1, Pkcs11_3_2] FamilyKeyPair
  noParams [mechRoute OpGenerateKeyPair "CKM_EC_EDWARDS_KEY_PAIR_GEN" ["A20", "A37"]]
  KeyBits 255 448

dMontgomeryKeyPairGen :: Descriptor
dMontgomeryKeyPairGen = promotedDesc "CKM_EC_MONTGOMERY_KEY_PAIR_GEN" [Pkcs11_3_0, Pkcs11_3_1, Pkcs11_3_2] FamilyKeyPair
  noParams [mechRoute OpGenerateKeyPair "CKM_EC_MONTGOMERY_KEY_PAIR_GEN" ["A20", "A37"]]
  KeyBits 255 448

dMlDsaKeyPairGen :: Descriptor
dMlDsaKeyPairGen = promotedDesc "CKM_ML_DSA_KEY_PAIR_GEN" [Pkcs11_3_2] FamilyKeyPair
  noParams [mechRoute OpGenerateKeyPair "CKM_ML_DSA_KEY_PAIR_GEN" ["A20", "A37"]]
  KeyBytes 1312 2592

dSlhDsaKeyPairGen :: Descriptor
dSlhDsaKeyPairGen = promotedDesc "CKM_SLH_DSA_KEY_PAIR_GEN" [Pkcs11_3_2] FamilyKeyPair
  noParams [mechRoute OpGenerateKeyPair "CKM_SLH_DSA_KEY_PAIR_GEN" ["A20", "A37"]]
  KeyBytes 32 64

dDsaParameterGen :: Descriptor
dDsaParameterGen = promotedDesc "CKM_DSA_PARAMETER_GEN" allBaselines FamilyKeyGen
  noParams [synthRoute OpGenerateKey "CKM_DSA_PARAMETER_GEN"]
  KeyBits 1024 3072

dX9_42DhParameterGen :: Descriptor
dX9_42DhParameterGen = promotedDesc "CKM_X9_42_DH_PARAMETER_GEN" allBaselines FamilyKeyGen
  noParams [synthRoute OpGenerateKey "CKM_X9_42_DH_PARAMETER_GEN"]
  KeyBits 1024 3072

dDhPkcsParameterGen :: Descriptor
dDhPkcsParameterGen = promotedDesc "CKM_DH_PKCS_PARAMETER_GEN" allBaselines FamilyKeyGen
  noParams [synthRoute OpGenerateKey "CKM_DH_PKCS_PARAMETER_GEN"]
  KeyBits 1024 3072

dHkdfDerive :: Descriptor
dHkdfDerive = promotedDesc "CKM_HKDF_DERIVE"
  [Pkcs11_3_0, Pkcs11_3_1, Pkcs11_3_2] FamilyDerive
  (ParameterCodec "hkdf-params" 3)
  [mechRoute OpDerive "CKM_HKDF_DERIVE" ["A20", "A37", "A39"]]
  MechanismSpecific 0 0

dHkdfData :: Descriptor
dHkdfData = promotedDesc "CKM_HKDF_DATA"
  [Pkcs11_3_0, Pkcs11_3_1, Pkcs11_3_2] FamilyDerive
  (ParameterCodec "hkdf-params" 3)
  [mechRoute OpDerive "CKM_HKDF_DATA" ["A20", "A37", "A39"]]
  MechanismSpecific 0 0

dMlKem :: Descriptor
dMlKem = promotedDesc "CKM_ML_KEM" [Pkcs11_3_2] FamilyKem
  noParams
  [ mechRoute OpEncapsulate "CKM_ML_KEM" ["A22", "A37"]
  , mechRoute OpDecapsulate "CKM_ML_KEM" ["A22", "A37"]
  ]
  KeyBytes 800 1568
