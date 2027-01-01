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

import Haskoki.Der.Pqc (mldsaTable, mlkemTable, pqcPublicBounds, slhdsaTable)
import Haskoki.Registry.KeySizes (dhMaxBits, dsaMaxBits, dsaMinBits, rsaMaxBits, rsaMinBits)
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

-- | The pre-master keygens (slice 11a, phase 2): unlike the
-- sweep, these take mechanism parameters (the client version:
-- @CK_VERSION@ for TLS/SSL3), and the
-- version bytes lead the generic secret.
premasterDescs :: [Descriptor]
premasterDescs =
  [ (promotedDesc "CKM_TLS_PRE_MASTER_KEY_GEN" allBaselines FamilyKeyGen
      (ParameterCodec "ck-version" 1) [synthRoute OpGenerateKey "CKM_TLS_PRE_MASTER_KEY_GEN"]
      KeyBytes 48 48)
  , (promotedDesc "CKM_SSL3_PRE_MASTER_KEY_GEN" allBaselines FamilyKeyGen
      (ParameterCodec "ck-version" 1) [synthRoute OpGenerateKey "CKM_SSL3_PRE_MASTER_KEY_GEN"]
      KeyBytes 48 48)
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
  KeyBits rsaMinBits rsaMaxBits

dMlKemKeyPairGen :: Descriptor
dMlKemKeyPairGen = promotedDesc "CKM_ML_KEM_KEY_PAIR_GEN" [Pkcs11_3_2] FamilyKeyPair
  noParams [mechRoute OpGenerateKeyPair "CKM_ML_KEM_KEY_PAIR_GEN" ["A20", "A37"]]
  KeyBytes (fst (pqcPublicBounds mlkemTable)) (snd (pqcPublicBounds mlkemTable))

dDsaKeyPairGen :: Descriptor
dDsaKeyPairGen = promotedDesc "CKM_DSA_KEY_PAIR_GEN" allBaselines FamilyKeyPair
  noParams [mechRoute OpGenerateKeyPair "CKM_DSA_KEY_PAIR_GEN" ["A20", "A37"]]
  KeyBits dsaMinBits dsaMaxBits

dDhKeyPairGen :: Descriptor
dDhKeyPairGen = promotedDesc "CKM_DH_PKCS_KEY_PAIR_GEN" allBaselines FamilyKeyPair
  noParams [mechRoute OpGenerateKeyPair "CKM_DH_PKCS_KEY_PAIR_GEN" ["A20", "A37"]]
  KeyBits dsaMinBits dhMaxBits

dX9_42DhKeyPairGen :: Descriptor
dX9_42DhKeyPairGen = promotedDesc "CKM_X9_42_DH_KEY_PAIR_GEN" allBaselines FamilyKeyPair
  noParams [mechRoute OpGenerateKeyPair "CKM_X9_42_DH_KEY_PAIR_GEN" ["A20", "A37"]]
  KeyBits dsaMinBits dhMaxBits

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
  KeyBytes (fst (pqcPublicBounds mldsaTable)) (snd (pqcPublicBounds mldsaTable))

dSlhDsaKeyPairGen :: Descriptor
dSlhDsaKeyPairGen = promotedDesc "CKM_SLH_DSA_KEY_PAIR_GEN" [Pkcs11_3_2] FamilyKeyPair
  noParams [mechRoute OpGenerateKeyPair "CKM_SLH_DSA_KEY_PAIR_GEN" ["A20", "A37"]]
  KeyBytes (fst (pqcPublicBounds slhdsaTable)) (snd (pqcPublicBounds slhdsaTable))

dDsaParameterGen :: Descriptor
dDsaParameterGen = promotedDesc "CKM_DSA_PARAMETER_GEN" allBaselines FamilyKeyGen
  noParams [synthRoute OpGenerateKey "CKM_DSA_PARAMETER_GEN"]
  KeyBits dsaMinBits dsaMaxBits

dX9_42DhParameterGen :: Descriptor
dX9_42DhParameterGen = promotedDesc "CKM_X9_42_DH_PARAMETER_GEN" allBaselines FamilyKeyGen
  noParams [synthRoute OpGenerateKey "CKM_X9_42_DH_PARAMETER_GEN"]
  KeyBits dsaMinBits dsaMaxBits

dDhPkcsParameterGen :: Descriptor
dDhPkcsParameterGen = promotedDesc "CKM_DH_PKCS_PARAMETER_GEN" allBaselines FamilyKeyGen
  noParams [synthRoute OpGenerateKey "CKM_DH_PKCS_PARAMETER_GEN"]
  KeyBits dsaMinBits dsaMaxBits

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
  KeyBytes (fst (pqcPublicBounds mlkemTable)) (snd (pqcPublicBounds mlkemTable))
