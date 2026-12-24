{- | Recipe-derived behavior-descriptor groups.

One behavior group per recipe family, each derived from its
@Haskoki.Recipe.*@ shape table with concrete parameter codecs,
source-backed operation policies, and key-size bounds. Consumed by
'Haskoki.Registry.curatedRegistry' (which imports, but does not
re-export, this module); hand-written rows live in
'Haskoki.Registry.ExplicitTables', shared combinators in
'Haskoki.Registry.TableBuilders'.
-}
{-# LANGUAGE OverloadedStrings #-}
module Haskoki.Registry.Tables
  ( hmacDescs
  , rsaPkcs1Descs
  , rsaPssDescs
  , rsaOaepDescs
  , rsaX509Descs
  , ecdsaDescs
  , dsaDescs
  , eddsaDescs
  , mldsaDescs
  , slhdsaDescs
  , cmacDescs
  , des3macDescs
  , cbcmacDescs
  , xcbcDescs
  , gmacDescs
  , kdfDescs
  , tlsPrfDescs
  , sp800Descs
  , tlsKdfDescs
  , ikeDescs
  , byteOpsDescs
  , tlsKeyMatDescs
  , pbeDescs
  , ssl3Descs
  , rsaX931Descs
  , poly1305Descs
  , encryptDataDescs
  , otpDescs
  , ecdhDescs
  , pubPrivDescs
  , dhDescs
  , wrapCompDescs
  , cipherDescs
  , aeadDescs
  , chachaStreamDescs
  ) where

import qualified Data.Text as T
import Haskoki.Recipe.Cipher
  ( BlockCipherRecipe (..)
  , cipherCodecFor
  , cipherRecipes
  )
import Haskoki.Recipe.Cmac
  ( CmacRecipe (..)
  , cmacCodecFor
  , cmacRecipes
  )
import Haskoki.Recipe.CbcMac
  ( CbcMacRecipe (..)
  , cbcmacCodecFor
  , cbcmacRecipes
  )
import Haskoki.Recipe.Des3Mac
  ( Des3MacRecipe (..)
  , des3macCodecFor
  , des3macRecipes
  )
import Haskoki.Recipe.Gmac
  ( GmacRecipe (..)
  , gmacCodecFor
  , gmacRecipes
  )
import Haskoki.Recipe.XcbcMac
  ( XcbcRecipe (..)
  , xcbcCodecFor
  , xcbcRecipes
  )
import Haskoki.Recipe.Dh
  ( DhRecipe (..)
  , dhCodecFor
  , dhRecipes
  )
import Haskoki.Recipe.Ecdh
  ( EcdhRecipe (..)
  , ecdhCodecFor
  , ecdhRecipes
  )
import Haskoki.Recipe.PubPriv
  ( PubPrivRecipe (..)
  , pubPrivCodecFor
  , pubPrivRecipes
  )
import Haskoki.Recipe.WrapComp
  ( WrapCompEcdhRecipe (..)
  , wrapCompEcdhCodecFor
  , wrapCompEcdhRecipes
  )
import Haskoki.Recipe.WrapCompRsa
  ( WrapCompRsaRecipe (..)
  , wrapCompRsaCodecFor
  , wrapCompRsaRecipes
  )
import Haskoki.Recipe.Ecdsa
  ( EcdsaRecipe (..)
  , ecdsaCodecFor
  , ecdsaRecipes
  )
import Haskoki.Recipe.Dsa
  ( DsaRecipe (..)
  , dsaCodecFor
  , dsaRecipes
  )
import Haskoki.Recipe.Eddsa
  ( EddsaRecipe (..)
  , eddsaCodecFor
  , eddsaRecipes
  )
import Haskoki.Recipe.Ccm
  ( CcmRecipe (..)
  , ccmCodecFor
  , ccmRecipes
  )
import Haskoki.Recipe.Chacha20
  ( Chacha20Recipe (..)
  , chachaCodecFor
  , chachaRecipes
  )
import Haskoki.Recipe.Gcm
  ( GcmRecipe (..)
  , gcmCodecFor
  , gcmRecipes
  )
import Haskoki.Recipe.Hmac (HmacRecipe (..), hmacCodecFor, hmacRecipes)
import Haskoki.Recipe.MlDsa
  ( MldsaRecipe (..)
  , mldsaCodecFor
  , mldsaRecipes
  , MldsaMode (..)
  )
import Haskoki.Recipe.SlhDsa
  ( SlhdsaRecipe (..)
  , slhdsaCodecFor
  , slhdsaRecipes
  )
import Haskoki.Recipe.EncryptData
  ( EncryptDataRecipe (..)
  , encryptDataCodecFor
  , encryptDataRecipes
  )
import Haskoki.Recipe.Kdf
  ( KdfRecipe (..)
  , kdfCodecFor
  , kdfRecipes
  )
import Haskoki.Recipe.Otp
  ( OtpRecipe (..)
  , hotpCodecFor
  , hotpRecipes
  )
import Haskoki.Recipe.Sp800108
  ( Sp800Recipe (..)
  , sp800CodecFor
  , sp800Recipes
  )
import Haskoki.Recipe.ByteOps
  ( ByteOpsRecipe (..)
  , byteOpsCodecFor
  , byteOpsRecipes
  )
import Haskoki.Recipe.TlsKdf
  ( TlsKdfKind (..)
  , TlsKdfRecipe (..)
  , tlsKdfCodecFor
  , tlsKdfRecipes
  )
import Haskoki.Recipe.TlsKeyMat
  ( TlsKeyMatRecipe (..)
  , tlsKeyMatCodecFor
  , tlsKeyMatRecipes
  )
import Haskoki.Recipe.Pbe
  ( PbeRecipe (..)
  , pbeCodecFor
  , pbeKeyLen
  , pbeRecipes
  )
import Haskoki.Recipe.Ssl3
  ( Ssl3Kind (..)
  , Ssl3Recipe (..)
  , ssl3CodecFor
  , ssl3Recipes
  )
import Haskoki.Recipe.Ike
  ( IkeRecipe (..)
  , ikeCodecFor
  , ikeRecipes
  )
import Haskoki.Recipe.TlsPrf
  ( TlsPrfRecipe (..)
  , tlsPrfCodecFor
  , tlsPrfRecipes
  )
import Haskoki.Recipe.RsaOaep
  ( RsaOaepRecipe (..)
  , rsaOaepCodecFor
  , rsaOaepRecipes
  )
import Haskoki.Recipe.RsaPkcs1
  ( RsaPkcs1Recipe (..)
  , rsaPkcs1CodecFor
  , rsaPkcs1Recipes
  )
import Haskoki.Recipe.RsaPss
  ( RsaPssRecipe (..)
  , rsaPssCodecFor
  , rsaPssRecipes
  )
import Haskoki.Recipe.RsaX509
  ( RsaX509Recipe (..)
  , rsaX509CodecFor
  , rsaX509Recipes
  )
import Haskoki.Recipe.RsaX931
  ( RsaX931Recipe (..)
  , rsaX931CodecFor
  , rsaX931Recipes
  )
import Haskoki.Recipe.Poly1305
  ( Poly1305Recipe (..)
  , poly1305CodecFor
  , poly1305Recipes
  )
import Haskoki.Registry.TableBuilders
import Haskoki.Registry.Types
import Haskoki.Types (Pkcs11Version (..))

-- ---------------------------------------------------------------------------
-- Curated population
-- ---------------------------------------------------------------------------

-- | Baseline span for an HMAC recipe name (SHA-3 and BLAKE2B
-- arrived in 3.0; the rest, GENERAL rows included, are 2.40).
hmacBaselines :: MechanismName -> [Pkcs11Version]
hmacBaselines name
  | "CKM_SHA3_" `T.isPrefixOf` name = [Pkcs11_3_0, Pkcs11_3_1, Pkcs11_3_2]
  | "CKM_BLAKE2B_" `T.isPrefixOf` name = [Pkcs11_3_0, Pkcs11_3_1, Pkcs11_3_2]
  | otherwise = allBaselines

-- | The HMAC behavior group, derived from the recipe table:
-- one descriptor per recipe row, codec from 'hmacCodecFor', sign and
-- verify routes citing synthetic A37 and real-KAT A39 (no A16: the
-- backends offer one-shot MAC only, no multipart MAC entry). This
-- replaces the hand-written HMAC-SHA-256 descriptor (same id,
-- completed routes); the other 25 rows are new promotions.
hmacDescs :: [Descriptor]
hmacDescs =
  [ promotedDesc (hrName r) (hmacBaselines (hrName r)) FamilyMac
      (hmacCodecFor r)
      [ mechRoute OpSign (hrName r) ["A37", "A39"]
      , mechRoute OpVerify (hrName r) ["A37", "A39"]
      , mechRoute OpMessageSign (hrName r) ["A37", "A39"]
      , mechRoute OpMessageVerify (hrName r) ["A37", "A39"]
      ]
      -- Any generic secret; the bounds are those of its keygen.
      KeyBytes 1 1024
  | r <- hmacRecipes
  ]

-- | Baseline span for an RSA v1.5 recipe name (SHA-3 arrived in
-- 3.0; the rest, the raw row included, are 2.40).
rsaPkcs1Baselines :: MechanismName -> [Pkcs11Version]
rsaPkcs1Baselines name
  | "CKM_SHA3_" `T.isPrefixOf` name = [Pkcs11_3_0, Pkcs11_3_1, Pkcs11_3_2]
  | otherwise = allBaselines

-- | The RSA v1.5 behavior group, derived from the recipe table:
-- one descriptor per recipe row, codec from 'rsaPkcs1CodecFor',
-- sign and verify routes citing synthetic A37 and real-KAT A39 (no
-- A16: the backends offer one-shot sign only, no multipart sign
-- entry). The raw row additionally serves single-part cipher
-- (encrypt/decrypt plus the message pair, citing A37 and A39 with
-- no A16: multipart refuses outright) and wrap/unwrap
-- (block-type-2 cipher; the digest rows are signature-only). Key
-- bounds are the de-facto vendor range 512..4096 bits.
rsaPkcs1Descs :: [Descriptor]
rsaPkcs1Descs =
  [ promotedDesc (rrName r) (rsaPkcs1Baselines (rrName r)) FamilyRsa
      (rsaPkcs1CodecFor r)
      ( [ mechRoute OpSign (rrName r) ["A37", "A39"]
        , mechRoute OpVerify (rrName r) ["A37", "A39"]
        , mechRoute OpMessageSign (rrName r) ["A37", "A39"]
        , mechRoute OpMessageVerify (rrName r) ["A37", "A39"]
        ] ++ cipherRoutes (rrName r) ++ wrapRoutes (rrName r) ++ recoverRoutes (rrName r)
      )
      KeyBits 512 4096
  | r <- rsaPkcs1Recipes
  ]
  where
    cipherRoutes name
      | name == "CKM_RSA_PKCS" =
          [ mechRoute OpEncrypt "CKM_RSA_PKCS" ["A37", "A39"]
          , mechRoute OpDecrypt "CKM_RSA_PKCS" ["A37", "A39"]
          , mechRoute OpMessageEncrypt "CKM_RSA_PKCS" ["A37", "A39"]
          , mechRoute OpMessageDecrypt "CKM_RSA_PKCS" ["A37", "A39"]
          ]
      | otherwise = []
    wrapRoutes name
      | name == "CKM_RSA_PKCS" =
          [ mechRoute OpWrap "CKM_RSA_PKCS" ["A20", "A37", "A39"]
          , mechRoute OpUnwrap "CKM_RSA_PKCS" ["A20", "A37", "A39"]
          ]
      | otherwise = []
    recoverRoutes name
      | name == "CKM_RSA_PKCS" =
          [ mechRoute OpSignRecover "CKM_RSA_PKCS" ["A37", "A39"]
          , mechRoute OpVerifyRecover "CKM_RSA_PKCS" ["A37", "A39"]
          ]
      | otherwise = []

-- | The RSA-PSS behavior group, derived from the recipe table:
-- one descriptor per recipe row, codec from 'rsaPssCodecFor',
-- sign and verify routes citing synthetic A37 and real-KAT A39 (no
-- A16: the backends offer one-shot sign only). Key bounds are the
-- de-facto vendor range 512..4096 bits.
rsaPssDescs :: [Descriptor]
rsaPssDescs =
  [ promotedDesc (rpName r) (rsaPkcs1Baselines (rpName r)) FamilyRsa
      (rsaPssCodecFor r)
      [ mechRoute OpSign (rpName r) ["A37", "A39"]
      , mechRoute OpVerify (rpName r) ["A37", "A39"]
      , mechRoute OpMessageSign (rpName r) ["A37", "A39"]
      , mechRoute OpMessageVerify (rpName r) ["A37", "A39"]
      ]
      KeyBits 512 4096
  | r <- rsaPssRecipes
  ]

-- | The RSA-OAEP behavior descriptor, derived from the recipe table:
-- encrypt and decrypt routes citing the verified
-- multipart (A16: the planner buffers updates and emits one
-- asymmetric effect at final), synthetic (A37), and real-KAT (A39)
-- cases, plus wrap/unwrap routes citing the key-management (A20),
-- synthetic (A37), and real-KAT (A39) cases.
rsaOaepDescs :: [Descriptor]
rsaOaepDescs =
  [ promotedDesc (roName r) allBaselines FamilyRsa
      (rsaOaepCodecFor r)
      [ mechRoute OpEncrypt (roName r) ["A16", "A37", "A39"]
      , mechRoute OpDecrypt (roName r) ["A16", "A37", "A39"]
      , mechRoute OpMessageEncrypt (roName r) ["A16", "A37", "A39"]
      , mechRoute OpMessageDecrypt (roName r) ["A16", "A37", "A39"]
      , mechRoute OpWrap (roName r) ["A20", "A37", "A39"]
      , mechRoute OpUnwrap (roName r) ["A20", "A37", "A39"]
      ]
      KeyBits 512 4096
  | r <- rsaOaepRecipes
  ]

-- | The RSA-X.509 behavior descriptor, derived from the recipe table:
-- sign and verify routes citing synthetic A37 and real-KAT A39 (no
-- A16: the backends offer one-shot sign only), encrypt and decrypt
-- routes citing the verified multipart (A16: the planner buffers
-- updates and emits one asymmetric effect at final), synthetic
-- (A37), and real-KAT (A39) cases, plus wrap/unwrap routes citing
-- the key-management (A20), synthetic (A37), and real-KAT (A39)
-- cases. Key bounds are the de-facto vendor range 512..4096 bits.
rsaX509Descs :: [Descriptor]
rsaX509Descs =
  [ promotedDesc (rxName r) allBaselines FamilyRsa
      (rsaX509CodecFor r)
      [ mechRoute OpSign (rxName r) ["A37", "A39"]
      , mechRoute OpVerify (rxName r) ["A37", "A39"]
      , mechRoute OpEncrypt (rxName r) ["A16", "A37", "A39"]
      , mechRoute OpDecrypt (rxName r) ["A16", "A37", "A39"]
      , mechRoute OpMessageSign (rxName r) ["A37", "A39"]
      , mechRoute OpMessageVerify (rxName r) ["A37", "A39"]
      , mechRoute OpMessageEncrypt (rxName r) ["A16", "A37", "A39"]
      , mechRoute OpMessageDecrypt (rxName r) ["A16", "A37", "A39"]
      , mechRoute OpWrap (rxName r) ["A20", "A37", "A39"]
      , mechRoute OpUnwrap (rxName r) ["A20", "A37", "A39"]
      , mechRoute OpSignRecover (rxName r) ["A37", "A39"]
      , mechRoute OpVerifyRecover (rxName r) ["A37", "A39"]
      ]
      KeyBits 512 4096
  | r <- rsaX509Recipes
  ]

-- | Baseline span for an ECDSA recipe name (SHA-3 arrived in
-- 3.0; the rest, the raw row included, are 2.40).
ecdsaBaselines :: MechanismName -> [Pkcs11Version]
ecdsaBaselines name
  | "CKM_ECDSA_SHA3_" `T.isPrefixOf` name = [Pkcs11_3_0, Pkcs11_3_1, Pkcs11_3_2]
  | otherwise = allBaselines

-- | The ECDSA behavior group, derived from the recipe table:
-- one descriptor per recipe row, codec from 'ecdsaCodecFor',
-- sign and verify routes citing synthetic A37 and real-KAT A39 (no
-- A16: the backends offer one-shot sign only). Key bounds are the
-- curve range 160..571 bits.
ecdsaDescs :: [Descriptor]
ecdsaDescs =
  [ promotedDesc (reName r) (ecdsaBaselines (reName r)) FamilyEc
      (ecdsaCodecFor r)
      [ mechRoute OpSign (reName r) ["A37", "A39"]
      , mechRoute OpVerify (reName r) ["A37", "A39"]
      , mechRoute OpMessageSign (reName r) ["A37", "A39"]
      , mechRoute OpMessageVerify (reName r) ["A37", "A39"]
      ]
      KeyBits 160 571
  | r <- ecdsaRecipes
  ]

-- | Baseline span for a DSA recipe name (SHA-3 arrived in
-- 3.0; the rest, the raw row included, are 2.40 and older).
dsaBaselines :: MechanismName -> [Pkcs11Version]
dsaBaselines name
  | "CKM_DSA_SHA3_" `T.isPrefixOf` name = [Pkcs11_3_0, Pkcs11_3_1, Pkcs11_3_2]
  | otherwise = allBaselines

-- | The DSA behavior group, derived from the recipe table:
-- one descriptor per recipe row, codec from 'dsaCodecFor',
-- sign and verify routes citing synthetic A37 and real-KAT A39 (no
-- A16: the backends offer one-shot sign only). Key bounds are the
-- served prime range 1024..3072 bits.
dsaDescs :: [Descriptor]
dsaDescs =
  [ promotedDesc (rdName r) (dsaBaselines (rdName r)) FamilyDsa
      (dsaCodecFor r)
      [ mechRoute OpSign (rdName r) ["A37", "A39"]
      , mechRoute OpVerify (rdName r) ["A37", "A39"]
      , mechRoute OpMessageSign (rdName r) ["A37", "A39"]
      , mechRoute OpMessageVerify (rdName r) ["A37", "A39"]
      ]
      KeyBits 1024 3072
  | r <- dsaRecipes
  ]

-- | Baseline span for the EdDSA recipe (@CKM_EDDSA@ arrived in
-- 3.0).
eddsaBaselines :: MechanismName -> [Pkcs11Version]
eddsaBaselines _ = [Pkcs11_3_0, Pkcs11_3_1, Pkcs11_3_2]

-- | The EdDSA behavior group, derived from the recipe table:
-- one descriptor per recipe row, codec from 'eddsaCodecFor',
-- sign and verify routes citing synthetic A37 and real-KAT A39 (no
-- A16: the backends offer one-shot sign only). Key bounds are the
-- v3.2 section 6.3.14 field sizes 255..448 bits (Ed25519..Ed448).
eddsaDescs :: [Descriptor]
eddsaDescs =
  [ promotedDesc (redName r) (eddsaBaselines (redName r)) FamilyEc
      (eddsaCodecFor r)
      [ mechRoute OpSign (redName r) ["A37", "A39"]
      , mechRoute OpVerify (redName r) ["A37", "A39"]
      , mechRoute OpMessageSign (redName r) ["A37", "A39"]
      , mechRoute OpMessageVerify (redName r) ["A37", "A39"]
      ]
      KeyBits 255 448
  | r <- eddsaRecipes
  ]

-- | Baseline span for the ML-DSA recipe (@CKM_ML_DSA@ arrived in
-- 3.2).
mldsaBaselines :: MechanismName -> [Pkcs11Version]
mldsaBaselines _ = [Pkcs11_3_2]

-- | The ML-DSA behavior group, derived from the recipe table:
-- one descriptor per recipe row, codec from 'mldsaCodecFor',
-- sign and verify routes citing synthetic A37 and real-KAT A39 (no
-- A16: the backends offer one-shot sign only). Key bounds are the
-- served public-key range 1312..2592 bytes (FIPS 204 widths for
-- ML-DSA-44..87, the spec mechanism-info unit).
mldsaDescs :: [Descriptor]
mldsaDescs =
  [ promotedDesc (rmlName r) (mldsaBaselines (rmlName r)) FamilyPqc
      (mldsaCodecFor r)
      ([ mechRoute OpSign (rmlName r) ["A37", "A39"]
       , mechRoute OpVerify (rmlName r) ["A37", "A39"]
       ] ++
       -- An external mu has no message form.
       [ mechRoute op (rmlName r) ["A37", "A39"]
       | rmlMode r /= MlDsaMu, op <- [OpMessageSign, OpMessageVerify]
       ])
      KeyBytes 1312 2592
  | r <- mldsaRecipes
  ]

-- | Baseline span for the SLH-DSA recipe (@CKM_SLH_DSA@ arrived in
-- 3.2).
slhdsaBaselines :: MechanismName -> [Pkcs11Version]
slhdsaBaselines _ = [Pkcs11_3_2]

-- | The SLH-DSA behavior group, derived from the recipe table:
-- one descriptor per recipe row, codec from 'slhdsaCodecFor',
-- sign and verify routes citing synthetic A37 and real-KAT A39 (no
-- A16: the backends offer one-shot sign only). Key bounds are the
-- served public-key range 32..64 bytes (FIPS 205 widths for
-- SLH-DSA-SHA2/SHAKE-128..256, the spec mechanism-info unit).
slhdsaDescs :: [Descriptor]
slhdsaDescs =
  [ promotedDesc (rslName r) (slhdsaBaselines (rslName r)) FamilyPqc
      (slhdsaCodecFor r)
      [ mechRoute OpSign (rslName r) ["A37", "A39"]
      , mechRoute OpVerify (rslName r) ["A37", "A39"]
      , mechRoute OpMessageSign (rslName r) ["A37", "A39"]
      , mechRoute OpMessageVerify (rslName r) ["A37", "A39"]
      ]
      KeyBytes 32 64
  | r <- slhdsaRecipes
  ]

-- | The CMAC behavior group, derived from the recipe table:
-- one descriptor per recipe row, codec from 'cmacCodecFor',
-- sign and verify routes citing synthetic A37 and real-KAT A39 (no
-- A16: the driver offers one-shot MAC only).
cmacDescs :: [Descriptor]
cmacDescs =
  [ promotedDesc (rcName r) allBaselines FamilyMac
      (cmacCodecFor r)
      [ mechRoute OpSign (rcName r) ["A37", "A39"]
      , mechRoute OpVerify (rcName r) ["A37", "A39"]
      , mechRoute OpMessageSign (rcName r) ["A37", "A39"]
      , mechRoute OpMessageVerify (rcName r) ["A37", "A39"]
      ]
      unit lo hi
  | r <- cmacRecipes
  -- The text gives the DES3 sizes no meaning.
  , let (unit, lo, hi)
          | rcDes3 r = (MechanismSpecific, 0, 0)
          | otherwise = (KeyBytes, 16, 32)
  ]

-- | The 3DES-MAC behavior group, derived from the recipe table:
-- one descriptor per recipe row, codec from 'des3macCodecFor',
-- sign and verify routes citing synthetic A37 and real-KAT A39 (no
-- A16: the driver offers one-shot MAC only).
des3macDescs :: [Descriptor]
des3macDescs =
  [ promotedDesc (rdmName r) allBaselines FamilyMac
      (des3macCodecFor r)
      [ mechRoute OpSign (rdmName r) ["A37", "A39"]
      , mechRoute OpVerify (rdmName r) ["A37", "A39"]
      , mechRoute OpMessageSign (rdmName r) ["A37", "A39"]
      , mechRoute OpMessageVerify (rdmName r) ["A37", "A39"]
      ]
      MechanismSpecific 0 0
  | r <- des3macRecipes
  ]

-- | The CBC-MAC behavior group, derived from the recipe table:
-- one descriptor per recipe row, codec from 'cbcmacCodecFor',
-- sign and verify routes citing synthetic A37 and real-KAT A39 (no
-- A16: the driver offers one-shot MAC only).
cbcmacDescs :: [Descriptor]
cbcmacDescs =
  [ promotedDesc (cbmName r) allBaselines FamilyMac
      (cbcmacCodecFor r)
      [ mechRoute OpSign (cbmName r) ["A37", "A39"]
      , mechRoute OpVerify (cbmName r) ["A37", "A39"]
      , mechRoute OpMessageSign (cbmName r) ["A37", "A39"]
      , mechRoute OpMessageVerify (cbmName r) ["A37", "A39"]
      ]
      KeyBytes 16 32
  | r <- cbcmacRecipes
  ]

-- | The XCBC-MAC behavior group, derived from the recipe table:
-- one descriptor per recipe row, codec from 'xcbcCodecFor',
-- sign and verify routes citing synthetic A37 and real-KAT A39 (no
-- A16: the driver offers one-shot MAC only).
xcbcDescs :: [Descriptor]
xcbcDescs =
  [ promotedDesc (xcbName r) allBaselines FamilyMac
      (xcbcCodecFor r)
      [ mechRoute OpSign (xcbName r) ["A37", "A39"]
      , mechRoute OpVerify (xcbName r) ["A37", "A39"]
      , mechRoute OpMessageSign (xcbName r) ["A37", "A39"]
      , mechRoute OpMessageVerify (xcbName r) ["A37", "A39"]
      ]
      KeyBytes 16 32
  | r <- xcbcRecipes
  ]

-- | The GMAC behavior group, derived from the recipe table:
-- one descriptor per recipe row, codec from 'gmacCodecFor',
-- sign and verify routes citing synthetic A37 and real-KAT A39 (no
-- A16: the driver offers one-shot MAC only).
gmacDescs :: [Descriptor]
gmacDescs =
  [ promotedDesc (gmName r) allBaselines FamilyMac
      (gmacCodecFor r)
      [ mechRoute OpSign (gmName r) ["A37", "A39"]
      , mechRoute OpVerify (gmName r) ["A37", "A39"]
      , mechRoute OpMessageSign (gmName r) ["A37", "A39"]
      , mechRoute OpMessageVerify (gmName r) ["A37", "A39"]
      ]
      KeyBytes 16 32
  | r <- gmacRecipes
  ]

-- | The KDF behavior group, derived from the recipe table:
-- one descriptor per recipe row, codec from 'kdfCodecFor',
-- the derive route citing the planner case (A20), the synthetic
-- construction (A37), and the real vectors (A39). PBKD2 carries
-- a second, generate-key route over the same frame (the
-- password rides inline instead of the base key). The SHA rows
-- predate 2.40; the BLAKE2B and SHAKE rows arrived in 3.0. Key
-- bounds are mechanism-specific (widths follow the digest or the
-- planned length).
kdfBaselines :: MechanismName -> [Pkcs11Version]
kdfBaselines name
  | "CKM_BLAKE2B_" `T.isPrefixOf` name = [Pkcs11_3_0, Pkcs11_3_1, Pkcs11_3_2]
  | "CKM_SHAKE_" `T.isPrefixOf` name = [Pkcs11_3_0, Pkcs11_3_1, Pkcs11_3_2]
  | otherwise = allBaselines

kdfDescs :: [Descriptor]
kdfDescs =
  [ promotedDesc (rkName r) (kdfBaselines (rkName r)) FamilyDerive
      (kdfCodecFor r)
      (mechRoute OpDerive (rkName r) ["A20", "A37", "A39"]
        : [ mechRoute OpGenerateKey (rkName r) ["A20", "A37", "A39"]
          | rkPbkd2 r
          ])
      MechanismSpecific 0 0
  | r <- kdfRecipes
  ]

-- | The TLS-PRF behavior group, derived from the recipe table:
-- one descriptor per recipe row, codec from 'tlsPrfCodecFor',
-- the derive route citing the planner case (A20), the synthetic
-- construction (A37), and the real vectors (A39). The single row
-- predates 2.40; key bounds are mechanism-specific (the planned
-- length, capped by the TLS-PRF ceiling).
tlsPrfDescs :: [Descriptor]
tlsPrfDescs =
  [ promotedDesc (rtName r) allBaselines FamilyDerive
      (tlsPrfCodecFor r)
      [ mechRoute OpDerive (rtName r) ["A20", "A37", "A39"]
      ]
      MechanismSpecific 0 0
  | r <- tlsPrfRecipes
  ]

-- | The SP 800-108 behavior group, derived from the recipe table:
-- one descriptor per recipe row, codec from 'sp800CodecFor',
-- the derive route citing the planner case (A20), the synthetic
-- construction (A37), and the real vectors (A39). The three rows
-- arrived in v3.0; key bounds are mechanism-specific (the planned
-- length, capped by the SP 800-108 ceiling with the L-fit
-- check).
sp800Descs :: [Descriptor]
sp800Descs =
  [ promotedDesc (rsName r) [Pkcs11_3_0, Pkcs11_3_1, Pkcs11_3_2] FamilyDerive
      (sp800CodecFor r)
      [ mechRoute OpDerive (rsName r) ["A20", "A37", "A39"]
      ]
      KeyBits 8 8192
  | r <- sp800Recipes
  ]

-- | Baseline span for a TLS-KDF recipe name: the TLS 1.0 and
-- 1.2 master rows (0x375\/0x377\/0x3d9\/0x3e0\/0x3e2) are 2.40
-- (the 1.0 rows older still); the extended-master rows
-- (0x56\/0x57, RFC 7627 postdates v2.40) and the generic
-- @CKM_TLS_KDF@ row (0x3e5, the TLS-1.3-era free row) arrived
-- in 3.0.
tlsKdfBaselines :: MechanismName -> [Pkcs11Version]
tlsKdfBaselines name
  | name == "CKM_TLS_KDF" = [Pkcs11_3_0, Pkcs11_3_1, Pkcs11_3_2]
  | "CKM_TLS12_EXTENDED_MASTER_KEY_DERIVE" `T.isPrefixOf` name = [Pkcs11_3_0, Pkcs11_3_1, Pkcs11_3_2]
  | otherwise = allBaselines

-- | The TLS-KDF behavior group, derived from the recipe table:
-- one descriptor per recipe row, codec from 'tlsKdfCodecFor',
-- the derive route citing the planner case (A20), the synthetic
-- construction (A37), and the real vectors (A39). Key bounds
-- are mechanism-specific (the planned length, capped by the
-- TLS-KDF ceiling).
tlsKdfDescs :: [Descriptor]
tlsKdfDescs =
  [ promotedDesc (tkName r) (tlsKdfBaselines (tkName r)) FamilyDerive
      (tlsKdfCodecFor r)
      [ mechRoute OpDerive (tkName r) ["A20", "A37", "A39"]
      ]
      unit lo hi
  | r <- tlsKdfRecipes
  , let (unit, lo, hi)
          | tkKind r == TlsKdfFree = (MechanismSpecific, 0, 0)
          | otherwise = (KeyBytes, 48, 48)
  ]

-- | The IKE behavior group, derived from the recipe table: one
-- descriptor per recipe row, codec from 'ikeCodecFor', the
-- derive route citing the planner case (A20), the synthetic
-- construction (A37), and the real vectors (A39). The four rows
-- arrived in v3.0; key bounds are mechanism-specific (the
-- planned length, capped by the per-kind ceiling).
ikeDescs :: [Descriptor]
ikeDescs =
  [ promotedDesc (ikName r) [Pkcs11_3_0, Pkcs11_3_1, Pkcs11_3_2] FamilyDerive
      (ikeCodecFor r)
      [ mechRoute OpDerive (ikName r) ["A20", "A37", "A39"]
      ]
      MechanismSpecific 0 0
  | r <- ikeRecipes
  ]

-- | The byte-op behavior group, derived from the recipe table:
-- one descriptor per recipe row, codec from 'byteOpsCodecFor',
-- the derive route citing the planner case (A20), the
-- synthetic separation (A37), and the real vectors (A39).
-- The five rows are v2-era; key bounds are
-- mechanism-specific (the planned length, capped by the
-- natural width).
byteOpsDescs :: [Descriptor]
byteOpsDescs =
  [ promotedDesc (boName r) allBaselines FamilyDerive
      (byteOpsCodecFor r)
      [ mechRoute OpDerive (boName r) ["A20", "A37", "A39"]
      ]
      MechanismSpecific 0 0
  | r <- byteOpsRecipes
  ]

-- | Baselines for the key-material rows: the TLS 1.0 row is
-- v2-era; the TLS 1.2 rows arrived in v3.0.
tlsKeyMatBaselines :: MechanismName -> [Pkcs11Version]
tlsKeyMatBaselines name
  | name == "CKM_TLS_KEY_AND_MAC_DERIVE" = allBaselines
  | otherwise = [Pkcs11_3_0, Pkcs11_3_1, Pkcs11_3_2]

-- | The key-material behavior group, derived from the recipe
-- table: one descriptor per recipe row, codec from
-- 'tlsKeyMatCodecFor', the derive route citing the planner
-- case (A20), the synthetic separation (A37), and the real
-- vectors (A39). Key bounds are mechanism-specific (the
-- planned block, split per params).
tlsKeyMatDescs :: [Descriptor]
tlsKeyMatDescs =
  [ promotedDesc (tkmName r) (tlsKeyMatBaselines (tkmName r)) FamilyDerive
      (tlsKeyMatCodecFor r)
      [ mechRoute OpDerive (tkmName r) ["A20", "A37", "A39"]
      ]
      MechanismSpecific 0 0
  | r <- tlsKeyMatRecipes
  ]

-- | The PBE behavior group, derived from the recipe table: one
-- descriptor per recipe row, codec from 'pbeCodecFor', the
-- generate-key route citing the planner case (A20), the
-- synthetic construction (A37), and the real vectors (A39).
-- Both rows predate 2.40; key bounds are the fixed widths in
-- bits (DES2: 128, DES3: 192).
pbeDescs :: [Descriptor]
pbeDescs =
  [ promotedDesc (pbeName r) allBaselines FamilyKeyGen
      (pbeCodecFor r)
      [ mechRoute OpGenerateKey (pbeName r) ["A20", "A37", "A39"]
      ]
      KeyBits (fromIntegral bits) (fromIntegral bits)
  | r <- pbeRecipes
  , let bits = 8 * pbeKeyLen (pbeKind r)
  ]

-- | The SSL3 behavior group, derived from the recipe table:
-- one descriptor per recipe row, codec from 'ssl3CodecFor'.
-- The three derive rows cite the planner case (A20), the
-- synthetic construction (A37), and the real vectors (A39);
-- the two MAC rows cite sign and verify routes (A37, A39 -
-- no A16: one-shot MAC only). All five rows predate 2.40;
-- key bounds are mechanism-specific.
ssl3Descs :: [Descriptor]
ssl3Descs =
  [ promotedDesc (ssl3Name r) allBaselines (ssl3Family r)
      (ssl3CodecFor r)
      (ssl3Routes r)
      unit lo hi
  | r <- ssl3Recipes
  , let (unit, lo, hi)
          | ssl3Kind r `elem` [Ssl3Master, Ssl3MasterDh] = (KeyBytes, 48, 48)
          | ssl3Kind r == Ssl3KeyMat = (MechanismSpecific, 0, 0)
          | otherwise = (KeyBits, 8, 8192)
  ]
  where
    ssl3Family r = case ssl3Kind r of
      Ssl3Md5Mac -> FamilyMac
      Ssl3Sha1Mac -> FamilyMac
      _ -> FamilyDerive
    ssl3Routes r = case ssl3Kind r of
      Ssl3Md5Mac -> macRoutes (ssl3Name r)
      Ssl3Sha1Mac -> macRoutes (ssl3Name r)
      _ -> [mechRoute OpDerive (ssl3Name r) ["A20", "A37", "A39"]]
    macRoutes name =
      [ mechRoute OpSign name ["A37", "A39"]
      , mechRoute OpVerify name ["A37", "A39"]
      ]

-- | The RSA-X9.31 behavior group, derived from the recipe table:
-- one descriptor per recipe row, codec from 'rsaX931CodecFor',
-- sign and verify routes citing synthetic A37 and real-KAT A39 (no
-- A16: the backends offer one-shot sign only). Both rows predate
-- 2.40; key bounds are the de-facto vendor range 512..4096 bits.
rsaX931Descs :: [Descriptor]
rsaX931Descs =
  [ promotedDesc (rx931Name r) allBaselines FamilyRsa
      (rsaX931CodecFor r)
      [ mechRoute OpSign (rx931Name r) ["A37", "A39"]
      , mechRoute OpVerify (rx931Name r) ["A37", "A39"]
      , mechRoute OpMessageSign (rx931Name r) ["A37", "A39"]
      , mechRoute OpMessageVerify (rx931Name r) ["A37", "A39"]
      ]
      KeyBits 512 4096
  | r <- rsaX931Recipes
  ]

-- | The Poly1305 behavior descriptor, derived from the recipe
-- table: sign and verify routes citing synthetic A37 and real-KAT
-- A39 (no A16: one-shot MAC only). The row arrived in 3.0; key
-- bounds are mechanism-specific (the 32-byte one-time key).
poly1305Descs :: [Descriptor]
poly1305Descs =
  [ promotedDesc (polyName r) [Pkcs11_3_0, Pkcs11_3_1, Pkcs11_3_2] FamilyMac
      (poly1305CodecFor r)
      [ mechRoute OpSign (polyName r) ["A37", "A39"]
      , mechRoute OpVerify (polyName r) ["A37", "A39"]
      , mechRoute OpMessageSign (polyName r) ["A37", "A39"]
      , mechRoute OpMessageVerify (polyName r) ["A37", "A39"]
      ]
      MechanismSpecific 0 0
  | r <- poly1305Recipes
  ]

-- | The encrypt-data behavior group, derived from the recipe table:
-- one descriptor per recipe row, codec from
-- 'encryptDataCodecFor', the derive route citing the planner case
-- (A20), the synthetic construction (A37), and the real vectors
-- (A39). All eight rows predate 2.40; key bounds are
-- mechanism-specific (widths follow the planned length, capped by
-- the encrypted data width).
encryptDataDescs :: [Descriptor]
encryptDataDescs =
  [ promotedDesc (erName r) allBaselines FamilyDerive
      (encryptDataCodecFor r)
      [ mechRoute OpDerive (erName r) ["A20", "A37", "A39"]
      ]
      MechanismSpecific 0 0
  | r <- encryptDataRecipes
  ]

-- | The OTP behavior group, derived from the recipe table:
-- one descriptor per recipe row, codec from 'hotpCodecFor',
-- the sign and verify routes citing the synthetic construction
-- (A37) and the real KATs (A39). No message routes: PKCS#11 v3.2
-- defines no per-message parameter shape for HOTP (v0.5).
-- Key bounds are mechanism-specific (any non-empty HMAC key codes;
-- keygen mints 16-64 bytes).
otpDescs :: [Descriptor]
otpDescs =
  [ promotedDesc (otpName r) allBaselines FamilyOtp
      (hotpCodecFor r)
      [ mechRoute OpSign (otpName r) ["A37", "A39"]
      , mechRoute OpVerify (otpName r) ["A37", "A39"]
      ]
      MechanismSpecific 0 0
  | r <- hotpRecipes
  ]

-- | The ECDH behavior group, derived from the recipe table:
-- one descriptor per recipe row, codec from 'ecdhCodecFor',
-- the derive route citing the planner case (A20), the synthetic
-- construction (A37), and the real KATs (A39). Both rows predate
-- 2.40; key bounds are the covered curve range 160..571 bits.
ecdhDescs :: [Descriptor]
ecdhDescs =
  [ promotedDesc (rhName r) allBaselines FamilyDerive
      (ecdhCodecFor r)
      [ mechRoute OpDerive (rhName r) ["A20", "A37", "A39"]
      ]
      KeyBits 160 571
  | r <- ecdhRecipes
  ]

pubPrivDescs :: [Descriptor]
pubPrivDescs =
  [ promotedDesc (pprName r) allBaselines FamilyDerive
      (pubPrivCodecFor r)
      [ mechRoute OpDerive (pprName r) ["A20", "A37", "A39"]
      ]
      MechanismSpecific 0 0
  | r <- pubPrivRecipes
  ]

dhDescs :: [Descriptor]
dhDescs =
  [ promotedDesc (dhName r) allBaselines FamilyDerive
      (dhCodecFor r)
      [ mechRoute OpDerive (dhName r) ["A20", "A37", "A39"]
      ]
      KeyBits 1024 4096
  | r <- dhRecipes
  ]

-- | The ECDH wrap-composition behavior group, derived from the
-- recipe table: one descriptor per composition row, codec from
-- 'wrapCompEcdhCodecFor', wrap and unwrap routes citing the
-- key-management (A20), synthetic (A37), and real-KAT (A39)
-- cases. Key bounds are the covered curve range 160..571 bits,
-- 255..448 for the Montgomery-only row (the KEK strength gates
-- against the agreement width at the planner, not here).
wrapCompDescs :: [Descriptor]
wrapCompDescs =
  [ promotedDesc (wceName r) allBaselines FamilyWrap
      (wrapCompEcdhCodecFor r)
      [ mechRoute OpWrap (wceName r) ["A20", "A37", "A39"]
      , mechRoute OpUnwrap (wceName r) ["A20", "A37", "A39"]
      ]
      KeyBits lo hi
  | r <- wrapCompEcdhRecipes
  , let (lo, hi)
          | wceName r == "CKM_ECDH_X_AES_KEY_WRAP" = (255, 448)
          | otherwise = (160, 571)
  ] ++
  [ promotedDesc (wcrName r) allBaselines FamilyWrap
      (wrapCompRsaCodecFor r)
      [ mechRoute OpWrap (wcrName r) ["A20", "A37", "A39"]
      , mechRoute OpUnwrap (wcrName r) ["A20", "A37", "A39"]
      ]
      KeyBits 512 4096
  | r <- wrapCompRsaRecipes
  ]

-- | The block-cipher behavior group, derived from the recipe table:
-- one descriptor per recipe row, codec from
-- 'cipherCodecFor', encrypt and decrypt routes citing the verified
-- multipart (A16), synthetic (A37), and real-KAT (A39) cases. This
-- replaces the hand-written AES-CBC descriptor (same id,
-- completed routes). AES-CBC keeps its tested
-- wrap/unwrap/authenticated routes (same 16-byte-IV parameter
-- shape); key bounds follow the recipe's key set (DES3 16..24,
-- the AES/ARIA/Camellia families 16..32).
cipherDescs :: [Descriptor]
cipherDescs =
  [ promotedDesc (crName r) allBaselines FamilyCipher
      (cipherCodecFor r)
      ( [ mechRoute OpEncrypt (crName r) ["A16", "A37", "A39"]
        , mechRoute OpDecrypt (crName r) ["A16", "A37", "A39"]
        , mechRoute OpMessageEncrypt (crName r) ["A16", "A37", "A39"]
        , mechRoute OpMessageDecrypt (crName r) ["A16", "A37", "A39"]
        ] ++ wrapRoutes (crName r)
      )
      KeyBytes (fromIntegral (minimum (crKeyLens r)))
      (fromIntegral (maximum (crKeyLens r)))
  | r <- cipherRecipes
  ]
  where
    wrapRoutes name
      | name == "CKM_AES_CBC" =
          [ mechRoute OpWrap "CKM_AES_CBC" ["A20", "A37", "A39"]
          , mechRoute OpUnwrap "CKM_AES_CBC" ["A20", "A37", "A39"]
          ]
      -- The AES key-wrap rows serve the object path (plain
      -- wrap/unwrap only: the authenticated construction is
      -- CBC-specific) alongside raw encrypt/decrypt.
      | name `elem` wrapNames =
          [ mechRoute OpWrap name ["A20", "A37", "A39"]
          , mechRoute OpUnwrap name ["A20", "A37", "A39"]
          ]
      | name `elem` cbcPadWrapNames =
          [ mechRoute OpWrap name ["A20", "A37", "A39"]
          , mechRoute OpUnwrap name ["A20", "A37", "A39"]
          ]
      | otherwise = []
    cbcPadWrapNames =
      [ "CKM_AES_CBC_PAD", "CKM_DES3_CBC_PAD", "CKM_CAMELLIA_CBC_PAD"
      , "CKM_ARIA_CBC_PAD", "CKM_SEED_CBC_PAD", "CKM_BLOWFISH_CBC_PAD" ]
    wrapNames =
      [ "CKM_AES_KEY_WRAP"
      , "CKM_AES_KEY_WRAP_PAD"
      , "CKM_AES_KEY_WRAP_KWP"
      , "CKM_AES_KEY_WRAP_PKCS7"
      ]

-- | AEAD behavior descriptors: one per GCM/CCM recipe row, with
-- the recipe codec, encrypt/decrypt routes, and AES key bounds
-- (16..32 bytes).
aeadDescs :: [Descriptor]
aeadDescs =
  [ promotedDesc (gcmName r) allBaselines FamilyAead
      (gcmCodecFor r)
      [ mechRoute OpEncrypt (gcmName r) ["A16", "A37", "A39"]
      , mechRoute OpDecrypt (gcmName r) ["A16", "A37", "A39"]
      , mechRoute OpMessageEncrypt (gcmName r) ["A16", "A37", "A39"]
      , mechRoute OpMessageDecrypt (gcmName r) ["A16", "A37", "A39"]
      , mechRoute OpAuthWrap (gcmName r) ["A23", "A37"]
      , mechRoute OpAuthUnwrap (gcmName r) ["A23", "A37"]
      ]
      KeyBytes 16 32
  | r <- gcmRecipes
  ]
  ++
  [ promotedDesc (ccmName r) allBaselines FamilyAead
      (ccmCodecFor r)
      [ mechRoute OpEncrypt (ccmName r) ["A16", "A37", "A39"]
      , mechRoute OpDecrypt (ccmName r) ["A16", "A37", "A39"]
      , mechRoute OpMessageEncrypt (ccmName r) ["A16", "A37", "A39"]
      , mechRoute OpMessageDecrypt (ccmName r) ["A16", "A37", "A39"]
      , mechRoute OpAuthWrap (ccmName r) ["A23", "A37"]
      , mechRoute OpAuthUnwrap (ccmName r) ["A23", "A37"]
      ]
      KeyBytes 16 32
  | r <- ccmRecipes
  ]
  ++
  [ promotedDesc (chachaName r) [Pkcs11_3_0, Pkcs11_3_1, Pkcs11_3_2] FamilyAead
      (chachaCodecFor r)
      [ mechRoute OpEncrypt (chachaName r) ["A16", "A37", "A39"]
      , mechRoute OpDecrypt (chachaName r) ["A16", "A37", "A39"]
      , mechRoute OpMessageEncrypt (chachaName r) ["A16", "A37", "A39"]
      , mechRoute OpMessageDecrypt (chachaName r) ["A16", "A37", "A39"]
      ]
      KeyBytes 32 32
  | r <- chachaRecipes, chachaName r == "CKM_CHACHA20_POLY1305"
  ]

-- | The raw ChaCha20 stream row (256-bit keys only).
chachaStreamDescs :: [Descriptor]
chachaStreamDescs =
  [ promotedDesc (chachaName r) [Pkcs11_3_0, Pkcs11_3_1, Pkcs11_3_2] FamilyCipher
      (chachaCodecFor r)
      [ mechRoute OpEncrypt (chachaName r) ["A16", "A37", "A39"]
      , mechRoute OpDecrypt (chachaName r) ["A16", "A37", "A39"]
      , mechRoute OpMessageEncrypt (chachaName r) ["A16", "A37", "A39"]
      , mechRoute OpMessageDecrypt (chachaName r) ["A16", "A37", "A39"]
      ]
      KeyBytes 32 32
  | r <- chachaRecipes, chachaName r == "CKM_CHACHA20"
  ]
