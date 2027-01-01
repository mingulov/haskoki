{- | The symmetric keys that the token generates: one row for each
mechanism, with the key type and the lengths it takes. The mechanism
list, the key planner, the derivation and unwrapping checks and the
engine all read this table.
-}
{-# LANGUAGE OverloadedStrings #-}
module Haskoki.Registry.SymKeygen
  ( SymKeygen (..)
  , KeygenLens (..)
  , symKeygens
  , symKeygenFor
  , symKeygenLens
  , symKeygenDescs
  , skMech
  , skKeyType
  , skClass
  , lenOk
  , lenDesc
  ) where

import qualified Data.Map.Strict as Map
import Data.Text (Text)
import Data.Word (Word64)

import Haskoki.Registry.KeySizes (aesKeyLens)
import Haskoki.Attribute.Generated (mustClassId, mustKeyTypeId)
import Haskoki.Recipe.Otp (hotpKeygenMaxBytes, hotpKeygenMinBytes)
import Haskoki.Registry.Generated (mustGeneratedId)
import Haskoki.Registry.TableBuilders
import Haskoki.Registry.Types
import Haskoki.Types (Pkcs11Version (..))

-- | The lengths in bytes that a mechanism takes, and what it makes when
-- the template names none: the only length, the default of a choice if it
-- has one, and otherwise the template must name it.
data KeygenLens
  = KeygenFixed !Int
  | KeygenOneOf !(Maybe Int) ![Int]
  | KeygenRange !Int !Int
  deriving (Eq, Show)

data SymKeygen = SymKeygen
  { skName :: !MechanismName
  , skBaseline :: ![Pkcs11Version]
  , skUnit :: !KeySizeUnit
    -- ^ the unit that the standard names for this mechanism
  , skLabel :: !String -- ^ the engine's name for it
  , skKeyTypeName :: !Text
  , skLens :: !KeygenLens
  , skParity :: !Bool -- ^ odd DES parity (FIPS 46-3)
  }

skMech :: SymKeygen -> MechanismId
skMech = MechanismId . mustGeneratedId . skName

skKeyType :: SymKeygen -> Word64
skKeyType = mustKeyTypeId . skKeyTypeName

-- | The class of the keys it makes.
skClass :: SymKeygen -> Word64
skClass s
  | skKeyTypeName s == "CKK_HOTP" = mustClassId "CKO_OTP_KEY"
  | otherwise = mustClassId "CKO_SECRET_KEY"

symKeygens :: [SymKeygen]
symKeygens =
  [ SymKeygen "CKM_AES_KEY_GEN" allBaselines KeyBytes "AES" "CKK_AES" (KeygenOneOf Nothing aesKeyLens) False
  , SymKeygen "CKM_DES3_KEY_GEN" allBaselines KeyBytes "DES3" "CKK_DES3" (KeygenOneOf (Just 24) [16, 24]) False
  , SymKeygen "CKM_CHACHA20_KEY_GEN" v3 KeyBytes "ChaCha20" "CKK_CHACHA20" (KeygenOneOf Nothing [32]) False
  , SymKeygen "CKM_GENERIC_SECRET_KEY_GEN" allBaselines KeyBits "GENERIC" "CKK_GENERIC_SECRET" (KeygenRange 1 1024) False
  , SymKeygen "CKM_HOTP_KEY_GEN" allBaselines KeyBytes "HOTP" "CKK_HOTP" (KeygenRange hotpKeygenMinBytes hotpKeygenMaxBytes) False
  , SymKeygen "CKM_DES_KEY_GEN" allBaselines KeyBytes "DES" "CKK_DES" (KeygenFixed 8) True
  , SymKeygen "CKM_DES2_KEY_GEN" allBaselines KeyBytes "DES2" "CKK_DES2" (KeygenFixed 16) True
  , SymKeygen "CKM_IDEA_KEY_GEN" allBaselines KeyBytes "IDEA" "CKK_IDEA" (KeygenFixed 16) False
  , SymKeygen "CKM_SEED_KEY_GEN" allBaselines KeyBytes "SEED" "CKK_SEED" (KeygenFixed 16) False
  , SymKeygen "CKM_POLY1305_KEY_GEN" v3 KeyBytes "POLY1305" "CKK_POLY1305" (KeygenFixed 32) False
  , SymKeygen "CKM_ARIA_KEY_GEN" allBaselines KeyBytes "ARIA" "CKK_ARIA" (KeygenOneOf Nothing aesKeyLens) False
  , SymKeygen "CKM_CAMELLIA_KEY_GEN" allBaselines KeyBytes "CAMELLIA" "CKK_CAMELLIA" (KeygenOneOf Nothing aesKeyLens) False
  , SymKeygen "CKM_AES_XTS_KEY_GEN" allBaselines KeyBytes "AES-XTS" "CKK_AES_XTS" (KeygenOneOf Nothing [32, 64]) False
  , SymKeygen "CKM_CAST_KEY_GEN" allBaselines KeyBytes "CAST" "CKK_CAST" (KeygenRange 1 8) False
  , SymKeygen "CKM_CAST3_KEY_GEN" allBaselines KeyBytes "CAST3" "CKK_CAST3" (KeygenRange 1 8) False
  , SymKeygen "CKM_CAST128_KEY_GEN" allBaselines KeyBytes "CAST128" "CKK_CAST128" (KeygenRange 1 16) False
  , SymKeygen "CKM_RC2_KEY_GEN" allBaselines KeyBits "RC2" "CKK_RC2" (KeygenRange 1 128) False
  , SymKeygen "CKM_RC4_KEY_GEN" allBaselines KeyBits "RC4" "CKK_RC4" (KeygenRange 1 255) False
  , SymKeygen "CKM_BLOWFISH_KEY_GEN" allBaselines KeyBytes "BLOWFISH" "CKK_BLOWFISH" (KeygenRange 4 56) False
  , SymKeygen "CKM_HKDF_KEY_GEN" v3 KeyBytes "HKDF" "CKK_HKDF" (KeygenRange 1 255) False
  , SymKeygen "CKM_SHA_1_KEY_GEN" v3 KeyBytes "SHA-1-HMAC" "CKK_SHA_1_HMAC" (KeygenRange 1 1024) False
  , SymKeygen "CKM_SHA224_KEY_GEN" v3 KeyBytes "SHA224-HMAC" "CKK_SHA224_HMAC" (KeygenRange 1 1024) False
  , SymKeygen "CKM_SHA256_KEY_GEN" v3 KeyBytes "SHA256-HMAC" "CKK_SHA256_HMAC" (KeygenRange 1 1024) False
  , SymKeygen "CKM_SHA384_KEY_GEN" v3 KeyBytes "SHA384-HMAC" "CKK_SHA384_HMAC" (KeygenRange 1 1024) False
  , SymKeygen "CKM_SHA512_KEY_GEN" v3 KeyBytes "SHA512-HMAC" "CKK_SHA512_HMAC" (KeygenRange 1 1024) False
  , SymKeygen "CKM_SHA512_224_KEY_GEN" v3 KeyBytes "SHA512-224-HMAC" "CKK_SHA512_224_HMAC" (KeygenRange 1 1024) False
  , SymKeygen "CKM_SHA512_256_KEY_GEN" v3 KeyBytes "SHA512-256-HMAC" "CKK_SHA512_256_HMAC" (KeygenRange 1 1024) False
  , SymKeygen "CKM_SHA3_224_KEY_GEN" v3 KeyBytes "SHA3-224-HMAC" "CKK_SHA3_224_HMAC" (KeygenRange 1 1024) False
  , SymKeygen "CKM_SHA3_256_KEY_GEN" v3 KeyBytes "SHA3-256-HMAC" "CKK_SHA3_256_HMAC" (KeygenRange 1 1024) False
  , SymKeygen "CKM_SHA3_384_KEY_GEN" v3 KeyBytes "SHA3-384-HMAC" "CKK_SHA3_384_HMAC" (KeygenRange 1 1024) False
  , SymKeygen "CKM_SHA3_512_KEY_GEN" v3 KeyBytes "SHA3-512-HMAC" "CKK_SHA3_512_HMAC" (KeygenRange 1 1024) False
  , SymKeygen "CKM_BLAKE2B_160_KEY_GEN" v3 KeyBytes "BLAKE2B-160-HMAC" "CKK_BLAKE2B_160_HMAC" (KeygenRange 1 1024) False
  , SymKeygen "CKM_BLAKE2B_256_KEY_GEN" v3 KeyBytes "BLAKE2B-256-HMAC" "CKK_BLAKE2B_256_HMAC" (KeygenRange 1 1024) False
  , SymKeygen "CKM_BLAKE2B_384_KEY_GEN" v3 KeyBytes "BLAKE2B-384-HMAC" "CKK_BLAKE2B_384_HMAC" (KeygenRange 1 1024) False
  , SymKeygen "CKM_BLAKE2B_512_KEY_GEN" v3 KeyBytes "BLAKE2B-512-HMAC" "CKK_BLAKE2B_512_HMAC" (KeygenRange 1 1024) False
  ]
  where v3 = [Pkcs11_3_0, Pkcs11_3_1, Pkcs11_3_2]

symKeygenFor :: MechanismId -> Maybe SymKeygen
symKeygenFor = (`Map.lookup` Map.fromList [(skMech s, s) | s <- symKeygens])

-- | The lengths for an engine name. The 46 random bytes of a TLS
-- pre-master secret have no mechanism of their own.
symKeygenLens :: String -> Maybe KeygenLens
symKeygenLens = (`Map.lookup` Map.fromList
  (("TLS-PRE-MASTER", KeygenFixed 46) : [(skLabel s, skLens s) | s <- symKeygens]))

-- | The mechanism descriptors. These mechanisms take no parameter; the
-- length comes with the template.
symKeygenDescs :: [Descriptor]
symKeygenDescs =
  [ promotedDesc (skName s) (skBaseline s) FamilyKeyGen noParams
      [synthRoute OpGenerateKey (skName s)] (skUnit s) (inUnit lo) (inUnit hi)
  | s <- symKeygens
  , let (lo, hi) = case skLens s of
          KeygenFixed n -> (n, n)
          KeygenOneOf _ ns -> (minimum ns, maximum ns)
          KeygenRange a b -> (a, b)
        inUnit n = fromIntegral (if skUnit s == KeyBits then 8 * n else n) ]

lenOk :: KeygenLens -> Int -> Bool
lenOk (KeygenFixed d) n = n == d
lenOk (KeygenOneOf _ ns) n = n `elem` ns
lenOk (KeygenRange lo hi) n = n >= lo && n <= hi

-- | The lengths in words, for a refusal.
lenDesc :: KeygenLens -> String
lenDesc (KeygenFixed d) = show d ++ " bytes"
lenDesc (KeygenOneOf _ ns) = "one of " ++ show ns ++ " bytes"
lenDesc (KeygenRange lo hi) = show lo ++ " to " ++ show hi ++ " bytes"
