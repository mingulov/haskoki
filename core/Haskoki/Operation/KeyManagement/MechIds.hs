{- | KeyManagement mechanism ids and keygen bounds.
-}
module Haskoki.Operation.KeyManagement.MechIds
  ( aesKeyGenMech
  , des3KeyGenMech
  , hotpKeyGenMech
  , chacha20KeyGenMech
  , genericSecretKeyGenMech
  , ssl3PremasterKeyGenMech
  , tlsPremasterKeyGenMech
  , pbkd2KeyGenMech
  , pbeDes3KeyGenMech
  , pbeDes2KeyGenMech
  , pbeSha1Cast128KeyGenMech
  , pbeSha1Rc4_128KeyGenMech
  , pbeSha1Rc4_40KeyGenMech
  , pbeSha1Rc2_128KeyGenMech
  , pbeSha1Rc2_40KeyGenMech
  , pbeMd5DesKeyGenMech
  , pbeMd5CastKeyGenMech
  , pbeMd5Cast3KeyGenMech
  , pbeMd5Cast128KeyGenMech
  , ecKeyPairGenMech
  , ecExtraBitsKeyPairGenMech
  , rsaKeyPairGenMech
  , dsaKeyPairGenMech
  , dsaParameterGenMech
  , dhKeyPairGenMech
  , x9_42DhKeyPairGenMech
  , x9_42DhParameterGenMech
  , dhPkcsParameterGenMech
  , edwardsKeyPairGenMech
  , montgomeryKeyPairGenMech
  , mldsaKeyPairGenMech
  , slhdsaKeyPairGenMech
  , aesCbcMech
  , aesCbcPadMech
  , des3CbcPadMech
  , camelliaCbcPadMech
  , ariaCbcPadMech
  , seedCbcPadMech
  , blowfishCbcPadMech
  , aesKwMech
  , aesKwPadMech
  , aesKwpMech
  , aesKwp7Mech
  , ecdhAesKwMech
  , ecdhCofAesKwMech
  , ecdhXAesKwMech
  , rsaAesKwMech
  , rsaPkcsMech
  , rsaOaepMech
  , rsaX509Mech
  ) where
import Haskoki.Registry (MechanismId (..))
-- Whole-module: ~100 generated ids; an explicit list would churn
-- on every addition with zero review value.
import Haskoki.Registry.Generated


-- ---------------------------------------------------------------------------
-- Mechanism ids
-- ---------------------------------------------------------------------------

-- | @CKM_AES_KEY_GEN@ (generated id, resolved by name).
aesKeyGenMech :: MechanismId
aesKeyGenMech = MechanismId ckm_AES_KEY_GEN

-- | @CKM_DES3_KEY_GEN@ (generated id, resolved by name).
des3KeyGenMech :: MechanismId
des3KeyGenMech = MechanismId ckm_DES3_KEY_GEN

-- | @CKM_HOTP_KEY_GEN@ (generated id, resolved by name).
hotpKeyGenMech :: MechanismId
hotpKeyGenMech = MechanismId ckm_HOTP_KEY_GEN

-- | @CKM_CHACHA20_KEY_GEN@ (generated id, resolved by name).
chacha20KeyGenMech :: MechanismId
chacha20KeyGenMech = MechanismId ckm_CHACHA20_KEY_GEN

-- | @CKM_GENERIC_SECRET_KEY_GEN@ (generated id, resolved by name).
genericSecretKeyGenMech :: MechanismId
genericSecretKeyGenMech = MechanismId ckm_GENERIC_SECRET_KEY_GEN

-- | @CKM_SSL3_PRE_MASTER_KEY_GEN@ (generated id, resolved by name).
ssl3PremasterKeyGenMech :: MechanismId
ssl3PremasterKeyGenMech = MechanismId ckm_SSL3_PRE_MASTER_KEY_GEN

-- | @CKM_TLS_PRE_MASTER_KEY_GEN@ (generated id, resolved by name).
tlsPremasterKeyGenMech :: MechanismId
tlsPremasterKeyGenMech = MechanismId ckm_TLS_PRE_MASTER_KEY_GEN

-- | @CKM_PKCS5_PBKD2@ (generated id, resolved by name): the PBKDF2
-- key-generation mechanism (the v2 frame carries the password
-- inline per @CK_PKCS5_PBKD2_PARAMS2@).
pbkd2KeyGenMech :: MechanismId
pbkd2KeyGenMech = MechanismId ckm_PKCS5_PBKD2

-- | The PBE keygen rows (generated ids, resolved by name).
pbeDes3KeyGenMech, pbeDes2KeyGenMech :: MechanismId
pbeDes3KeyGenMech = MechanismId ckm_PBE_SHA1_DES3_EDE_CBC
pbeDes2KeyGenMech = MechanismId ckm_PBE_SHA1_DES2_EDE_CBC
pbeSha1Cast128KeyGenMech, pbeSha1Rc4_128KeyGenMech, pbeSha1Rc4_40KeyGenMech :: MechanismId
pbeSha1Cast128KeyGenMech = MechanismId ckm_PBE_SHA1_CAST128_CBC
pbeSha1Rc4_128KeyGenMech = MechanismId ckm_PBE_SHA1_RC4_128
pbeSha1Rc4_40KeyGenMech = MechanismId ckm_PBE_SHA1_RC4_40
pbeSha1Rc2_128KeyGenMech, pbeSha1Rc2_40KeyGenMech :: MechanismId
pbeSha1Rc2_128KeyGenMech = MechanismId ckm_PBE_SHA1_RC2_128_CBC
pbeSha1Rc2_40KeyGenMech = MechanismId ckm_PBE_SHA1_RC2_40_CBC
pbeMd5DesKeyGenMech, pbeMd5CastKeyGenMech :: MechanismId
pbeMd5DesKeyGenMech = MechanismId ckm_PBE_MD5_DES_CBC
pbeMd5CastKeyGenMech = MechanismId ckm_PBE_MD5_CAST_CBC
pbeMd5Cast3KeyGenMech, pbeMd5Cast128KeyGenMech :: MechanismId
pbeMd5Cast3KeyGenMech = MechanismId ckm_PBE_MD5_CAST3_CBC
pbeMd5Cast128KeyGenMech = MechanismId ckm_PBE_MD5_CAST128_CBC

-- | @CKM_EC_KEY_PAIR_GEN@ (generated id, resolved by name).
ecKeyPairGenMech :: MechanismId
ecKeyPairGenMech = MechanismId ckm_EC_KEY_PAIR_GEN

-- | @CKM_EC_KEY_PAIR_GEN_W_EXTRA_BITS@ (generated id, resolved by
-- name). The FIPS 186-5 B.4.2 extra-bits method is unobservable
-- from the outside (keys are uniform in range either way), so it
-- plans exactly like plain EC keygen.
ecExtraBitsKeyPairGenMech :: MechanismId
ecExtraBitsKeyPairGenMech = MechanismId ckm_EC_KEY_PAIR_GEN_W_EXTRA_BITS

-- | @CKM_RSA_PKCS_KEY_PAIR_GEN@ (generated id, resolved by name).
rsaKeyPairGenMech :: MechanismId
rsaKeyPairGenMech = MechanismId ckm_RSA_PKCS_KEY_PAIR_GEN

-- | @CKM_DSA_KEY_PAIR_GEN@ (generated id, resolved by name).
dsaKeyPairGenMech :: MechanismId
dsaKeyPairGenMech = MechanismId ckm_DSA_KEY_PAIR_GEN

-- | @CKM_DSA_PARAMETER_GEN@ (generated id, resolved by name).
dsaParameterGenMech :: MechanismId
dsaParameterGenMech = MechanismId ckm_DSA_PARAMETER_GEN

-- | @CKM_DH_PKCS_KEY_PAIR_GEN@ (generated id, resolved by name).
dhKeyPairGenMech :: MechanismId
dhKeyPairGenMech = MechanismId ckm_DH_PKCS_KEY_PAIR_GEN

-- | @CKM_X9_42_DH_KEY_PAIR_GEN@ (generated id, resolved by name).
x9_42DhKeyPairGenMech :: MechanismId
x9_42DhKeyPairGenMech = MechanismId ckm_X9_42_DH_KEY_PAIR_GEN

-- | @CKM_X9_42_DH_PARAMETER_GEN@ (generated id, resolved by name).
x9_42DhParameterGenMech :: MechanismId
x9_42DhParameterGenMech = MechanismId ckm_X9_42_DH_PARAMETER_GEN

-- | @CKM_DH_PKCS_PARAMETER_GEN@ (generated id, resolved by name).
dhPkcsParameterGenMech :: MechanismId
dhPkcsParameterGenMech = MechanismId ckm_DH_PKCS_PARAMETER_GEN

-- | @CKM_EC_EDWARDS_KEY_PAIR_GEN@ (generated id, resolved by name).
edwardsKeyPairGenMech :: MechanismId
edwardsKeyPairGenMech = MechanismId ckm_EC_EDWARDS_KEY_PAIR_GEN

-- | @CKM_EC_MONTGOMERY_KEY_PAIR_GEN@ (generated id, resolved by name).
montgomeryKeyPairGenMech :: MechanismId
montgomeryKeyPairGenMech = MechanismId ckm_EC_MONTGOMERY_KEY_PAIR_GEN

-- | @CKM_ML_DSA_KEY_PAIR_GEN@ (generated id, resolved by name).
mldsaKeyPairGenMech :: MechanismId
mldsaKeyPairGenMech = MechanismId ckm_ML_DSA_KEY_PAIR_GEN


-- | @CKM_SLH_DSA_KEY_PAIR_GEN@ (generated id, resolved by name).
slhdsaKeyPairGenMech :: MechanismId
slhdsaKeyPairGenMech = MechanismId ckm_SLH_DSA_KEY_PAIR_GEN

-- | @CKM_AES_CBC@ (the symmetric wrap mechanism: the planner
-- pads, the driver runs raw CBC; generated id, resolved by name).
aesCbcMech :: MechanismId
aesCbcMech = MechanismId ckm_AES_CBC

-- | The CBC_PAD mechanisms that wrap with PKCS#7 padding.
aesCbcPadMech, des3CbcPadMech, camelliaCbcPadMech :: MechanismId
aesCbcPadMech = MechanismId ckm_AES_CBC_PAD
des3CbcPadMech = MechanismId ckm_DES3_CBC_PAD
camelliaCbcPadMech = MechanismId ckm_CAMELLIA_CBC_PAD
ariaCbcPadMech, seedCbcPadMech, blowfishCbcPadMech :: MechanismId
ariaCbcPadMech = MechanismId ckm_ARIA_CBC_PAD
seedCbcPadMech = MechanismId ckm_SEED_CBC_PAD
blowfishCbcPadMech = MechanismId ckm_BLOWFISH_CBC_PAD

-- | @CKM_AES_KEY_WRAP@ (RFC 3394: the payload travels raw on the
-- 8-byte quantum, minimum 16 bytes; the blob expands by the 8-byte
-- IV; generated id, resolved by name).
aesKwMech :: MechanismId
aesKwMech = MechanismId ckm_AES_KEY_WRAP

-- | @CKM_AES_KEY_WRAP_PAD@ (KWP semantics: the oracle equates it
-- with KWP and runs no distinct vectors; generated id, resolved by
-- name).
aesKwPadMech :: MechanismId
aesKwPadMech = MechanismId ckm_AES_KEY_WRAP_PAD

-- | @CKM_AES_KEY_WRAP_KWP@ (RFC 5649: any payload length >= 1;
-- the blob pads to a multiple of 8 plus the 8-byte IV; generated
-- id, resolved by name).
aesKwpMech :: MechanismId
aesKwpMech = MechanismId ckm_AES_KEY_WRAP_KWP

-- | @CKM_AES_KEY_WRAP_PKCS7@ (PKCS#7-pad to the 8-byte quantum,
-- always padding, then RFC 3394: raw payload >= 8 bytes, the blob
-- is the padded length plus the 8-byte IV; empty or 8-byte-IV
-- parameters; generated id, resolved by name).
aesKwp7Mech :: MechanismId
aesKwp7Mech = MechanismId ckm_AES_KEY_WRAP_PKCS7

-- | @CKM_ECDH_AES_KEY_WRAP@ (ECDH agreement against an ephemeral
-- transport key, first @ulAESKeyBits@ bits as the AES KEK,
-- KWP-wrap of the target; generated id, resolved by name).
ecdhAesKwMech :: MechanismId
ecdhAesKwMech = MechanismId ckm_ECDH_AES_KEY_WRAP

-- | @CKM_ECDH_COF_AES_KEY_WRAP@ (the cofactor variant: EC keys
-- only, OCTET-STRING transport framing; generated id, resolved by
-- name).
ecdhCofAesKwMech :: MechanismId
ecdhCofAesKwMech = MechanismId ckm_ECDH_COF_AES_KEY_WRAP

-- | @CKM_ECDH_X_AES_KEY_WRAP@ (the Montgomery variant:
-- Montgomery keys only, raw-coordinate transport framing;
-- generated id, resolved by name).
ecdhXAesKwMech :: MechanismId
ecdhXAesKwMech = MechanismId ckm_ECDH_X_AES_KEY_WRAP

-- | @CKM_RSA_AES_KEY_WRAP@ (the RSA composition: a random
-- temp KEK at the requested strength, OAEP-sealed under the
-- recipient public key, KWP-seals the target; generated id,
-- resolved by name).
rsaAesKwMech :: MechanismId
rsaAesKwMech = MechanismId ckm_RSA_AES_KEY_WRAP

-- | @CKM_RSA_PKCS@ (the v1.5 wrap mechanism: empty parameters,
-- the payload travels raw, the blob is modulus-wide).
rsaPkcsMech :: MechanismId
rsaPkcsMech = MechanismId ckm_RSA_PKCS

-- | @CKM_RSA_PKCS_OAEP@ (the OAEP wrap mechanism: labeled
-- @oaep-params\/1@ parameters, the payload travels raw, the blob
-- is modulus-wide).
rsaOaepMech :: MechanismId
rsaOaepMech = MechanismId ckm_RSA_PKCS_OAEP

-- | @CKM_RSA_X_509@ (the raw-RSA wrap mechanism: empty
-- parameters, the payload travels raw, the blob is modulus-wide,
-- unwrap slices the trailing key bytes off the decrypted block).
rsaX509Mech :: MechanismId
rsaX509Mech = MechanismId ckm_RSA_X_509
