{- | Per-family routing drivers.
-}
{-# LANGUAGE OverloadedStrings #-}
module RoutingTests.Families
  ( caseDriverEcdsa
  , caseDriverMldsaPrehash
  , caseDriverSlhdsaPrehash
  , caseDriverEcdh
  , caseDriverDh
  , caseDriverCmac
  , caseDriverDes3Mac
  , caseDriverCbcMac
  , caseDriverXcbc
  , caseDriverGmac
  , caseDriverSp800
  , caseDriverTlsKdf
  , caseDriverIke
  , caseDriverIke2
  , caseDriverIke2Resume
  , caseDriverSshKdf
  , caseDriverByteOps
  , caseDriverKeyMat
  , caseDriverKdf
  , caseDriverPbkd2Gen
  , caseDriverPbe
  , caseDriverSsl3Mac
  , caseDriverX931
  , caseDriverPoly1305
  , caseDriverTlsPrf
  , caseDriverHotp
  ) where

import Data.Bits (complement)
import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import Test.Tasty.HUnit (assertBool, assertEqual, assertFailure)

import HexBytes (hex)
import Haskoki.Engine.Backend
  ( CryptoBackend (..)
  , DhSpec (..)
  , DigestAlg (..)
  , EcdhSpec (..)
  , EcSpec (..)
  , EngineResult (..)
  , KeyGenSpec (..)
  , KeyMaterial (..)
  , PqcSigAlg (..)
  )
import Haskoki.Engine.Driver (runEffect)
import Haskoki.Operation
  ( CryptoEffect (..)
  , CryptoError (..)
  , CryptoResult (..)
  )
import Haskoki.Operation.Derive (maxXofTotal)
import Haskoki.Operation.Prehash (PrehashDigest (..), prehashCkm)
import Haskoki.Operation.KeyManagement
  (GenArgs (..), decodeKeyPair, encodeGenArgs, hotpKeyGenMech)
import Haskoki.Der (dhParamsDer, dhSpkiFields)
import Haskoki.Recipe.Dh (encodeDhParams)
import Haskoki.Recipe.Ecdh (encodeEcdhParams)
import Haskoki.Recipe.Gcm (encodeGcmParams)
import Haskoki.Recipe.Hmac (encodeMacGeneral)
import Haskoki.Recipe.Ike (encodeIkeParams, maxIkeOutput)
import Haskoki.Recipe.Ike2 (encodeIke2MultiParams, encodeIke2ResumeParams)
import Haskoki.Recipe.SshKdf (encodeSshKdfParams)
import Haskoki.Recipe.ByteOps (encodeByteOpsParams)
import Haskoki.Recipe.TlsKeyMat (encodeTlsKeyMatParams)
import Haskoki.Recipe.Kdf (encodePbkd2Params)
import Haskoki.Recipe.MlDsa (MldsaHedge (..), encodeMldsaParams, encodeMldsaPrehashParams)
import Haskoki.Recipe.SlhDsa (SlhdsaHedge (..), encodeSlhdsaParams, encodeSlhdsaPrehashParams)
import Haskoki.Recipe.Pbe (encodePbeParams)
import Haskoki.Recipe.Sp800108
  ( Sp800Int (..)
  , Sp800LengthOf (..)
  , Sp800Params (..)
  , Sp800Segment (..)
  , encodeSp800Lens
  , encodeSp800Params
  , maxSp800Total
  )
import Sp800Frame (sp800Frame)
import Haskoki.Recipe.TlsKdf (encodeTlsKdfParams, maxTlsKdfOutput)
import Haskoki.Recipe.Otp (encodeHotpParams)
import Haskoki.Recipe.TlsPrf (encodeTlsPrfParams)
import Haskoki.Registry (MechanismId (..))
import Haskoki.Types
  ( ObjectId (..)
  )
import RoutingTests.Fixtures

ecdsaMech :: MechanismId
ecdsaMech = MechanismId 0x1041

ecdhCofMech :: MechanismId
ecdhCofMech = MechanismId 0x1051

mldsaPhMech, mldsaGenMech :: MechanismId
mldsaPhMech = MechanismId 0x24
mldsaGenMech = MechanismId 0x1f

slhdsaPhMech, slhdsaGenMech :: MechanismId
slhdsaPhMech = MechanismId 0x37
slhdsaGenMech = MechanismId 0x34

dhMech, dhX942Mech :: MechanismId
dhMech = MechanismId 0x21
dhX942Mech = MechanismId 0x31

-- | The RFC 3526 2048-bit MODP prime (DH keygen domain).
dhP2048 :: ByteString
dhP2048 = hex $ concat
  [ "ffffffffffffffffadf85458a2bb4a9aafdc5620273d3cf1d8b9c583ce2d3695a9"
  , "e13641146433fbcc939dce249b3ef97d2fe363630c75d8f681b202aec4617ad3"
  , "df1ed5d5fd65612433f51f5f066ed0856365553ded1af3b557135e7f57c93598"
  , "4f0c70e0e68b77e2a689daf3efe8721df158a136ade73530acca4f483a797abc"
  , "0ab182b324fb61d108a94bb2c8e3fbb96adab760d7f4681d4f42a3de394df4ae"
  , "56ede76372bb190b07a7c8ee0a6d709e02fce1cdf7e2ecc03404cd28342f6191"
  , "72fe9ce98583ff8e4f1232eef28183c3fe3b1b4c6fad733bb5fcbc2ec22005c5"
  , "8ef1837d1683b2c6f34a26c1b2effa886b423861285c97ffffffffffffffff"
  ]

cmacMech, cmacGenMech, cmac3Mech, cmac3GenMech :: MechanismId
cmacMech = MechanismId 0x108a
cmacGenMech = MechanismId 0x108b
cmac3Mech = MechanismId 0x138
cmac3GenMech = MechanismId 0x137

des3macMech, des3macGenMech :: MechanismId
des3macMech = MechanismId 0x134
des3macGenMech = MechanismId 0x135

aesMacMech, aesMacGenMech :: MechanismId
aesMacMech = MechanismId 0x1083
aesMacGenMech = MechanismId 0x1084

ariaMacMech, ariaMacGenMech :: MechanismId
ariaMacMech = MechanismId 0x563
ariaMacGenMech = MechanismId 0x564

camMacMech, camMacGenMech :: MechanismId
camMacMech = MechanismId 0x553
camMacGenMech = MechanismId 0x554

xcbcMech, xcbc96Mech :: MechanismId
xcbcMech = MechanismId 0x108c
xcbc96Mech = MechanismId 0x108d

gmacMech :: MechanismId
gmacMech = MechanismId 0x108e

pbkd2Mech :: MechanismId
pbkd2Mech = MechanismId 0x3b0

-- | (mechanism, label, width, digest of "abc").
shaKdMechs :: [(MechanismId, String, Int, String)]
shaKdMechs =
  [ (MechanismId 0x392, "SHA1", 20, "a9993e364706816aba3e25717850c26c9cd0d89d")
  , (MechanismId 0x396, "SHA224", 28, "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7")
  , (MechanismId 0x393, "SHA256", 32, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
  , (MechanismId 0x394, "SHA384", 48, "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7")
  , (MechanismId 0x395, "SHA512", 64, "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f")
  , (MechanismId 0x4b, "SHA512/224", 28, "4634270f707b6a54daae7530460842e20e37ed265ceee9a43e8924aa")
  , (MechanismId 0x4f, "SHA512/256", 32, "53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23")
  , (MechanismId 0x398, "SHA3-224", 28, "e642824c3f8cf24ad09234ee7d3c766fc9a3a5168d0c94ad73b46fdf")
  , (MechanismId 0x397, "SHA3-256", 32, "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532")
  , (MechanismId 0x399, "SHA3-384", 48, "ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b298d88cea927ac7f539f1edf228376d25")
  , (MechanismId 0x39a, "SHA3-512", 64, "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0")
  , (MechanismId 0x401e, "BLAKE2B-512", 64, "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923")
  , (MechanismId 0x390, "MD5", 16, "900150983cd24fb0d6963f7d28e17f72")
  ]

caseDriverEcdsa :: IO ()
caseDriverEcdsa = withBackend $ \env -> do
  gen <- generateKey env (GenEC (EcSpec "P-256" "DER"))
  (priv, pub) <- case gen of
    EngineOk (p, Just q) -> pure (p, q)
    other -> assertFailure ("keygen failed: " ++ show other)
  let privOid = ObjectId 31
      pubOid = ObjectId 32
      res oid
        | oid == privOid = Just priv
        | oid == pubOid = Just pub
        | otherwise = Nothing
      msg = "ecdsa driver roundtrip" :: ByteString
  sig <- runEffect env res (FxSign ecdsaMech (Just privOid) "DER" msg)
    >>= expectBytes
  vGood <- runEffect env res (FxVerify ecdsaMech (Just pubOid) "DER" msg sig)
  assertEqual "DER verifies" (GotValid True) vGood
  vBad <- runEffect env res
    (FxVerify ecdsaMech (Just pubOid) "DER" msg (BS.map (255 -) sig))
  assertEqual "DER tamper rejects" (GotValid False) vBad
  sigRaw <- runEffect env res (FxSign ecdsaMech (Just privOid) "RAW" msg)
    >>= expectBytes
  vRaw <- runEffect env res (FxVerify ecdsaMech (Just pubOid) "RAW" msg sigRaw)
  assertEqual "RAW verifies" (GotValid True) vRaw
  bogus <- runEffect env res (FxSign ecdsaMech (Just privOid) "PEM" msg)
  case bogus of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)
  -- 0x1041 is the raw row (no hashing); the digested rows
  -- hash-and-sign (here SHA-256 over a long message).
  let sha256MechDig = MechanismId 0x1044
      long = BS.replicate 100 0x61
  sigH <- runEffect env res (FxSign sha256MechDig (Just privOid) "DER" long)
    >>= expectBytes
  vH <- runEffect env res (FxVerify sha256MechDig (Just pubOid) "DER" long sigH)
  assertEqual "digested verifies" (GotValid True) vH
  -- The raw row truncates overlong input to the leftmost order
  -- bits (SEC1 section 4.1.3): a 100-byte message signs and verifies.
  sigLong <- runEffect env res (FxSign ecdsaMech (Just privOid) "DER" long)
    >>= expectBytes
  vLong <- runEffect env res (FxVerify ecdsaMech (Just pubOid) "DER" long sigLong)
  assertEqual "truncated verifies" (GotValid True) vLong

-- | ML-DSA pre-hash through the driver: the SHA-256 variant
-- roundtrips (empty and context params), the generic row
-- roundtrips over a backend digest, the message path serves
-- the variant and refuses wrong-length generic input, and
-- generic param faults refuse typed.
caseDriverMldsaPrehash :: IO ()
caseDriverMldsaPrehash = withBackend $ \env -> do
  gen <- generateKey env (GenMLDSA ML_DSA_44)
  (priv, pub) <- case gen of
    EngineOk (p, Just q) -> pure (p, q)
    other -> assertFailure ("keygen failed: " ++ show other)
  let privOid = ObjectId 41
      pubOid = ObjectId 42
      res oid
        | oid == privOid = Just priv
        | oid == pubOid = Just pub
        | otherwise = Nothing
      msg = "mldsa prehash driver roundtrip" :: ByteString
      ctxParams = encodeMldsaParams HedgePreferred "CTX"
      genParams = encodeMldsaPrehashParams HedgePreferred "CTX" (prehashCkm PH_SHA256)
  sig <- runEffect env res (FxSign mldsaPhMech (Just privOid) BS.empty msg)
    >>= expectBytes
  vGood <- runEffect env res (FxVerify mldsaPhMech (Just pubOid) BS.empty msg sig)
  assertEqual "variant verifies" (GotValid True) vGood
  sigC <- runEffect env res (FxSign mldsaPhMech (Just privOid) ctxParams msg)
    >>= expectBytes
  vCtx <- runEffect env res (FxVerify mldsaPhMech (Just pubOid) ctxParams msg sigC)
  assertEqual "variant ctx verifies" (GotValid True) vCtx
  vBad <- runEffect env res
    (FxVerify mldsaPhMech (Just pubOid) ctxParams msg (BS.map (255 -) sigC))
  assertEqual "variant tamper rejects" (GotValid False) vBad
  dig <- digestOneShot env D_SHA256 msg >>= \case
    EngineOk d -> pure d
    other -> assertFailure ("digest failed: " ++ show other)
  sigG <- runEffect env res (FxSign mldsaGenMech (Just privOid) genParams dig)
    >>= expectBytes
  vGen <- runEffect env res (FxVerify mldsaGenMech (Just pubOid) genParams dig sigG)
  assertEqual "generic verifies" (GotValid True) vGen
  sigM <- runEffect env res (FxMessageSign mldsaPhMech (Just privOid) ctxParams msg)
    >>= expectBytes
  vMsg <- runEffect env res (FxMessageVerify mldsaPhMech (Just pubOid) ctxParams msg sigM)
  assertEqual "message variant verifies" (GotValid True) vMsg
  badLen <- runEffect env res (FxMessageSign mldsaGenMech (Just privOid) genParams "short")
  case badLen of
    GotCryptoError (CryptoBadParam _ _) -> pure ()
    other -> assertFailure ("expected BadParam, got: " ++ show other)
  empty <- runEffect env res (FxSign mldsaGenMech (Just privOid) BS.empty dig)
  case empty of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)
  bogus <- runEffect env res
    (FxSign mldsaGenMech (Just privOid)
      (encodeMldsaPrehashParams HedgePreferred BS.empty 0x4712) dig)
  case bogus of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)

-- | SLH-DSA pre-hash through the driver: the SHA-256 variant
-- roundtrips (empty and context params), the generic row
-- roundtrips over a backend digest, the message path serves
-- the variant and refuses wrong-length generic input, and
-- generic param faults refuse typed.
caseDriverSlhdsaPrehash :: IO ()
caseDriverSlhdsaPrehash = withBackend $ \env -> do
  gen <- generateKey env (GenSLHDSA SLH_DSA_SHA2_128s)
  (priv, pub) <- case gen of
    EngineOk (p, Just q) -> pure (p, q)
    other -> assertFailure ("keygen failed: " ++ show other)
  let privOid = ObjectId 43
      pubOid = ObjectId 44
      res oid
        | oid == privOid = Just priv
        | oid == pubOid = Just pub
        | otherwise = Nothing
      msg = "slhdsa prehash driver roundtrip" :: ByteString
      ctxParams = encodeSlhdsaParams SlhPreferred "CTX"
      genParams = encodeSlhdsaPrehashParams SlhPreferred "CTX" (prehashCkm PH_SHA256)
  sig <- runEffect env res (FxSign slhdsaPhMech (Just privOid) BS.empty msg)
    >>= expectBytes
  vGood <- runEffect env res (FxVerify slhdsaPhMech (Just pubOid) BS.empty msg sig)
  assertEqual "variant verifies" (GotValid True) vGood
  sigC <- runEffect env res (FxSign slhdsaPhMech (Just privOid) ctxParams msg)
    >>= expectBytes
  vCtx <- runEffect env res (FxVerify slhdsaPhMech (Just pubOid) ctxParams msg sigC)
  assertEqual "variant ctx verifies" (GotValid True) vCtx
  vBad <- runEffect env res
    (FxVerify slhdsaPhMech (Just pubOid) ctxParams msg (BS.map (255 -) sigC))
  assertEqual "variant tamper rejects" (GotValid False) vBad
  dig <- digestOneShot env D_SHA256 msg >>= \case
    EngineOk d -> pure d
    other -> assertFailure ("digest failed: " ++ show other)
  sigG <- runEffect env res (FxSign slhdsaGenMech (Just privOid) genParams dig)
    >>= expectBytes
  vGen <- runEffect env res (FxVerify slhdsaGenMech (Just pubOid) genParams dig sigG)
  assertEqual "generic verifies" (GotValid True) vGen
  sigM <- runEffect env res (FxMessageSign slhdsaPhMech (Just privOid) ctxParams msg)
    >>= expectBytes
  vMsg <- runEffect env res (FxMessageVerify slhdsaPhMech (Just pubOid) ctxParams msg sigM)
  assertEqual "message variant verifies" (GotValid True) vMsg
  badLen <- runEffect env res (FxMessageSign slhdsaGenMech (Just privOid) genParams "short")
  case badLen of
    GotCryptoError (CryptoBadParam _ _) -> pure ()
    other -> assertFailure ("expected BadParam, got: " ++ show other)
  empty <- runEffect env res (FxSign slhdsaGenMech (Just privOid) BS.empty dig)
  case empty of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)
  bogus <- runEffect env res
    (FxSign slhdsaGenMech (Just privOid)
      (encodeSlhdsaPrehashParams SlhPreferred BS.empty 0x4712) dig)
  case bogus of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)

-- | ECDH through the driver - full-width agreement equals
-- the direct backend call, truncation drops leading bytes
-- (PKCS#11 v3.2), the reverse direction commutes, cofactor agrees
-- (h=1), over-length/KDF/info faults refuse typed.
caseDriverEcdh :: IO ()
caseDriverEcdh = withBackend $ \env -> do
  genA <- generateKey env (GenEC (EcSpec "P-256" "DER"))
  (privA, pubA) <- case genA of
    EngineOk (p, Just q) -> pure (p, q)
    other -> assertFailure ("keygen A failed: " ++ show other)
  genB <- generateKey env (GenEC (EcSpec "P-256" "DER"))
  (privB, pubB) <- case genB of
    EngineOk (p, Just q) -> pure (p, q)
    other -> assertFailure ("keygen B failed: " ++ show other)
  peerB <- case pubB of
    KeyDer bs -> pure bs
    KeyBytes bs -> pure bs
    other -> assertFailure ("peer B not material: " ++ show other)
  peerA <- case pubA of
    KeyDer bs -> pure bs
    KeyBytes bs -> pure bs
    other -> assertFailure ("peer A not material: " ++ show other)
  let aOid = ObjectId 41
      bOid = ObjectId 42
      res oid
        | oid == aOid = Just privA
        | oid == bOid = Just privB
        | otherwise = Nothing
      blob peer = encodeEcdhParams 0 BS.empty peer
  directR <- ecdhDerive env EcdhPlain privA pubB
  direct <- case directR of
    EngineOk s -> pure s
    other -> assertFailure ("direct derive failed: " ++ show other)
  full <- runEffect env res (FxDerive ecdhMech (Just aOid) Nothing (blob peerB) BS.empty 32)
    >>= expectBytes
  assertEqual "driver == direct" direct full
  short <- runEffect env res (FxDerive ecdhMech (Just aOid) Nothing (blob peerB) BS.empty 16)
    >>= expectBytes
  assertEqual "truncation drops leading bytes" (BS.drop 16 direct) short
  rev <- runEffect env res (FxDerive ecdhMech (Just bOid) Nothing (blob peerA) BS.empty 32)
    >>= expectBytes
  assertEqual "commutes" direct rev
  cof <- runEffect env res (FxDerive ecdhCofMech (Just aOid) Nothing (blob peerB) BS.empty 32)
    >>= expectBytes
  assertEqual "cofactor agrees" direct cof
  over <- runEffect env res (FxDerive ecdhMech (Just aOid) Nothing (blob peerB) BS.empty 33)
  case over of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)
  kdf <- runEffect env res
    (FxDerive ecdhMech (Just aOid) Nothing (encodeEcdhParams 1 BS.empty peerB) BS.empty 32)
  case kdf of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)
  inf <- runEffect env res (FxDerive ecdhMech (Just aOid) Nothing (blob peerB) "info" 32)
  case inf of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)

caseDriverDh :: IO ()
caseDriverDh = withBackend $ \env -> do
  let params = dhParamsDer dhP2048 (BS.singleton 2)
  genA <- generateKey env (GenDHKeypair params)
  (privA, pubA) <- case genA of
    EngineOk (p, Just q) -> pure (p, q)
    other -> assertFailure ("keygen A failed: " ++ show other)
  genB <- generateKey env (GenDHKeypair params)
  (privB, pubB) <- case genB of
    EngineOk (p, Just q) -> pure (p, q)
    other -> assertFailure ("keygen B failed: " ++ show other)
  peerB <- case pubB of
    KeyDer bs -> case dhSpkiFields bs of
      Just (_, _, _, y) -> pure y
      Nothing -> assertFailure "SPKI B failed to parse"
    other -> assertFailure ("peer B not DER: " ++ show other)
  peerA <- case pubA of
    KeyDer bs -> case dhSpkiFields bs of
      Just (_, _, _, y) -> pure y
      Nothing -> assertFailure "SPKI A failed to parse"
    other -> assertFailure ("peer A not DER: " ++ show other)
  let aOid = ObjectId 43
      bOid = ObjectId 44
      res oid
        | oid == aOid = Just privA
        | oid == bOid = Just privB
        | otherwise = Nothing
      blob y = encodeDhParams 0 y
  directR <- dhDerive env DhPlain privA (KeyDer peerB)
  direct <- case directR of
    EngineOk s -> pure s
    other -> assertFailure ("direct derive failed: " ++ show other)
  -- Full prime width, left-padded: the direct agreement
  -- fills all 256 bytes exactly, so full-width requests use
  -- that width (a short draw would fail the request for
  -- length, not for the tested reason).
  let w = BS.length direct
  assertEqual "direct fills prime width" 256 w
  full <- runEffect env res (FxDerive dhMech (Just aOid) Nothing (blob peerB) BS.empty w)
    >>= expectBytes
  assertEqual "driver == direct" direct full
  short <- runEffect env res (FxDerive dhMech (Just aOid) Nothing (blob peerB) BS.empty 128)
    >>= expectBytes
  assertEqual "truncation drops leading bytes" (BS.drop (w - 128) direct) short
  rev <- runEffect env res (FxDerive dhMech (Just bOid) Nothing (blob peerA) BS.empty w)
    >>= expectBytes
  assertEqual "commutes" direct rev
  x9 <- runEffect env res (FxDerive dhX942Mech (Just aOid) Nothing (blob peerB) BS.empty w)
    >>= expectBytes
  assertEqual "x9.42 row agrees identically" direct x9
  over <- runEffect env res (FxDerive dhMech (Just aOid) Nothing (blob peerB) BS.empty 257)
  case over of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)
  kdf <- runEffect env res
    (FxDerive dhMech (Just aOid) Nothing (encodeDhParams 1 peerB) BS.empty w)
  case kdf of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)
  inf <- runEffect env res (FxDerive dhMech (Just aOid) Nothing (blob peerB) "info" w)
  case inf of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)

-- | CMAC through the driver over real ECB - RFC 4494
-- AES-128 vectors plus pinned-CLI AES-192\/256 and 3DES vectors,
-- GENERAL truncation, verify verdicts, and typed refusals.
caseDriverCmac :: IO ()
caseDriverCmac = withBackend $ \env -> do
  let k128 = KeyBytes (hex "2b7e151628aed2a6abf7158809cf4f3c")
      k192 = KeyBytes (hex "000102030405060708090a0b0c0d0e0f1011121314151617")
      k256 = KeyBytes (hex "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4")
      k3a = KeyBytes (hex "0123456789abcdeffedcba9876543210")
      k3b = KeyBytes (hex "0123456789abcdeffedcba98765432100011223344556677")
      kBad = KeyBytes (hex "00112233445566778899aabbccddee")
      m0 = BS.empty
      m16 = hex "6bc1bee22e409f96e93d7e117393172a"
      m40 = hex "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411"
      m60 = m40 <> hex "00112233445566778899aabbccddeeff00112233"
      m8 = hex "6bc1bee22e409f96"
      m18 = hex "6bc1bee22e409f96e93d7e117393172a4b5c"
      o128 = ObjectId 61
      o192 = ObjectId 62
      o256 = ObjectId 63
      o3a = ObjectId 64
      o3b = ObjectId 65
      oBad = ObjectId 66
      res oid
        | oid == o128 = Just k128
        | oid == o192 = Just k192
        | oid == o256 = Just k256
        | oid == o3a = Just k3a
        | oid == o3b = Just k3b
        | oid == oBad = Just kBad
        | otherwise = Nothing
      tag mech oid params msg =
        runEffect env res (FxSign mech (Just oid) params msg) >>= expectBytes
  -- RFC 4494 AES-128-CMAC (also pinned-CLI cross-checked).
  tag0 <- tag cmacMech o128 BS.empty m0
  assertEqual "rfc4494 empty" (hex "bb1d6929e95937287fa37d129b756746") tag0
  tag16 <- tag cmacMech o128 BS.empty m16
  assertEqual "rfc4494 one block" (hex "070a16b46b4d4144f79bdd9dd04a287c") tag16
  tag40 <- tag cmacMech o128 BS.empty m40
  assertEqual "rfc4494 partial" (hex "dfa66747de9ae63030ca32611497c827") tag40
  tag60 <- tag cmacMech o128 BS.empty m60
  assertEqual "cli four blocks" (hex "11dafe91b43fde679b94dc43468c1472") tag60
  -- Other AES widths (pinned CLI).
  t192 <- tag cmacMech o192 BS.empty m16
  assertEqual "cli aes192" (hex "002ffdcd32f620b60d0087178c83d16c") t192
  t256 <- tag cmacMech o256 BS.empty m16
  assertEqual "cli aes256" (hex "28a7023f452e8f82bd4bf28d8c37c35c") t256
  -- 3DES widths (pinned CLI; the 16-byte tag equals the K1||K2||K1
  -- 24-byte expansion tag).
  t3a <- tag cmac3Mech o3a BS.empty m8
  assertEqual "cli des3 two-key" (hex "0ac36c430011f46b") t3a
  t3b <- tag cmac3Mech o3b BS.empty m18
  assertEqual "cli des3 three-key" (hex "500b4e4b803ee987") t3b
  -- GENERAL truncation is the prefix on both families.
  g8 <- tag cmacGenMech o256 (encodeMacGeneral 8) m16
  assertEqual "general prefix" (BS.take 8 t256) g8
  g4 <- tag cmac3GenMech o3b (encodeMacGeneral 4) m18
  assertEqual "des3 general prefix" (BS.take 4 t3b) g4
  -- Verify verdicts.
  vGood <- runEffect env res (FxVerify cmacMech (Just o128) BS.empty m16 tag16)
  assertEqual "verifies" (GotValid True) vGood
  vBad <- runEffect env res (FxVerify cmacMech (Just o128) BS.empty m16
    (BS.map (255 -) tag16))
  assertEqual "tamper rejects" (GotValid False) vBad
  vGen <- runEffect env res (FxVerify cmacGenMech (Just o256)
    (encodeMacGeneral 8) m16 g8)
  assertEqual "general verifies" (GotValid True) vGen
  -- Typed refusals: bad key length, bad params, bad GENERAL length.
  badLen <- runEffect env res (FxSign cmacMech (Just oBad) BS.empty m16)
  case badLen of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)
  badParams <- runEffect env res (FxSign cmacMech (Just o128) "x" m16)
  case badParams of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)
  badGen <- runEffect env res (FxSign cmac3GenMech (Just o3b)
    (encodeMacGeneral 9) m18)
  case badGen of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)

-- | 3DES-MAC through the driver over real ECB - lane des3_mac
-- vectors (one-block 192-bit, plain half block + GENERAL full
-- block) plus pinned-CLI two-key and zero-padded multi-block
-- vectors, GENERAL truncation, verify verdicts, and typed
-- refusals.
caseDriverDes3Mac :: IO ()
caseDriverDes3Mac = withBackend $ \env -> do
  let kLane = KeyBytes (hex "96dea09d832e4609742ccd800a8958caecdb70730c27d8b1")
      k2 = KeyBytes (hex "0123456789abcdeffedcba9876543210")
      k3 = KeyBytes (hex "0123456789abcdeffedcba98765432100011223344556677")
      kBad = KeyBytes (hex "00112233445566778899aabbccddee")
      mLane = hex "0cb1c9965ea202b0"
      m8 = hex "6bc1bee22e409f96"
      m18 = hex "6bc1bee22e409f96e93d7e117393172a4b5c"
      oLane = ObjectId 67
      o2 = ObjectId 68
      o3 = ObjectId 69
      oBad = ObjectId 70
      res oid
        | oid == oLane = Just kLane
        | oid == o2 = Just k2
        | oid == o3 = Just k3
        | oid == oBad = Just kBad
        | otherwise = Nothing
      tag mech oid params msg =
        runEffect env res (FxSign mech (Just oid) params msg) >>= expectBytes
  -- Lane vectors: one-block 192-bit key, plain emits the first
  -- 4 of the 8-byte CBC-MAC block, GENERAL the full block.
  tLane <- tag des3macMech oLane BS.empty mLane
  assertEqual "lane half block" (hex "2bc46d1d") tLane
  gLane <- tag des3macGenMech oLane (encodeMacGeneral 8) mLane
  assertEqual "lane full block" (hex "2bc46d1df3349c3b") gLane
  -- Pinned CLI: two-key expands K1||K2||K1; ragged input
  -- zero-pads (18 bytes -> 24 zero-padded, last CBC block).
  t2 <- tag des3macMech o2 BS.empty m8
  assertEqual "cli two-key" (hex "ea43f9aa") t2
  t3 <- tag des3macGenMech o3 (encodeMacGeneral 8) m18
  assertEqual "cli ragged padded" (hex "642073063006a81a") t3
  -- GENERAL truncation is the prefix.
  g4 <- tag des3macGenMech oLane (encodeMacGeneral 4) mLane
  assertEqual "general prefix" tLane g4
  -- Verify verdicts.
  vGood <- runEffect env res (FxVerify des3macMech (Just oLane) BS.empty mLane tLane)
  assertEqual "verifies" (GotValid True) vGood
  vBad <- runEffect env res (FxVerify des3macMech (Just oLane) BS.empty mLane
    (BS.map (255 -) tLane))
  assertEqual "tamper rejects" (GotValid False) vBad
  vGen <- runEffect env res (FxVerify des3macGenMech (Just oLane)
    (encodeMacGeneral 8) mLane gLane)
  assertEqual "general verifies" (GotValid True) vGen
  -- Typed refusals: bad key length, bad params, bad GENERAL length.
  badLen <- runEffect env res (FxSign des3macMech (Just oBad) BS.empty m8)
  case badLen of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)
  badParams <- runEffect env res (FxSign des3macMech (Just oLane) "x" mLane)
  case badParams of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)
  badGen <- runEffect env res (FxSign des3macGenMech (Just o3)
    (encodeMacGeneral 9) m18)
  case badGen of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)

-- | CBC-MAC through the driver over real AES\/ARIA\/Camellia ECB:
-- single-block anchors (FIPS-197 AES, the oracle's ARIA\/Camellia
-- MAC vectors), CLI+pinned-python chaining vectors (two-block and
-- ragged zero-padded), GENERAL truncation, verify verdicts, and
-- typed refusals. Plain rows emit the first 8 of the final
-- 16-byte CBC-MAC block (the spec half-block rule).
caseDriverCbcMac :: IO ()
caseDriverCbcMac = withBackend $ \env -> do
  let kAes = KeyBytes (hex "000102030405060708090a0b0c0d0e0f")
      kAria = KeyBytes (hex "6de74ebf339ee34b1abaf3fbab7feee5")
      kCam = KeyBytes (hex "fac1358c3c30f3869337eea6e9a92fbd")
      kBad = KeyBytes (hex "00112233445566778899aabbccddee")
      b1 = hex "00112233445566778899aabbccddeeff"
      b2 = hex "000102030405060708090a0b0c0d0e0f"
      tail4 = hex "00112233"
      mAria = hex "f7a6894b0a98a691101659f3225c28ea"
      mCam = hex "33b0b9ba525a3abe3489a3a600c295eb"
      oAes = ObjectId 71
      oAria = ObjectId 72
      oCam = ObjectId 73
      oBad = ObjectId 74
      res oid
        | oid == oAes = Just kAes
        | oid == oAria = Just kAria
        | oid == oCam = Just kCam
        | oid == oBad = Just kBad
        | otherwise = Nothing
      tag mech oid params msg =
        runEffect env res (FxSign mech (Just oid) params msg) >>= expectBytes
  -- AES anchors: FIPS-197 single block, CLI two-block + ragged.
  tAes <- tag aesMacMech oAes BS.empty b1
  assertEqual "aes half block" (hex "69c4e0d86a7b0430") tAes
  gAes <- tag aesMacGenMech oAes (encodeMacGeneral 16) b1
  assertEqual "aes full block" (hex "69c4e0d86a7b0430d8cdb78070b4c55a") gAes
  tAes2 <- tag aesMacMech oAes BS.empty (b1 <> b2)
  assertEqual "aes chained" (hex "2ee702bbfb7d094b") tAes2
  tAesR <- tag aesMacMech oAes BS.empty (b1 <> tail4)
  assertEqual "aes ragged padded" (hex "c9ad3c49c43db7a7") tAesR
  -- ARIA: oracle one-block vector plus CLI chaining vectors.
  tAria <- tag ariaMacMech oAria BS.empty mAria
  assertEqual "aria half block" (hex "b5c11c1494615dc7") tAria
  gAria <- tag ariaMacGenMech oAria (encodeMacGeneral 16) mAria
  assertEqual "aria full block" (hex "b5c11c1494615dc7d4bcd3aecf6852e4") gAria
  tAria2 <- tag ariaMacMech oAria BS.empty (b1 <> b2)
  assertEqual "aria chained" (hex "1bb011c67c340573") tAria2
  tAriaR <- tag ariaMacMech oAria BS.empty (b1 <> tail4)
  assertEqual "aria ragged padded" (hex "7aee0eb59a1238d4") tAriaR
  -- Camellia: oracle one-block vector plus CLI chaining vectors.
  tCam <- tag camMacMech oCam BS.empty mCam
  assertEqual "camellia half block" (hex "f96073b123ee5bdd") tCam
  gCam <- tag camMacGenMech oCam (encodeMacGeneral 16) mCam
  assertEqual "camellia full block" (hex "f96073b123ee5bdd75675f790362a798") gCam
  tCam2 <- tag camMacMech oCam BS.empty (b1 <> b2)
  assertEqual "camellia chained" (hex "bd81119019ddfeb1") tCam2
  tCamR <- tag camMacMech oCam BS.empty (b1 <> tail4)
  assertEqual "camellia ragged padded" (hex "4cc5169549b3803a") tCamR
  -- GENERAL truncation is the prefix.
  g5 <- tag aesMacGenMech oAes (encodeMacGeneral 5) b1
  assertEqual "general prefix" (BS.take 5 gAes) g5
  -- Verify verdicts.
  vGood <- runEffect env res (FxVerify aesMacMech (Just oAes) BS.empty b1 tAes)
  assertEqual "verifies" (GotValid True) vGood
  vBad <- runEffect env res (FxVerify aesMacMech (Just oAes) BS.empty b1
    (BS.map (255 -) tAes))
  assertEqual "tamper rejects" (GotValid False) vBad
  vGen <- runEffect env res (FxVerify ariaMacGenMech (Just oAria)
    (encodeMacGeneral 16) mAria gAria)
  assertEqual "general verifies" (GotValid True) vGen
  -- Typed refusals: bad key length, bad params, bad GENERAL length.
  badLen <- runEffect env res (FxSign camMacMech (Just oBad) BS.empty b1)
  case badLen of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)
  badParams <- runEffect env res (FxSign aesMacMech (Just oAes) "x" b1)
  case badParams of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)
  badGen <- runEffect env res (FxSign aesMacGenMech (Just oAes)
    (encodeMacGeneral 17) b1)
  case badGen of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)

-- | AES-XCBC-MAC through the driver over real AES-128-ECB: RFC
-- 3566 test cases (empty, short, block-aligned, ragged), the _96
-- truncation, verify verdicts, and typed refusals (192\/256-bit
-- keys and non-empty params refuse: XCBC is 128-bit-only).
caseDriverXcbc :: IO ()
caseDriverXcbc = withBackend $ \env -> do
  let k128 = KeyBytes (hex "000102030405060708090a0b0c0d0e0f")
      k192 = KeyBytes (hex "000102030405060708090a0b0c0d0e0f1011121314151617")
      m0 = BS.empty
      m3 = hex "000102"
      m16 = hex "000102030405060708090a0b0c0d0e0f"
      m20 = hex "000102030405060708090a0b0c0d0e0f10111213"
      o128 = ObjectId 71
      o192 = ObjectId 72
      res oid
        | oid == o128 = Just k128
        | oid == o192 = Just k192
        | otherwise = Nothing
      tag mech oid params msg =
        runEffect env res (FxSign mech (Just oid) params msg) >>= expectBytes
  -- RFC 3566 test cases #1-#4 (plain + _96).
  t1 <- tag xcbcMech o128 BS.empty m0
  assertEqual "rfc3566 #1" (hex "75f0251d528ac01c4573dfd584d79f29") t1
  n1 <- tag xcbc96Mech o128 BS.empty m0
  assertEqual "rfc3566 #1 96" (hex "75f0251d528ac01c4573dfd5") n1
  t2 <- tag xcbcMech o128 BS.empty m3
  assertEqual "rfc3566 #2" (hex "5b376580ae2f19afe7219ceef172756f") t2
  n2 <- tag xcbc96Mech o128 BS.empty m3
  assertEqual "rfc3566 #2 96" (hex "5b376580ae2f19afe7219cee") n2
  t3 <- tag xcbcMech o128 BS.empty m16
  assertEqual "rfc3566 #3" (hex "d2a246fa349b68a79998a4394ff7a263") t3
  n3 <- tag xcbc96Mech o128 BS.empty m16
  assertEqual "rfc3566 #3 96" (hex "d2a246fa349b68a79998a439") n3
  t4 <- tag xcbcMech o128 BS.empty m20
  assertEqual "rfc3566 #4" (hex "47f51b4564966215b8985c63055ed308") t4
  -- _96 truncation is the prefix.
  assertEqual "96 prefix" (BS.take 12 t4)
    =<< tag xcbc96Mech o128 BS.empty m20
  -- Verify verdicts.
  vGood <- runEffect env res (FxVerify xcbcMech (Just o128) BS.empty m16 t3)
  assertEqual "verifies" (GotValid True) vGood
  vBad <- runEffect env res (FxVerify xcbcMech (Just o128) BS.empty m16
    (BS.map (255 -) t3))
  assertEqual "tamper rejects" (GotValid False) vBad
  v96 <- runEffect env res (FxVerify xcbc96Mech (Just o128) BS.empty m3 n2)
  assertEqual "96 verifies" (GotValid True) v96
  -- Typed refusals: 192-bit key, non-empty params.
  badLen <- runEffect env res (FxSign xcbcMech (Just o192) BS.empty m16)
  case badLen of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)
  badParams <- runEffect env res (FxSign xcbcMech (Just o128) "x" m16)
  case badParams of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)

-- | AES-GMAC through the driver over the real GCM route: the
-- message travels as GCM AAD with empty plaintext (pinned tags
-- from Python cryptography AESGCM, the AEAD oracle root, plus
-- the ACVP tc16 32-bit tag), verify verdicts, and typed refusals
-- (GMAC takes gcm-params with an approved tag width and a caller
-- IV; PKCS #11 v3.2 section 6.13.6 determines the length by @ulTagBits@).
caseDriverGmac :: IO ()
caseDriverGmac = withBackend $ \env -> do
  let k128 = KeyBytes (hex "000102030405060708090a0b0c0d0e0f")
      kAcvp = KeyBytes (hex "E3F49ACE9713B2EC43B5AA9D0E0CF119")
      kBad = KeyBytes (hex "00112233445566778899aabbccddee")
      nonce = hex "000102030405060708090a0b"
      msg = "aad-data"
      o128 = ObjectId 71
      oBad = ObjectId 72
      oAcvp = ObjectId 73
      res oid
        | oid == o128 = Just k128
        | oid == oBad = Just kBad
        | oid == oAcvp = Just kAcvp
        | otherwise = Nothing
      good = encodeGcmParams nonce BS.empty 16
      tag oid params input =
        runEffect env res (FxSign gmacMech (Just oid) params input) >>= expectBytes
  t1 <- tag o128 good msg
  assertEqual "gmac tag" (hex "e01312146176abd643fcee9d4a640184") t1
  t0 <- tag o128 good BS.empty
  assertEqual "gmac empty" (hex "435b9ba12d75a4be8a977ea3cd011890") t0
  -- ACVP tc16: 32-bit tag over empty AAD.
  tag32 <- runEffect env res (FxSign gmacMech (Just oAcvp)
    (encodeGcmParams (hex "CE5AD159921FCB89FB95BF7A") BS.empty 4) BS.empty)
    >>= expectBytes
  assertEqual "gmac acvp tc16" (hex "DDF76017") tag32
  -- The params AAD field carries no meaning on the sign path: the
  -- message is the sign input only.
  tAad <- tag o128 (encodeGcmParams nonce "ignored-aad" 16) msg
  assertEqual "params aad ignored" t1 tAad
  -- Verify verdicts.
  vGood <- runEffect env res (FxVerify gmacMech (Just o128) good msg t1)
  assertEqual "verifies" (GotValid True) vGood
  vBad <- runEffect env res (FxVerify gmacMech (Just o128) good msg
    (BS.map (255 -) t1))
  assertEqual "tamper rejects" (GotValid False) vBad
  -- Typed refusals: bad key length, empty params, unapproved width.
  badLen <- runEffect env res (FxSign gmacMech (Just oBad) good msg)
  case badLen of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)
  badParams <- runEffect env res (FxSign gmacMech (Just o128) BS.empty msg)
  case badParams of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)
  badTag <- runEffect env res
    (FxSign gmacMech (Just o128) (encodeGcmParams nonce BS.empty 5) msg)
  case badTag of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)

-- | PBKDF2 through the driver over real HMAC - RFC 6070
-- SP 800-108 vectors (triple-verified: independent python,
-- the oracle reference, the provider KBKDF CLI) plus typed
-- refusals.
caseDriverSp800 :: IO ()
caseDriverSp800 = withBackend $ \env -> do
  let kiOid = ObjectId 81
      res oid
        | oid == kiOid = Just (KeyBytes (BS.pack [0 .. 31]))
        | otherwise = Nothing
      derive mech params outLen =
        runEffect env res (FxDerive mech (Just kiOid) Nothing params BS.empty outLen)
          >>= expectBytes
      fixed = "SP800-108 test label" <> "\x00" <> "SP800-108 test context"
      counter = sp800Frame 4 32 32 BS.empty fixed
      feedbackIv = sp800Frame 4 0 32 (BS.pack [0 .. 15]) fixed
      feedback = sp800Frame 4 0 32 BS.empty fixed
      ctrMech = MechanismId 0x3ac
      fbMech = MechanismId 0x3ad
      dpMech = MechanismId 0x3ae
  -- Without a DKM length the fixed input is only the bytes, and
  -- AES-CMAC (PRF code 14) takes an AES key: openssl KBKDF vectors.
  let shortKey = ObjectId 84
      shortRes oid
        | oid == shortKey = Just (KeyBytes (BS.pack [0 .. 15]))
        | otherwise = Nothing
      deriveShort params =
        runEffect env shortRes
          (FxDerive ctrMech (Just shortKey) Nothing params BS.empty 40)
          >>= expectBytes
  noL <- deriveShort (sp800Frame 4 32 0 BS.empty fixed)
  assertEqual "hmac without dkm length"
    (hex "c4698b40f6b495cbd86a35d85b203ec023ee983e454780404a0ab06085987c49067cf634b1954ab6") noL
  cmac <- deriveShort (sp800Frame 14 32 32 BS.empty fixed)
  assertEqual "counter aes-cmac"
    (hex "876b538e597e36759c5e94024d722ad2f174679e7beb9ba1f2bcb5b011788bfa99416d78c2c9c23a") cmac
  c16 <- derive ctrMech counter 16
  assertEqual "counter aes128" (hex "caff7a6a35ca9b35afcc64fa658d8bc2") c16
  c32 <- derive ctrMech counter 32
  assertEqual "counter aes256"
    (hex "b88f2b0575ec7271d57a76d5dc05355edbb56652e0a19e1788661f2b473e35a3") c32
  f16 <- derive fbMech feedback 16
  assertEqual "feedback aes128" (hex "0eb73e600b11c4474e6fb84c226c8b1a") f16
  fi16 <- derive fbMech feedbackIv 16
  assertEqual "feedback iv aes128" (hex "6e5e3e704d682f4c420681f60d46da54") fi16
  d16 <- derive dpMech feedback 16
  assertEqual "double-pipeline aes128" (hex "12a1627e163bbff00bf9d3daf7eddf92") d16
  d32 <- derive dpMech feedback 32
  assertEqual "double-pipeline aes256"
    (hex "865126a55ca1386cd245a4b2ba4c29ec21a7d46d4b74c26e899fcc5a39f68b65") d32
  -- Several keys: each starts a new PRF output, and the length
  -- counts the keys or all output.
  let several len = runEffect env res (FxDerive ctrMech (Just kiOid) Nothing
        (encodeSp800Params (Sp800Params 4 BS.empty
          [ Sp800Iteration (Just (Sp800Int False 32)), Sp800Bytes fixed
          , Sp800Length len (Sp800Int False 32) ]))
        (encodeSp800Lens [16, 20]) 36) >>= expectBytes
  k36 <- several Sp800Keys
  s36 <- several Sp800Segments
  assertEqual "two keys, length of the keys" (hex "0608acf4ef7ba3d40b1ab90ba9e5000632c52d09712e4d090c048419ee6d1bc110727dcb") k36
  assertEqual "two keys, length of the segments" (hex "ca85ae760e833a65a77d34565d5d85c7f0cf5849dc98b93b4a86b4dbecaee4b62988471a") s36
  -- Typed refusals: junk params, a non-empty info string, and
  -- an over-ceiling length.
  junk <- runEffect env res (FxDerive ctrMech (Just kiOid) Nothing "junk" BS.empty 16)
  case junk of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed sp800 junk, got: " ++ show other)
  withInfo <- runEffect env res (FxDerive ctrMech (Just kiOid) Nothing counter "x" 16)
  case withInfo of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed sp800 info, got: " ++ show other)
  over <- runEffect env res
    (FxDerive ctrMech (Just kiOid) Nothing counter BS.empty (maxSp800Total + 1))
  case over of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed sp800 length, got: " ++ show other)
  let short = sp800Frame 4 8 32 BS.empty fixed
  overCtr <- runEffect env res (FxDerive ctrMech (Just kiOid) Nothing short BS.empty 8192)
  case overCtr of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed sp800 counter, got: " ++ show other)

-- | TLS-KDF vectors (triple-verified: independent python, the
-- oracle reference, the provider TLS1-PRF CLI - DH legs are
-- own vectors) plus typed refusals.
caseDriverTlsKdf :: IO ()
caseDriverTlsKdf = withBackend $ \env -> do
  let pmsOid = ObjectId 82
      dhOid = ObjectId 83
      res oid
        | oid == pmsOid = Just (KeyBytes (BS.pack [0 .. 47]))
        | oid == dhOid = Just (KeyBytes (BS.pack [0 .. 31]))
        | otherwise = Nothing
      deriveAs oid mech params outLen =
        runEffect env res (FxDerive mech (Just oid) Nothing params BS.empty outLen)
          >>= expectBytes
      cr = BS.pack [0 .. 31]
      sr = BS.pack [32 .. 63]
      seed64 = cr <> sr
      sess = BS.pack [0 .. 31]
      m10 = MechanismId 0x375
      m10dh = MechanismId 0x377
      m12 = MechanismId 0x3e0
      m12dh = MechanismId 0x3e2
      ext = MechanismId 0x56
      extdh = MechanismId 0x57
      kdf = MechanismId 0x3d9
      gen = MechanismId 0x3e5
      f10 = encodeTlsKdfParams 0 "master secret" seed64 BS.empty
      f12 = encodeTlsKdfParams 4 "master secret" seed64 BS.empty
      fExt = encodeTlsKdfParams 4 "extended master secret" sess BS.empty
      fKdf = encodeTlsKdfParams 4 "key expansion" seed64 BS.empty
      fKdfCtx = encodeTlsKdfParams 4 "key expansion" seed64 "context-info"
      fGen = encodeTlsKdfParams 0 "key expansion" seed64 BS.empty
  m48 <- deriveAs pmsOid m10 f10 48
  assertEqual "tls master" (hex "539391828d1d131678646180c5bda5c9a2eb62382c8cfb9440545cae85c8c205b93e0d22161e06be1189235aefca7570") m48
  m48dh <- deriveAs dhOid m10dh f10 48
  assertEqual "tls master dh" (hex "38b5ba7767c6c68bb2c74a70ac3406dd204997e375684d5a190b265360fbb62202053fb60f77c4733be5a97f29b856e0") m48dh
  mast48 <- deriveAs pmsOid m12 f12 48
  assertEqual "tls12 master" (hex "2b7cccb6d48adb8692df640b9252502fb000fd68fb2dc4b6a8cd67d870492f38e4c5dd509ba7c4863c003c07d23f9a3b") mast48
  t48dh <- deriveAs dhOid m12dh f12 48
  assertEqual "tls12 master dh" (hex "2f759d1b14d26737622ba106d6321958f3913a545a502a34073d305f2c90fe73d184bf43c4352b4b83e1b58072a47eb8") t48dh
  k32 <- deriveAs pmsOid kdf fKdf 32
  assertEqual "tls12 kdf" (hex "4ac38c4d46e5ff44538c63cd6644009fd1aa1b19a81b76452615cb3f94ce61ea") k32
  kc32 <- deriveAs pmsOid kdf fKdfCtx 32
  assertEqual "tls12 kdf ctx" (hex "5c0125c5f281488f681349499f252df0d29934469aabc15136b0a6a78a4b39d7") kc32
  e48 <- deriveAs pmsOid ext fExt 48
  assertEqual "extended master" (hex "c3d5ea08b472cbb67e205711e5006647e2b8cb5f6b2a20847780122bdb78cf874a37fb5aa6ae0e3ce513256f888efa1b") e48
  e48dh <- deriveAs dhOid extdh fExt 48
  assertEqual "extended master dh" (hex "48cf0bec47fd85bf9c0ed067a961a5b0bae70feef18b231d32e11c6155c49959f333fa7c155d455e67cf44cd295e3f0a") e48dh
  g32 <- deriveAs pmsOid gen fGen 32
  assertEqual "tls kdf legacy" (hex "023d49a0cea8ad8071bf64519dc8f45bd302c1db3e33d39d1f21c548d05194aa") g32
  -- Typed refusals: junk params, a non-empty info string, and
  -- an over-ceiling length.
  junk <- runEffect env res (FxDerive m10 (Just pmsOid) Nothing "junk" BS.empty 48)
  case junk of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed tlskdf junk, got: " ++ show other)
  withInfo <- runEffect env res (FxDerive m10 (Just pmsOid) Nothing f10 "x" 48)
  case withInfo of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed tlskdf info, got: " ++ show other)
  over <- runEffect env res
    (FxDerive m10 (Just pmsOid) Nothing f10 BS.empty (maxTlsKdfOutput + 1))
  case over of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed tlskdf length, got: " ++ show other)

caseDriverIke :: IO ()
caseDriverIke = withBackend $ \env -> do
  let baseOid = ObjectId 84
      auxOid = ObjectId 85
      res oid
        | oid == baseOid = Just (KeyBytes (BS.pack [0 .. 31]))
        | oid == auxOid = Just (KeyBytes (BS.pack [32 .. 63]))
        | otherwise = Nothing
      -- The frame aux number is planner-bound (onto fxKey2);
      -- the driver resolves the effect field, so these pass
      -- the external 405 in-frame and bind fxKey2 directly.
      deriveAs mAux mech params outLen =
        runEffect env res (FxDerive mech (Just baseOid) mAux params BS.empty outLen)
          >>= expectBytes
      ni = BS.pack (replicate 16 1)
      nr = BS.pack (replicate 16 2)
      seed32 = ni <> nr
      plus = MechanismId 0x402e
      prf = MechanismId 0x402f
      ike1 = MechanismId 0x4030
      ext = MechanismId 0x4031
      fPlus = encodeIkeParams 4 0 0 0 seed32 BS.empty 0
      fPrfDk = encodeIkeParams 4 1 0 0 ni nr 0
      fPrfK = encodeIkeParams 4 0 0 0 ni nr 0
      fIke1 = encodeIkeParams 4 0 7 405 ni nr 0
      fExt = encodeIkeParams 4 0 0 405 seed32 BS.empty 0
      fExtNox = encodeIkeParams 4 0 0 0 BS.empty BS.empty 0
  p32 <- deriveAs Nothing plus fPlus 32
  assertEqual "ike prf+" (hex "e3703ee905295e6c0141c98f382e17e9df07a5d0e7fb5d1d5eb45e117022cbb1") p32
  p48 <- deriveAs Nothing plus fPlus 48
  assertEqual "ike prf+ long" (hex "e3703ee905295e6c0141c98f382e17e9df07a5d0e7fb5d1d5eb45e117022cbb1c5710476207a417af1bc594f29830d68") p48
  dk32 <- deriveAs Nothing prf fPrfDk 32
  assertEqual "ike prf data-as-key" (hex "909be39279fec3ad8b16546a956974ee435bb4acfa8f0c9167f0f019ff977f45") dk32
  k32 <- deriveAs Nothing prf fPrfK 32
  assertEqual "ike prf key order" (hex "df53a0de91b1e3a8d1523ea225bbc6814065bbe96203108f45501f20467046fb") k32
  s32 <- deriveAs (Just auxOid) ike1 fIke1 32
  assertEqual "ike1 prf" (hex "612802ecc378ea82898f416865a51c36ade29e1acfbe2bceb19033c95a702f5a") s32
  e32 <- deriveAs (Just auxOid) ext fExt 32
  assertEqual "ike extended" (hex "1c81c4b9c9083605362e98bed89e4eef320559270ae273a55ed90710e74e6951") e32
  e48 <- deriveAs (Just auxOid) ext fExt 48
  assertEqual "ike extended long" (hex "1c81c4b9c9083605362e98bed89e4eef320559270ae273a55ed90710e74e6951b39e23e7bba290a013caca808ea6af06") e48
  trunc16 <- deriveAs Nothing ext fExtNox 16
  assertEqual "ike extended truncates base" (hex "000102030405060708090a0b0c0d0e0f") trunc16
  -- Typed refusals: junk params, a non-empty info string, an
  -- over-ceiling length, the missing aux key, past-counter
  -- prf+, and a single shot past its digest.
  junk <- runEffect env res (FxDerive plus (Just baseOid) Nothing "junk" BS.empty 32)
  case junk of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed ike junk, got: " ++ show other)
  withInfo <- runEffect env res (FxDerive plus (Just baseOid) Nothing fPlus "x" 32)
  case withInfo of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed ike info, got: " ++ show other)
  over <- runEffect env res
    (FxDerive plus (Just baseOid) Nothing fPlus BS.empty (maxIkeOutput + 1))
  case over of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed ike length, got: " ++ show other)
  noAux <- runEffect env res (FxDerive ike1 (Just baseOid) Nothing fIke1 BS.empty 32)
  case noAux of
    GotCryptoError (CryptoBadKey _ _) -> pure ()
    other -> assertFailure ("expected BadKey ike no-aux, got: " ++ show other)
  cap <- runEffect env res (FxDerive plus (Just baseOid) Nothing fPlus BS.empty 8161)
  case cap of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed ike counter cap, got: " ++ show other)
  wide <- runEffect env res (FxDerive prf (Just baseOid) Nothing fPrfK BS.empty 33)
  case wide of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed ike digest cap, got: " ++ show other)
  trunc <- runEffect env res (FxDerive ext (Just baseOid) Nothing fExtNox BS.empty 48)
  case trunc of
    GotBytes out -> assertEqual "ike extended past the base expands" 48 (BS.length out)
    other -> assertFailure ("expected ike expansion, got: " ++ show other)

-- IKEv2 multi-key vectors (base "secret", SK array
-- ["sk0key", "sk1key"], Ni 16x01, Nr 16x02; the PRF shot, the
-- prf+ blocks (RFC 7296 section 2.13: the counter rides from
-- the first block), and the SHA-384 shot cross-checked against
-- `openssl mac` HMAC) plus typed refusals.
caseDriverIke2 :: IO ()
caseDriverIke2 = withBackend $ \env -> do
  let baseOid = ObjectId 84
      sk0Oid = ObjectId 85
      sk1Oid = ObjectId 86
      res oid
        | oid == baseOid = Just (KeyBytes "secret")
        | oid == sk0Oid = Just (KeyBytes "sk0key")
        | oid == sk1Oid = Just (KeyBytes "sk1key")
        | otherwise = Nothing
      -- The frame handle array is planner-bound (onto fxKeys);
      -- the driver resolves the effect field, so these pass the
      -- external 405/406 in-frame and bind fxKeys directly.
      deriveAs skOids mech params outLen =
        runEffect env res (FxDeriveMulti mech (Just baseOid) skOids params BS.empty outLen)
          >>= expectBytes
      multi = MechanismId 0x54
      ni = BS.pack (replicate 16 1)
      nr = BS.pack (replicate 16 2)
      sks = [sk0Oid, sk1Oid]
      fPrf = encodeIke2MultiParams 4 False [405, 406] ni nr
      fPlus = encodeIke2MultiParams 4 True [405, 406] ni nr
      f384 = encodeIke2MultiParams 5 False [405, 406] ni nr
  p32 <- deriveAs sks multi fPrf 32
  assertEqual "multi prf full" (hex "32b41a7f864626b3cbb21c3b91ef7821c0eb97ba91b2d9975afd1a461f7b6667") p32
  p16 <- deriveAs sks multi fPrf 16
  assertEqual "multi prf truncates" (hex "32b41a7f864626b3cbb21c3b91ef7821") p16
  p48 <- deriveAs sks multi fPlus 48
  assertEqual "multi prf+ two blocks" (hex "d8e3bae4cd367e62ad3ca3cf81a330d5edd608b1abd806f2f986e75d5f4d643b77133b6775e0f5e063ffbcc913ae278b") p48
  p80 <- deriveAs sks multi fPlus 80
  assertEqual "multi prf+ three blocks"
    (hex "d8e3bae4cd367e62ad3ca3cf81a330d5edd608b1abd806f2f986e75d5f4d643b77133b6775e0f5e063ffbcc913ae278b8ad635728101512de279a1d85125b1683461f916e78fcc3c28ac98f5c7ec062a") p80
  b48 <- deriveAs sks multi f384 48
  assertEqual "multi sha384 full" (hex "5a36aac24da3195dad11e063a36761b1912306d2339c74d159f5c2fde44b5509056bbf27fc15bb1cb55c2a049500b72f") b48
  -- Typed refusals: junk params, a non-empty info string, an
  -- over-width PRF length, the prf+ counter cap, the missing
  -- SK binding, and the empty SK list.
  junk <- runEffect env res (FxDeriveMulti multi (Just baseOid) sks "junk" BS.empty 32)
  case junk of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed ike2 junk, got: " ++ show other)
  withInfo <- runEffect env res (FxDeriveMulti multi (Just baseOid) sks fPrf "x" 32)
  case withInfo of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed ike2 info, got: " ++ show other)
  wide <- runEffect env res (FxDeriveMulti multi (Just baseOid) sks fPrf BS.empty 33)
  case wide of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed ike2 digest cap, got: " ++ show other)
  cap <- runEffect env res (FxDeriveMulti multi (Just baseOid) sks fPlus BS.empty 8161)
  case cap of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed ike2 counter cap, got: " ++ show other)
  noSk <- runEffect env res (FxDeriveMulti multi (Just baseOid) [ObjectId 99] fPrf BS.empty 32)
  case noSk of
    GotCryptoError (CryptoBadKey _ _) -> pure ()
    other -> assertFailure ("expected BadKey ike2 no-sk, got: " ++ show other)
  emptySk <- runEffect env res (FxDeriveMulti multi (Just baseOid) [] fPrf BS.empty 32)
  case emptySk of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed ike2 empty sk, got: " ++ show other)

-- IKEv2 resumption vectors (base "secret", Ni 16x01, Nr
-- 16x02; prf(SK_d_old, "Resumption"||Ni||Nr) cross-checked
-- against `openssl mac` HMAC) plus typed refusals.
caseDriverIke2Resume :: IO ()
caseDriverIke2Resume = withBackend $ \env -> do
  let baseOid = ObjectId 84
      res oid
        | oid == baseOid = Just (KeyBytes "secret")
        | otherwise = Nothing
      deriveAs mech params outLen =
        runEffect env res (FxDerive mech (Just baseOid) Nothing params BS.empty outLen)
          >>= expectBytes
      resume = MechanismId 0x55
      ni = BS.pack (replicate 16 1)
      nr = BS.pack (replicate 16 2)
      f256 = encodeIke2ResumeParams 4 ni nr
      f512 = encodeIke2ResumeParams 6 ni nr
  s32 <- deriveAs resume f256 32
  assertEqual "resume sha256" (hex "31ce24bf142282cef6043692d14b3aa6b0f56b37627f7bd49296b190140e127b") s32
  s64 <- deriveAs resume f512 64
  assertEqual "resume sha512" (hex "52eb3663908194c63934619de732a5360f05181e0737955ffe4953f07be13c7fd55686ff98d4e4cd0958724709e88c64593d78bee04f336366982c6cd8542866") s64
  -- Typed refusals: junk params, a non-empty info string, and
  -- off-range lengths.
  junk <- runEffect env res (FxDerive resume (Just baseOid) Nothing "junk" BS.empty 32)
  case junk of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed ike2r junk, got: " ++ show other)
  withInfo <- runEffect env res (FxDerive resume (Just baseOid) Nothing f256 "x" 32)
  case withInfo of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed ike2r info, got: " ++ show other)
  wide <- runEffect env res (FxDerive resume (Just baseOid) Nothing f256 BS.empty 33)
  case wide of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed ike2r width cap, got: " ++ show other)
  zero <- runEffect env res (FxDerive resume (Just baseOid) Nothing f256 BS.empty 0)
  case zero of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed ike2r zero, got: " ++ show other)

-- SSH-KDF vectors (experimental S02): the oracle is
-- @openssl kdf SSHKDF@, which hashes its key input raw, so
-- the oracle runs take the mpint encoding while the driver
-- takes the raw base (V5/V6 pin the 00-prefix and the strip
-- end to end):
-- openssl kdf -keylen L -digest D -kdfopt hexkey:$(mpint K)
--   -kdfopt hexxcghash:H -kdfopt hexsession_id:S -kdfopt type:X SSHKDF
caseDriverSshKdf :: IO ()
caseDriverSshKdf = withBackend $ \env -> do
  let baseOid = ObjectId 84
      res oid
        | oid == baseOid = Just (KeyBytes baseK)
        | otherwise = Nothing
      deriveAs k mech params outLen =
        runEffect env (\oid -> if oid == baseOid then Just (KeyBytes k) else Nothing)
          (FxDerive mech (Just baseOid) Nothing params BS.empty outLen)
          >>= expectBytes
      ssh = MechanismId 0x80535348
      baseK = BS.pack [1 .. 32]
      h = BS.pack [0xa0 .. 0xbf]
      s = BS.pack [0xc0 .. 0xdf]
      hbK = BS.cons 0x80 (BS.pack [1 .. 31])
      lzK = BS.cons 0 (BS.cons 0 (BS.pack [1 .. 30]))
  v1 <- deriveAs baseK ssh (encodeSshKdfParams 3 1 h s) 32
  assertEqual "sha256 A one block" (hex "cad790ed37e473dafa2327ee4dbfdb460e5683ab6920b3937f4ec6c3846f377f") v1
  v2 <- deriveAs baseK ssh (encodeSshKdfParams 3 3 h s) 40
  assertEqual "sha256 C extends" (hex "44a9f6c667f1f059618225bc72d1b92bf41940095c33520a1dee3725383ccaa4e0f89dc456d4deb5") v2
  v3 <- deriveAs baseK ssh (encodeSshKdfParams 5 5 h s) 100
  assertEqual "sha512 E extends" (hex "a6e6eca052246d9e42ee25fffff32599c7c2c2bc623d66cef8675b3c33698810f022df47df3ccb7dbb5b6cabc9502105e0c7a91e20a970d4e78b308e088ff8e1ea12b3a87335af456b4dc576133a6017f7f2c5707f7a586966a20b80bf313d25f8695167") v3
  v4 <- deriveAs baseK ssh (encodeSshKdfParams 1 2 h s) 20
  assertEqual "sha1 B one block" (hex "361bcfa7fa5adf477ff3fb2757ea1740b85b176f") v4
  v5 <- deriveAs hbK ssh (encodeSshKdfParams 3 4 h s) 32
  assertEqual "high-bit base prefixes 00" (hex "8674d88c0f024844dfbe9414f86a47bdf4071313cc95efe97996b6faae70c10e") v5
  v6 <- deriveAs lzK ssh (encodeSshKdfParams 3 6 h s) 32
  assertEqual "leading zeros strip" (hex "36af465a6bd81d4ed59d89b0286ac5885cd8268f0132aba07aa0e640c19a8f40") v6
  v7 <- deriveAs baseK ssh (encodeSshKdfParams 3 1 h s) 100
  assertEqual "sha256 A three blocks" (hex "cad790ed37e473dafa2327ee4dbfdb460e5683ab6920b3937f4ec6c3846f377f82916635a0c77fd025ff52aa3e6267109f5c0b03d6a25564b48770e9fd0712443e15496335b81c633da2865143dc3465e236e97d7b1de4431be81782105fd70f150b87bd") v7
  assertEqual "extension prefixes the short output" v1 (BS.take 32 v7)
  -- Typed refusals: junk params, a non-empty info string, an
  -- unmapped hash, a non-bytes base, and the missing key.
  junk <- runEffect env res (FxDerive ssh (Just baseOid) Nothing "junk" BS.empty 32)
  case junk of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed ssh junk, got: " ++ show other)
  info <- runEffect env res (FxDerive ssh (Just baseOid) Nothing (encodeSshKdfParams 3 1 h s) "x" 32)
  case info of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed ssh info, got: " ++ show other)
  unmapped <- runEffect env res (FxDerive ssh (Just baseOid) Nothing (encodeSshKdfParams 0 1 h s) BS.empty 32)
  case unmapped of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed ssh unmapped, got: " ++ show other)
  nonBytes <- runEffect env (const (Just (KeyDer "der")))
    (FxDerive ssh (Just baseOid) Nothing (encodeSshKdfParams 3 1 h s) BS.empty 32)
  case nonBytes of
    GotCryptoError (CryptoBadKey _ _) -> pure ()
    other -> assertFailure ("expected BadKey ssh non-bytes, got: " ++ show other)
  noKey <- runEffect env res (FxDerive ssh Nothing Nothing (encodeSshKdfParams 3 1 h s) BS.empty 32)
  case noKey of
    GotCryptoError (CryptoBadKey _ _) -> pure ()
    other -> assertFailure ("expected BadKey ssh no-key, got: " ++ show other)

caseDriverByteOps :: IO ()
caseDriverByteOps = withBackend $ \env -> do
  let baseOid = ObjectId 84
      auxOid = ObjectId 85
      res oid
        | oid == baseOid = Just (KeyBytes (BS.pack [0 .. 31]))
        | oid == auxOid = Just (KeyBytes (BS.pack [32 .. 63]))
        | otherwise = Nothing
      deriveAs mAux mech params outLen =
        runEffect env res (FxDerive mech (Just baseOid) mAux params BS.empty outLen)
          >>= expectBytes
      d16 = BS.pack (replicate 16 1)
      xd = BS.pack (replicate 32 0x0f)
      ck = MechanismId 0x360
      cbd = MechanismId 0x362
      cdb = MechanismId 0x363
      xx = MechanismId 0x364
      xt = MechanismId 0x365
      fKey = encodeByteOpsParams 405 0 BS.empty
      fBD = encodeByteOpsParams 0 0 d16
      fDB = encodeByteOpsParams 0 0 d16
      fXor = encodeByteOpsParams 0 0 xd
      fExt0 = encodeByteOpsParams 0 0 BS.empty
      fExt128 = encodeByteOpsParams 0 128 BS.empty
      fExt4 = encodeByteOpsParams 0 4 BS.empty
  k64 <- deriveAs (Just auxOid) ck fKey 64
  assertEqual "concat-key" (hex "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f") k64
  k16 <- deriveAs (Just auxOid) ck fKey 16
  assertEqual "concat-key truncates" (hex "000102030405060708090a0b0c0d0e0f") k16
  b48 <- deriveAs Nothing cbd fBD 48
  assertEqual "concat-data" (hex "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f01010101010101010101010101010101") b48
  d48 <- deriveAs Nothing cdb fDB 48
  assertEqual "data-concat" (hex "01010101010101010101010101010101000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f") d48
  x32 <- deriveAs Nothing xx fXor 32
  assertEqual "xor" (hex "0f0e0d0c0b0a090807060504030201001f1e1d1c1b1a19181716151413121110") x32
  e16 <- deriveAs Nothing xt fExt0 16
  assertEqual "extract aligned" (hex "000102030405060708090a0b0c0d0e0f") e16
  e16b <- deriveAs Nothing xt fExt128 16
  assertEqual "extract offset" (hex "101112131415161718191a1b1c1d1e1f") e16b
  e2 <- deriveAs Nothing xt fExt4 2
  assertEqual "extract sub-byte" (hex "0010") e2
  -- Typed refusals: junk params, a non-empty info string, an
  -- over-natural length, the missing aux key, and the EXTRACT
  -- overrun.
  junk <- runEffect env res (FxDerive cbd (Just baseOid) Nothing "junk" BS.empty 16)
  case junk of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed byteop junk, got: " ++ show other)
  withInfo <- runEffect env res (FxDerive cbd (Just baseOid) Nothing fBD "x" 16)
  case withInfo of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed byteop info, got: " ++ show other)
  over <- runEffect env res (FxDerive cbd (Just baseOid) Nothing fBD BS.empty 49)
  case over of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed byteop length, got: " ++ show other)
  noAux <- runEffect env res (FxDerive ck (Just baseOid) Nothing fKey BS.empty 64)
  case noAux of
    GotCryptoError (CryptoBadKey _ _) -> pure ()
    other -> assertFailure ("expected BadKey byteop no-aux, got: " ++ show other)
  -- XOR over unequal lengths covers the shorter operand
  -- (section 6.43.6): base 32 / data 16 and base 32 / data 48.
  xShort <- deriveAs Nothing xx fBD 16
  assertEqual "xor short data" (hex "010003020504070609080b0a0d0c0f0e") xShort
  xLong <- deriveAs Nothing xx (encodeByteOpsParams 0 0 (BS.replicate 48 0x0f)) 32
  assertEqual "xor long data" x32 xLong
  pastMin <- runEffect env res (FxDerive xx (Just baseOid) Nothing fBD BS.empty 17)
  case pastMin of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed byteop xor past the shorter length, got: " ++ show other)
  overrun <- runEffect env res
    (FxDerive xt (Just baseOid) Nothing (encodeByteOpsParams 0 248 BS.empty) BS.empty 16)
  case overrun of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed byteop extract overrun, got: " ++ show other)

-- TLS key-block vectors (master secret bytes 0..47, client
-- random 0..31, server random 32..63; oracle-cross-checked
-- PRF outputs, RFC 2246 section 6.3 layout) plus typed refusals.
caseDriverKeyMat :: IO ()
caseDriverKeyMat = withBackend $ \env -> do
  let baseOid = ObjectId 86
      res oid
        | oid == baseOid = Just (KeyBytes (BS.pack [0 .. 47]))
        | otherwise = Nothing
      deriveAs mech params outLen =
        runEffect env res (FxDerive mech (Just baseOid) Nothing params BS.empty outLen)
          >>= expectBytes
      cr = BS.pack [0 .. 31]
      sr = BS.pack [32 .. 63]
      k10 = MechanismId 0x376
      k12 = MechanismId 0x3e1
      kSafe = MechanismId 0x3e3
      f10 = encodeTlsKeyMatParams 0 0 16 16 cr sr
      f10m = encodeTlsKeyMatParams 0 20 16 16 cr sr
      f12 = encodeTlsKeyMatParams 4 0 16 16 cr sr
      f12m = encodeTlsKeyMatParams 4 20 16 16 cr sr
      f12b = encodeTlsKeyMatParams 6 0 16 16 cr sr
  b64 <- deriveAs k10 f10 64
  assertEqual "tls10 key block" (hex "f3771f99cf91858748dc50ed540edc39efb06a256dcd4d9ffdf87298f72cf700f5585f14e9db80e3af1a7ccc2c218d42b36aa1a7584498f75edaca5bf8f86328") b64
  b104 <- deriveAs k10 f10m 104
  assertEqual "tls10 key block mac160" (hex "f3771f99cf91858748dc50ed540edc39efb06a256dcd4d9ffdf87298f72cf700f5585f14e9db80e3af1a7ccc2c218d42b36aa1a7584498f75edaca5bf8f86328bfd1fa7577fd88c0ffb682e2db691a4273d72711a70f82d180e78fbda5f5d14e01b717cf0173305e") b104
  b12 <- deriveAs k12 f12 64
  assertEqual "tls12-sha256 key block" (hex "fbe0dbb71e9097fcfe644317a16d334fac721a5f822730468a366a4ef2f2206848092b65ca8b00c356742cd5bae70ed8ac35e70945a53033866a9b3abca98806") b12
  b12m <- deriveAs k12 f12m 104
  assertEqual "tls12-sha256 key block mac160" (hex "fbe0dbb71e9097fcfe644317a16d334fac721a5f822730468a366a4ef2f2206848092b65ca8b00c356742cd5bae70ed8ac35e70945a53033866a9b3abca98806f6ba1048b7cd53eb2f2584955a68b87c9d198ce2c55c204f053dddc6f5ce4f96c242e8bb758cd5fa") b12m
  b12b <- deriveAs k12 f12b 64
  assertEqual "tls12-sha512 key block" (hex "5a6f3c22b22f1f29cbc4444ace696a20a4fa4fd868068e2e8cefd0c39b4b70948490ff3b47621ec6161df962702a7f620a95dc96dd49f8aee772047ff4dd305f") b12b
  bSafe <- deriveAs kSafe f12 32
  assertEqual "safe shares the tls12 prefix" (BS.take 32 b12) bSafe
  -- Typed refusals: junk params, a non-empty info string, and
  -- out-of-range lengths.
  junk <- runEffect env res (FxDerive k12 (Just baseOid) Nothing "junk" BS.empty 64)
  case junk of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed keymat junk, got: " ++ show other)
  withInfo <- runEffect env res (FxDerive k12 (Just baseOid) Nothing f12 "x" 64)
  case withInfo of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed keymat info, got: " ++ show other)
  zero <- runEffect env res (FxDerive k12 (Just baseOid) Nothing f12 BS.empty 0)
  case zero of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed keymat zero, got: " ++ show other)
  over <- runEffect env res (FxDerive k12 (Just baseOid) Nothing f12 BS.empty 65537)
  case over of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed keymat over-ceiling, got: " ++ show other)

-- SHA-1 vectors plus hashlib\/CLI cross-checked SHA-256\/512
-- vectors, multi-block output, truncation, SHA-KD rows, and typed
-- refusals.
caseDriverKdf :: IO ()
caseDriverKdf = withBackend $ \env -> do
  let pwOid = ObjectId 71
      pw2Oid = ObjectId 73
      res oid
        | oid == pwOid = Just (KeyBytes "password")
        | oid == pw2Oid = Just (KeyBytes "passwordPASSWORDpassword")
        | otherwise = Nothing
      derive mech params outLen =
        runEffect env res (FxDerive mech (Just pwOid) Nothing params BS.empty outLen)
          >>= expectBytes
      deriveAs oid mech params outLen =
        runEffect env res (FxDerive mech (Just oid) Nothing params BS.empty outLen)
          >>= expectBytes
      -- Engine-local PRF codes (recipe documents the table).
      prfSha1 = 2
      prfSha256 = 4
      prfSha512 = 6
  -- RFC 6070 PBKDF2-HMAC-SHA1 (also hashlib cross-checked).
  d1 <- derive pbkd2Mech (encodePbkd2Params prfSha1 1 "salt" "") 20
  assertEqual "rfc6070 c1" (hex "0c60c80f961f0e71f3a9b524af6012062fe037a6") d1
  d2 <- derive pbkd2Mech (encodePbkd2Params prfSha1 2 "salt" "") 20
  assertEqual "rfc6070 c2" (hex "ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957") d2
  d3 <- derive pbkd2Mech (encodePbkd2Params prfSha1 4096 "salt" "") 20
  assertEqual "rfc6070 c4096" (hex "4b007901b765489abead49d926f721d065a429c1") d3
  -- SHA-256 (hashlib + pinned CLI).
  full32 <- derive pbkd2Mech (encodePbkd2Params prfSha256 1 "salt" "") 32
  assertEqual "sha256 c1"
    (hex "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b") full32
  s2 <- derive pbkd2Mech (encodePbkd2Params prfSha256 4096 "salt" "") 32
  assertEqual "sha256 c4096"
    (hex "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a") s2
  -- Multi-block output (dkLen 48 > hLen 32; long password/salt).
  m48 <- deriveAs pw2Oid pbkd2Mech
    (encodePbkd2Params prfSha256 2 "saltSALTsaltSALTsaltSALT" "") 48
  assertEqual "sha256 multi-block"
    (hex "75e097216ced1e94c12662c52666a1420f6958a1f882144451770fd697eaca751d932d69a5b45cccaed0c84d91f219c9") m48
  -- SHA-512 (pinned CLI).
  h1 <- derive pbkd2Mech (encodePbkd2Params prfSha512 1 "salt" "") 64
  assertEqual "sha512 c1"
    (hex "867f70cf1ade02cff3752599a3a53dc4af34c7a669815ae5d513554e1c8cf252c02d470a285a0501bad999bfe943c08f050235d7d68b1da55e63f73b60a57fce") h1
  -- Truncation is the prefix.
  trunc16 <- derive pbkd2Mech (encodePbkd2Params prfSha256 1 "salt" "") 16
  assertEqual "truncation prefix" (BS.take 16 full32) trunc16
  -- SHA-KD rows: full-width derive equals digest("abc") and
  -- truncation takes the prefix (digests cross-checked against
  -- hashlib; this pins the routing plus the per-row widths).
  let abcOid = ObjectId 72
      resAbc oid
        | oid == abcOid = Just (KeyBytes "abc")
        | otherwise = Nothing
      deriveAbc mech outLen =
        runEffect env resAbc (FxDerive mech (Just abcOid) Nothing BS.empty BS.empty outLen)
          >>= expectBytes
  mapM_ (\(mech, label, width, dgst) -> do
    full <- deriveAbc mech width
    assertEqual ("digest " ++ label) (hex dgst) full
    short <- deriveAbc mech 8
    assertEqual ("trunc " ++ label) (BS.take 8 full) short
    over <- runEffect env resAbc (FxDerive mech (Just abcOid) Nothing BS.empty BS.empty (width + 1))
    case over of
      GotCryptoError (CryptoFailed _) -> pure ()
      other -> assertFailure ("expected Failed " ++ label ++ ", got: " ++ show other)
    ) shaKdMechs
  -- SHAKE XOF rows: the output length rides the request (hashlib
  -- cross-checked); truncation is the prefix; over-ceiling
  -- requests refuse typed.
  x128 <- deriveAbc (MechanismId 0x39b) 32
  assertEqual "shake128 abc/32"
    (hex "5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc8") x128
  x256 <- deriveAbc (MechanismId 0x39c) 64
  assertEqual "shake256 abc/64"
    (hex "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739d5a15bef186a5386c75744c0527e1faa9f8726e462a12a4feb06bd8801e751e4") x256
  xshort <- deriveAbc (MechanismId 0x39b) 8
  assertEqual "shake trunc" (BS.take 8 x128) xshort
  xover <- runEffect env resAbc
    (FxDerive (MechanismId 0x39b) (Just abcOid) Nothing BS.empty BS.empty (maxXofTotal + 1))
  case xover of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed shake128, got: " ++ show other)
  -- Typed refusals.
  badPrf <- runEffect env res
    (FxDerive pbkd2Mech (Just pwOid) Nothing (encodePbkd2Params 99 1 "s" "") BS.empty 32)
  case badPrf of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)
  badInfo <- runEffect env res
    (FxDerive pbkd2Mech (Just pwOid) Nothing (encodePbkd2Params prfSha256 1 "s" "") "x" 32)
  case badInfo of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)
  badLen <- runEffect env res
    (FxDerive (MechanismId 0x393) (Just pwOid) Nothing BS.empty BS.empty 33)
  case badLen of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)

-- | PBKD2 keygen through the driver over real HMAC: the v2 frame
-- carries the password inline and the derived key lands framed
-- as lone material. RFC 6070 c=1 plus a malformed-frame refusal.
caseDriverPbkd2Gen :: IO ()
caseDriverPbkd2Gen = withBackend $ \env -> do
  let res _ = Nothing
      gen frame n =
        runEffect env res
          (FxGenerateKey pbkd2Mech frame (encodeGenArgs (GenPbkd2 n)))
  kg <- gen (encodePbkd2Params 2 1 "salt" "password") 20
  case kg of
    GotBytes bs -> case decodeKeyPair bs of
      Just (mat, Nothing) -> assertEqual "rfc6070 c1 gen"
        (hex "0c60c80f961f0e71f3a9b524af6012062fe037a6") mat
      other -> assertFailure ("gen misframed, got: " ++ show other)
    other -> assertFailure ("expected key bytes, got: " ++ show other)
  badFrame <- gen BS.empty 20
  case badFrame of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)

-- | PBE keygen through the driver over real SHA-1: the v1 frame
-- carries password\/salt\/iterations and the key\/IV pair lands
-- framed (parity-adjusted key, raw IV). Lane fixtures c=1024
-- plus malformed-frame and off-geometry refusals.
caseDriverPbe :: IO ()
caseDriverPbe = withBackend $ \env -> do
  let res _ = Nothing
      des3 = MechanismId 0x3a8
      des2 = MechanismId 0x3a9
      frame = encodePbeParams 1024 "TestPassword123!"
        (BS.pack [0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe])
      gen mech f n =
        runEffect env res (FxGenerateKey mech f (encodeGenArgs (GenPbe n)))
  kg3 <- gen des3 frame 24
  case kg3 of
    GotBytes bs -> case decodeKeyPair bs of
      Just (mat, Just iv) -> do
        assertEqual "des3 key"
          (hex "73b93bb0f797b564f7d90216b37f0ee9e9bc8004021fd39d") mat
        assertEqual "des3 iv" (hex "f7eb3b1c7d9ce2a0") iv
      other -> assertFailure ("gen misframed, got: " ++ show other)
    other -> assertFailure ("expected key bytes, got: " ++ show other)
  kg2 <- gen des2 frame 16
  case kg2 of
    GotBytes bs -> case decodeKeyPair bs of
      Just (mat, Just iv) -> do
        assertEqual "des2 key" (hex "73b93bb0f797b564f7d90216b37f0ee9") mat
        assertEqual "des2 iv" (hex "f7eb3b1c7d9ce2a0") iv
      other -> assertFailure ("gen misframed, got: " ++ show other)
    other -> assertFailure ("expected key bytes, got: " ++ show other)
  kg5 <- gen (MechanismId 0x3a5) frame 16
  case kg5 of
    GotBytes bs -> case decodeKeyPair bs of
      Just (mat, Just iv) -> do
        assertEqual "cast128 key" (hex "72b93bb1f796b464f6d80317b27e0fe8") mat
        assertEqual "cast128 iv" (hex "f7eb3b1c7d9ce2a0") iv
      other -> assertFailure ("gen misframed, got: " ++ show other)
    other -> assertFailure ("expected key bytes, got: " ++ show other)
  kg6 <- gen (MechanismId 0x3a6) frame 16
  case kg6 of
    GotBytes bs -> case decodeKeyPair bs of
      Just (mat, Nothing) ->
        assertEqual "rc4-128 key" (hex "72b93bb1f796b464f6d80317b27e0fe8") mat
      other -> assertFailure ("gen misframed, got: " ++ show other)
    other -> assertFailure ("expected key bytes, got: " ++ show other)
  kg7 <- gen (MechanismId 0x3a7) frame 5
  case kg7 of
    GotBytes bs -> case decodeKeyPair bs of
      Just (mat, Nothing) ->
        assertEqual "rc4-40 key" (hex "72b93bb1f7") mat
      other -> assertFailure ("gen misframed, got: " ++ show other)
    other -> assertFailure ("expected key bytes, got: " ++ show other)
  kga <- gen (MechanismId 0x3aa) frame 16
  case kga of
    GotBytes bs -> case decodeKeyPair bs of
      Just (mat, Just iv) -> do
        assertEqual "rc2-128 key" (hex "72b93bb1f796b464f6d80317b27e0fe8") mat
        assertEqual "rc2-128 iv" (hex "f7eb3b1c7d9ce2a0") iv
      other -> assertFailure ("gen misframed, got: " ++ show other)
    other -> assertFailure ("expected key bytes, got: " ++ show other)
  kgb <- gen (MechanismId 0x3ab) frame 5
  case kgb of
    GotBytes bs -> case decodeKeyPair bs of
      Just (mat, Just iv) -> do
        assertEqual "rc2-40 key" (hex "72b93bb1f7") mat
        assertEqual "rc2-40 iv" (hex "f7eb3b1c7d9ce2a0") iv
      other -> assertFailure ("gen misframed, got: " ++ show other)
    other -> assertFailure ("expected key bytes, got: " ++ show other)
  kgd <- gen (MechanismId 0x3a1) frame 8
  case kgd of
    GotBytes bs -> case decodeKeyPair bs of
      Just (mat, Just iv) -> do
        assertEqual "md5-des key" (hex "fed54f04efa44a7a") mat
        assertEqual "md5-des iv" (hex "f3a2adee8fa98e67") iv
      other -> assertFailure ("gen misframed, got: " ++ show other)
    other -> assertFailure ("expected key bytes, got: " ++ show other)
  kgc <- gen (MechanismId 0x3a2) frame 5
  case kgc of
    GotBytes bs -> case decodeKeyPair bs of
      Just (mat, Just iv) -> do
        assertEqual "md5-cast key" (hex "ffd54e05ee") mat
        assertEqual "md5-cast iv" (hex "a44b7bf3a2adee8f") iv
      other -> assertFailure ("gen misframed, got: " ++ show other)
    other -> assertFailure ("expected key bytes, got: " ++ show other)
  kg3c <- gen (MechanismId 0x3a3) frame 8
  case kg3c of
    GotBytes bs -> case decodeKeyPair bs of
      Just (mat, Just iv) -> do
        assertEqual "md5-cast3 key" (hex "ffd54e05eea44b7b") mat
        assertEqual "md5-cast3 iv" (hex "f3a2adee8fa98e67") iv
      other -> assertFailure ("gen misframed, got: " ++ show other)
    other -> assertFailure ("expected key bytes, got: " ++ show other)
  kgc128 <- gen (MechanismId 0x3a4) frame 16
  case kgc128 of
    GotBytes bs -> case decodeKeyPair bs of
      Just (mat, Just iv) -> do
        assertEqual "md5-cast128 key" (hex "ffd54e05eea44b7bf3a2adee8fa98e67") mat
        assertEqual "md5-cast128 iv" (hex "69fba8ad294fa220") iv
      other -> assertFailure ("gen misframed, got: " ++ show other)
    other -> assertFailure ("expected key bytes, got: " ++ show other)
  badFrame <- gen des3 BS.empty 24
  case badFrame of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)
  badLen <- gen des3 frame 20
  case badLen of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)

-- | SSL3 MACs through the driver over real MD5\/SHA-1: full-width
-- RFC 6101 vectors (hashlib-checked), byte truncation as the tag
-- prefix, verify verdicts, and typed refusals.
caseDriverSsl3Mac :: IO ()
caseDriverSsl3Mac = withBackend $ \env -> do
  let md5 = MechanismId 0x380
      sha1 = MechanismId 0x381
      secOid = ObjectId 95
      res oid
        | oid == secOid = Just (KeyBytes (BS.pack [0 .. 15]))
        | otherwise = Nothing
      msg = "test handshake data"
      signAs mech params =
        runEffect env res (FxSign mech (Just secOid) params msg)
  mac8 <- signAs md5 (encodeMacGeneral 8)
  case mac8 of
    GotBytes bs -> assertEqual "md5 vector prefix"
      (hex "f8adc4aa2994ad22") bs
    other -> assertFailure ("expected tag bytes, got: " ++ show other)
  mac8s <- signAs sha1 (encodeMacGeneral 8)
  case mac8s of
    GotBytes bs -> assertEqual "sha1 vector prefix"
      (hex "d50aeadef9ad7678") bs
    other -> assertFailure ("expected tag bytes, got: " ++ show other)
  mac4 <- signAs md5 (encodeMacGeneral 4)
  assertEqual "shorter tag is the prefix" (GotBytes (hex "f8adc4aa")) mac4
  vOk <- runEffect env res (FxVerify md5 (Just secOid) (encodeMacGeneral 8)
    msg (hex "f8adc4aa2994ad22"))
  assertEqual "mac verifies" (GotValid True) vOk
  vBad <- runEffect env res (FxVerify md5 (Just secOid) (encodeMacGeneral 8)
    msg (hex "f8adc4aa2994ad23"))
  assertEqual "tamper refuses" (GotValid False) vBad
  tooShort <- signAs md5 (encodeMacGeneral 3)
  case tooShort of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)
  tooLong <- signAs sha1 (encodeMacGeneral 9)
  case tooLong of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)

caseDriverX931 :: IO ()
caseDriverX931 = withBackend $ \env -> do
  gen <- generateKey env (GenRSA 2048 65537)
  (priv, pub) <- case gen of
    EngineOk (p, Just q) -> pure (p, q)
    other -> assertFailure ("keygen failed: " ++ show other)
  let raw = MechanismId 0xb
      sha1 = MechanismId 0xc
      pubOid = ObjectId 96
      privOid = ObjectId 97
      res oid
        | oid == pubOid = Just pub
        | oid == privOid = Just priv
        | otherwise = Nothing
      d32 = BS.pack [0 .. 31]
  s1 <- runEffect env res (FxSign raw (Just privOid) BS.empty d32)
    >>= expectBytes
  assertEqual "raw sig length" 256 (BS.length s1)
  vOk <- runEffect env res (FxVerify raw (Just pubOid) BS.empty d32 s1)
  assertEqual "raw verifies" (GotValid True) vOk
  vBad <- runEffect env res
    (FxVerify raw (Just pubOid) BS.empty d32 (BS.map complement s1))
  assertEqual "tamper refuses" (GotValid False) vBad
  -- The standard's input is the digest plus the hash identifier;
  -- it signs exactly as the bare digest does.
  s1t <- runEffect env res
    (FxSign raw (Just privOid) BS.empty (d32 <> BS.singleton 0x34))
    >>= expectBytes
  assertEqual "trailer form matches" s1 s1t
  vT <- runEffect env res
    (FxVerify raw (Just pubOid) BS.empty (d32 <> BS.singleton 0x34) s1)
  assertEqual "trailer form verifies" (GotValid True) vT
  wrongId <- runEffect env res
    (FxSign raw (Just privOid) BS.empty (d32 <> BS.singleton 0x33))
  case wrongId of
    GotCryptoError (CryptoUnsupported _ _) -> pure ()
    other -> assertFailure ("expected Unsupported, got: " ++ show other)
  badLen <- runEffect env res
    (FxSign raw (Just privOid) BS.empty (BS.replicate 28 0xAA))
  case badLen of
    GotCryptoError (CryptoUnsupported _ _) -> pure ()
    other -> assertFailure ("expected Unsupported, got: " ++ show other)
  badParams <- runEffect env res
    (FxSign raw (Just privOid) (BS.pack [0]) d32)
  case badParams of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)
  s2 <- runEffect env res (FxSign sha1 (Just privOid) BS.empty "message")
    >>= expectBytes
  assertEqual "sha1 sig length" 256 (BS.length s2)
  v2 <- runEffect env res (FxVerify sha1 (Just pubOid) BS.empty "message" s2)
  assertEqual "sha1 verifies" (GotValid True) v2

caseDriverPoly1305 :: IO ()
caseDriverPoly1305 = withBackend $ \env -> do
  let poly = MechanismId 0x1228
      keyOid = ObjectId 98
      res oid
        | oid == keyOid = Just (KeyBytes (hex "60ae20bd9302aea34cafbc620011e17b7774e97764b9bb6e035ffb2b8b63be9f"))
        | otherwise = Nothing
      msg = "Poly1305 KAT message, second vector"
  t1 <- runEffect env res (FxSign poly (Just keyOid) BS.empty msg)
    >>= expectBytes
  assertEqual "poly vector" (hex "f70a350ed794a7e0660bba7638f5a6d2") t1
  vOk <- runEffect env res
    (FxVerify poly (Just keyOid) BS.empty msg (hex "f70a350ed794a7e0660bba7638f5a6d2"))
  assertEqual "poly verifies" (GotValid True) vOk
  vBad <- runEffect env res
    (FxVerify poly (Just keyOid) BS.empty msg (hex "f70a350ed794a7e0660bba7638f5a6d3"))
  assertEqual "tamper refuses" (GotValid False) vBad
  badParams <- runEffect env res
    (FxSign poly (Just keyOid) (BS.pack [0]) msg)
  case badParams of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)

-- | TLS-PRF through the driver over real HMAC-MD5\/SHA-1 -
-- 48-byte (even) and 47-byte (odd, shared middle byte) secrets,
-- truncation, label\/seed separation, and typed refusals. The
-- expected outputs come from the OpenSSL 4.0.2 CLI ('openssl
-- mac' per P_hash block; only concat\/XOR in the harness).
caseDriverTlsPrf :: IO ()
caseDriverTlsPrf = withBackend $ \env -> do
  let tlsPrf = MechanismId 0x378
      sec48 = BS.pack [0 .. 47]
      sec47 = BS.pack [0 .. 46]
      evenOid = ObjectId 74
      oddOid = ObjectId 75
      res oid
        | oid == evenOid = Just (KeyBytes sec48)
        | oid == oddOid = Just (KeyBytes sec47)
        | otherwise = Nothing
      deriveAs oid prfParams outLen =
        runEffect env res (FxDerive tlsPrf (Just oid) Nothing prfParams BS.empty outLen)
          >>= expectBytes
      params = encodeTlsPrfParams "test label" "0123456789abcdef"
  full48 <- deriveAs evenOid params 48
  assertEqual "tls-prf even secret"
    (hex "7b986b57ecc5575e7ac26a43f503a3b4b2d0721c16a9176f2f6d6ec426294904a121842a6d2c1c7a1cd00fc0f48ed8a8") full48
  odd48 <- deriveAs oddOid params 48
  assertEqual "tls-prf odd secret (shared middle byte)"
    (hex "8674e6753c2ce33ce4af90a9b081a1340061db03dd08408b848577684ec9d26916658f0baa24fa6f151d27942487002d") odd48
  trunc16 <- deriveAs evenOid params 16
  assertEqual "truncation prefix" (BS.take 16 full48) trunc16
  trunc20 <- deriveAs oddOid params 20
  assertEqual "odd truncation prefix" (BS.take 20 odd48) trunc20
  otherLab <- deriveAs evenOid (encodeTlsPrfParams "other label" "0123456789abcdef") 48
  assertBool "labels separated" (otherLab /= full48)
  otherSeed <- deriveAs evenOid (encodeTlsPrfParams "test label" "0123456789abcdee") 48
  assertBool "seeds separated" (otherSeed /= full48)
  -- Typed refusals.
  badParams <- runEffect env res
    (FxDerive tlsPrf (Just evenOid) Nothing "junk" BS.empty 48)
  case badParams of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)
  badInfo <- runEffect env res
    (FxDerive tlsPrf (Just evenOid) Nothing params "x" 48)
  case badInfo of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)
  badLen <- runEffect env res
    (FxDerive tlsPrf (Just evenOid) Nothing params BS.empty 0)
  case badLen of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)

-- | HOTP through the driver over real HMAC-SHA1 - the
-- full RFC 4226 Appendix D vector set (counters 0-9, 6 digits) plus
-- Python-hmac-oracle 7\/8-digit pins, verify verdicts, message
-- variants, typed refusals, and the synthetic-only keygen pin.
caseDriverHotp :: IO ()
caseDriverHotp = withBackend $ \env -> do
  let hotpMech = MechanismId 0x291
      keyOid = ObjectId 81
      otherOid = ObjectId 82
      res oid
        | oid == keyOid = Just (KeyBytes "12345678901234567890")
        | oid == otherOid = Just (KeyBytes "12345678901234567891")
        | otherwise = Nothing
      code oid c d =
        runEffect env res (FxSign hotpMech (Just oid) (encodeHotpParams c d) BS.empty)
          >>= expectBytes
      -- RFC 4226 Appendix D (independently recomputed with Python hmac).
      rfc4226 =
        [ "755224", "287082", "359152", "969429", "338314"
        , "254676", "287922", "162583", "399871", "520489"
        ]
  mapM_ (\(c, want) -> do
    got <- code keyOid c 6
    assertEqual ("rfc4226 counter " ++ show c) want got
    ) (zip [0 .. 9] rfc4226)
  d7 <- code keyOid 0 7
  assertEqual "oracle 7-digit" "4755224" d7
  d8 <- code keyOid 9 8
  assertEqual "oracle 8-digit" "45520489" d8
  -- Counter boundaries execute (oracle KATs; the maxBound
  -- code keeps its leading zero).
  top <- code keyOid 0xffffffff 6
  assertEqual "counter 2^32-1" "117190" top
  top8 <- code keyOid 0xffffffff 8
  assertEqual "counter 2^32-1 8-digit" "57117190" top8
  maxC <- code keyOid 0xffffffffffffffff 6
  assertEqual "counter maxBound" "094451" maxC
  maxC8 <- code keyOid 0xffffffffffffffff 8
  assertEqual "counter maxBound 8-digit" "63094451" maxC8
  -- Verify verdicts.
  vGood <- runEffect env res
    (FxVerify hotpMech (Just keyOid) (encodeHotpParams 0 6) BS.empty "755224")
  assertEqual "verifies" (GotValid True) vGood
  vBad <- runEffect env res
    (FxVerify hotpMech (Just keyOid) (encodeHotpParams 0 6) BS.empty "755225")
  assertEqual "tamper rejects" (GotValid False) vBad
  vCounter <- runEffect env res
    (FxVerify hotpMech (Just keyOid) (encodeHotpParams 1 6) BS.empty "755224")
  assertEqual "wrong counter rejects" (GotValid False) vCounter
  vKey <- runEffect env res
    (FxVerify hotpMech (Just otherOid) (encodeHotpParams 0 6) BS.empty "755224")
  assertEqual "wrong key rejects" (GotValid False) vKey
  -- Typed refusals: HOTP signs the counter only, so any input
  -- refuses; bad digits and malformed params refuse too.
  badInput <- runEffect env res
    (FxSign hotpMech (Just keyOid) (encodeHotpParams 0 6) "x")
  case badInput of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)
  badDigits <- runEffect env res
    (FxSign hotpMech (Just keyOid) (encodeHotpParams 0 9) BS.empty)
  case badDigits of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)
  badParams <- runEffect env res
    (FxSign hotpMech (Just keyOid) "x" BS.empty)
  case badParams of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)
  -- No message routes (v0.5): the message effects are unsupported,
  -- even with a well-formed hotp-params/1 image.
  mCode <- runEffect env res
    (FxMessageSign hotpMech (Just keyOid) (encodeHotpParams 0 6) BS.empty)
  case mCode of
    GotCryptoError (CryptoUnsupported _ _) -> pure ()
    other -> assertFailure ("expected Unsupported, got: " ++ show other)
  mVer <- runEffect env res
    (FxMessageVerify hotpMech (Just keyOid) (encodeHotpParams 0 6) BS.empty "755224")
  case mVer of
    GotCryptoError (CryptoUnsupported _ _) -> pure ()
    other -> assertFailure ("expected Unsupported, got: " ++ show other)
  -- HOTP keygen is real via the native DRBG surface (
  -- AES_KEY_GEN precedent flipped): 20 fresh bytes land framed
  -- as lone material.
  kg <- runEffect env res
    (FxGenerateKey hotpKeyGenMech BS.empty (encodeGenArgs (GenBytes 20)))
  case kg of
    GotBytes bs -> case decodeKeyPair bs of
      Just (mat, Nothing) -> assertEqual "hotp key length" 20 (BS.length mat)
      other -> assertFailure ("hotp key misframed, got: " ++ show other)
    other -> assertFailure ("expected key bytes, got: " ++ show other)
