{- | Synthetic per-family roundtrips.
-}
{-# LANGUAGE OverloadedStrings #-}
module SyntheticTests.Families
  ( caseKemRoundtrip
  , caseOaepRoundtrip
  , caseOaepSmallModulus
  , casePkcs1Roundtrip
  , caseX509Roundtrip
  , caseX509Sign
  , caseDsaRoundtrip
  , caseEddsaRoundtrip
  , caseMldsaRoundtrip
  , caseSlhdsaRoundtrip
  , caseEcdsaCurves
  , caseEcdh
  , caseDh
  , caseCmac
  , caseDes3mac
  , caseCbcMac
  , caseXcbc
  , caseGmac
  , caseKdf
  , caseTlsPrf
  , caseSp800
  , caseTlsKdf
  , caseIke
  , caseIke2
  , caseIke2Resume
  , caseMuGen
  , caseSshKdf
  , caseByteOps
  , caseKeyMat
  , casePbe
  , caseSsl3
  , caseHotp
  ) where

import Data.Bits (complement, popCount, xor)
import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import Test.Tasty.HUnit (assertBool, assertEqual, assertFailure)


import Haskoki.Der (coveredCurveNames, mldsaPublicDer)
import Haskoki.Engine.Backend
  ( BackendError (..)
  , CryptoBackend (..)
  , DigestAlg (..)
  , EcdhSpec (..)
  , DhSpec (..)
  , EcSpec (..)
  , EngineResult (..)
  , KemSpec (..)
  , KeyGenSpec (..)
  , KeyMaterial (..)
  , OaepParams (..)
  , PqcKemAlg (..)
  , RsaCipherParams (..)
  , PqcSigAlg (..)
  , SigSpec (..)
  , slhdsaSets
  )
import Haskoki.Engine.Driver (runEffect)
import Haskoki.Engine.Synthetic
  ( synthEcdhWidth
  , synthDhWidth
  , synthSigLength
  )
import Haskoki.Operation.Effect (CryptoEffect (..), CryptoError (..), CryptoResult (..))
import Haskoki.Operation.Prehash (PrehashDigest (..), prehashOutLen)
import Haskoki.Operation.KeyManagement
  (GenArgs (..), decodeKeyPair, encodeGenArgs, hotpKeyGenMech)
import Haskoki.Recipe.Gcm (encodeGcmParams)
import Haskoki.Recipe.Hmac (encodeMacGeneral)
import Haskoki.Recipe.Kdf (encodePbkd2Params)
import Haskoki.Recipe.Pbe (encodePbeParams)
import Haskoki.Recipe.Ssl3 (encodeSsl3KeyMatParams, encodeSsl3MasterParams)
import Haskoki.Recipe.Sp800108 (maxSp800Total)
import Sp800Frame (sp800Frame)
import Haskoki.Recipe.ByteOps (encodeByteOpsParams)
import Haskoki.Recipe.TlsKeyMat (encodeTlsKeyMatParams)
import Haskoki.Recipe.Ike (encodeIkeParams, maxIkeOutput)
import Haskoki.Recipe.Ike2 (encodeIke2MultiParams, encodeIke2ResumeParams)
import Haskoki.Recipe.MuGen (encodeMuParams)
import Haskoki.Recipe.SshKdf (encodeSshKdfParams)
import Haskoki.Recipe.TlsKdf (encodeTlsKdfParams, maxTlsKdfOutput)
import Haskoki.Recipe.TlsPrf (encodeTlsPrfParams)
import Haskoki.Recipe.Otp (encodeHotpParams)
import Haskoki.Registry (MechanismId (..))
import Haskoki.Types (ObjectId (..))
import SyntheticTests.Fixtures

expectBytes :: CryptoResult -> IO ByteString
expectBytes (GotBytes b) = pure b
expectBytes other = assertFailure ("expected bytes, got " ++ show other)

caseKemRoundtrip :: IO ()
caseKemRoundtrip = withSynth "11" $ \env -> do
  (priv, mPub) <- expectOk "ml-kem gen" =<< generateKey env (GenMLKEM ML_KEM_768)
  pub <- case mPub of
    Just p -> pure p
    Nothing -> assertFailure "kem gen must return a pair"
  (ct, ss1) <- expectOk "encaps" =<< kemEncapsulate env (KemSpec ML_KEM_768) pub
  assertEqual "ct length is standard" 1088 (BS.length ct)
  assertEqual "secret length" 32 (BS.length ss1)
  ss2 <- expectOk "decaps" =<< kemDecapsulate env (KemSpec ML_KEM_768) priv ct
  assertEqual "decaps recovers the secret" ss1 ss2
  -- Role discipline: encaps needs the public half, decaps the private.
  expectBadKey "encaps with private half" =<< kemEncapsulate env (KemSpec ML_KEM_768) priv
  expectBadKey "decaps with public half" =<< kemDecapsulate env (KemSpec ML_KEM_768) pub ct
  -- A tampered ciphertext fails closed; a short one is a bad param.
  let bad = BS.map complement ct
  decBad <- kemDecapsulate env (KemSpec ML_KEM_768) priv bad
  case decBad of
    EngineFail (BackendAuthFailed _) -> pure ()
    other -> assertFailure ("tampered ct must auth-fail, got " ++ show other)
  decShort <- kemDecapsulate env (KemSpec ML_KEM_768) priv "short"
  case decShort of
    EngineFail (BackendBadParam _ _) -> pure ()
    other -> assertFailure ("short ct must be a bad param, got " ++ show other)

caseOaepRoundtrip :: IO ()
caseOaepRoundtrip = withSynth "11" $ \env -> do
  let sha256 = RsaOaep (OaepParams D_SHA256 D_SHA256 BS.empty)
      sha512 = RsaOaep (OaepParams D_SHA512 D_SHA256 BS.empty)
      labeled = RsaOaep (OaepParams D_SHA256 D_SHA256 "label")
  (priv, mPub) <- expectOk "gen rsa" =<< generateKey env (GenRSA 2048 65537)
  pub <- case mPub of
    Just p -> pure p
    Nothing -> assertFailure "rsa gen must return a pair"
  (otherPriv, _) <- expectOk "gen other rsa" =<< generateKey env (GenRSA 2048 65537)
  ct <- expectOk "seal" =<< pkeyEncrypt env sha256 pub "secret bytes"
  assertEqual "modulus-wide" 256 (BS.length ct)
  pt <- expectOk "open" =<< pkeyDecrypt env sha256 priv ct
  assertEqual "reversible" "secret bytes" pt
  -- Every parameter binds: label, hash, MGF, key, and tampering.
  ctL <- expectOk "seal labeled" =<< pkeyEncrypt env labeled pub "secret bytes"
  assertBool "label separates" (ctL /= ct)
  ptL <- expectOk "open labeled" =<< pkeyDecrypt env labeled priv ctL
  assertEqual "labeled reversible" "secret bytes" ptL
  expectAuthFailed "unlabeled open of labeled rejected" =<<
    pkeyDecrypt env sha256 priv ctL
  expectAuthFailed "wrong hash rejected" =<<
    pkeyDecrypt env (RsaOaep (OaepParams D_SHA512 D_SHA256 BS.empty)) priv ct
  expectAuthFailed "wrong mgf rejected" =<<
    pkeyDecrypt env (RsaOaep (OaepParams D_SHA256 D_SHA512 BS.empty)) priv ct
  expectAuthFailed "wrong key rejected" =<<
    pkeyDecrypt env sha256 otherPriv ct
  expectAuthFailed "tampered rejected" =<<
    pkeyDecrypt env sha256 priv (BS.map complement ct)
  -- The libcrypto length rules: input over k - 2*hLen - 2 (190 for
  -- SHA-256, 126 for SHA-512) and ciphertext that is not
  -- modulus-wide are parameter errors.
  expectBadParam "overlong sha256 input" =<<
    pkeyEncrypt env sha256 pub (BS.replicate 191 0x41)
  expectBadParam "overlong sha512 input" =<<
    pkeyEncrypt env sha512 pub (BS.replicate 127 0x41)
  expectBadParam "short ciphertext" =<< pkeyDecrypt env sha256 priv "short"
  expectBadParam "empty ciphertext" =<< pkeyDecrypt env sha256 priv BS.empty
  expectBadParam "wide ciphertext" =<< pkeyDecrypt env sha256 priv (ct <> "x")
  -- Boundaries seal modulus-wide and reverse; empty plaintext too.
  ctB <- expectOk "seal boundary" =<<
    pkeyEncrypt env sha256 pub (BS.replicate 190 0x41)
  assertEqual "boundary modulus-wide" 256 (BS.length ctB)
  ptB <- expectOk "open boundary" =<< pkeyDecrypt env sha256 priv ctB
  assertEqual "boundary reversible" (BS.replicate 190 0x41) ptB
  ct0 <- expectOk "seal empty" =<< pkeyEncrypt env sha256 pub BS.empty
  assertEqual "empty modulus-wide" 256 (BS.length ct0)
  pt0 <- expectOk "open empty" =<< pkeyDecrypt env sha256 priv ct0
  assertEqual "empty reversible" BS.empty pt0
  -- A non-RSA key cannot seal or open.
  expectBadKey "non-rsa seal refused" =<<
    pkeyEncrypt env sha256 key32 "secret bytes"
  expectBadKey "non-rsa open refused" =<< pkeyDecrypt env sha256 key32 ct

-- | The OAEP bound is exactly k - 2*hLen - 2 down to the smallest
-- modulus that can carry an empty message: a 512-bit modulus with
-- SHA-224 (hLen 28) takes 6 bytes, a 1088-bit modulus with SHA-512
-- (hLen 64) takes 6 bytes, and a modulus of 2*hLen + 2 bytes takes
-- the empty message only. The synthetic seal reads only the modulus
-- width, so the keys are hand-built SPKI images (no generation).
caseOaepSmallModulus :: IO ()
caseOaepSmallModulus = withSynth "11" $ \env -> mapM_ (leg env)
  [ ("512-bit sha224", 64, D_SHA224, 6)
  , ("1088-bit sha512", 136, D_SHA512, 6)
  , ("smallest sha256", 66, D_SHA256, 0)
  ]
  where
    leg env (tag, k, hash, bound) = do
      let key = KeyDer (spkiOfModulus k)
          rsa = RsaOaep (OaepParams hash D_SHA256 BS.empty)
          msg = BS.replicate bound 0x41
      ct <- expectOk (tag ++ ": boundary seals") =<< pkeyEncrypt env rsa key msg
      assertEqual (tag ++ ": modulus-wide") k (BS.length ct)
      pt <- expectOk (tag ++ ": boundary opens") =<< pkeyDecrypt env rsa key ct
      assertEqual (tag ++ ": boundary reversible") msg pt
      expectBadParam (tag ++ ": one byte over refused") =<<
        pkeyEncrypt env rsa key (BS.replicate (bound + 1) 0x41)
    spkiOfModulus k =
      let n = BS.pack (0x00 : 0xC1 : replicate (k - 1) 0x55)
          int v = BS.pack [0x02] <> derLen (BS.length v) <> v
          pkcs1 = tlv 0x30 (int n <> int (BS.pack [1, 0, 1]))
          algId = tlv 0x30 (BS.pack [0x06, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 1, 0x05, 0])
      in tlv 0x30 (algId <> tlv 0x03 (BS.cons 0 pkcs1))
    tlv t v = BS.cons t (derLen (BS.length v) <> v)
    derLen l
      | l < 128 = BS.pack [fromIntegral l]
      | otherwise = BS.pack [0x81, fromIntegral l]

casePkcs1Roundtrip :: IO ()
casePkcs1Roundtrip = withSynth "11" $ \env -> do
  let oaep = RsaOaep (OaepParams D_SHA256 D_SHA256 BS.empty)
  (priv, mPub) <- expectOk "gen rsa" =<< generateKey env (GenRSA 2048 65537)
  pub <- case mPub of
    Just p -> pure p
    Nothing -> assertFailure "rsa gen must return a pair"
  (otherPriv, _) <- expectOk "gen other rsa" =<< generateKey env (GenRSA 2048 65537)
  ct <- expectOk "seal" =<< pkeyEncrypt env RsaPkcs1 pub "secret bytes"
  assertEqual "modulus-wide" 256 (BS.length ct)
  pt <- expectOk "open" =<< pkeyDecrypt env RsaPkcs1 priv ct
  assertEqual "reversible" "secret bytes" pt
  -- Key binds, tampering fails shut.
  expectAuthFailed "wrong key rejected" =<<
    pkeyDecrypt env RsaPkcs1 otherPriv ct
  expectAuthFailed "tampered rejected" =<<
    pkeyDecrypt env RsaPkcs1 priv (BS.map complement ct)
  -- The libcrypto length rules: input over k-11 and ciphertext
  -- that is not modulus-wide are parameter errors.
  expectBadParam "overlong input" =<<
    pkeyEncrypt env RsaPkcs1 pub (BS.replicate 246 0x41)
  expectBadParam "short ciphertext" =<<
    pkeyDecrypt env RsaPkcs1 priv "short"
  expectBadParam "wide ciphertext" =<<
    pkeyDecrypt env RsaPkcs1 priv (ct <> "x")
  -- Padding domains never cross-open: a v1.5 envelope is not
  -- OAEP, and an OAEP envelope is not v1.5.
  ctO <- expectOk "seal oaep" =<< pkeyEncrypt env oaep pub "secret bytes"
  assertBool "domains separate" (ctO /= ct)
  expectAuthFailed "oaep open of v1.5 rejected" =<<
    pkeyDecrypt env oaep priv ct
  expectAuthFailed "v1.5 open of oaep rejected" =<<
    pkeyDecrypt env RsaPkcs1 priv ctO
  -- Boundary and empty plaintext seal modulus-wide and reverse.
  ctB <- expectOk "seal boundary" =<<
    pkeyEncrypt env RsaPkcs1 pub (BS.replicate 245 0x41)
  assertEqual "boundary modulus-wide" 256 (BS.length ctB)
  ptB <- expectOk "open boundary" =<< pkeyDecrypt env RsaPkcs1 priv ctB
  assertEqual "boundary reversible" (BS.replicate 245 0x41) ptB
  ct0 <- expectOk "seal empty" =<< pkeyEncrypt env RsaPkcs1 pub BS.empty
  assertEqual "empty modulus-wide" 256 (BS.length ct0)
  pt0 <- expectOk "open empty" =<< pkeyDecrypt env RsaPkcs1 priv ct0
  assertEqual "empty reversible" BS.empty pt0
  -- A non-RSA key cannot seal.
  expectBadKey "non-rsa key refused" =<<
    pkeyEncrypt env RsaPkcs1 key32 "secret bytes"

caseX509Roundtrip :: IO ()
caseX509Roundtrip = withSynth "11" $ \env -> do
  (priv, mPub) <- expectOk "gen rsa" =<< generateKey env (GenRSA 2048 65537)
  pub <- case mPub of
    Just p -> pure p
    Nothing -> assertFailure "rsa gen must return a pair"
  let msg = "secret bytes"
      padded = BS.replicate (256 - BS.length msg) 0 <> msg
  ct <- expectOk "seal" =<< pkeyEncrypt env RsaX509 pub msg
  assertEqual "modulus-wide" 256 (BS.length ct)
  ct2 <- expectOk "reseal" =<< pkeyEncrypt env RsaX509 pub msg
  assertEqual "deterministic" ct ct2
  pt <- expectOk "open" =<< pkeyDecrypt env RsaX509 priv ct
  assertEqual "padded reversible" padded pt
  -- Exact-width input passes through with no extra pad.
  full <- expectOk "seal full" =<< pkeyEncrypt env RsaX509 pub padded
  fullPt <- expectOk "open full" =<< pkeyDecrypt env RsaX509 priv full
  assertEqual "full reversible" padded fullPt
  -- Raw RSA has no integrity: wrong-key and tampered opens yield
  -- other blocks, never verdicts.
  (privB, _) <- expectOk "gen rsa b" =<< generateKey env (GenRSA 2048 65537)
  garbled <- expectOk "open wrong key" =<< pkeyDecrypt env RsaX509 privB ct
  assertBool "wrong key garbles" (garbled /= padded)
  tampered <- expectOk "open tampered" =<<
    pkeyDecrypt env RsaX509 priv (BS.map complement ct)
  assertBool "tamper garbles" (tampered /= padded)
  -- Shape discipline: empty/over-wide seals and off-width opens
  -- refuse; non-RSA keys are key errors.
  expectBadParam "seal empty refused" =<< pkeyEncrypt env RsaX509 pub BS.empty
  expectBadParam "seal over-wide refused" =<<
    pkeyEncrypt env RsaX509 pub (BS.replicate 257 1)
  expectBadParam "short open refused" =<< pkeyDecrypt env RsaX509 priv "short"
  expectBadParam "empty open refused" =<< pkeyDecrypt env RsaX509 priv BS.empty
  expectBadKey "seal with bytes key refused" =<<
    pkeyEncrypt env RsaX509 key32 msg
  expectBadKey "open with bytes key refused" =<< pkeyDecrypt env RsaX509 key32 ct

caseX509Sign :: IO ()
caseX509Sign = withSynth "11" $ \env -> do
  sig <- expectOk "sign x509" =<< sign env SigRSA_X509 key32 "msg"
  assertEqual "sig length" synthSigLength (BS.length sig)
  expectOk "verify x509" =<< verify env SigRSA_X509 key32 "msg" sig
  expectAuthFailed "tampered rejected" =<<
    verify env SigRSA_X509 key32 "msg" (BS.map complement sig)
  expectAuthFailed "wrong key rejected" =<<
    verify env SigRSA_X509 otherKey32 "msg" sig
  sig2 <- expectOk "resign" =<< sign env SigRSA_X509 key32 "msg"
  assertEqual "deterministic" sig sig2
  sraw <- expectOk "sign raw" =<< sign env SigRSA_Raw key32 "msg"
  assertBool "x509 separated from raw" (sig /= sraw)

-- ---------------------------------------------------------------------------
-- ECDSA curves and digests
-- ---------------------------------------------------------------------------

-- | Every (curve, digest-or-raw, encoding) spec roundtrips, rejects
-- tampering and wrong keys, and stays domain-separated across
-- curves, digests, and the P-256/SHA-256 baseline row.
caseDsaRoundtrip :: IO ()
caseDsaRoundtrip = withSynth "11" $ \env -> do
  mapM_ (roundtrip env) dsaSpecs
  -- Separation: digests, encodings, and the raw row never share a
  -- test signature over one key and message.
  s256 <- expectOk "sign sha256" =<< sign env (SigDSA "RAW" (Just D_SHA256)) key32 "msg"
  s512 <- expectOk "sign sha512" =<< sign env (SigDSA "RAW" (Just D_SHA512)) key32 "msg"
  assertBool "digests separated" (s256 /= s512)
  sder <- expectOk "sign der" =<< sign env (SigDSA "DER" (Just D_SHA256)) key32 "msg"
  assertBool "encodings separated" (sder /= s256)
  sraw <- expectOk "sign raw" =<< sign env (SigDSA "RAW" Nothing) key32 (BS.replicate 20 0)
  assertBool "raw separated" (sraw /= s256)
  expectBadParam "raw short refused" =<< sign env (SigDSA "RAW" Nothing) key32 "short"
  expectBadParam "raw short verify refused" =<<
    verify env (SigDSA "RAW" Nothing) key32 "short" sraw
  expectAuthFailed "sha512 sig under sha256 rejected" =<<
    verify env (SigDSA "RAW" (Just D_SHA256)) key32 "msg" s512
  -- Keygen: approved pairs mint opaque params, pairs roundtrip.
  (paramsM, mAgain) <- expectOk "paramgen" =<< generateKey env (GenDSAParams 2048 256)
  assertEqual "params single" Nothing mAgain
  paramsDer <- case paramsM of
    KeyDer der -> pure der
    other -> assertFailure ("params answer is not DER: " ++ show other)
  assertEqual "params length frames (L,N)" (256 + 32 + 256) (BS.length paramsDer)
  (priv, Just pub) <- expectOk "keygen" =<< generateKey env (GenDSAKeypair paramsDer)
  sig <- expectOk "genkey sign" =<< sign env (SigDSA "RAW" (Just D_SHA256)) priv "msg"
  expectOk "genkey verify" =<< verify env (SigDSA "RAW" (Just D_SHA256)) pub "msg" sig
  expectUnsupported "off-pair params refused" =<< generateKey env (GenDSAParams 2048 160)
  where
    dsaSpecs :: [SigSpec]
    dsaSpecs =
      [ SigDSA enc digest
      | enc <- ["DER", "RAW"]
      , digest <- Nothing :
          [ Just alg
          | alg <- [ D_SHA1, D_SHA224, D_SHA256, D_SHA384, D_SHA512
                   , D_SHA3_224, D_SHA3_256, D_SHA3_384, D_SHA3_512
                   ]
          ]
      ]
    roundtrip env sspec =
      let input = case sspec of
            SigDSA _ Nothing -> BS.replicate 20 0xA5
            _ -> "msg"
      in roundtripSigOn env input sspec

-- | Both Edwards curves roundtrip through the synthetic
-- constructions (pure specs only), tampering and wrong keys fail,
-- curves stay domain-separated from each other and from ECDSA,
-- and keygen mints opaque pairs that sign/verify across halves.
caseEddsaRoundtrip :: IO ()
caseEddsaRoundtrip = withSynth "11" $ \env -> do
  mapM_ (roundtrip env) eddsaSpecs
  -- Separation: curves never share a test signature over one key
  -- and message, and EdDSA never collides with ECDSA.
  s19 <- expectOk "sign Ed25519" =<< sign env ed19 key32 "msg"
  s48 <- expectOk "sign Ed448" =<< sign env ed48 key32 "msg"
  assertBool "curves separated" (s19 /= s48)
  ec <- expectOk "sign ecdsa" =<< sign env ecdsaDer key32 "msg"
  assertBool "families separated" (ec /= s19)
  expectAuthFailed "Ed448 sig under Ed25519 rejected" =<<
    verify env ed19 key32 "msg" s48
  -- Keygen: opaque pairs roundtrip across halves.
  (priv, Just pub) <- expectOk "keygen" =<< generateKey env (GenEdDSAKeypair "Ed25519")
  sig <- expectOk "genkey sign" =<< sign env ed19 priv "msg"
  expectOk "genkey verify" =<< verify env ed19 pub "msg" sig
  expectUnsupported "off-set curve refused" =<< generateKey env (GenEdDSAKeypair "P-256")
  where
    ed19 = SigEdDSA (EcSpec "Ed25519" "RAW") False ""
    ed48 = SigEdDSA (EcSpec "Ed448" "RAW") False ""
    eddsaSpecs :: [SigSpec]
    eddsaSpecs = [ed19, ed48]
    roundtrip env = roundtripSigOn env "msg"

-- | All three ML-DSA levels roundtrip through the synthetic
-- constructions (both hedges, pure and context modes), tampering
-- and wrong keys fail, levels/contexts/hedges stay
-- domain-separated from each other and from EdDSA, external-mu
-- mode and overlong contexts refuse unsupported, and keygen
-- mints opaque pairs that sign/verify across halves.
caseMldsaRoundtrip :: IO ()
caseMldsaRoundtrip = withSynth "11" $ \env -> do
  mapM_ (roundtrip env) mldsaSpecs
  -- Separation: levels, contexts, and hedges never share a test
  -- signature over one key and message, and ML-DSA never
  -- collides with EdDSA.
  s44 <- expectOk "sign 44" =<< sign env mldsa44 key32 "msg"
  s65 <- expectOk "sign 65" =<< sign env mldsa65 key32 "msg"
  assertBool "levels separated" (s44 /= s65)
  sctx <- expectOk "sign ctx" =<< sign env mldsa44ctx key32 "msg"
  assertBool "contexts separated" (sctx /= s44)
  sdet <- expectOk "sign det" =<< sign env mldsa44det key32 "msg"
  assertBool "hedges separated" (sdet /= s44)
  ed <- expectOk "sign eddsa" =<< sign env ed19 key32 "msg"
  assertBool "families separated" (ed /= s44)
  expectAuthFailed "65 sig under 44 rejected" =<<
    verify env mldsa44 key32 "msg" s65
  expectAuthFailed "ctx sig under pure rejected" =<<
    verify env mldsa44 key32 "msg" sctx
  expectUnsupported "external-mu with a context refused" =<<
    sign env (SigMLDSA ML_DSA_44 True "ctx" True) key32 "msg"
  expectUnsupported "overlong context refused" =<<
    sign env (SigMLDSA ML_DSA_44 False (BS.replicate 256 0) True) key32 "msg"
  expectUnsupported "SLH level refused" =<<
    sign env (SigMLDSA SLH_DSA_SHA2_128s False "" True) key32 "msg"
  -- Pre-hash specs roundtrip (variants over messages, generic
  -- rows over width-exact digests); pre-hash never shares a
  -- test signature with pure, and variants never with generic.
  mapM_ (roundtripPh env) mldsaPhSpecs
  sph <- expectOk "sign prehash" =<< sign env mldsa44ph key32 "msg"
  assertBool "prehash separated from pure" (sph /= s44)
  sgen <- expectOk "sign generic" =<<
    sign env mldsa44gen key32 (BS.replicate 32 0x41)
  assertBool "generic separated from variant" (sgen /= sph)
  expectAuthFailed "variant sig under generic rejected" =<<
    verify env mldsa44gen key32 (BS.replicate 32 0x41) sph
  expectBadParam "generic short digest refused" =<<
    sign env mldsa44gen key32 "msg"
  expectBadParam "generic long digest refused" =<<
    sign env mldsa44gen key32 (BS.replicate 33 0x41)
  -- Generic verify takes any length (spec Table 283): short
  -- input mismatches, never refuses.
  expectAuthFailed "generic short verify mismatches" =<<
    verify env mldsa44gen key32 "msg" sgen
  -- Keygen: opaque pairs roundtrip across halves.
  (priv, Just pub) <- expectOk "keygen" =<< generateKey env (GenMLDSA ML_DSA_65)
  sig <- expectOk "genkey sign" =<< sign env mldsa65 priv "msg"
  expectOk "genkey verify" =<< verify env mldsa65 pub "msg" sig
  expectUnsupported "off-set level refused" =<< generateKey env (GenMLDSA SLH_DSA_SHA2_128s)
  where
    ed19 = SigEdDSA (EcSpec "Ed25519" "RAW") False ""
    mldsa44 = SigMLDSA ML_DSA_44 False "" True
    mldsa65 = SigMLDSA ML_DSA_65 False "" True
    mldsa44ctx = SigMLDSA ML_DSA_44 False "CTX" True
    mldsa44det = SigMLDSA ML_DSA_44 False "" False
    mldsaSpecs :: [SigSpec]
    mldsaSpecs =
      [ SigMLDSA alg False ctx hedged
      | alg <- [ML_DSA_44, ML_DSA_65, ML_DSA_87]
      , ctx <- ["", "CTX"]
      , hedged <- [True, False]
      ]
    mldsa44ph = SigMLDSA_PH ML_DSA_44 PH_SHA256 False "" True
    mldsa44gen = SigMLDSA_PH ML_DSA_44 PH_SHA256 True "" True
    mldsaPhSpecs :: [SigSpec]
    mldsaPhSpecs =
      [ SigMLDSA_PH alg digest prehashed ctx hedged
      | alg <- [ML_DSA_44, ML_DSA_65, ML_DSA_87]
      , digest <- [minBound .. maxBound]
      , (prehashed, ctx, hedged) <- [(False, "", True), (False, "CTX", False), (True, "", True)]
      ]
    roundtripPh env sspec@(SigMLDSA_PH _ digest True _ _) =
      roundtripSigOn env (BS.replicate (prehashOutLen digest) 0x41) sspec
    roundtripPh env sspec = roundtripSigOn env "msg" sspec
    roundtrip env = roundtripSigOn env "msg"

-- | All twelve SLH-DSA sets roundtrip through the synthetic
-- constructions (both hedges, pure and context modes), tampering
-- and wrong keys fail, sets/contexts/hedges stay
-- domain-separated from each other and from ML-DSA, ML-DSA
-- levels and overlong contexts refuse unsupported, and keygen
-- mints opaque pairs that sign/verify across halves.
caseSlhdsaRoundtrip :: IO ()
caseSlhdsaRoundtrip = withSynth "11" $ \env -> do
  mapM_ (roundtrip env) slhdsaSpecs
  -- Separation: sets, contexts, and hedges never share a test
  -- signature over one key and message, and SLH-DSA never
  -- collides with ML-DSA.
  ss <- expectOk "sign 128s" =<< sign env slh128s key32 "msg"
  sf <- expectOk "sign 128f" =<< sign env slh128f key32 "msg"
  assertBool "sets separated" (ss /= sf)
  sctx <- expectOk "sign ctx" =<< sign env slh128sCtx key32 "msg"
  assertBool "contexts separated" (sctx /= ss)
  sdet <- expectOk "sign det" =<< sign env slh128sDet key32 "msg"
  assertBool "hedges separated" (sdet /= ss)
  m44 <- expectOk "sign mldsa" =<< sign env mldsa44 key32 "msg"
  assertBool "families separated" (m44 /= ss)
  expectAuthFailed "128f sig under 128s rejected" =<<
    verify env slh128s key32 "msg" sf
  expectAuthFailed "ctx sig under pure rejected" =<<
    verify env slh128s key32 "msg" sctx
  expectUnsupported "ML-DSA level refused" =<<
    sign env (SigSLHDSA ML_DSA_44 "" True) key32 "msg"
  expectUnsupported "overlong context refused" =<<
    sign env (SigSLHDSA SLH_DSA_SHA2_128s (BS.replicate 256 0) True) key32 "msg"
  -- Pre-hash specs roundtrip (variants over messages, generic
  -- rows over width-exact digests); pre-hash never shares a
  -- test signature with pure, and variants never with generic.
  mapM_ (roundtripPh env) slhdsaPhSpecs
  sph <- expectOk "sign prehash" =<< sign env slh128sPh key32 "msg"
  assertBool "prehash separated from pure" (sph /= ss)
  sgen <- expectOk "sign generic" =<<
    sign env slh128sGen key32 (BS.replicate 32 0x41)
  assertBool "generic separated from variant" (sgen /= sph)
  expectAuthFailed "variant sig under generic rejected" =<<
    verify env slh128sGen key32 (BS.replicate 32 0x41) sph
  expectBadParam "generic short digest refused" =<<
    sign env slh128sGen key32 "msg"
  expectBadParam "generic long digest refused" =<<
    sign env slh128sGen key32 (BS.replicate 33 0x41)
  -- Generic verify takes any length (spec Table 293): short
  -- input mismatches, never refuses.
  expectAuthFailed "generic short verify mismatches" =<<
    verify env slh128sGen key32 "msg" sgen
  -- Keygen: opaque pairs roundtrip across halves.
  (priv, Just pub) <- expectOk "keygen" =<< generateKey env (GenSLHDSA SLH_DSA_SHAKE_256f)
  sig <- expectOk "genkey sign" =<< sign env slhShake256f priv "msg"
  expectOk "genkey verify" =<< verify env slhShake256f pub "msg" sig
  expectUnsupported "off-set level refused" =<< generateKey env (GenSLHDSA ML_DSA_44)
  where
    mldsa44 = SigMLDSA ML_DSA_44 False "" True
    slh128s = SigSLHDSA SLH_DSA_SHA2_128s "" True
    slh128f = SigSLHDSA SLH_DSA_SHA2_128f "" True
    slh128sCtx = SigSLHDSA SLH_DSA_SHA2_128s "CTX" True
    slh128sDet = SigSLHDSA SLH_DSA_SHA2_128s "" False
    slhShake256f = SigSLHDSA SLH_DSA_SHAKE_256f "" True
    slhdsaSpecs :: [SigSpec]
    slhdsaSpecs =
      [ SigSLHDSA alg ctx hedged
      | alg <- slhdsaSets
      , ctx <- ["", "CTX"]
      , hedged <- [True, False]
      ]
    slh128sPh = SigSLHDSA_PH SLH_DSA_SHA2_128s PH_SHA256 False "" True
    slh128sGen = SigSLHDSA_PH SLH_DSA_SHA2_128s PH_SHA256 True "" True
    slhdsaPhSpecs :: [SigSpec]
    slhdsaPhSpecs =
      [ SigSLHDSA_PH alg digest prehashed ctx hedged
      | alg <- [SLH_DSA_SHA2_128s, SLH_DSA_SHA2_256f, SLH_DSA_SHAKE_256s]
      , digest <- [minBound .. maxBound]
      , (prehashed, ctx, hedged) <- [(False, "", True), (False, "CTX", False), (True, "", True)]
      ]
    roundtripPh env sspec@(SigSLHDSA_PH _ digest True _ _) =
      roundtripSigOn env (BS.replicate (prehashOutLen digest) 0x41) sspec
    roundtripPh env sspec = roundtripSigOn env "msg" sspec
    roundtrip env = roundtripSigOn env "msg"

caseEcdsaCurves :: IO ()
caseEcdsaCurves = withSynth "11" $ \env -> do
  mapM_ (roundtrip env) ecdsaSpecs
  -- Separation: curves, digests, and the raw row never share a test
  -- signature over one key and message.
  s256 <- expectOk "sign p256" =<< sign env ecdsaDer key32 "msg"
  s384 <- expectOk "sign p384" =<<
    sign env (SigECDSA (EcSpec "P-384" "DER") (Just D_SHA256)) key32 "msg"
  assertBool "curves separated" (s256 /= s384)
  s512 <- expectOk "sign sha512" =<<
    sign env (SigECDSA (EcSpec "P-256" "DER") (Just D_SHA512)) key32 "msg"
  assertBool "digests separated" (s256 /= s512)
  sraw <- expectOk "sign raw" =<<
    sign env (SigECDSA (EcSpec "P-256" "DER") Nothing) key32 "msg"
  assertBool "raw separated" (sraw /= s256)
  expectAuthFailed "p384 sig under p256 rejected" =<<
    verify env ecdsaDer key32 "msg" s384
  where
    ecdsaSpecs :: [SigSpec]
    ecdsaSpecs =
      [ SigECDSA (EcSpec curve enc) digest
      | curve <- coveredCurveNames
      , enc <- ["DER", "RAW"]
      , digest <- Nothing :
          [ Just alg
          | alg <- [ D_MD5, D_SHA1, D_SHA224, D_SHA256, D_SHA384, D_SHA512
                   , D_SHA512_224, D_SHA512_256
                   , D_SHA3_224, D_SHA3_256, D_SHA3_384, D_SHA3_512
                   , D_RIPEMD160
                   , D_BLAKE2B512
                   ]
          ]
      ]
    roundtrip env sspec = do
      let label = show sspec
      sig <- roundtripSigOn env "msg" sspec
      sig2 <- expectOk ("resign " ++ label) =<< sign env sspec key32 "msg"
      assertEqual ("deterministic " ++ label) sig sig2

-- ---------------------------------------------------------------------------
-- ECDH agreement
-- ---------------------------------------------------------------------------

-- | Agreements replay deterministically at the 72-byte max width and
-- stay domain-separated across bases, peers, and the cofactor bit.
-- Opaque key bytes are served (no key parsing in synthetic).
caseEcdh :: IO ()
caseEcdh = withSynth "11" $ \env -> do
  let peer = KeyBytes "peer-public-bytes-0123456789abcdef"
      other = KeyBytes "other-peer-bytes-0123456789abcdef"
  s1 <- expectOk "derive" =<< ecdhDerive env EcdhPlain key32 peer
  assertEqual "max width" synthEcdhWidth (BS.length s1)
  s2 <- expectOk "rederive" =<< ecdhDerive env EcdhPlain key32 peer
  assertEqual "deterministic" s1 s2
  sPeer <- expectOk "other peer" =<< ecdhDerive env EcdhPlain key32 other
  assertBool "peers separated" (s1 /= sPeer)
  sBase <- expectOk "other base" =<< ecdhDerive env EcdhPlain otherKey32 peer
  assertBool "bases separated" (s1 /= sBase)
  sCof <- expectOk "cofactor" =<< ecdhDerive env EcdhCofactor key32 peer
  assertBool "cofactor separated" (s1 /= sCof)
  assertEqual "cofactor width" synthEcdhWidth (BS.length sCof)
  sDer <- expectOk "der halves served" =<<
    ecdhDerive env EcdhPlain (KeyDer "priv-half") (KeyDer "pub-half")
  assertEqual "der width" synthEcdhWidth (BS.length sDer)
  -- Keygen: opaque Montgomery pairs mint per curve, halves derive.
  (mpriv, mpub) <- expectOk "montgomery keygen" =<<
    generateKey env (GenXDHKeypair "X25519")
  mpubB <- case mpub of
    Just p -> pure p
    Nothing -> assertFailure "keygen must mint a pair" >> undefined
  sM <- expectOk "genkey derive" =<< ecdhDerive env EcdhPlain mpriv mpubB
  assertEqual "genkey width" synthEcdhWidth (BS.length sM)
  expectUnsupported "off-set curve refused" =<<
    generateKey env (GenXDHKeypair "P-256")

-- | Agreements replay deterministically at the 512-byte max width
-- and stay domain-separated across bases and peers (no cofactor
-- dimension: both DH rows agree identically). Opaque key bytes
-- are served (no key parsing in synthetic).
caseDh :: IO ()
caseDh = withSynth "11" $ \env -> do
  let peer = KeyBytes "peer-public-value-0123456789abcdef"
      other = KeyBytes "other-peer-value-0123456789abcdef"
  s1 <- expectOk "derive" =<< dhDerive env DhPlain key32 peer
  assertEqual "max width" synthDhWidth (BS.length s1)
  s2 <- expectOk "rederive" =<< dhDerive env DhPlain key32 peer
  assertEqual "deterministic" s1 s2
  sPeer <- expectOk "other peer" =<< dhDerive env DhPlain key32 other
  assertBool "peers separated" (s1 /= sPeer)
  sBase <- expectOk "other base" =<< dhDerive env DhPlain otherKey32 peer
  assertBool "bases separated" (s1 /= sBase)
  sDer <- expectOk "der halves served" =<<
    dhDerive env DhPlain (KeyDer "priv-half") (KeyDer "pub-half")
  assertEqual "der width" synthDhWidth (BS.length sDer)
  -- Keygen: opaque pairs mint from domain DER, halves derive.
  (kpriv, mpub) <- expectOk "keygen" =<< generateKey env (GenDHKeypair "domain-der")
  kpub <- case mpub of
    Just p -> pure p
    Nothing -> assertFailure "keygen must mint a pair" >> undefined
  sK <- expectOk "genkey derive" =<< dhDerive env DhPlain kpriv kpub
  assertEqual "genkey width" synthDhWidth (BS.length sK)

-- ---------------------------------------------------------------------------
-- CMAC composition
-- ---------------------------------------------------------------------------

-- | CMAC through the driver over synthetic ECB: deterministic tags at
-- full block width, GENERAL truncation is the prefix, keys/messages
-- separate, verify verdicts, and off-geometry triples refuse typed.
caseCmac :: IO ()
caseCmac = withSynth "11" $ \env -> do
  let aesMech = MechanismId 0x108a
      aesGen = MechanismId 0x108b
      d3Mech = MechanismId 0x138
      d3Gen = MechanismId 0x137
      kOid = ObjectId 51
      badOid = ObjectId 52
      d3Oid = ObjectId 53
      shortOid = ObjectId 54
      res oid
        | oid == kOid = Just key32
        | oid == badOid = Just otherKey32
        | oid == d3Oid = Just des3Key24
        | oid == shortOid = Just (KeyBytes "fifteen bytes!!")
        | otherwise = Nothing
      signAs mech oid params msg =
        runEffect env res (FxSign mech (Just oid) params msg) >>= expectBytes
  t1 <- signAs aesMech kOid BS.empty "hello cmac world, hello!"
  assertEqual "aes full width" 16 (BS.length t1)
  t2 <- signAs aesMech kOid BS.empty "hello cmac world, hello!"
  assertEqual "deterministic" t1 t2
  tOther <- signAs aesMech badOid BS.empty "hello cmac world, hello!"
  assertBool "keys separated" (t1 /= tOther)
  tMsg <- signAs aesMech kOid BS.empty "hello cmac world, hello?"
  assertBool "messages separated" (t1 /= tMsg)
  tEmpty <- signAs aesMech kOid BS.empty BS.empty
  assertEqual "empty width" 16 (BS.length tEmpty)
  -- GENERAL truncation is the tag prefix; bounds enforced.
  g8 <- signAs aesGen kOid (encodeMacGeneral 8) "hello cmac world, hello!"
  assertEqual "truncation is the prefix" (BS.take 8 t1) g8
  vGen <- runEffect env res (FxVerify aesGen (Just kOid) (encodeMacGeneral 8)
    "hello cmac world, hello!" g8)
  assertEqual "general verifies" (GotValid True) vGen
  badLen <- runEffect env res (FxSign aesGen (Just kOid) (encodeMacGeneral 17)
    "hello cmac world, hello!")
  case badLen of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)
  -- Verify verdicts.
  vGood <- runEffect env res (FxVerify aesMech (Just kOid) BS.empty
    "hello cmac world, hello!" t1)
  assertEqual "verifies" (GotValid True) vGood
  vBad <- runEffect env res (FxVerify aesMech (Just kOid) BS.empty
    "hello cmac world, hello!" (BS.map (255 -) t1))
  assertEqual "tamper rejects" (GotValid False) vBad
  vKey <- runEffect env res (FxVerify aesMech (Just badOid) BS.empty
    "hello cmac world, hello!" t1)
  assertEqual "wrong key rejects" (GotValid False) vKey
  -- Off-geometry triples refuse typed.
  badParams <- runEffect env res (FxSign aesMech (Just kOid) "x"
    "hello cmac world, hello!")
  case badParams of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)
  badKey <- runEffect env res (FxSign aesMech (Just shortOid) BS.empty
    "hello cmac world, hello!")
  case badKey of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)
  -- 3DES path at the 8-byte width, GENERAL capped at 8.
  d1 <- signAs d3Mech d3Oid BS.empty "twenty bytes of input!!"
  assertEqual "des3 width" 8 (BS.length d1)
  dg <- signAs d3Gen d3Oid (encodeMacGeneral 8) "twenty bytes of input!!"
  assertEqual "des3 full trunc" d1 dg
  dg9 <- runEffect env res (FxSign d3Gen (Just d3Oid) (encodeMacGeneral 9)
    "twenty bytes of input!!")
  case dg9 of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)

-- | 3DES-MAC through the driver over synthetic ECB:
-- deterministic 4-byte half-block tags on the plain row,
-- GENERAL truncation is the prefix, keys/messages separate,
-- verify verdicts, and off-geometry triples refuse typed.
caseDes3mac :: IO ()
caseDes3mac = withSynth "11" $ \env -> do
  let macMech = MechanismId 0x134
      macGen = MechanismId 0x135
      kOid = ObjectId 55
      badOid = ObjectId 56
      k2Oid = ObjectId 57
      shortOid = ObjectId 58
      res oid
        | oid == kOid = Just des3Key24
        | oid == badOid = Just des3Key24b
        | oid == k2Oid = Just des3Key16
        | oid == shortOid = Just (KeyBytes "fifteen bytes!!")
        | otherwise = Nothing
      signAs mech oid params body =
        runEffect env res (FxSign mech (Just oid) params body) >>= expectBytes
      msg = "twenty bytes of input!!"
  t1 <- signAs macMech kOid BS.empty msg
  assertEqual "plain half width" 4 (BS.length t1)
  t2 <- signAs macMech kOid BS.empty msg
  assertEqual "deterministic" t1 t2
  tOther <- signAs macMech badOid BS.empty msg
  assertBool "keys separated" (t1 /= tOther)
  tMsg <- signAs macMech kOid BS.empty "?wenty bytes of input!!"
  assertBool "messages separated" (t1 /= tMsg)
  tEmpty <- signAs macMech kOid BS.empty BS.empty
  assertEqual "empty width" 4 (BS.length tEmpty)
  -- GENERAL truncation is the tag prefix; bounds enforced.
  g8 <- signAs macGen kOid (encodeMacGeneral 8) msg
  assertEqual "truncation width" 8 (BS.length g8)
  assertEqual "half is the prefix" t1 (BS.take 4 g8)
  vGen <- runEffect env res (FxVerify macGen (Just kOid) (encodeMacGeneral 8)
    msg g8)
  assertEqual "general verifies" (GotValid True) vGen
  badLen <- runEffect env res (FxSign macGen (Just kOid) (encodeMacGeneral 9)
    msg)
  case badLen of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)
  -- Verify verdicts.
  vGood <- runEffect env res (FxVerify macMech (Just kOid) BS.empty msg t1)
  assertEqual "verifies" (GotValid True) vGood
  vBad <- runEffect env res (FxVerify macMech (Just kOid) BS.empty msg
    (BS.map (255 -) t1))
  assertEqual "tamper rejects" (GotValid False) vBad
  vKey <- runEffect env res (FxVerify macMech (Just badOid) BS.empty msg t1)
  assertEqual "wrong key rejects" (GotValid False) vKey
  -- Off-geometry triples refuse typed.
  badParams <- runEffect env res (FxSign macMech (Just kOid) "x" msg)
  case badParams of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)
  badKey <- runEffect env res (FxSign macMech (Just shortOid) BS.empty msg)
  case badKey of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)
  -- Two-key path serves at the half width.
  tagHalf <- signAs macMech k2Oid BS.empty msg
  assertEqual "two-key width" 4 (BS.length tagHalf)

-- | CBC-MAC through the driver over synthetic ECB: deterministic
-- 8-byte half-block tags on the plain rows, GENERAL truncation is
-- the prefix, keys/messages/ciphers separate, verify verdicts,
-- and off-geometry triples refuse typed.
caseCbcMac :: IO ()
caseCbcMac = withSynth "11" $ \env -> do
  let aesMech = MechanismId 0x1083
      aesGen = MechanismId 0x1084
      ariaMech = MechanismId 0x563
      camMech = MechanismId 0x553
      kOid = ObjectId 61
      badOid = ObjectId 62
      k16Oid = ObjectId 63
      shortOid = ObjectId 64
      res oid
        | oid == kOid = Just key32
        | oid == badOid = Just otherKey32
        | oid == k16Oid = Just (KeyBytes "0123456789abcdef")
        | oid == shortOid = Just (KeyBytes "fifteen bytes!!")
        | otherwise = Nothing
      signAs mech oid params body =
        runEffect env res (FxSign mech (Just oid) params body) >>= expectBytes
      -- Three blocks: the synthetic XOR-stream keystream cancels at
      -- even block counts (e2 = m1^m2), so separation needs odd.
      msg = "0123456789abcdef0123456789abcdef0123456789abcdef"
  t1 <- signAs aesMech kOid BS.empty msg
  assertEqual "plain half width" 8 (BS.length t1)
  t2 <- signAs aesMech kOid BS.empty msg
  assertEqual "deterministic" t1 t2
  tOther <- signAs aesMech badOid BS.empty msg
  assertBool "keys separated" (t1 /= tOther)
  tMsg <- signAs aesMech kOid BS.empty "1123456789abcdef0123456789abcdef0123456789abcdef"
  assertBool "messages separated" (t1 /= tMsg)
  tAria <- signAs ariaMech kOid BS.empty msg
  assertBool "ciphers separated" (t1 /= tAria)
  tCam <- signAs camMech kOid BS.empty msg
  assertBool "camellia separated" (t1 /= tCam)
  tEmpty <- signAs aesMech kOid BS.empty BS.empty
  assertEqual "empty width" 8 (BS.length tEmpty)
  -- GENERAL truncation is the tag prefix; bounds enforced.
  g16 <- signAs aesGen kOid (encodeMacGeneral 16) msg
  assertEqual "truncation width" 16 (BS.length g16)
  assertEqual "half is the prefix" t1 (BS.take 8 g16)
  vGen <- runEffect env res (FxVerify aesGen (Just kOid) (encodeMacGeneral 16)
    msg g16)
  assertEqual "general verifies" (GotValid True) vGen
  badLen <- runEffect env res (FxSign aesGen (Just kOid) (encodeMacGeneral 17)
    msg)
  case badLen of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)
  -- Verify verdicts.
  vGood <- runEffect env res (FxVerify aesMech (Just kOid) BS.empty msg t1)
  assertEqual "verifies" (GotValid True) vGood
  vBad <- runEffect env res (FxVerify aesMech (Just kOid) BS.empty msg
    (BS.map (255 -) t1))
  assertEqual "tamper rejects" (GotValid False) vBad
  -- Off-geometry triples refuse typed; 128-bit keys serve.
  badParams <- runEffect env res (FxSign aesMech (Just kOid) "x" msg)
  case badParams of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)
  badKey <- runEffect env res (FxSign aesMech (Just shortOid) BS.empty msg)
  case badKey of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)
  tag16 <- signAs aesMech k16Oid BS.empty msg
  assertEqual "128-bit width" 8 (BS.length tag16)

-- | XCBC-MAC through the driver over synthetic AES-128-ECB:
-- deterministic 16-byte tags (12 for _96), keys/messages
-- separate, verify verdicts, and 192\/256-bit keys plus
-- non-empty params refuse typed (XCBC is 128-bit-only).
caseXcbc :: IO ()
caseXcbc = withSynth "11" $ \env -> do
  let xcbcMech = MechanismId 0x108c
      xcbc96 = MechanismId 0x108d
      kOid = ObjectId 61
      badOid = ObjectId 62
      k32Oid = ObjectId 63
      res oid
        | oid == kOid = Just (KeyBytes "0123456789abcdef")
        | oid == badOid = Just (KeyBytes "fedcba9876543210")
        | oid == k32Oid = Just key32
        | otherwise = Nothing
      signAs mech oid params body =
        runEffect env res (FxSign mech (Just oid) params body) >>= expectBytes
      msg = "thirty-two bytes of input here!!"
  t1 <- signAs xcbcMech kOid BS.empty msg
  assertEqual "plain width" 16 (BS.length t1)
  t2 <- signAs xcbcMech kOid BS.empty msg
  assertEqual "deterministic" t1 t2
  tOther <- signAs xcbcMech badOid BS.empty msg
  assertBool "keys separated" (t1 /= tOther)
  tMsg <- signAs xcbcMech kOid BS.empty "thirty-two bytes of input here!?"
  assertBool "messages separated" (t1 /= tMsg)
  n12 <- signAs xcbc96 kOid BS.empty msg
  assertEqual "96 width" 12 (BS.length n12)
  assertEqual "96 is the prefix" n12 (BS.take 12 t1)
  v96 <- runEffect env res (FxVerify xcbc96 (Just kOid) BS.empty msg n12)
  assertEqual "96 verifies" (GotValid True) v96
  -- Verify verdicts.
  vGood <- runEffect env res (FxVerify xcbcMech (Just kOid) BS.empty msg t1)
  assertEqual "verifies" (GotValid True) vGood
  vBad <- runEffect env res (FxVerify xcbcMech (Just kOid) BS.empty msg
    (BS.map (255 -) t1))
  assertEqual "tamper rejects" (GotValid False) vBad
  -- 256-bit keys and non-empty params refuse typed.
  badLen <- runEffect env res (FxSign xcbcMech (Just k32Oid) BS.empty msg)
  case badLen of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)
  badParams <- runEffect env res (FxSign xcbcMech (Just kOid) "x" msg)
  case badParams of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)

-- | GMAC through the driver over synthetic AES-GCM: the message
-- travels as AAD with empty plaintext, deterministic 16-byte
-- tags, keys/messages/IVs separate, verify verdicts, and
-- off-geometry triples refuse typed.
caseGmac :: IO ()
caseGmac = withSynth "11" $ \env -> do
  let gmacMech = MechanismId 0x108e
      kOid = ObjectId 61
      badOid = ObjectId 62
      shortOid = ObjectId 63
      res oid
        | oid == kOid = Just key32
        | oid == badOid = Just otherKey32
        | oid == shortOid = Just (KeyBytes "fifteen bytes!!")
        | otherwise = Nothing
      nonce = "0123456789ab"
      good = encodeGcmParams nonce BS.empty 16
      signAs oid params body =
        runEffect env res (FxSign gmacMech (Just oid) params body) >>= expectBytes
      msg = "gmac message bytes"
  t1 <- signAs kOid good msg
  assertEqual "tag width" 16 (BS.length t1)
  t2 <- signAs kOid good msg
  assertEqual "deterministic" t1 t2
  tOther <- signAs badOid good msg
  assertBool "keys separated" (t1 /= tOther)
  tMsg <- signAs kOid good "gmac message bytez"
  assertBool "messages separated" (t1 /= tMsg)
  tIv <- signAs kOid (encodeGcmParams "0123456789ac" BS.empty 16) msg
  assertBool "ivs separated" (t1 /= tIv)
  t4 <- signAs kOid (encodeGcmParams nonce BS.empty 4) msg
  assertEqual "truncated width" 4 (BS.length t4)
  -- Verify verdicts.
  vGood <- runEffect env res (FxVerify gmacMech (Just kOid) good msg t1)
  assertEqual "verifies" (GotValid True) vGood
  vBad <- runEffect env res (FxVerify gmacMech (Just kOid) good msg
    (BS.map (255 -) t1))
  assertEqual "tamper rejects" (GotValid False) vBad
  -- Off-geometry triples refuse typed.
  badKey <- runEffect env res (FxSign gmacMech (Just shortOid) good msg)
  case badKey of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)
  badParams <- runEffect env res (FxSign gmacMech (Just kOid) BS.empty msg)
  case badParams of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)
  badTag <- runEffect env res
    (FxSign gmacMech (Just kOid) (encodeGcmParams nonce BS.empty 5) msg)
  case badTag of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)

-- ---------------------------------------------------------------------------
-- KDF constructions
-- ---------------------------------------------------------------------------

-- | PBKDF2 and SHA-KD through the driver over synthetic digests:
-- deterministic output, separated across passwords/salts/params,
-- truncation is the prefix, per-row widths, and typed refusals.
caseKdf :: IO ()
caseKdf = withSynth "11" $ \env -> do
  let pbkd2 = MechanismId 0x3b0
      sha256kd = MechanismId 0x393
      pwOid = ObjectId 71
      otherOid = ObjectId 72
      res oid
        | oid == pwOid = Just (KeyBytes "password")
        | oid == otherOid = Just (KeyBytes "otherpass")
        | otherwise = Nothing
      derive oid mech params outLen =
        runEffect env res (FxDerive mech (Just oid) Nothing params BS.empty outLen)
          >>= expectBytes
      prfSha256 = 4
  d1 <- derive pwOid pbkd2 (encodePbkd2Params prfSha256 2 "salt" BS.empty) 32
  assertEqual "dk length" 32 (BS.length d1)
  d2 <- derive pwOid pbkd2 (encodePbkd2Params prfSha256 2 "salt" BS.empty) 32
  assertEqual "deterministic" d1 d2
  dSalt <- derive pwOid pbkd2 (encodePbkd2Params prfSha256 2 "pepper" BS.empty) 32
  assertBool "salts separated" (d1 /= dSalt)
  dPw <- derive otherOid pbkd2 (encodePbkd2Params prfSha256 2 "salt" BS.empty) 32
  assertBool "passwords separated" (d1 /= dPw)
  dIt <- derive pwOid pbkd2 (encodePbkd2Params prfSha256 3 "salt" BS.empty) 32
  assertBool "iterations separated" (d1 /= dIt)
  dPrf <- derive pwOid pbkd2 (encodePbkd2Params 6 2 "salt" BS.empty) 32
  assertBool "prfs separated" (d1 /= dPrf)
  dBig <- derive pwOid pbkd2 (encodePbkd2Params prfSha256 2 "salt" BS.empty) 48
  assertEqual "multi-block prefix" d1 (BS.take 32 dBig)
  trunc16 <- derive pwOid pbkd2 (encodePbkd2Params prfSha256 2 "salt" BS.empty) 16
  assertEqual "truncation prefix" (BS.take 16 d1) trunc16
  -- SHA-KD rows at digest width.
  s32 <- derive pwOid sha256kd BS.empty 32
  assertEqual "sha256 width" 32 (BS.length s32)
  s20 <- derive pwOid (MechanismId 0x392) BS.empty 20
  assertEqual "sha1 width" 20 (BS.length s20)
  u28 <- derive pwOid (MechanismId 0x4b) BS.empty 28
  assertEqual "sha512/224 width" 28 (BS.length u28)
  -- Typed refusals.
  badPrf <- runEffect env res
    (FxDerive pbkd2 (Just pwOid) Nothing (encodePbkd2Params 99 1 "s" BS.empty) BS.empty 32)
  case badPrf of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)
  badLen <- runEffect env res
    (FxDerive sha256kd (Just pwOid) Nothing BS.empty BS.empty 33)
  case badLen of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)
  badInfo <- runEffect env res
    (FxDerive sha256kd (Just pwOid) Nothing BS.empty "x" 32)
  case badInfo of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)

-- | TLS-PRF through the driver over synthetic HMAC-MD5\/SHA-1:
-- deterministic output, separated across secrets\/labels\/seeds,
-- truncation is the prefix, even and odd secrets both serve, and
-- typed refusals. (The synthetic MAC stream differs from real HMAC
-- by design; exact KAT bytes live on the real backend.)
caseTlsPrf :: IO ()
caseTlsPrf = withSynth "11" $ \env -> do
  let tlsPrf = MechanismId 0x378
      secOid = ObjectId 74
      oddOid = ObjectId 75
      res oid
        | oid == secOid = Just (KeyBytes (BS.pack [0 .. 47]))
        | oid == oddOid = Just (KeyBytes (BS.pack [0 .. 46]))
        | otherwise = Nothing
      deriveAs oid frame outLen =
        runEffect env res (FxDerive tlsPrf (Just oid) Nothing frame BS.empty outLen)
          >>= expectBytes
      params = encodeTlsPrfParams "test label" "0123456789abcdef"
  d1 <- deriveAs secOid params 48
  assertEqual "output length" 48 (BS.length d1)
  d2 <- deriveAs secOid params 48
  assertEqual "deterministic" d1 d2
  dOdd <- deriveAs oddOid params 48
  assertBool "secrets separated" (d1 /= dOdd)
  dLab <- deriveAs secOid (encodeTlsPrfParams "other label" "0123456789abcdef") 48
  assertBool "labels separated" (d1 /= dLab)
  dSeed <- deriveAs secOid (encodeTlsPrfParams "test label" "0123456789abcdee") 48
  assertBool "seeds separated" (d1 /= dSeed)
  trunc16 <- deriveAs secOid params 16
  assertEqual "truncation prefix" (BS.take 16 d1) trunc16
  dBig <- deriveAs secOid params 64
  assertEqual "multi-block prefix" d1 (BS.take 48 dBig)
  -- Typed refusals.
  badParams <- runEffect env res
    (FxDerive tlsPrf (Just secOid) Nothing "junk" BS.empty 48)
  case badParams of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)
  badInfo <- runEffect env res
    (FxDerive tlsPrf (Just secOid) Nothing params "x" 48)
  case badInfo of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)
  badLen <- runEffect env res
    (FxDerive tlsPrf (Just secOid) Nothing params BS.empty 0)
  case badLen of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)

-- | SP 800-108 through the driver over synthetic HMAC-SHA256:
-- deterministic output, separated across modes, secrets, fixed
-- inputs, and feedback IVs, the derived length binds the output
-- (the DKM length rides the PRF input, so shorter derivations
-- are not prefixes of longer ones), and typed refusals. (The
-- synthetic MAC stream differs from real HMAC by design; exact
-- KAT bytes live on the real backend.)
caseSp800 :: IO ()
caseSp800 = withSynth "11" $ \env -> do
  let ctr = MechanismId 0x3ac
      fb = MechanismId 0x3ad
      dp = MechanismId 0x3ae
      secOid = ObjectId 74
      oddOid = ObjectId 75
      res oid
        | oid == secOid = Just (KeyBytes (BS.pack [0 .. 47]))
        | oid == oddOid = Just (KeyBytes (BS.pack [0 .. 46]))
        | otherwise = Nothing
      fixed = "SP800-108 test label" <> "\x00" <> "SP800-108 test context"
      frame iv = sp800Frame 4 32 32 iv fixed
      chained iv = sp800Frame 4 0 32 iv fixed
      deriveAs mech oid params outLen =
        runEffect env res (FxDerive mech (Just oid) Nothing params BS.empty outLen)
          >>= expectBytes
      expectFailed label fx = do
        r <- runEffect env res fx
        case r of
          GotCryptoError (CryptoFailed _) -> pure ()
          other -> assertFailure ("expected Failed " ++ label ++ ", got: " ++ show other)
  c1 <- deriveAs ctr secOid (frame BS.empty) 48
  assertEqual "output length" 48 (BS.length c1)
  c2 <- deriveAs ctr secOid (frame BS.empty) 48
  assertEqual "deterministic" c1 c2
  f1 <- deriveAs fb secOid (chained BS.empty) 48
  p1 <- deriveAs dp secOid (chained BS.empty) 48
  assertBool "modes separated" (c1 /= f1 && c1 /= p1 && f1 /= p1)
  cOdd <- deriveAs ctr oddOid (frame BS.empty) 48
  assertBool "secrets separated" (c1 /= cOdd)
  cFix <- deriveAs ctr secOid (sp800Frame 4 32 32 BS.empty "other fixed") 48
  assertBool "fixed inputs separated" (c1 /= cFix)
  fIv <- deriveAs fb secOid (chained (BS.pack [0 .. 15])) 48
  assertBool "feedback ivs separated" (f1 /= fIv)
  s16a <- deriveAs ctr secOid (frame BS.empty) 16
  s16b <- deriveAs ctr secOid (frame BS.empty) 16
  assertEqual "deterministic at 16" s16a s16b
  assertBool "length binds the output" (s16a /= BS.take 16 c1)
  -- Typed refusals.
  expectFailed "junk params"
    (FxDerive ctr (Just secOid) Nothing "junk" BS.empty 48)
  expectFailed "info string"
    (FxDerive ctr (Just secOid) Nothing (frame BS.empty) "x" 48)
  expectFailed "zero length"
    (FxDerive ctr (Just secOid) Nothing (frame BS.empty) BS.empty 0)
  expectFailed "over ceiling"
    (FxDerive ctr (Just secOid) Nothing (frame BS.empty) BS.empty (maxSp800Total + 1))
  expectFailed "counter does not fit"
    (FxDerive ctr (Just secOid) Nothing (sp800Frame 4 8 32 BS.empty fixed) BS.empty 8192)

-- | TLS-KDF through the driver over synthetic HMAC: deterministic
-- output, separated across rows, secrets, labels, seeds, and the
-- RFC 5705 context, and typed refusals. (The synthetic MAC
-- stream differs from real HMAC by design; exact KAT bytes live
-- on the real backend.)
caseTlsKdf :: IO ()
caseTlsKdf = withSynth "11" $ \env -> do
  let m10 = MechanismId 0x375
      m12 = MechanismId 0x3e0
      ext = MechanismId 0x56
      kdf = MechanismId 0x3d9
      gen = MechanismId 0x3e5
      secOid = ObjectId 74
      oddOid = ObjectId 75
      res oid
        | oid == secOid = Just (KeyBytes (BS.pack [0 .. 47]))
        | oid == oddOid = Just (KeyBytes (BS.pack [0 .. 46]))
        | otherwise = Nothing
      seed64 = BS.pack [0 .. 63]
      sess32 = BS.pack [0 .. 31]
      f10 = encodeTlsKdfParams 0 "master secret" seed64 BS.empty
      f12 = encodeTlsKdfParams 4 "master secret" seed64 BS.empty
      fExt = encodeTlsKdfParams 4 "extended master secret" sess32 BS.empty
      fKdf = encodeTlsKdfParams 4 "key expansion" seed64 BS.empty
      fGen = encodeTlsKdfParams 0 "key expansion" seed64 BS.empty
      deriveAs mech oid params outLen =
        runEffect env res (FxDerive mech (Just oid) Nothing params BS.empty outLen)
          >>= expectBytes
      expectFailed label fx = do
        r <- runEffect env res fx
        case r of
          GotCryptoError (CryptoFailed _) -> pure ()
          other -> assertFailure ("expected Failed " ++ label ++ ", got: " ++ show other)
  a1 <- deriveAs m10 secOid f10 48
  assertEqual "output length" 48 (BS.length a1)
  a2 <- deriveAs m10 secOid f10 48
  assertEqual "deterministic" a1 a2
  b1 <- deriveAs m12 secOid f12 48
  e1 <- deriveAs ext secOid fExt 48
  k1 <- deriveAs kdf secOid fKdf 32
  g1 <- deriveAs gen secOid fGen 32
  assertBool "rows separated"
    (a1 /= b1 && a1 /= e1 && BS.take 32 a1 /= k1 && b1 /= e1 && k1 /= g1)
  cOdd <- deriveAs m10 oddOid f10 48
  assertBool "secrets separated" (a1 /= cOdd)
  cLab <- deriveAs kdf secOid (encodeTlsKdfParams 4 "other label" seed64 BS.empty) 32
  assertBool "labels separated" (k1 /= cLab)
  cCtx <- deriveAs kdf secOid (encodeTlsKdfParams 4 "key expansion" seed64 "ctx") 32
  assertBool "contexts separated" (k1 /= cCtx)
  -- Typed refusals.
  expectFailed "junk params"
    (FxDerive m10 (Just secOid) Nothing "junk" BS.empty 48)
  expectFailed "info string"
    (FxDerive m10 (Just secOid) Nothing f10 "x" 48)
  expectFailed "zero length"
    (FxDerive m10 (Just secOid) Nothing f10 BS.empty 0)
  expectFailed "over ceiling"
    (FxDerive m10 (Just secOid) Nothing f10 BS.empty (maxTlsKdfOutput + 1))
  expectFailed "wrong-row frame"
    (FxDerive m10 (Just secOid) Nothing f12 BS.empty 48)

caseIke :: IO ()
caseIke = withSynth "11" $ \env -> do
  let plus = MechanismId 0x402e
      prf = MechanismId 0x402f
      ike1 = MechanismId 0x4030
      ext = MechanismId 0x4031
      secOid = ObjectId 74
      auxOid = ObjectId 76
      oddOid = ObjectId 75
      res oid
        | oid == secOid = Just (KeyBytes (BS.pack [0 .. 31]))
        | oid == auxOid = Just (KeyBytes (BS.pack [32 .. 63]))
        | oid == oddOid = Just (KeyBytes (BS.pack [0 .. 30]))
        | otherwise = Nothing
      ni = BS.pack (replicate 16 1)
      nr = BS.pack (replicate 16 2)
      seed32 = ni <> nr
      fPlus = encodeIkeParams 4 0 0 0 seed32 BS.empty 0
      fPrf = encodeIkeParams 4 1 0 0 ni nr 0
      fIke1 = encodeIkeParams 4 0 7 405 ni nr 0
      fExt = encodeIkeParams 4 0 0 405 seed32 BS.empty 0
      deriveAs mech oid mAux params outLen =
        runEffect env res (FxDerive mech (Just oid) mAux params BS.empty outLen)
          >>= expectBytes
      expectFailed label fx = do
        r <- runEffect env res fx
        case r of
          GotCryptoError (CryptoFailed _) -> pure ()
          other -> assertFailure ("expected Failed " ++ label ++ ", got: " ++ show other)
  a1 <- deriveAs plus secOid Nothing fPlus 32
  assertEqual "output length" 32 (BS.length a1)
  a2 <- deriveAs plus secOid Nothing fPlus 32
  assertEqual "deterministic" a1 a2
  b1 <- deriveAs prf secOid Nothing fPrf 32
  c1 <- deriveAs ike1 secOid (Just auxOid) fIke1 32
  e1 <- deriveAs ext secOid (Just auxOid) fExt 32
  assertBool "rows separated" (a1 /= b1 && a1 /= c1 && a1 /= e1 && b1 /= c1 && c1 /= e1)
  cOdd <- deriveAs plus oddOid Nothing fPlus 32
  assertBool "secrets separated" (a1 /= cOdd)
  cSeed <- deriveAs plus secOid Nothing (encodeIkeParams 4 0 0 0 (BS.pack [9 .. 40]) BS.empty 0) 32
  assertBool "seeds separated" (a1 /= cSeed)
  cOrd <- deriveAs prf secOid Nothing (encodeIkeParams 4 0 0 0 ni nr 0) 32
  assertBool "role order separated" (b1 /= cOrd)
  cNum <- deriveAs ike1 secOid (Just auxOid) (encodeIkeParams 4 0 8 405 ni nr 0) 32
  assertBool "key numbers separated" (c1 /= cNum)
  -- Typed refusals.
  expectFailed "junk params"
    (FxDerive plus (Just secOid) Nothing "junk" BS.empty 32)
  expectFailed "info string"
    (FxDerive plus (Just secOid) Nothing fPlus "x" 32)
  expectFailed "zero length"
    (FxDerive plus (Just secOid) Nothing fPlus BS.empty 0)
  expectFailed "over ceiling"
    (FxDerive plus (Just secOid) Nothing fPlus BS.empty (maxIkeOutput + 1))
  expectFailed "wrong-row frame"
    (FxDerive ike1 (Just secOid) (Just auxOid) fPlus BS.empty 32)
  expectFailed "counter cap"
    (FxDerive plus (Just secOid) Nothing fPlus BS.empty 8161)

caseIke2 :: IO ()
caseIke2 = withSynth "11" $ \env -> do
  let multi = MechanismId 0x54
      secOid = ObjectId 74
      auxOid = ObjectId 76
      oddOid = ObjectId 75
      res oid
        | oid == secOid = Just (KeyBytes (BS.pack [0 .. 31]))
        | oid == auxOid = Just (KeyBytes (BS.pack [32 .. 63]))
        | oid == oddOid = Just (KeyBytes (BS.pack [0 .. 30]))
        | otherwise = Nothing
      ni = BS.pack (replicate 16 1)
      nr = BS.pack (replicate 16 2)
      sks = [auxOid, oddOid]
      fPrf = encodeIke2MultiParams 4 False [405, 406] ni nr
      fPlus = encodeIke2MultiParams 4 True [405, 406] ni nr
      deriveAs params sks' outLen =
        runEffect env res (FxDeriveMulti multi (Just secOid) sks' params BS.empty outLen)
          >>= expectBytes
      expectFailed label fx = do
        r <- runEffect env res fx
        case r of
          GotCryptoError (CryptoFailed _) -> pure ()
          other -> assertFailure ("expected Failed " ++ label ++ ", got: " ++ show other)
  a1 <- deriveAs fPrf sks 32
  assertEqual "output length" 32 (BS.length a1)
  a2 <- deriveAs fPrf sks 32
  assertEqual "deterministic" a1 a2
  p1 <- deriveAs fPlus sks 48
  assertBool "modes separated" (BS.take 32 p1 /= a1)
  cOrd <- deriveAs fPrf [oddOid, auxOid] 32
  assertBool "sk order separated" (a1 /= cOrd)
  cOne <- deriveAs (encodeIke2MultiParams 4 False [405] ni nr) [auxOid] 32
  assertBool "sk count separated" (a1 /= cOne)
  cSeed <- deriveAs (encodeIke2MultiParams 4 False [405, 406] (BS.pack [9 .. 24]) nr) sks 32
  assertBool "nonces separated" (a1 /= cSeed)
  -- Typed refusals.
  expectFailed "junk params"
    (FxDeriveMulti multi (Just secOid) sks "junk" BS.empty 32)
  expectFailed "info string"
    (FxDeriveMulti multi (Just secOid) sks fPrf "x" 32)
  expectFailed "zero length"
    (FxDeriveMulti multi (Just secOid) sks fPrf BS.empty 0)
  expectFailed "over width"
    (FxDeriveMulti multi (Just secOid) sks fPrf BS.empty 33)
  expectFailed "counter cap"
    (FxDeriveMulti multi (Just secOid) sks fPlus BS.empty 8161)
  expectFailed "empty sk list"
    (FxDeriveMulti multi (Just secOid) [] fPrf BS.empty 32)

caseIke2Resume :: IO ()
caseIke2Resume = withSynth "11" $ \env -> do
  let resume = MechanismId 0x55
      secOid = ObjectId 74
      oddOid = ObjectId 75
      res oid
        | oid == secOid = Just (KeyBytes (BS.pack [0 .. 31]))
        | oid == oddOid = Just (KeyBytes (BS.pack [0 .. 30]))
        | otherwise = Nothing
      ni = BS.pack (replicate 16 1)
      nr = BS.pack (replicate 16 2)
      f = encodeIke2ResumeParams 4 ni nr
      deriveAs oid params outLen =
        runEffect env res (FxDerive resume (Just oid) Nothing params BS.empty outLen)
          >>= expectBytes
      expectFailed label fx = do
        r <- runEffect env res fx
        case r of
          GotCryptoError (CryptoFailed _) -> pure ()
          other -> assertFailure ("expected Failed " ++ label ++ ", got: " ++ show other)
  a1 <- deriveAs secOid f 32
  assertEqual "output length" 32 (BS.length a1)
  a2 <- deriveAs secOid f 32
  assertEqual "deterministic" a1 a2
  cKey <- deriveAs oddOid f 32
  assertBool "bases separated" (a1 /= cKey)
  cNi <- deriveAs secOid (encodeIke2ResumeParams 4 (BS.pack [9 .. 24]) nr) 32
  assertBool "nonces separated" (a1 /= cNi)
  cPrf <- deriveAs secOid (encodeIke2ResumeParams 5 ni nr) 32
  assertBool "prfs separated" (a1 /= cPrf)
  -- Typed refusals.
  expectFailed "junk params"
    (FxDerive resume (Just secOid) Nothing "junk" BS.empty 32)
  expectFailed "info string"
    (FxDerive resume (Just secOid) Nothing f "x" 32)
  expectFailed "zero length"
    (FxDerive resume (Just secOid) Nothing f BS.empty 0)
  expectFailed "over width"
    (FxDerive resume (Just secOid) Nothing f BS.empty 33)

caseMuGen :: IO ()
caseMuGen = withSynth "11" $ \env -> do
  let muMech = MechanismId 0x403b
      pubOid = ObjectId 74
      -- Well-formed ML-DSA-44 SPKIs with distinct raw keys.
      oid44 = BS.pack [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11]
      spkiA = mldsaPublicDer oid44 (BS.pack [0 .. 255] <> BS.replicate (1312 - 256) 1)
      spkiB = mldsaPublicDer oid44 (BS.pack [0 .. 255] <> BS.replicate (1312 - 256) 2)
      res oid
        | oid == pubOid = Just (KeyBytes spkiA)
        | otherwise = Nothing
      runMu mkey params input =
        runEffect env res (FxMuGen muMech mkey params input) >>= expectBytes
      muFailed label fx = do
        r <- runEffect env res fx
        case r of
          GotCryptoError (CryptoFailed _) -> pure ()
          other -> assertFailure ("expected Failed " ++ label ++ ", got: " ++ show other)
      muBadKey label fx = do
        r <- runEffect env res fx
        case r of
          GotCryptoError (CryptoBadKey _ _) -> pure ()
          other -> assertFailure ("expected BadKey " ++ label ++ ", got: " ++ show other)
      trA = BS.replicate 64 7
      trB = BS.replicate 64 8
      fTr = encodeMuParams 0 (Just trA) "ctx"
  a1 <- runMu Nothing fTr "hello"
  assertEqual "output length" 64 (BS.length a1)
  a2 <- runMu Nothing fTr "hello"
  assertEqual "deterministic" a1 a2
  cTr <- runMu Nothing (encodeMuParams 0 (Just trB) "ctx") "hello"
  assertBool "TR separated" (a1 /= cTr)
  cCtx <- runMu Nothing (encodeMuParams 0 (Just trA) "other") "hello"
  assertBool "context separated" (a1 /= cCtx)
  cMsg <- runMu Nothing fTr "goodbye"
  assertBool "message separated" (a1 /= cMsg)
  cCtxEmpty <- runMu Nothing (encodeMuParams 0 (Just trA) BS.empty) "hello"
  assertBool "empty context separated" (a1 /= cCtxEmpty)
  h1 <- runMu (Just pubOid) (encodeMuParams 405 Nothing "ctx") "hello"
  assertEqual "handle output length" 64 (BS.length h1)
  h2 <- runEffect env (const (Just (KeyBytes spkiB)))
    (FxMuGen muMech (Just pubOid) (encodeMuParams 405 Nothing "ctx") "hello")
    >>= expectBytes
  assertBool "keys separated" (h1 /= h2)
  -- Typed refusals.
  muFailed "junk params"
    (FxMuGen muMech Nothing "junk" "hello")
  muFailed "both inputs"
    (FxMuGen muMech (Just pubOid) (encodeMuParams 405 (Just trA) BS.empty) "hello")
  muBadKey "handle leg with no key"
    (FxMuGen muMech Nothing (encodeMuParams 405 Nothing BS.empty) "hello")
  muBadKey "unresolvable key"
    (FxMuGen muMech (Just (ObjectId 99)) (encodeMuParams 405 Nothing BS.empty) "hello")
  badSpki <- runEffect env (const (Just (KeyBytes "bogus")))
    (FxMuGen muMech (Just pubOid) (encodeMuParams 405 Nothing BS.empty) "hello")
  case badSpki of
    GotCryptoError (CryptoBadKey _ _) -> pure ()
    other -> assertFailure ("expected BadKey malformed SPKI, got: " ++ show other)

caseSshKdf :: IO ()
caseSshKdf = withSynth "12" $ \env -> do
  let sshMech = MechanismId 0x80535348
      secOid = ObjectId 74
      res oid
        | oid == secOid = Just (KeyBytes "shared-secret")
        | otherwise = Nothing
      runSsh k params outLen =
        runEffect env (\oid -> if oid == secOid then Just (KeyBytes k) else Nothing)
          (FxDerive sshMech (Just secOid) Nothing params BS.empty outLen) >>= expectBytes
      h = BS.pack [0xa0 .. 0xbf]
      s = BS.pack [0xc0 .. 0xdf]
      f = encodeSshKdfParams 3 3 h s
  a1 <- runSsh "shared-secret" f 32
  assertEqual "output length" 32 (BS.length a1)
  a2 <- runSsh "shared-secret" f 32
  assertEqual "deterministic" a1 a2
  cKey <- runSsh "other-secret!" f 32
  assertBool "base separated" (a1 /= cKey)
  cSel <- runSsh "shared-secret" (encodeSshKdfParams 3 4 h s) 32
  assertBool "selector separated" (a1 /= cSel)
  cHash <- runSsh "shared-secret" (encodeSshKdfParams 5 3 h s) 32
  assertBool "hash separated" (a1 /= cHash)
  cH <- runSsh "shared-secret" (encodeSshKdfParams 3 3 (BS.map (+ 1) h) s) 32
  assertBool "exchange hash separated" (a1 /= cH)
  cS <- runSsh "shared-secret" (encodeSshKdfParams 3 3 h (BS.map (+ 1) s)) 32
  assertBool "session separated" (a1 /= cS)
  e40 <- runSsh "shared-secret" f 40
  assertEqual "extension prefixes" a1 (BS.take 32 e40)
  -- Typed refusals.
  junk <- runEffect env res (FxDerive sshMech (Just secOid) Nothing "junk" BS.empty 32)
  case junk of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed ssh junk, got: " ++ show other)
  unmapped <- runEffect env res
    (FxDerive sshMech (Just secOid) Nothing (encodeSshKdfParams 0 3 h s) BS.empty 32)
  case unmapped of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed ssh unmapped, got: " ++ show other)
  nonBytes <- runEffect env (const (Just (KeyDer "der")))
    (FxDerive sshMech (Just secOid) Nothing f BS.empty 32)
  case nonBytes of
    GotCryptoError (CryptoBadKey _ _) -> pure ()
    other -> assertFailure ("expected BadKey ssh non-bytes, got: " ++ show other)

caseByteOps :: IO ()
caseByteOps = withSynth "11" $ \env -> do
  let ck = MechanismId 0x360
      cbd = MechanismId 0x362
      cdb = MechanismId 0x363
      xx = MechanismId 0x364
      xt = MechanismId 0x365
      secOid = ObjectId 74
      auxOid = ObjectId 76
      oddOid = ObjectId 75
      res oid
        | oid == secOid = Just (KeyBytes (BS.pack [0 .. 31]))
        | oid == auxOid = Just (KeyBytes (BS.pack [32 .. 63]))
        | oid == oddOid = Just (KeyBytes (BS.pack [0 .. 30]))
        | otherwise = Nothing
      d16 = BS.pack (replicate 16 1)
      xd = BS.pack (replicate 32 0x0f)
      fKey = encodeByteOpsParams 405 0 BS.empty
      fBD = encodeByteOpsParams 0 0 d16
      fXor = encodeByteOpsParams 0 0 xd
      fExt0 = encodeByteOpsParams 0 0 BS.empty
      deriveAs mech oid mAux params outLen =
        runEffect env res (FxDerive mech (Just oid) mAux params BS.empty outLen)
          >>= expectBytes
      expectFailed label fx = do
        r <- runEffect env res fx
        case r of
          GotCryptoError (CryptoFailed _) -> pure ()
          other -> assertFailure ("expected Failed " ++ label ++ ", got: " ++ show other)
      -- Byte-ops are pure byte manipulation: identical on both
      -- backends, so the synthetic case pins exact bytes too.
  a1 <- deriveAs ck secOid (Just auxOid) fKey 64
  assertEqual "concat-key bytes" (BS.pack [0 .. 63]) a1
  a2 <- deriveAs ck secOid (Just auxOid) fKey 64
  assertEqual "deterministic" a1 a2
  b1 <- deriveAs cbd secOid Nothing fBD 48
  c1 <- deriveAs cdb secOid Nothing fBD 48
  x1 <- deriveAs xx secOid Nothing fXor 32
  e1 <- deriveAs xt secOid Nothing fExt0 16
  assertEqual "concat-data bytes" (BS.pack [0 .. 31] <> d16) b1
  assertEqual "data-concat bytes" (d16 <> BS.pack [0 .. 31]) c1
  assertBool "rows separated" (a1 /= b1 && b1 /= c1 && a1 /= x1 && x1 /= e1)
  cOdd <- deriveAs cbd oddOid Nothing fBD 47
  assertBool "secrets separated" (b1 /= cOdd)
  cDat <- deriveAs cbd secOid Nothing (encodeByteOpsParams 0 0 (BS.pack [9 .. 24])) 48
  assertBool "data separated" (b1 /= cDat)
  cOrd <- deriveAs cdb secOid Nothing (encodeByteOpsParams 0 0 (BS.pack [9 .. 24])) 48
  assertBool "directions separated" (b1 /= c1 && cDat /= cOrd)
  -- Typed refusals.
  expectFailed "junk params"
    (FxDerive cbd (Just secOid) Nothing "junk" BS.empty 16)
  expectFailed "info string"
    (FxDerive cbd (Just secOid) Nothing fBD "x" 16)
  expectFailed "zero length"
    (FxDerive cbd (Just secOid) Nothing fBD BS.empty 0)
  expectFailed "over natural"
    (FxDerive cbd (Just secOid) Nothing fBD BS.empty 49)
  expectFailed "wrong-row frame"
    (FxDerive ck (Just auxOid) (Just auxOid) fBD BS.empty 32)
  -- XOR over unequal lengths covers the shorter operand.
  xShort <- deriveAs xx secOid Nothing fBD 16
  assertEqual "xor short data" (BS.pack (zipWith xor [0 .. 15] (replicate 16 1))) xShort
  xLong <- deriveAs xx secOid Nothing (encodeByteOpsParams 0 0 (BS.replicate 48 0x0f)) 32
  assertEqual "xor long data" x1 xLong
  expectFailed "xor past the shorter length"
    (FxDerive xx (Just secOid) Nothing fBD BS.empty 17)
  expectFailed "extract overrun"
    (FxDerive xt (Just secOid) Nothing (encodeByteOpsParams 0 248 BS.empty) BS.empty 16)

-- | Key-material blocks over the synthetic backend: widths,
-- determinism, separation across rows\/secrets\/randoms\/PRFs,
-- and typed refusals. (The synthetic PRF stream differs from
-- real TLS by design; exact KAT bytes live on the real
-- backend in RoutingE2ESpec.)
caseKeyMat :: IO ()
caseKeyMat = withSynth "14" $ \env -> do
  let k10 = MechanismId 0x376
      k12 = MechanismId 0x3e1
      kSafe = MechanismId 0x3e3
      secOid = ObjectId 90
      oddOid = ObjectId 91
      res oid
        | oid == secOid = Just (KeyBytes (BS.pack [0 .. 47]))
        | oid == oddOid = Just (KeyBytes (BS.pack [1 .. 48]))
        | otherwise = Nothing
      cr = BS.pack [0 .. 31]
      sr = BS.pack [32 .. 63]
      cr2 = BS.pack [1 .. 32]
      f10 = encodeTlsKeyMatParams 0 0 16 16 cr sr
      f12 = encodeTlsKeyMatParams 4 0 16 16 cr sr
      f12m = encodeTlsKeyMatParams 4 20 16 16 cr sr
      f12b = encodeTlsKeyMatParams 6 0 16 16 cr sr
      deriveAs mech oid params outLen =
        runEffect env res (FxDerive mech (Just oid) Nothing params BS.empty outLen)
          >>= expectBytes
      expectFailed label fx = do
        r <- runEffect env res fx
        case r of
          GotCryptoError (CryptoFailed _) -> pure ()
          other -> assertFailure ("expected Failed " ++ label ++ ", got: " ++ show other)
  b10 <- deriveAs k10 secOid f10 64
  assertEqual "tls10 width" 64 (BS.length b10)
  b10b <- deriveAs k10 secOid f10 64
  assertEqual "deterministic" b10 b10b
  b12 <- deriveAs k12 secOid f12 64
  b12m <- deriveAs k12 secOid f12m 104
  b12b <- deriveAs k12 secOid f12b 64
  bSafe <- deriveAs kSafe secOid f12 32
  assertEqual "safe shares the prefix" (BS.take 32 b12) bSafe
  assertEqual "mac block width" 104 (BS.length b12m)
  -- Same PRF stream, longer block: the mac160 block extends
  -- the mac0 block (sizes shape the plan, not the stream).
  assertEqual "stream prefix" b12 (BS.take 64 b12m)
  assertBool "rows separated" (b10 /= b12)
  assertBool "prfs separated" (b12 /= b12b)
  bOdd <- deriveAs k12 oddOid f12 64
  assertBool "secrets separated" (b12 /= bOdd)
  bCr <- deriveAs k12 secOid (encodeTlsKeyMatParams 4 0 16 16 cr2 sr) 64
  assertBool "randoms separated" (b12 /= bCr)
  -- Typed refusals.
  expectFailed "junk params"
    (FxDerive k12 (Just secOid) Nothing "junk" BS.empty 64)
  expectFailed "info string"
    (FxDerive k12 (Just secOid) Nothing f12 "x" 64)
  expectFailed "zero length"
    (FxDerive k12 (Just secOid) Nothing f12 BS.empty 0)
  expectFailed "wrong-row frame"
    (FxDerive k10 (Just secOid) Nothing f12 BS.empty 64)

-- | PBE keygen through the driver over synthetic SHA-1: framed
-- key\/IV pairs at the fixed widths (key-only for the RC4
-- rows), deterministic output separated across
-- passwords\/salts\/iterations, parity-shaped DES keys, and
-- typed refusals. (The synthetic digest stream differs from
-- real SHA-1 by design; exact KAT bytes live on the real
-- backend.)
casePbe :: IO ()
casePbe = withSynth "14" $ \env -> do
  let des3 = MechanismId 0x3a8
      des2 = MechanismId 0x3a9
      cast5 = MechanismId 0x3a5
      rc4b = MechanismId 0x3a6
      rc4s = MechanismId 0x3a7
      rc2b = MechanismId 0x3aa
      rc2s = MechanismId 0x3ab
      res _ = Nothing
      f = encodePbeParams 16 "pw" "salt"
      gen mech frame n =
        runEffect env res (FxGenerateKey mech frame (encodeGenArgs (GenPbe n)))
      pairOf label fx = do
        r <- runEffect env res fx
        case r of
          GotBytes bs -> case decodeKeyPair bs of
            Just (mat, Just iv) -> pure (mat, iv)
            other -> assertFailure (label ++ " misframed: " ++ show other) >> undefined
          other -> assertFailure (label ++ " failed: " ++ show other) >> undefined
      singleOf label fx = do
        r <- runEffect env res fx
        case r of
          GotBytes bs -> case decodeKeyPair bs of
            Just (mat, Nothing) -> pure mat
            other -> assertFailure (label ++ " misframed: " ++ show other) >> undefined
          other -> assertFailure (label ++ " failed: " ++ show other) >> undefined
      isOddParity = BS.all (\w -> odd (popCount w))
  (k3, v3) <- pairOf "des3" (FxGenerateKey des3 f (encodeGenArgs (GenPbe 24)))
  assertEqual "des3 key width" 24 (BS.length k3)
  assertEqual "des3 iv width" 8 (BS.length v3)
  assertBool "des3 odd parity" (isOddParity k3)
  (k3b, _) <- pairOf "des3b" (FxGenerateKey des3 f (encodeGenArgs (GenPbe 24)))
  assertEqual "deterministic" k3 k3b
  (k2, v2) <- pairOf "des2" (FxGenerateKey des2 f (encodeGenArgs (GenPbe 16)))
  assertEqual "des2 key width" 16 (BS.length k2)
  assertEqual "des2 iv width" 8 (BS.length v2)
  assertBool "des2 odd parity" (isOddParity k2)
  (k5, v5) <- pairOf "cast128" (FxGenerateKey cast5 f (encodeGenArgs (GenPbe 16)))
  assertEqual "cast128 key width" 16 (BS.length k5)
  assertEqual "cast128 iv width" 8 (BS.length v5)
  k6 <- singleOf "rc4-128" (FxGenerateKey rc4b f (encodeGenArgs (GenPbe 16)))
  assertEqual "rc4-128 key width" 16 (BS.length k6)
  k7 <- singleOf "rc4-40" (FxGenerateKey rc4s f (encodeGenArgs (GenPbe 5)))
  assertEqual "rc4-40 key width" 5 (BS.length k7)
  (ka, va) <- pairOf "rc2-128" (FxGenerateKey rc2b f (encodeGenArgs (GenPbe 16)))
  assertEqual "rc2-128 key width" 16 (BS.length ka)
  assertEqual "rc2-128 iv width" 8 (BS.length va)
  (kb, vb) <- pairOf "rc2-40" (FxGenerateKey rc2s f (encodeGenArgs (GenPbe 5)))
  assertEqual "rc2-40 key width" 5 (BS.length kb)
  assertEqual "rc2-40 iv width" 8 (BS.length vb)
  (kd, vd) <- pairOf "md5-des" (FxGenerateKey (MechanismId 0x3a1) f (encodeGenArgs (GenPbe 8)))
  assertEqual "md5-des key width" 8 (BS.length kd)
  assertEqual "md5-des iv width" 8 (BS.length vd)
  assertBool "md5-des odd parity" (isOddParity kd)
  (kc, vc) <- pairOf "md5-cast" (FxGenerateKey (MechanismId 0x3a2) f (encodeGenArgs (GenPbe 5)))
  assertEqual "md5-cast key width" 5 (BS.length kc)
  assertEqual "md5-cast iv width" 8 (BS.length vc)
  (k33, v33) <- pairOf "md5-cast3" (FxGenerateKey (MechanismId 0x3a3) f (encodeGenArgs (GenPbe 8)))
  assertEqual "md5-cast3 key width" 8 (BS.length k33)
  assertEqual "md5-cast3 iv width" 8 (BS.length v33)
  (kc128, vc128) <- pairOf "md5-cast128" (FxGenerateKey (MechanismId 0x3a4) f (encodeGenArgs (GenPbe 16)))
  assertEqual "md5-cast128 key width" 16 (BS.length kc128)
  assertEqual "md5-cast128 iv width" 8 (BS.length vc128)
  (kPw, _) <- pairOf "pw" (FxGenerateKey des3 (encodePbeParams 16 "pw2" "salt") (encodeGenArgs (GenPbe 24)))
  assertBool "passwords separated" (k3 /= kPw)
  (kSalt, _) <- pairOf "salt" (FxGenerateKey des3 (encodePbeParams 16 "pw" "pepper") (encodeGenArgs (GenPbe 24)))
  assertBool "salts separated" (k3 /= kSalt)
  (kIt, _) <- pairOf "iters" (FxGenerateKey des3 (encodePbeParams 17 "pw" "salt") (encodeGenArgs (GenPbe 24)))
  assertBool "iterations separated" (k3 /= kIt)
  badFrame <- gen des3 BS.empty 24
  case badFrame of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("junk params: expected Failed, got: " ++ show other)
  badLen <- gen des3 f 20
  case badLen of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("off width: expected Failed, got: " ++ show other)

-- | SSL3 through the driver over the synthetic digest stream:
-- master width, key-block width, determinism, separation
-- across rows/randoms/keys, MAC bit widths plus truncation
-- prefixes, verify verdicts, and typed refusals. (Exact KAT
-- bytes live on the real backend.)
caseSsl3 :: IO ()
caseSsl3 = withSynth "14" $ \env -> do
  let mst = MechanismId 0x371
      mstDh = MechanismId 0x373
      kmat = MechanismId 0x372
      md5 = MechanismId 0x380
      sha1 = MechanismId 0x381
      secOid = ObjectId 92
      oddOid = ObjectId 93
      res oid
        | oid == secOid = Just (KeyBytes (BS.pack [0 .. 47]))
        | oid == oddOid = Just (KeyBytes (BS.pack [1 .. 48]))
        | otherwise = Nothing
      cr = BS.pack [0 .. 27]
      sr = BS.pack [28 .. 55]
      cr2 = BS.pack [1 .. 28]
      fm = encodeSsl3MasterParams cr sr
      fm2 = encodeSsl3MasterParams cr2 sr
      fk = encodeSsl3KeyMatParams 16 16 16 cr sr
      deriveAs mech oid params outLen =
        runEffect env res (FxDerive mech (Just oid) Nothing params BS.empty outLen)
          >>= expectBytes
      signAs mech oid params input =
        runEffect env res (FxSign mech (Just oid) params input)
          >>= expectBytes
      expectFailed label fx = do
        r <- runEffect env res fx
        case r of
          GotCryptoError (CryptoFailed _) -> pure ()
          other -> assertFailure ("expected Failed " ++ label ++ ", got: " ++ show other)
  m48 <- deriveAs mst secOid fm 48
  assertEqual "master width" 48 (BS.length m48)
  m48b <- deriveAs mst secOid fm 48
  assertEqual "master deterministic" m48 m48b
  mDh <- deriveAs mstDh secOid fm 48
  assertEqual "dh shares the construction" m48 mDh
  mKey <- deriveAs mst oddOid fm 48
  assertBool "keys separated" (m48 /= mKey)
  mRnd <- deriveAs mst secOid fm2 48
  assertBool "randoms separated" (m48 /= mRnd)
  blk <- deriveAs kmat secOid fk 96
  assertEqual "block width" 96 (BS.length blk)
  blk0 <- deriveAs kmat secOid (encodeSsl3KeyMatParams 0 16 0 cr sr) 32
  assertEqual "key-only width" 32 (BS.length blk0)
  mac16 <- signAs md5 secOid (encodeMacGeneral 8) "test handshake data"
  assertEqual "md5 tag width" 8 (BS.length mac16)
  mac16b <- signAs md5 secOid (encodeMacGeneral 8) "test handshake data"
  assertEqual "mac deterministic" mac16 mac16b
  mac4 <- signAs md5 secOid (encodeMacGeneral 4) "test handshake data"
  assertEqual "truncation is the prefix" (BS.take 4 mac16) mac4
  mac20 <- signAs sha1 secOid (encodeMacGeneral 8) "test handshake data"
  assertEqual "sha1 tag width" 8 (BS.length mac20)
  assertBool "hashes separated" (mac20 /= mac16)
  macKey <- signAs md5 oddOid (encodeMacGeneral 8) "test handshake data"
  assertBool "mac keys separated" (mac16 /= macKey)
  vOk <- runEffect env res (FxVerify md5 (Just secOid) (encodeMacGeneral 8)
    "test handshake data" mac16)
  assertEqual "mac verifies" (GotValid True) vOk
  vBad <- runEffect env res (FxVerify md5 (Just secOid) (encodeMacGeneral 8)
    "test handshake data" (BS.map succ mac16))
  assertEqual "tamper refuses" (GotValid False) vBad
  expectFailed "junk master frame"
    (FxDerive mst (Just secOid) Nothing BS.empty BS.empty 48)
  expectFailed "zero key frame"
    (FxDerive kmat (Just secOid) Nothing
      (encodeSsl3KeyMatParams 16 0 16 cr sr) BS.empty 64)
  expectFailed "past-191-round block"
    (FxDerive kmat (Just secOid) Nothing
      (encodeSsl3KeyMatParams 2000 16 16 cr sr) BS.empty 96)
  expectFailed "fractional mac bits"
    (FxSign md5 (Just secOid) (encodeMacGeneral 129) "test handshake data")
  expectFailed "over-width mac bits"
    (FxSign sha1 (Just secOid) (encodeMacGeneral 168) "test handshake data")
  noKey <- runEffect env res
    (FxDerive mst (Just (ObjectId 94)) Nothing fm BS.empty 48)
  case noKey of
    GotCryptoError (CryptoBadKey _ _) -> pure ()
    other -> assertFailure ("missing key: expected BadKey, got: " ++ show other)

-- ---------------------------------------------------------------------------
-- OTP constructions
-- ---------------------------------------------------------------------------

-- | HOTP through the driver over synthetic HMAC-SHA1: ASCII digit
-- shape at the requested width, deterministic codes separated across
-- counters\/keys\/widths, verify verdicts, message variants, typed
-- refusals, and HOTP keygen lengths through the driver plus the
-- backend gate. (The synthetic MAC stream differs from real
-- HMAC-SHA1 by design; exact KAT bytes live on the real backend.)
caseHotp :: IO ()
caseHotp = withSynth "13" $ \env -> do
  let hotpMech = MechanismId 0x291
      kOid = ObjectId 81
      badOid = ObjectId 82
      shortOid = ObjectId 83
      res oid
        | oid == kOid = Just (KeyBytes "12345678901234567890")
        | oid == badOid = Just (KeyBytes "12345678901234567891")
        | oid == shortOid = Just (KeyBytes "short")
        | otherwise = Nothing
      codeAs oid c d =
        runEffect env res (FxSign hotpMech (Just oid) (encodeHotpParams c d) BS.empty)
          >>= expectBytes
      isDigits bs = not (BS.null bs)
        && BS.all (\w -> w >= 48 && w <= 57) bs
      -- Every digit plus one mod 10: guaranteed different, still digits.
      tamper = BS.map (\w -> 48 + ((w - 48 + 1) `mod` 10))
  c0 <- codeAs kOid 0 6
  assertEqual "6-digit width" 6 (BS.length c0)
  assertBool "ascii digits" (isDigits c0)
  c0b <- codeAs kOid 0 6
  assertEqual "deterministic" c0 c0b
  c1 <- codeAs kOid 1 6
  assertBool "counters separated" (c0 /= c1)
  c7 <- codeAs kOid 0 7
  assertEqual "7-digit width" 7 (BS.length c7)
  assertBool "7-digit shape" (isDigits c7)
  c8 <- codeAs kOid 0 8
  assertEqual "8-digit width" 8 (BS.length c8)
  assertBool "8-digit shape" (isDigits c8)
  ck <- codeAs badOid 0 6
  assertBool "keys separated" (c0 /= ck)
  cs <- codeAs shortOid 0 6
  assertEqual "short key still codes" 6 (BS.length cs)
  -- Counter boundaries execute at full width.
  cMax <- codeAs kOid 0xffffffffffffffff 6
  assertEqual "max counter width" 6 (BS.length cMax)
  assertBool "max counter digits" (isDigits cMax)
  cTop <- codeAs kOid 0xffffffff 8
  assertEqual "2^32-1 8-digit width" 8 (BS.length cTop)
  assertBool "2^32-1 8-digit shape" (isDigits cTop)
  -- Verify verdicts.
  vGood <- runEffect env res
    (FxVerify hotpMech (Just kOid) (encodeHotpParams 0 6) BS.empty c0)
  assertEqual "verifies" (GotValid True) vGood
  vBad <- runEffect env res
    (FxVerify hotpMech (Just kOid) (encodeHotpParams 0 6) BS.empty (tamper c0))
  assertEqual "tamper rejects" (GotValid False) vBad
  vKey <- runEffect env res
    (FxVerify hotpMech (Just badOid) (encodeHotpParams 0 6) BS.empty c0)
  assertEqual "wrong key rejects" (GotValid False) vKey
  vCounter <- runEffect env res
    (FxVerify hotpMech (Just kOid) (encodeHotpParams 1 6) BS.empty c0)
  assertEqual "wrong counter rejects" (GotValid False) vCounter
  -- No message routes (v0.5): the message effects are unsupported.
  m0 <- runEffect env res
    (FxMessageSign hotpMech (Just kOid) (encodeHotpParams 0 6) BS.empty)
  case m0 of
    GotCryptoError (CryptoUnsupported _ _) -> pure ()
    other -> assertFailure ("expected Unsupported, got: " ++ show other)
  mv <- runEffect env res
    (FxMessageVerify hotpMech (Just kOid) (encodeHotpParams 0 6) BS.empty c0)
  case mv of
    GotCryptoError (CryptoUnsupported _ _) -> pure ()
    other -> assertFailure ("expected Unsupported, got: " ++ show other)
  -- Typed refusals: any input, bad digits, malformed params.
  badInput <- runEffect env res
    (FxSign hotpMech (Just kOid) (encodeHotpParams 0 6) "x")
  case badInput of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)
  badDigits <- runEffect env res
    (FxSign hotpMech (Just kOid) (encodeHotpParams 0 9) BS.empty)
  case badDigits of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)
  badParams <- runEffect env res
    (FxSign hotpMech (Just kOid) "x" BS.empty)
  case badParams of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)
  -- Keygen through the driver: framed lengths, counter separation.
  let gen n = runEffect env res
        (FxGenerateKey hotpKeyGenMech BS.empty (encodeGenArgs (GenBytes n)))
        >>= expectBytes
      expectLen label want framed = case decodeKeyPair framed of
        Just (priv, Nothing) -> assertEqual label want (BS.length priv)
        other -> assertFailure (label ++ ": " ++ show other)
  g16 <- gen 16
  expectLen "16 bytes" 16 g16
  g20 <- gen 20
  expectLen "20 bytes" 20 g20
  g64 <- gen 64
  expectLen "64 bytes" 64 g64
  g20b <- gen 20
  assertBool "generation counter advances" (g20 /= g20b)
  badLen <- runEffect env res
    (FxGenerateKey hotpKeyGenMech BS.empty (encodeGenArgs (GenBytes 8)))
  case badLen of
    -- The backend BadParam arrives with its category intact
    -- (same CKR_GENERAL_ERROR as the old collapse).
    GotCryptoError (CryptoBadParam _ _) -> pure ()
    other -> assertFailure ("expected BadParam, got: " ++ show other)
  badLen2 <- runEffect env res
    (FxGenerateKey hotpKeyGenMech BS.empty (encodeGenArgs (GenBytes 65)))
  case badLen2 of
    GotCryptoError (CryptoBadParam _ _) -> pure ()
    other -> assertFailure ("expected BadParam, got: " ++ show other)
  -- Backend gate, direct: lengths, determinism on seed and sequence.
  (KeyBytes h20, Nothing) <- expectOk "hotp backend" =<<
    generateKey env (GenSym "HOTP" 20)
  assertEqual "backend length" 20 (BS.length h20)
  expectBadParam "hotp-15 rejected" =<< generateKey env (GenSym "HOTP" 15)
  expectBadParam "hotp-65 rejected" =<< generateKey env (GenSym "HOTP" 65)
  expectBadParam "hotp-0 rejected" =<< generateKey env (GenSym "HOTP" 0)
  (KeyBytes g32, Nothing) <- expectOk "generic backend" =<<
    generateKey env (GenSym "GENERIC" 32)
  assertEqual "generic length" 32 (BS.length g32)
  expectBadParam "generic-0 rejected" =<< generateKey env (GenSym "GENERIC" 0)
  (KeyBytes long, Nothing) <- expectOk "gen generic-1024" =<< generateKey env (GenSym "GENERIC" 1024)
  assertEqual "generic-1024 length" 1024 (BS.length long)
  expectBadParam "generic-1025 rejected" =<< generateKey env (GenSym "GENERIC" 1025)
  (KeyBytes d24, Nothing) <- expectOk "des3 backend" =<<
    generateKey env (GenSym "DES3" 24)
  assertEqual "des3 length" 24 (BS.length d24)
  (KeyBytes d16, Nothing) <- expectOk "des3 two-key backend" =<<
    generateKey env (GenSym "DES3" 16)
  assertEqual "des3 two-key length" 16 (BS.length d16)
  expectBadParam "des3-15 rejected" =<< generateKey env (GenSym "DES3" 15)
  expectBadParam "des3-32 rejected" =<< generateKey env (GenSym "DES3" 32)
  envA <- openSynth "13"
  envB <- openSynth "13"
  (KeyBytes a1, Nothing) <- expectOk "hotp seed a" =<<
    generateKey envA (GenSym "HOTP" 20)
  (KeyBytes b1, Nothing) <- expectOk "hotp seed b" =<<
    generateKey envB (GenSym "HOTP" 20)
  assertEqual "same seed same key" a1 b1
  (KeyBytes aes16, Nothing) <- expectOk "aes seed a" =<<
    generateKey envA (GenSym "AES" 16)
  (KeyBytes hotp16, Nothing) <- expectOk "hotp seed a" =<<
    generateKey envB (GenSym "HOTP" 16)
  assertBool "HOTP stream domain-separated from AES"
    (aes16 /= hotp16)
