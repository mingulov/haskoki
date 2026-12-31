{- | Synthetic resource-lifecycle cases: keygen, registry, randomness, compositions.
-}
{-# LANGUAGE OverloadedStrings #-}
module SyntheticTests.Resources
  ( caseKeygen
  , caseRegistry
  , casePairs
  , caseRandomBytes
  , caseSeedRandomReplay
  , caseSeedRandomBounds
  , caseRng
  , caseFixtures
  , caseWrapIv
  , caseEcdhCompWrap
  , caseRsaCompWrap
  , casePubFromPrivSynth
  ) where

import Data.Bits (xor)
import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import Data.IORef (newIORef, readIORef, writeIORef)
import qualified Data.Map.Strict as Map
import qualified Data.Set as Set
import qualified Data.Text as T
import Test.Tasty.HUnit (assertBool, assertEqual, assertFailure)


import SweepBounds (sweepLabelBounds)
import Haskoki.Der (spkiPoint)
import Haskoki.Engine.Backend
  ( BackendEnv
  , BackendError (..)
  , CipherSpec (..)
  , CryptoBackend (..)
  , EcSpec (..)
  , EngineResult (..)
  , KeyGenSpec (..)
  , KeyMaterial (..)
  , KeyRef (..)
  , generateRandomMaxBytes
  , seedRandomMaxBytes
  )
import Haskoki.Engine.Driver (runEffect)
import Haskoki.Engine.Synthetic
  ( FixtureMaterial (..)
  , OpNumber (..)
  , Seed (..)
  , Synthetic (..)
  , deriveStream
  , fixtureKey
  , fixtureKeyPair
  , nextBytes
  , synthKeyContextVersion
  , synthSigLength
  )
import Haskoki.Operation.Effect (CryptoEffect (..), CryptoResult (..))
import qualified Haskoki.Outcome as O
import Haskoki.Recipe.WrapComp (encodeWrapCompEcdhParams)
import Haskoki.Recipe.WrapCompRsa (encodeWrapCompRsaParams)
import Haskoki.Registry (MechanismId (..))
import Haskoki.Types (EngineResourceId (..), ObjectId (..))
import SyntheticTests.Fixtures

caseKeygen :: IO ()
caseKeygen = do
  envA <- openSynth "11"
  envB <- openSynth "11"
  envC <- openSynth "12"
  let genSym env n = generateKey env (GenSym "AES" n)
  (KeyBytes k16, Nothing) <- expectOk "gen aes128" =<< genSym envA 16
  (KeyBytes k16b, Nothing) <- expectOk "gen aes128 again" =<< genSym envB 16
  assertEqual "same seed same first key" k16 k16b
  assertEqual "explicit byte length" 16 (BS.length k16)
  (KeyBytes k32, Nothing) <- expectOk "gen aes256" =<< genSym envA 32
  assertEqual "aes256 length" 32 (BS.length k32)
  (KeyBytes k24, Nothing) <- expectOk "gen aes192" =<< genSym envA 24
  assertEqual "aes192 length" 24 (BS.length k24)
  assertBool "sequence advances" (k16 /= BS.take 16 k32)
  (KeyBytes k16c, Nothing) <- expectOk "gen other seed" =<< genSym envC 16
  assertBool "changed seed detected" (k16 /= k16c)
  -- Same seed, same call sequence: full-sequence determinism.
  (KeyBytes k32b, Nothing) <- expectOk "gen aes256 b" =<< genSym envB 32
  assertEqual "sequence deterministic" k32 k32b
  -- Length discipline: AES takes 16/24/32 bytes, nothing else.
  expectBadParam "aes-17 rejected" =<< genSym envA 17
  expectBadParam "aes-0 rejected" =<< genSym envA 0
  (KeyBytes kc, Nothing) <- expectOk "gen chacha20" =<< generateKey envA (GenSym "ChaCha20" 32)
  assertEqual "chacha20 length" 32 (BS.length kc)
  expectBadParam "chacha20-16 rejected" =<< generateKey envA (GenSym "ChaCha20" 16)
  -- BLAKE2B-512-HMAC widened to VALUE_LEN sizes (slice 11a).
  (KeyBytes kb2, Nothing) <- expectOk "gen blake2b512-32" =<< generateKey envA (GenSym "BLAKE2B-512-HMAC" 32)
  assertEqual "blake2b512-32 length" 32 (BS.length kb2)
  expectBadParam "blake2b512-0 rejected" =<< generateKey envA (GenSym "BLAKE2B-512-HMAC" 0)
  -- Sweep labels mint with planner-mirrored bounds (slice 11a).
  mapM_ (checkSweepLabel envA) sweepLabelBounds
  expectUnsupported "hmac gen unsupported" =<< generateKey envA (GenSym "HMAC" 32)
  -- EC: P-256 pairs only. Fresh same-seed backends replaying the
  -- same call sequence agree bit-for-bit.
  envD <- openSynth "11"
  envE <- openSynth "11"
  (priv, Just pub) <- expectOk "gen p256" =<< generateKey envD (GenEC (EcSpec "P-256" "DER"))
  (privB, Just pubB) <- expectOk "gen p256 b" =<< generateKey envE (GenEC (EcSpec "P-256" "DER"))
  assertBool "ec deterministic across same-seed backends" (priv == privB && pub == pubB)
  assertBool "halves differ" (priv /= pub)
  -- P-384/P-521 replay the same curve-blind construction;
  -- off-set curves stay out.
  (KeyDer p384, Just (KeyDer q384)) <- expectOk "gen p384" =<<
    generateKey envD (GenEC (EcSpec "P-384" "DER"))
  (KeyDer p384b, Just (KeyDer q384b)) <- expectOk "gen p384 b" =<<
    generateKey envE (GenEC (EcSpec "P-384" "DER"))
  assertBool "p384 deterministic" (p384 == p384b && q384 == q384b)
  (KeyDer p521, Just (KeyDer q521)) <- expectOk "gen p521" =<<
    generateKey envD (GenEC (EcSpec "P-521" "DER"))
  assertBool "p521 halves differ" (p521 /= q521)
  expectUnsupported "p224 gen" =<< generateKey envD (GenEC (EcSpec "P-224" "DER"))
  -- RSA: deterministic DER pairs replay bit-for-bit across
  -- same-seed backends; bounds refuse as bad params.
  envF <- openSynth "11"
  envG <- openSynth "11"
  (KeyDer rpriv, Just (KeyDer rpub)) <- expectOk "gen rsa" =<<
    generateKey envF (GenRSA 2048 65537)
  (KeyDer rprivB, Just (KeyDer rpubB)) <- expectOk "gen rsa b" =<<
    generateKey envG (GenRSA 2048 65537)
  assertBool "rsa deterministic across same-seed backends"
    (rpriv == rprivB && rpub == rpubB)
  assertBool "rsa halves differ" (rpriv /= rpub)
  expectBadParam "rsa-1023 refused" =<< generateKey envF (GenRSA 1023 65537)
  expectBadParam "rsa even exponent refused" =<< generateKey envF (GenRSA 2048 4)
  mapM_ closeBackend [envA, envB, envC, envD, envE, envF, envG]

checkSweepLabel :: BackendEnv Synthetic -> (String, [Int], [Int]) -> IO ()
checkSweepLabel env (label, good, bad) = do
  mapM_ mint good
  mapM_ refuse bad
  where
    mint n = do
      (KeyBytes ks, Nothing) <- expectOk ("gen " ++ label) =<< generateKey env (GenSym label n)
      assertEqual (label ++ " length") n (BS.length ks)
    refuse n = expectBadParam (label ++ "-" ++ show n ++ " rejected")
      =<< generateKey env (GenSym label n)

caseRegistry :: IO ()
caseRegistry = withSynth "11" $ \env -> do
  ref <- expectOk "import sym" =<< importKey env key32
  assertEqual "sym family" "SYM" (keyRefFamily ref)
  mat <- expectOk "export sym" =<< exportKey env ref
  assertEqual "export roundtrip" key32 mat
  -- Registry references resolve inside execute paths.
  mac <- expectOk "mac via ref" =<<
    macSign env hmacFull (KeyRefMaterial ref) "hello"
  macDirect <- expectOk "mac direct" =<< macSign env hmacFull key32 "hello"
  assertEqual "ref resolves to stored bytes" macDirect mac
  -- Re-importing a reference is the identity (no nesting).
  ref2 <- expectOk "import ref" =<< importKey env (KeyRefMaterial ref)
  assertEqual "ref import identity" ref ref2
  -- DER material keeps its shape and family.
  refD <- expectOk "import der" =<< importKey env (KeyDer "fake-der-bytes")
  assertEqual "der family" "DER" (keyRefFamily refD)
  matD <- expectOk "export der" =<< exportKey env refD
  assertEqual "der roundtrip" (KeyDer "fake-der-bytes") matD
  -- Destroy drops; double-destroy is silent; export then gone.
  destroyKey env ref
  expectResourceGone "export after destroy" =<< exportKey env ref
  destroyKey env ref
  expectResourceGone "export unknown" =<<
    exportKey env (KeyRef (EngineResourceId 4242) "SYM")
  r <- importKey env (KeyBytes BS.empty)
  case r of
    EngineFail (BackendBadKey _ _) -> pure ()
    EngineFail e -> assertFailure ("empty import must be BadKey, got " ++ show e)
    EngineOk _ -> assertFailure "empty import must be BadKey, got EngineOk"

casePairs :: IO ()
casePairs = withSynth "11" $ \env -> do
  (priv, Just pub) <- expectOk "gen pair" =<<
    generateKey env (GenEC (EcSpec "P-256" "DER"))
  (_, Just pub2) <- expectOk "gen pair 2" =<<
    generateKey env (GenEC (EcSpec "P-256" "DER"))
  sig <- expectOk "sign with priv" =<< sign env ecdsaDer priv "data"
  assertEqual "pair sig length" synthSigLength (BS.length sig)
  -- Paired halves verify across (shared pair identity).
  expectOk "pub verifies priv sig" =<< verify env ecdsaDer pub "data" sig
  sigPub <- expectOk "sign with pub" =<< sign env ecdsaDer pub "data"
  assertEqual "pair signs identically" sig sigPub
  expectOk "priv verifies pub sig" =<< verify env ecdsaDer priv "data" sigPub
  expectAuthFailed "other pair rejected" =<<
    verify env ecdsaDer pub2 "data" sig
  expectAuthFailed "changed data rejected" =<<
    verify env ecdsaDer pub "date" sig
  -- Key snapshots: versioned 0x01 contexts, pair-ness preserved.
  pref <- expectOk "import priv" =<< importKey env priv
  snap <- snapshotResource env (keyRefId pref)
  ctx <- case snap of
    Left err -> assertFailure ("key snapshot failed: " ++ err)
    Right b -> pure b
  assertEqual "key context version" synthKeyContextVersion (BS.head ctx)
  restored <- expectOk "restore key" =<< restoreResource env ctx
  rmat <- expectOk "export restored" =<<
    exportKey env (KeyRef restored "DER")
  assertEqual "restored bytes" priv rmat
  sigR <- expectOk "sign with restored" =<<
    sign env ecdsaDer (KeyRefMaterial (KeyRef restored "DER")) "data"
  assertEqual "restored signs as pair" sig sigR
  expectOk "restored verifies across" =<<
    verify env ecdsaDer pub "data" sigR

-- ---------------------------------------------------------------------------
-- Part 6 cases: pure keep + full caps + driver bridge
-- ---------------------------------------------------------------------------

mAESCBC :: MechanismId
mAESCBC = MechanismId 0x1082

caseRandomBytes :: IO ()
caseRandomBytes = do
  -- Same seed replays the stream; the counter advances within
  -- one backend; zero length is a bad param.
  ref <- newIORef BS.empty
  withSynth "19" $ \env -> do
    a <- expectOk "random 32" =<< randomBytes env 32
    writeIORef ref a
  a <- readIORef ref
  withSynth "19" $ \env -> do
    b <- expectOk "random 32 replay" =<< randomBytes env 32
    assertEqual "seed replays" a b
  withSynth "19" $ \env -> do
    x <- expectOk "first" =<< randomBytes env 32
    y <- expectOk "second" =<< randomBytes env 32
    assertBool "counter advances" (x /= y)
    assertEqual "first replays head" a x
    expectBadParam "random 0 refused" =<< randomBytes env 0
    full <- expectOk "random 1MiB" =<< randomBytes env generateRandomMaxBytes
    assertEqual "window length" generateRandomMaxBytes (BS.length full)
    expectBadParam "random 1MiB+1 refused" =<< randomBytes env (generateRandomMaxBytes + 1)

caseSeedRandomReplay :: IO ()
caseSeedRandomReplay = withSynth "21" $ \env -> do
  -- Reseed REPLACES the stream origin (new seed plus
  -- counter reset). The same seed plus the same subsequent call
  -- sequence replays byte-identical bytes; a different seed
  -- moves the stream.
  _ <- expectOk "pre-seed bytes" =<< randomBytes env 32
  expectOk "seed S ok" =<< seedRandom env "S"
  a <- expectOk "bytes after seed S" =<< randomBytes env 32
  expectOk "reseed S ok" =<< seedRandom env "S"
  a2 <- expectOk "bytes after reseed S" =<< randomBytes env 32
  assertEqual "same seed replays" a a2
  expectOk "seed T ok" =<< seedRandom env "T"
  b <- expectOk "bytes after seed T" =<< randomBytes env 32
  assertBool "different seed moves stream" (a /= b)

caseSeedRandomBounds :: IO ()
caseSeedRandomBounds = do
  -- The seed bound is exactly 1 MiB (mirroring the native
  -- 1048576 window); an empty seed is a vacuous OK that leaves
  -- the stream undisturbed.
  assertEqual "seed bound is 1 MiB" 1048576 seedRandomMaxBytes
  ref <- newIORef (BS.empty, BS.empty)
  withSynth "21" $ \env -> do
    o1 <- expectOk "oracle first" =<< randomBytes env 32
    o2 <- expectOk "oracle second" =<< randomBytes env 32
    writeIORef ref (o1, o2)
  (o1, o2) <- readIORef ref
  withSynth "21" $ \env -> do
    r1 <- expectOk "first" =<< randomBytes env 32
    expectOk "empty seed ok" =<< seedRandom env BS.empty
    r2 <- expectOk "second" =<< randomBytes env 32
    assertEqual "empty seed keeps head" o1 r1
    assertEqual "empty seed keeps tail" o2 r2
    expectOk "1 MiB seed ok" =<< seedRandom env (BS.replicate seedRandomMaxBytes 0)
    expectBadParam "oversize seed refused"
      =<< seedRandom env (BS.replicate (seedRandomMaxBytes + 1) 0)

caseRng :: IO ()
caseRng = do
  let s = deriveStream (Seed 7) (OpNumber 3)
      (a, s') = nextBytes 32 s
      (b, _) = nextBytes 32 s'
      (a2, _) = nextBytes 32 (deriveStream (Seed 7) (OpNumber 3))
      (c, _) = nextBytes 32 (deriveStream (Seed 7) (OpNumber 4))
  assertEqual "stream deterministic" a a2
  assertEqual "stream length" 32 (BS.length a)
  assertBool "counter advances" (a /= b)
  assertBool "streams independent" (a /= c)

caseFixtures :: IO ()
caseFixtures = do
  let k1 = fixtureKey mAESCBC (Seed 7) "t06-pin"
      k2 = fixtureKey mAESCBC (Seed 7) "t06-pin"
      k3 = fixtureKey mAESCBC (Seed 7) "t06-pin-other"
  assertEqual "fixture deterministic" (fmBytes k1) (fmBytes k2)
  assertEqual "identity deterministic" (fmIdentity k1) (fmIdentity k2)
  assertBool "label separates" (fmBytes k1 /= fmBytes k3)
  assertBool "seed separates"
    (fmBytes k1 /= fmBytes (fixtureKey mAESCBC (Seed 8) "t06-pin"))
  -- Byte-identical goldens: the retired record's characterization
  -- values carry over verbatim onto the new fixture home.
  assertEqual "golden fixture bytes"
    "6eec9da092187111aa02f46c2e203fb25912ed95e9e174730444c60a1c1f1c03"
    (hexBytes (fmBytes k1))
  assertEqual "golden fixture identity"
    "55f1ba9af6168d48c4fe66f6f318027bffceb16e278f4568af4de8239e3e97d2"
    (hexBytes (fmIdentity k1))
  let (pubMat, privMat) = fixtureKeyPair mAESCBC (Seed 9) "t06-sig"
  assertEqual "shared pair identity" (fmPair pubMat) (fmPair privMat)
  case fmPair pubMat of
    Nothing -> assertFailure "pair identity must be present"
    Just _ -> pure ()
  assertBool "halves differ" (fmBytes pubMat /= fmBytes privMat)

-- | The synthetic wrap construction threads the alternate IV
-- (empty = fixed AIV rows): alternate-IV seals roundtrip, differ
-- from fixed-AIV seals, and open only under the sealing IV
-- (wrong-IV open is AuthFailed, never wrong plaintext). Widths
-- mirror the real backend (KW 0/8, KWP 0/4).
caseWrapIv :: IO ()
caseWrapIv = withSynth "11" $ \env -> do
  let key = KeyBytes "0123456789abcdef"
      iv8b = BS.pack [0xde, 0xad, 0xbe, 0xef, 0x00, 0x11, 0x22, 0x33]
      pt = "sixteen bytes xx" -- 16 bytes: the KW minimum
  seal0 <- expectOk "kw fixed-aiv seal" =<<
    cipherEncrypt env C_AES128_KW key BS.empty pt
  seal8 <- expectOk "kw iv8 seal" =<<
    cipherEncrypt env C_AES128_KW key iv8b pt
  assertBool "iv8 seal differs" (seal8 /= seal0)
  assertEqual "kw expands by 8" 24 (BS.length seal8)
  open8 <- expectOk "kw iv8 open" =<<
    cipherDecrypt env C_AES128_KW key iv8b seal8
  assertEqual "kw iv8 inverts" pt open8
  expectAuthFailed "kw iv8 seal under fixed aiv" =<<
    cipherDecrypt env C_AES128_KW key BS.empty seal8
  expectAuthFailed "kw fixed seal under iv8" =<<
    cipherDecrypt env C_AES128_KW key iv8b seal0
  expectBadParam "kw rejects 4-byte iv" =<<
    cipherEncrypt env C_AES128_KW key (BS.take 4 iv8b) pt
  expectBadParam "kwp rejects 8-byte iv" =<<
    cipherEncrypt env C_AES128_KWP key iv8b "odd-length input"
  kwp4 <- expectOk "kwp iv4 seal" =<<
    cipherEncrypt env C_AES128_KWP key (BS.take 4 iv8b) "odd-length input"
  kwp4pt <- expectOk "kwp iv4 open" =<<
    cipherDecrypt env C_AES128_KWP key (BS.take 4 iv8b) kwp4
  assertEqual "kwp iv4 inverts" "odd-length input" kwp4pt

-- ECDH wrap compositions over opaque doubles through the driver
-- bridge: 69-byte opaque transport prefix + KWP tail on every row,
-- fresh transport per call (like the real backend), roundtrips,
-- tamper fail-closed. Geometry (69/72) is the pinned structural
-- contract with the planner.
caseEcdhCompWrap :: IO ()
caseEcdhCompWrap = withSynth "11" $ \env -> do
  let wrapKey = KeyDer ("HKS1" <> BS.replicate 32 0xA5 <> BS.singleton 0 <> BS.replicate 32 0x5A)
      resolve _ = Just wrapKey
      oid = Just (ObjectId 7)
      target = "sixteen bytes xx" :: BS.ByteString
      params = encodeWrapCompEcdhParams 0 BS.empty 128
  mapM_ (roundtrip env resolve oid params target)
    [ (0x1053, "plain"), (0x4038, "x"), (0x4039, "cof") ]
  where
    roundtrip env resolve oid params target (mech, label) = do
      blob <- expectLabeledBytes (label ++ " wrap") =<<
        runEffect env resolve (FxWrap (MechanismId mech) oid params target)
      assertEqual (label ++ " opaque blob length") 93 (BS.length blob)
      assertEqual (label ++ " opaque prefix tag") "HKS1" (BS.take 4 blob)
      pt <- expectLabeledBytes (label ++ " unwrap") =<<
        runEffect env resolve (FxUnwrap (MechanismId mech) oid params blob)
      assertEqual (label ++ " roundtrip") target pt
      -- Fresh transport per call (like the real backend's random
      -- ephemeral key): resealing differs, and still unwraps.
      blob2 <- expectLabeledBytes (label ++ " wrap again") =<<
        runEffect env resolve (FxWrap (MechanismId mech) oid params target)
      assertBool (label ++ " fresh transport") (blob2 /= blob)
      pt2 <- expectLabeledBytes (label ++ " unwrap again") =<<
        runEffect env resolve (FxUnwrap (MechanismId mech) oid params blob2)
      assertEqual (label ++ " second roundtrip") target pt2
      -- Tampered tag fails closed (auth fault); tampered body
      -- decrypts malleably (the synthetic seal checks tag plus
      -- padding only, like the CBC precedent - the real backend
      -- pins true integrity).
      let flipAt i = BS.take i blob <> BS.pack [BS.index blob i `xor` 0x01] <> BS.drop (i + 1) blob
      r <- runEffect env resolve (FxUnwrap (MechanismId mech) oid params (flipAt 69))
      case r of
        GotCryptoError _ -> pure ()
        other -> assertFailure (label ++ " tag tamper must fail closed, got " ++ show other)
      malleable <- expectLabeledBytes (label ++ " body tamper") =<<
        runEffect env resolve (FxUnwrap (MechanismId mech) oid params (flipAt 80))
      assertBool (label ++ " body change detected") (malleable /= target)

caseRsaCompWrap :: IO ()
caseRsaCompWrap = withSynth "11" $ \env -> do
  let oid = Just (ObjectId 7)
      target = "sixteen bytes xx" :: BS.ByteString
      params = encodeWrapCompRsaParams "SHA256" "SHA256" BS.empty 256
  -- Synthetic RSA halves are DER with a shared modulus: the KEK
  -- seal is modulus-wide and the wrapped target follows (256 + 24).
  (priv, mpub) <- expectOk "gen rsa-2048" =<< generateKey env (GenRSA 2048 65537)
  pub <- case mpub of
    Just p -> pure p
    Nothing -> assertFailure "gen rsa-2048 must mint a pair" >> undefined
  let wrapResolve _ = Just pub
      unwrapResolve _ = Just priv
  blob <- expectLabeledBytes "rsa wrap" =<<
    runEffect env wrapResolve (FxWrap (MechanismId 0x1054) oid params target)
  assertEqual "synthetic blob length" 280 (BS.length blob)
  pt <- expectLabeledBytes "rsa unwrap" =<<
    runEffect env unwrapResolve (FxUnwrap (MechanismId 0x1054) oid params blob)
  assertEqual "synthetic roundtrip" target pt
  -- Fresh KEK per wrap; tampered head and tail fail closed.
  blob2 <- expectLabeledBytes "rsa wrap again" =<<
    runEffect env wrapResolve (FxWrap (MechanismId 0x1054) oid params target)
  assertBool "fresh KEK" (BS.take 256 blob2 /= BS.take 256 blob)
  rHead <- runEffect env unwrapResolve (FxUnwrap (MechanismId 0x1054) oid params (flipAt 0 blob))
  case rHead of
    GotCryptoError _ -> pure ()
    other -> assertFailure ("head tamper must fail closed, got " ++ show other)
  rTail <- runEffect env unwrapResolve (FxUnwrap (MechanismId 0x1054) oid params (flipAt 256 blob))
  case rTail of
    GotCryptoError _ -> pure ()
    other -> assertFailure ("tail tamper must fail closed, got " ++ show other)
  -- Cross-strength opens fail closed.
  let params128 = encodeWrapCompRsaParams "SHA256" "SHA256" BS.empty 128
  rCross <- runEffect env unwrapResolve (FxUnwrap (MechanismId 0x1054) oid params128 blob)
  case rCross of
    GotCryptoError _ -> pure ()
    other -> assertFailure ("cross-strength must fail closed, got " ++ show other)
  where
    flipAt i bs =
      BS.take i bs <> BS.pack [BS.index bs i `xor` 0x01] <> BS.drop (i + 1) bs

-- Pub-from-priv synthetic double: deterministic, labeled
-- (opaque to the SPKI parsers), stable across calls and key
-- shapes carrying the same bytes.
casePubFromPrivSynth :: IO ()
casePubFromPrivSynth = withSynth "11" $ \env -> do
  a <- expectOk "first" =<< pubFromPriv env (KeyBytes "base-half")
  b <- expectOk "second" =<< pubFromPriv env (KeyDer "base-half")
  c <- expectOk "other" =<< pubFromPriv env (KeyBytes "other-half")
  assertEqual "deterministic" a b
  assertEqual "width" 64 (BS.length a)
  assertBool "distinct bases differ" (a /= c)
  case spkiPoint a of
    Nothing -> pure ()
    Just _ -> assertFailure "double parses as SPKI"

expectLabeledBytes :: String -> CryptoResult -> IO ByteString
expectLabeledBytes label r = case r of
  GotBytes b -> pure b
  other -> assertFailure (label ++ ": expected bytes, got " ++ show other)
