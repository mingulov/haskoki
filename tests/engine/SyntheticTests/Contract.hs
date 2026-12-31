{- | Synthetic backend contract cases: lifecycle, guards, caps, core operations.
-}
{-# LANGUAGE OverloadedStrings #-}
module SyntheticTests.Contract
  ( caseDigestClass
  , caseDigestXof
  , caseOpenCaps
  , caseUnsupportedRest
  , caseClosedGuards
  , caseDigestMultipart
  , caseDigestStreamAll
  , caseDigestSnapshot
  , caseDigestWidths
  , caseMultipartAlg
  , caseSnapshotAlg
  , caseHmacWidths
  , caseHmacTrunc
  , caseMac
  , caseSign
  , caseCipher
  , caseCapsFull
  , caseVerifyCategory
  , caseVerifyBadKeyCell
  , caseDriverBridge
  , caseCipherSpecs
  , caseLegacyCipherSpecs
  , caseRsaRoundtrip
  , casePssRoundtrip
  , caseX931Roundtrip
  , casePoly1305Roundtrip
  , caseKmacRoundtrip
  , caseAeadRoundtrip
  , caseAeadCcmRoundtrip
  , caseSpecialsRefuse
  , caseSynthCapsEvaluated
  , caseForceCapsCoverage
  ) where

import Data.Bits (complement)
import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import Control.Exception (SomeException, evaluate, fromException, try)
import Data.IORef (newIORef, readIORef)
import qualified Data.Map.Strict as Map
import qualified Data.Set as Set
import qualified Data.Text as T
import Test.Tasty.HUnit (assertBool, assertEqual, assertFailure)

import LazyWalk (TrackerFired (..), lazyClosures, trackedInt, trackedTail)

import CapsBattery (assertCapsCommon, assertCapsSyntheticExtras)
import OpenSSL.Fixtures (tamperLast)
import Haskoki.Engine.Backend
  ( AeadSpec (..)
  , BackendCaps (..)
  , BackendEnv
  , BackendError (..)
  , CipherCaps (..)
  , CipherSpec (..)
  , cipherIvLen
  , cipherKeyLens
  , CryptoBackend (..)
  , DigestAlg (..)
  , DigestCaps (..)
  , EcSpec (..)
  , EngineResult (..)
  , forceCaps
  , KdfCaps (..)
  , KemCaps (..)
  , KeyMaterial (..)
  , KeyRef (..)
  , MacCaps (..)
  , MacSpec (..)
  , OaepParams (..)
  , PssParams (..)
  , RsaCipherParams (..)
  , SigCaps (..)
  , SigSpec (..)
  )
import Haskoki.Engine.Driver (encodeResult, runEffect)
import Haskoki.Engine.Synthetic
  ( synthCapsBuild
  , Synthetic (..)
  , synthDigestLength
  , synthMacLength
  , synthSigLength
  )
import Haskoki.Operation.Effect (CryptoEffect (..), CryptoError (..), CryptoResult (..), cryptoCode)
import Haskoki.Operation.KeyManagement
  (GenArgs (..), encodeGenArgs)
import Haskoki.Operation.State (CipherDir (..))
import qualified Haskoki.Outcome as O
import Haskoki.Registry (MechanismId (..))
import Haskoki.Registry.Generated (mustGeneratedId)
import Haskoki.Request (FunctionId (..))
import Haskoki.Types (EngineResourceId (..), ObjectId (..), ReturnCode (..))
import SyntheticTests.Fixtures

expectUnsavable :: String -> Either String ByteString -> IO ()
expectUnsavable label r = case r of
  Left _ -> pure ()
  Right b -> assertFailure (label ++ ": expected Left, got " ++ show (BS.length b) ++ " bytes")

expectSigLenRange :: String -> EngineResult a -> IO ()
expectSigLenRange label r = case r of
  EngineFail (BackendSigLenRange _) -> pure ()
  EngineFail e -> assertFailure (label ++ ": expected BackendSigLenRange, got " ++ show e)
  EngineOk _ -> assertFailure (label ++ ": expected BackendSigLenRange, got EngineOk")

-- | Golden digest bytes as hex: characterization value observed
-- from the first passing run (cf. the fixture goldens, likewise
-- observed-then-pinned), locking the stable synthetic contract
-- against accidental drift. Sanity shape (32 bytes, deterministic,
-- input-sensitive) is asserted alongside, not by the golden alone.
synthDigestAbcHex :: String
synthDigestAbcHex = "4b3984eaffdebf1d55ed43c79908966f0416e509a7ea4068618bdba8dc2afca8"

-- ---------------------------------------------------------------------------
-- Part 1 cases
-- ---------------------------------------------------------------------------

caseDigestClass :: IO ()
caseDigestClass = withSynth "11" $ \env -> do
  d1 <- expectOk "digest abc" =<< digestOneShot env D_SHA256 "abc"
  assertEqual "digest length" 32 (BS.length d1)
  assertEqual "declared length" synthDigestLength (BS.length d1)
  assertEqual "golden digest bytes" synthDigestAbcHex (hexBytes d1)
  d2 <- expectOk "digest abc again" =<< digestOneShot env D_SHA256 "abc"
  assertEqual "digest deterministic" d1 d2
  dEmpty <- expectOk "digest empty" =<< digestOneShot env D_SHA256 BS.empty
  assertEqual "empty digest length" synthDigestLength (BS.length dEmpty)
  assertBool "empty differs from abc" (dEmpty /= d1)
  dTampered <- expectOk "digest abd" =<< digestOneShot env D_SHA256 "abd"
  assertBool "data change detected" (dTampered /= d1)

caseDigestXof :: IO ()
caseDigestXof = withSynth "11" $ \env -> do
  x32 <- expectOk "xof128 abc/32" =<< digestXof env D_SHAKE128 "abc" 32
  assertEqual "xof128 length" 32 (BS.length x32)
  x64 <- expectOk "xof128 abc/64" =<< digestXof env D_SHAKE128 "abc" 64
  assertEqual "xof128 prefix" x32 (BS.take 32 x64)
  x32b <- expectOk "xof128 abc/32 again" =<< digestXof env D_SHAKE128 "abc" 32
  assertEqual "xof deterministic" x32 x32b
  y32 <- expectOk "xof256 abc/32" =<< digestXof env D_SHAKE256 "abc" 32
  assertBool "algs separate" (y32 /= x32)
  xabd <- expectOk "xof128 abd/32" =<< digestXof env D_SHAKE128 "abd" 32
  assertBool "input separates" (xabd /= x32)
  x1 <- expectOk "xof128 abc/1" =<< digestXof env D_SHAKE128 "abc" 1
  assertEqual "unit prefix" (BS.take 1 x32) x1
  expectUnsupported "fixed alg refuses xof" =<< digestXof env D_SHA256 "abc" 32

caseOpenCaps :: IO ()
caseOpenCaps = do
  r <- openBackend "11" :: IO (EngineResult (BackendEnv Synthetic))
  env <- case r of
    EngineFail err -> assertFailure ("open 11 failed: " ++ show err)
    EngineOk e -> pure e
  caps <- queryCapabilities env
  assertEqual "backend name" "synthetic" (bcName caps)
  assertEqual "backendName tag" "synthetic" (backendName (Just Synthetic))
  assertBool "sha256 advertised" (Set.member D_SHA256 (dcAlgs (bcDigests caps)))
  assertBool "multipart advertised" (dcMultipart (bcDigests caps))
  closeBackend env
  bad <- openBackend "bogus" :: IO (EngineResult (BackendEnv Synthetic))
  expectBadParam "open bogus" bad
  empty <- openBackend "" :: IO (EngineResult (BackendEnv Synthetic))
  expectBadParam "open empty" empty

ecdsaRaw :: SigSpec
ecdsaRaw = SigECDSA (EcSpec "P-256" "RAW") (Just D_SHA256)

-- | Blanket pin for the unmigrated surface: everything outside the
-- migrated set answers BackendUnsupported (the class-law default), so
-- each slice demonstrably narrows it. Permanent outsiders stay;
-- temporary entries migrated out part by part (multipart digest
-- + restore, mac + sign/verify, cipher, generateKey +
-- importKey). What remains is the permanent unsupported set.
caseUnsupportedRest :: IO ()
caseUnsupportedRest = withSynth "11" $ \env -> do
  -- Permanent: outside the synthetic capability set (stays).
  -- sha384 is supported; XOF stays the digest holdout.
  -- In-range truncation is supported (see caseHmacTrunc);
  -- out-of-range lengths stay the MAC holdout.
  expectUnsupported "digest shake128" =<< digestOneShot env D_SHAKE128 "abc"
  expectUnsupported "hmac over-width truncation" =<<
    macSign env (MacHMAC D_SHA256 (Just 33)) key32 "hello"
  -- The NIST prime curves are supported (see caseEcdsaCurves);
  -- P-224 stays the curve holdout.
  expectUnsupported "ecdsa p224" =<<
    sign env (SigECDSA (EcSpec "P-224" "DER") (Just D_SHA256)) key32 "msg"
  -- The 23-spec CBC/CTR/ECB set is supported (see
  -- caseCipherSpecs, which roundtrips the CTR stream specs too).
  ctrCt <- expectOk "aes128-ctr served" =<<
    cipherEncrypt env C_AES128_CTR (KeyBytes "0123456789abcdef") "0123456789abcdef" "0123456789abcdef"
  ctrPt <- expectOk "aes128-ctr opens" =<<
    cipherDecrypt env C_AES128_CTR (KeyBytes "0123456789abcdef") "0123456789abcdef" ctrCt
  assertEqual "aes128-ctr reversible" "0123456789abcdef" ctrPt
  -- AEAD is supported (see caseAeadRoundtrip).
  -- OAEP is supported (see caseOaepRoundtrip); XOF
  -- hashes stay out.
  expectUnsupported "pkeyEncrypt xof" =<<
    pkeyEncrypt env (RsaOaep (OaepParams D_SHAKE128 D_SHA256 BS.empty)) key32 "m"
  expectUnsupported "pkeyDecrypt xof" =<<
    pkeyDecrypt env (RsaOaep (OaepParams D_SHA256 D_SHAKE256 BS.empty)) key32 "c"
  expectResourceGone "exportKey unknown" =<<
    exportKey env (KeyRef (EngineResourceId 999) "SYM")
  -- (All temporary entries migrated out; the ML-KEM entries:
  -- generation and encapsulation are supported, covered by
  -- caseKemRoundtrip.)

caseClosedGuards :: IO ()
caseClosedGuards = do
  r <- openBackend "11" :: IO (EngineResult (BackendEnv Synthetic))
  env <- case r of
    EngineFail err -> assertFailure ("open failed: " ++ show err)
    EngineOk e -> pure e
  closeBackend env
  dr <- digestOneShot env D_SHA256 "abc"
  case dr of
    EngineFail (BackendInvalidState _ _) -> pure ()
    other -> assertFailure ("expected InvalidState, got " ++ show other)
  -- Guard-before-state: a capability miss still reports
  -- Unsupported on a closed backend, never InvalidState.
  expectUnsupported "closed unsupported stays Unsupported" =<<
    digestOneShot env D_SHAKE128 "abc"

-- ---------------------------------------------------------------------------
-- Part 2 cases: multipart digest + versioned resource snapshots
-- ---------------------------------------------------------------------------

caseDigestMultipart :: IO ()
caseDigestMultipart = withSynth "11" $ \env -> do
  one <- expectOk "one-shot abc" =<< digestOneShot env D_SHA256 "abc"
  rid <- expectOk "digestInit" =<< digestInit env D_SHA256
  expectOk "update(a)" =<< digestUpdate env rid "a"
  expectOk "update(bc)" =<< digestUpdate env rid "bc"
  d <- expectOk "digestFinal" =<< digestFinal env rid
  assertEqual "multipart == one-shot" one d
  assertEqual "multipart golden" synthDigestAbcHex (hexBytes d)
  -- Final consumes the handle (exactly-once release).
  expectResourceGone "second final" =<< digestFinal env rid
  expectResourceGone "update after final" =<< digestUpdate env rid "x"
  -- Unknown handles are ResourceGone, never fabricated.
  expectResourceGone "update unknown" =<<
    digestUpdate env (EngineResourceId 999) "x"
  expectResourceGone "final unknown" =<<
    digestFinal env (EngineResourceId 999)
  -- Capability guard runs before allocation (XOF stays unsupported).
  expectUnsupported "init shake128" =<< digestInit env D_SHAKE128
  -- Release drops the handle without finalizing.
  rid2 <- expectOk "digestInit 2" =<< digestInit env D_SHA256
  releaseResource env rid2
  expectResourceGone "final after release" =<< digestFinal env rid2

-- | Streamed multipart is byte-identical to the one-shot
-- across every fixed-width digest algorithm (the XOFs stay
-- unsupported on both paths, pinned above).
caseDigestStreamAll :: IO ()
caseDigestStreamAll = withSynth "11" $ \env -> do
  let msg = "the quick brown fox jumps over the lazy dog" :: ByteString
      (a, b) = BS.splitAt 20 msg
  mapM_ (check env (a <> b) a b)
    [ D_MD5, D_SHA1, D_SHA224, D_SHA256, D_SHA384, D_SHA512
    , D_SHA512_224, D_SHA512_256
    , D_SHA3_224, D_SHA3_256, D_SHA3_384, D_SHA3_512
    , D_RIPEMD160
    , D_BLAKE2B512
    , D_BLAKE2B160, D_BLAKE2B256, D_BLAKE2B384
    ]
  where
    check env full a b alg = do
      one <- expectOk ("one-shot " ++ show alg) =<< digestOneShot env alg full
      rid <- expectOk ("init " ++ show alg) =<< digestInit env alg
      expectOk ("update(a) " ++ show alg) =<< digestUpdate env rid a
      expectOk ("update(b) " ++ show alg) =<< digestUpdate env rid b
      d <- expectOk ("final " ++ show alg) =<< digestFinal env rid
      assertEqual ("multipart == one-shot: " ++ show alg) one d

caseDigestSnapshot :: IO ()

caseDigestWidths :: IO ()
caseDigestWidths = withSynth "11" $ \env -> do
  -- (alg, width): the recipe widths, executed against synthetic.
  let widths =
        [ (D_SHA224, 28), (D_SHA256, 32), (D_SHA384, 48), (D_SHA512, 64)
        , (D_SHA512_224, 28), (D_SHA512_256, 32)
        , (D_SHA3_224, 28), (D_SHA3_256, 32), (D_SHA3_384, 48), (D_SHA3_512, 64)
        , (D_MD5, 16), (D_SHA1, 20), (D_RIPEMD160, 20)
        , (D_BLAKE2B512, 64)
        , (D_BLAKE2B160, 20), (D_BLAKE2B256, 32), (D_BLAKE2B384, 48)
        ]
  outs <- mapM (\(alg, w) -> do
    d <- expectOk ("digest " ++ show alg) =<< digestOneShot env alg "abc"
    assertEqual ("width " ++ show alg) w (BS.length d)
    d2 <- expectOk ("redigest " ++ show alg) =<< digestOneShot env alg "abc"
    assertEqual ("deterministic " ++ show alg) d d2
    pure (alg, d)) widths
  -- Domain separation: same input, distinct bytes per algorithm.
  let digests = map snd outs
  assertEqual "all algs differ" (length digests) (length (nub digests))
  where
    nub = foldr (\x acc -> if x `elem` acc then acc else x : acc) []

caseMultipartAlg :: IO ()
caseMultipartAlg = withSynth "11" $ \env -> do
  -- Final must use the INIT algorithm, not SHA-256: multipart
  -- output equals one-shot output per algorithm, at full width.
  mapM_ (checkAlg env)
    [ D_MD5, D_SHA1, D_SHA224, D_SHA256, D_SHA384, D_SHA512
    , D_SHA512_224, D_SHA512_256
    , D_SHA3_224, D_SHA3_256, D_SHA3_384, D_SHA3_512
    , D_RIPEMD160
    , D_BLAKE2B512
    , D_BLAKE2B160, D_BLAKE2B256, D_BLAKE2B384
    ]
  where
    checkAlg e alg = do
      rid <- expectOk ("init " ++ show alg) =<< digestInit e alg
      expectOk "update(a)" =<< digestUpdate e rid "a"
      expectOk "update(bc)" =<< digestUpdate e rid "bc"
      d <- expectOk "final" =<< digestFinal e rid
      one <- expectOk "one-shot" =<< digestOneShot e alg "abc"
      assertEqual ("multipart == one-shot " ++ show alg) one d

caseSnapshotAlg :: IO ()
caseSnapshotAlg = withSynth "11" $ \env -> do
  -- Snapshot/restore preserves the algorithm across the boundary.
  rid <- expectOk "digestInit" =<< digestInit env D_SHA384
  expectOk "update(a)" =<< digestUpdate env rid "a"
  snap <- snapshotResource env rid
  ctx <- case snap of
    Left err -> assertFailure ("snapshot failed: " ++ err) >> undefined
    Right b -> pure b
  rid2 <- expectOk "restore" =<< restoreResource env ctx
  expectOk "update(bc)" =<< digestUpdate env rid2 "bc"
  d <- expectOk "digestFinal" =<< digestFinal env rid2
  one <- expectOk "one-shot abc" =<< digestOneShot env D_SHA384 "abc"
  assertEqual "restored sha384 == one-shot" one d
  assertEqual "restored width" 48 (BS.length d)

-- | (alg, width): the recipe widths, executed against synthetic MAC.
hmacWidths :: [(DigestAlg, Int)]
hmacWidths =
  [ (D_SHA224, 28), (D_SHA256, 32), (D_SHA384, 48), (D_SHA512, 64)
  , (D_SHA512_224, 28), (D_SHA512_256, 32)
  , (D_SHA3_224, 28), (D_SHA3_256, 32), (D_SHA3_384, 48), (D_SHA3_512, 64)
  , (D_MD5, 16), (D_SHA1, 20), (D_RIPEMD160, 20)
  , (D_BLAKE2B512, 64)
  , (D_BLAKE2B160, 20), (D_BLAKE2B256, 32), (D_BLAKE2B384, 48)
  ]

caseHmacWidths :: IO ()
caseHmacWidths = withSynth "11" $ \env -> do
  outs <- mapM (\(alg, w) -> do
    t <- expectOk ("mac " ++ show alg)
      =<< macSign env (MacHMAC alg Nothing) key32 "hello"
    assertEqual ("width " ++ show alg) w (BS.length t)
    t2 <- expectOk ("remac " ++ show alg)
      =<< macSign env (MacHMAC alg Nothing) key32 "hello"
    assertEqual ("deterministic " ++ show alg) t t2
    ok <- expectOk ("verify " ++ show alg)
      =<< macVerify env (MacHMAC alg Nothing) key32 "hello" t
    assertBool ("roundtrip " ++ show alg) ok
    pure (alg, t)) hmacWidths
  -- Domain separation: same key and input, distinct bytes per alg.
  let tags = map snd outs
  assertEqual "all algs differ" (length tags) (length (nub tags))
  where
    nub = foldr (\x acc -> if x `elem` acc then acc else x : acc) []

caseHmacTrunc :: IO ()
caseHmacTrunc = withSynth "11" $ \env -> do
  full <- expectOk "full tag" =<< macSign env hmacFull key32 "hello"
  trunc16 <- expectOk "truncated tag" =<< macSign env (MacHMAC D_SHA256 (Just 16)) key32 "hello"
  assertEqual "truncation slices the full tag" (BS.take 16 full) trunc16
  ok <- expectOk "truncated verifies" =<< macVerify env (MacHMAC D_SHA256 (Just 16)) key32 "hello" trunc16
  assertBool "truncated roundtrip" ok
  expectSigLenRange "full tag rejected under trunc spec" =<<
    macVerify env (MacHMAC D_SHA256 (Just 16)) key32 "hello" full
  -- Every recipe alg honors its own ceiling: width ok, width+1 and
  -- zero refused without fallback.
  mapM_ (\(alg, w) -> do
    tw <- expectOk ("ceiling " ++ show alg)
      =<< macSign env (MacHMAC alg (Just w)) key32 "hello"
    fw <- expectOk ("full " ++ show alg)
      =<< macSign env (MacHMAC alg Nothing) key32 "hello"
    assertEqual ("ceiling == full " ++ show alg) fw tw
    t1 <- expectOk ("one byte " ++ show alg)
      =<< macSign env (MacHMAC alg (Just 1)) key32 "hello"
    assertEqual ("single byte " ++ show alg) 1 (BS.length t1)
    expectUnsupported ("zero refused " ++ show alg) =<<
      macSign env (MacHMAC alg (Just 0)) key32 "hello"
    expectUnsupported ("over-width refused " ++ show alg) =<<
      macSign env (MacHMAC alg (Just (w + 1))) key32 "hello"
    ) hmacWidths
  -- XOFs never make fixed-width tags.
  expectUnsupported "shake128 hmac" =<<
    macSign env (MacHMAC D_SHAKE128 Nothing) key32 "hello"
  expectUnsupported "shake256 hmac" =<<
    macSign env (MacHMAC D_SHAKE256 (Just 16)) key32 "hello"

caseDigestSnapshot = withSynth "11" $ \env -> do
  rid <- expectOk "digestInit" =<< digestInit env D_SHA256
  expectOk "update(a)" =<< digestUpdate env rid "a"
  snap <- snapshotResource env rid
  ctx <- case snap of
    Left err -> assertFailure ("snapshot failed: " ++ err)
    Right b -> pure b
  -- Explicit format version: digest contexts start with 0x02
  -- (key contexts are 0x01; see the key-generation case).
  assertEqual "digest context version" 2 (BS.head ctx)
  rid2 <- expectOk "restore" =<< restoreResource env ctx
  assertBool "restore mints a fresh handle" (rid2 /= rid)
  expectOk "update(bc)" =<< digestUpdate env rid2 "bc"
  d <- expectOk "digestFinal" =<< digestFinal env rid2
  one <- expectOk "one-shot abc" =<< digestOneShot env D_SHA256 "abc"
  assertEqual "restored stream == one-shot" one d
  -- The pre-snapshot handle is undisturbed by the snapshot.
  expectOk "update(bc) on original" =<< digestUpdate env rid "bc"
  dOrig <- expectOk "final original" =<< digestFinal env rid
  assertEqual "original stream == one-shot" one dOrig
  -- Strict parse: garbage, truncation, and version skew reject.
  expectBadParam "restore garbage" =<< restoreResource env "bogus"
  expectBadParam "restore truncated" =<<
    restoreResource env (BS.take 3 ctx)
  expectBadParam "restore bad version" =<<
    restoreResource env (BS.singleton 0x09 <> BS.drop 1 ctx)
  expectUnsavable "snapshot unknown" =<<
    snapshotResource env (EngineResourceId 999)

-- ---------------------------------------------------------------------------
-- Part 3 cases: MAC + signatures
-- ---------------------------------------------------------------------------

caseMac :: IO ()
caseMac = withSynth "11" $ \env -> do
  mac <- expectOk "mac hello" =<< macSign env hmacFull key32 "hello"
  assertEqual "mac length" synthMacLength (BS.length mac)
  assertEqual "declared mac length" 32 (BS.length mac)
  mac2 <- expectOk "mac hello again" =<< macSign env hmacFull key32 "hello"
  assertEqual "mac deterministic" mac mac2
  ok <- expectOk "verify good" =<< macVerify env hmacFull key32 "hello" mac
  assertBool "good tag verifies" ok
  expectAuthFailed "changed data rejected" =<<
    macVerify env hmacFull key32 "hellp" mac
  expectAuthFailed "wrong key rejected" =<<
    macVerify env hmacFull otherKey32 "hello" mac
  expectSigLenRange "extended tag rejected" =<<
    macVerify env hmacFull key32 "hello" (mac <> "x")
  expectSigLenRange "truncated tag rejected" =<<
    macVerify env hmacFull key32 "hello" (BS.take 16 mac)
  -- Capability misses: wrong MAC family (per-algorithm HMAC;
  -- see caseHmacWidths).
  expectUnsupported "cmac unsupported" =<<
    macSign env (MacCMAC C_AES256_CBC) key32 "hello"
  r <- macSign env hmacFull (KeyBytes BS.empty) "hello"
  case r of
    EngineFail (BackendBadKey _ _) -> pure ()
    EngineFail e -> assertFailure ("empty key must be BadKey, got " ++ show e)
    EngineOk _ -> assertFailure "empty key must be BadKey, got EngineOk"
  expectResourceGone "mac with unknown ref" =<<
    macSign env hmacFull (KeyRefMaterial (KeyRef (EngineResourceId 999) "SYM")) "hello"

caseSign :: IO ()
caseSign = withSynth "11" $ \env -> do
  sig <- expectOk "sign msg" =<< sign env ecdsaDer key32 "msg"
  assertEqual "sig length" synthSigLength (BS.length sig)
  assertEqual "declared sig length" 64 (BS.length sig)
  sig2 <- expectOk "sign msg again" =<< sign env ecdsaDer key32 "msg"
  assertEqual "sign deterministic" sig sig2
  expectOk "verify good" =<< verify env ecdsaDer key32 "msg" sig
  expectAuthFailed "changed data rejected" =<<
    verify env ecdsaDer key32 "msf" sig
  expectAuthFailed "wrong key rejected" =<<
    verify env ecdsaDer otherKey32 "msg" sig
  expectAuthFailed "tampered sig rejected" =<<
    verify env ecdsaDer key32 "msg" (tamperLast sig)
  -- Encodings are explicit participants: DER and RAW both run, give
  -- different bytes, and never verify across (no silent conversion).
  sigR <- expectOk "sign raw" =<< sign env ecdsaRaw key32 "msg"
  assertEqual "raw length" synthSigLength (BS.length sigR)
  assertBool "encoding participates" (sigR /= sig)
  expectOk "verify raw" =<< verify env ecdsaRaw key32 "msg" sigR
  expectAuthFailed "der sig under raw rejected" =<<
    verify env ecdsaRaw key32 "msg" sig
  expectAuthFailed "raw sig under der rejected" =<<
    verify env ecdsaDer key32 "msg" sigR
  -- Outside the set: off-set curves/digests.
  -- (Raw ECDSA, the NIST prime curves, and every fixed-width
  -- digest are supported, see caseEcdsaCurves; EdDSA signs
  -- inside the set, see caseEddsaRoundtrip.)
  expectUnsupported "p224" =<<
    sign env (SigECDSA (EcSpec "P-224" "DER") (Just D_SHA256)) key32 "msg"
  expectUnsupported "xof digest" =<<
    sign env (SigECDSA (EcSpec "P-256" "DER") (Just D_SHAKE128)) key32 "msg"
  edSig <- expectOk "eddsa signs" =<<
    sign env (SigEdDSA (EcSpec "Ed25519" "RAW") False BS.empty) key32 "msg"
  expectOk "eddsa verifies" =<<
    verify env (SigEdDSA (EcSpec "Ed25519" "RAW") False BS.empty) key32 "msg" edSig

-- ---------------------------------------------------------------------------
-- Part 4 case: cipher
-- ---------------------------------------------------------------------------

caseCipher :: IO ()
caseCipher = withSynth "11" $ \env -> do
  let iv = "0123456789abcdef"
      plain = "sixteen bytes xx" -- 15 bytes: odd length, no padding
  ct <- expectOk "encrypt" =<< cipherEncrypt env C_AES256_CBC key32 iv plain
  -- Explicit length contract: length-preserving stream construction.
  assertEqual "cipher length-preserving" (BS.length plain) (BS.length ct)
  pt <- expectOk "decrypt" =<< cipherDecrypt env C_AES256_CBC key32 iv ct
  assertEqual "cipher reversible" plain pt
  wrongKey <- expectOk "decrypt wrong key" =<<
    cipherDecrypt env C_AES256_CBC otherKey32 iv ct
  assertBool "wrong key detected" (wrongKey /= plain)
  otherIv <- expectOk "encrypt other iv" =<<
    cipherEncrypt env C_AES256_CBC key32 "fedcba9876543210" plain
  assertBool "iv change detected" (otherIv /= ct)
  tampered <- expectOk "decrypt tampered" =<<
    cipherDecrypt env C_AES256_CBC key32 iv ("X" <> BS.drop 1 ct)
  assertBool "data change detected" (tampered /= plain)
  emptyCt <- expectOk "encrypt empty" =<<
    cipherEncrypt env C_AES256_CBC key32 iv BS.empty
  assertEqual "empty roundtrip" BS.empty emptyCt
  ct2 <- expectOk "encrypt deterministic" =<<
    cipherEncrypt env C_AES256_CBC key32 iv plain
  assertEqual "encrypt deterministic" ct ct2
  -- Typed length errors (AES-256 shape: 32-byte key, 16-byte iv).
  expectBadParam "short key" =<<
    cipherEncrypt env C_AES256_CBC (KeyBytes "short") iv plain
  expectBadParam "short iv" =<<
    cipherEncrypt env C_AES256_CBC key32 "short" plain
  expectBadParam "decrypt short iv" =<<
    cipherDecrypt env C_AES256_CBC key32 "short" ct
  -- AES-128-CBC is supported; a 32-byte key against
  -- it is a typed length refusal, not a capability miss.
  expectBadParam "aes128 wrong key" =<<
    cipherEncrypt env C_AES128_CBC key32 iv plain

caseCapsFull :: IO ()
caseCapsFull = withSynth "11" $ \env -> do
  caps <- queryCapabilities env
  assertEqual "backend name" "synthetic" (bcName caps)
  assertEqual "backend version" "synthetic/1" (bcVersion caps)
  assertCapsCommon caps
  assertCapsSyntheticExtras caps

-- | A non-auth backend failure on a verify path keeps its
-- category through the verify adapter (empty HMAC key ->
-- 'BackendBadKey' -> 'CryptoBadKey'), instead of collapsing to
-- 'CryptoFailed' (previously collapsed).
caseVerifyCategory :: IO ()
caseVerifyCategory = withSynth "11" $ \env -> do
  let resolve _ = Just (KeyBytes BS.empty)
      oid = Just (ObjectId 7)
  r <- runEffect env resolve
    (FxVerify (MechanismId 0x251) oid BS.empty "hello" "tag")
  assertEqual "category preserved"
    (GotCryptoError (CryptoBadKey "key" "empty key material")) r

-- | Guard: the preserved category routes to the per-function
-- cell - a bad verify key interprets to 'CKR_FUNCTION_FAILED'
-- (section 5.15 lists it; mismatch verdicts stay verdicts; see
-- the bridge roundtrip).
caseVerifyBadKeyCell :: IO ()
caseVerifyBadKeyCell = withSynth "11" $ \env -> do
  let resolve _ = Just (KeyBytes BS.empty)
      oid = Just (ObjectId 7)
  r <- runEffect env resolve
    (FxVerify (MechanismId 0x251) oid BS.empty "hello" "tag")
  case r of
    GotCryptoError e -> assertEqual "verify badkey failed"
      CKR_FUNCTION_FAILED (cryptoCode F_Verify e)
    other -> assertFailure ("expected crypto error, got " ++ show other)

caseDriverBridge :: IO ()
caseDriverBridge = withSynth "11" $ \env -> do
  let resolve _ = Just key32
      oid = Just (ObjectId 7)
  -- Digest through the bridge equals the direct call.
  direct <- expectOk "direct digest" =<< digestOneShot env D_SHA256 "abc"
  bridged <- runEffect env resolve (FxDigest (MechanismId 0x250) "abc")
  case bridged of
    GotBytes b -> assertEqual "bridge digest == direct" direct b
    other -> assertFailure ("bridge digest must be bytes, got " ++ show other)
  -- HMAC sign/verify roundtrip through the bridge.
  sres <- runEffect env resolve (FxSign (MechanismId 0x251) oid BS.empty "hello")
  tag <- case sres of
    GotBytes b -> pure b
    other -> assertFailure ("bridge mac must be bytes, got " ++ show other)
  assertEqual "bridge tag length" synthMacLength (BS.length tag)
  vres <- runEffect env resolve (FxVerify (MechanismId 0x251) oid BS.empty "hello" tag)
  case vres of
    GotValid True -> pure ()
    other -> assertFailure ("bridge verify must be true, got " ++ show other)
  vbad <- runEffect env resolve (FxVerify (MechanismId 0x251) oid BS.empty "hello" "bogus-tag-padded-to-32-bytes!!!!")
  case vbad of
    GotValid False -> pure ()
    other -> assertFailure ("bridge verify must be false, got " ++ show other)
  -- AES cipher roundtrip through the bridge.
  let iv = "0123456789abcdef"
  cres <- runEffect env resolve (FxCipher DirEncrypt (MechanismId 0x1082) oid iv "sixteen bytes xx")
  ct <- case cres of
    GotBytes b -> pure b
    other -> assertFailure ("bridge encrypt must be bytes, got " ++ show other)
  dres <- runEffect env resolve (FxCipher DirDecrypt (MechanismId 0x1082) oid iv ct)
  case dres of
    GotBytes pt -> assertEqual "bridge roundtrip" "sixteen bytes xx" pt
    other -> assertFailure ("bridge decrypt must be bytes, got " ++ show other)
  -- ECDSA roundtrip through the bridge, DER params.
  eres <- runEffect env resolve (FxSign (MechanismId 0x1041) oid "DER" "msg")
  sig <- case eres of
    GotBytes b -> pure b
    other -> assertFailure ("bridge sign must be bytes, got " ++ show other)
  assertEqual "bridge sig length" synthSigLength (BS.length sig)
  evres <- runEffect env resolve (FxVerify (MechanismId 0x1041) oid "DER" "msg" sig)
  case evres of
    GotValid True -> pure ()
    other -> assertFailure ("bridge ecdsa verify must be true, got " ++ show other)
  -- Unknown mechanisms stay honestly unsupported through the bridge.
  ures <- runEffect env resolve (FxDigest (MechanismId 0x1087) "abc")
  case ures of
    GotCryptoError (CryptoUnsupported _ _) -> pure ()
    other -> assertFailure ("unknown mech must be unsupported, got " ++ show other)
  -- The Backend/Outcome seam survives convergence.
  case encodeResult (GotValid True) of
    O.EngineOkValid True -> pure ()
    other -> assertFailure ("seam must keep verdicts, got " ++ show other)
  case encodeResult (GotBytes "b") of
    O.EngineOkBytes b | b == "b" -> pure ()
    other -> assertFailure ("seam must keep bytes, got " ++ show other)

-- ---------------------------------------------------------------------------
-- The 23-spec block-cipher set
-- ---------------------------------------------------------------------------

-- | Every advertised spec roundtrips at every accepted geometry,
-- refuses off-geometry keys and IVs typed, and stays
-- domain-separated across algorithms sharing a key and IV.
caseCipherSpecs :: IO ()
caseCipherSpecs = withSynth "11" $ \env -> do
  mapM_ (roundtripAll env) cipherSpecSet
  xtsFloor env
  -- ECB takes empty IV only; CBC takes its block.
  expectBadParam "ecb rejects iv" =<<
    cipherEncrypt env C_AES256_ECB key32 "0123456789abcdef" "sixteen bytes xx"
  expectBadParam "cbc rejects empty iv" =<<
    cipherEncrypt env C_AES256_CBC key32 BS.empty "sixteen bytes xx"
  expectBadParam "des3 rejects 16-byte iv" =<<
    cipherEncrypt env C_DES3_CBC des3Key24 "0123456789abcdef" "eight!!!"
  -- Domain separation: AES-128-CBC and ARIA-128-CBC share key and
  -- IV bytes but must not emit the same test ciphertext (and the
  -- same for the ECB pair with empty IVs).
  let k16 = KeyBytes "0123456789abcdef"
      iv16 = "0123456789abcdef"
  aesCt <- expectOk "aes128-cbc" =<<
    cipherEncrypt env C_AES128_CBC k16 iv16 "sixteen bytes xx"
  ariaCt <- expectOk "aria128-cbc" =<<
    cipherEncrypt env C_ARIA128_CBC k16 iv16 "sixteen bytes xx"
  assertBool "cbc algs separated" (aesCt /= ariaCt)
  aesEcb <- expectOk "aes128-ecb" =<<
    cipherEncrypt env C_AES128_ECB k16 BS.empty "sixteen bytes xx"
  ariaEcb <- expectOk "aria128-ecb" =<<
    cipherEncrypt env C_ARIA128_ECB k16 BS.empty "sixteen bytes xx"
  assertBool "ecb algs separated" (aesEcb /= ariaEcb)
  aesCtr <- expectOk "aes128-ctr" =<<
    cipherEncrypt env C_AES128_CTR k16 iv16 "sixteen bytes xx"
  camCtr <- expectOk "camellia128-ctr" =<<
    cipherEncrypt env C_CAMELLIA128_CTR k16 iv16 "sixteen bytes xx"
  assertBool "ctr algs separated" (aesCtr /= camCtr)
  where
    cipherSpecSet :: [CipherSpec]
    cipherSpecSet =
      [ C_AES128_CBC, C_AES192_CBC, C_AES256_CBC
      , C_AES128_CTR, C_AES192_CTR, C_AES256_CTR
      , C_AES128_ECB, C_AES192_ECB, C_AES256_ECB
      , C_DES3_CBC, C_DES3_ECB
      , C_ARIA128_CBC, C_ARIA192_CBC, C_ARIA256_CBC
      , C_ARIA128_ECB, C_ARIA192_ECB, C_ARIA256_ECB
      , C_CAMELLIA128_CBC, C_CAMELLIA192_CBC, C_CAMELLIA256_CBC
      , C_CAMELLIA128_ECB, C_CAMELLIA192_ECB, C_CAMELLIA256_ECB
      , C_CAMELLIA128_CTR, C_CAMELLIA192_CTR, C_CAMELLIA256_CTR
      , C_AES128_CTR, C_AES192_CTR, C_AES256_CTR
      , C_AES128_XTS, C_AES256_XTS
      ]
    xtsFloor env = do
      let key = KeyBytes (BS.replicate 32 0x4b)
          tweak = BS.replicate 16 0x77
      expectBadParam "xts rejects short input" =<<
        cipherEncrypt env C_AES128_XTS key tweak "fifteen bytes!!"
    roundtripAll env cspec = mapM_ (roundtripOne env cspec) (cipherKeyLens cspec)
    roundtripOne env cspec keyLen = do
      let key = KeyBytes (BS.replicate keyLen 0x4b)
          iv = BS.replicate (cipherIvLen cspec) 0x77
          plain = "odd-length plaintext, no padding"
          label = show cspec ++ "/" ++ show keyLen
      ct <- expectOk ("encrypt " ++ label) =<<
        cipherEncrypt env cspec key iv plain
      assertEqual ("length-preserving " ++ label) (BS.length plain) (BS.length ct)
      pt <- expectOk ("decrypt " ++ label) =<<
        cipherDecrypt env cspec key iv ct
      assertEqual ("reversible " ++ label) plain pt
      expectBadParam ("short key " ++ label) =<<
        cipherEncrypt env cspec (KeyBytes "short") iv plain

-- ---------------------------------------------------------------------------
-- The legacy block-cipher set (variable key lengths need their own
-- roundtrip: floor/mid/ceiling widths, out-of-range refusals, and
-- the RC2 effective-bits range shared with the real backend)
-- ---------------------------------------------------------------------------

caseLegacyCipherSpecs :: IO ()
caseLegacyCipherSpecs = withSynth "11" $ \env -> do
  mapM_ (uncurry (roundtripWidths env)) legacySpecWidths
  -- Out-of-range key lengths refuse typed.
  -- Empty key material is rejected at key resolution (BadKey),
  -- before any length check runs.
  expectBadKey "cast rejects empty key" =<<
    cipherEncrypt env C_CAST128_ECB (KeyBytes BS.empty) BS.empty plain
  expectBadParam "cast rejects 17-byte key" =<<
    cipherEncrypt env C_CAST128_ECB (KeyBytes (BS.replicate 17 0x4b)) BS.empty plain
  expectBadParam "cast rejects 9-byte key" =<<
    cipherEncrypt env C_CAST_ECB (KeyBytes "123456789") BS.empty plain
  expectBadParam "cast3 rejects 9-byte key" =<<
    cipherEncrypt env C_CAST3_CBC (KeyBytes "123456789") iv8 plain
  expectBadParam "bf rejects 3-byte key" =<<
    cipherEncrypt env C_BLOWFISH_CBC (KeyBytes "key") iv8 plain
  expectBadParam "bf rejects 57-byte key" =<<
    cipherEncrypt env C_BLOWFISH_CBC (KeyBytes (BS.replicate 57 0x4b)) iv8 plain
  expectBadParam "rc2 rejects 129-byte key" =<<
    cipherEncrypt env (C_RC2_ECB 128) (KeyBytes (BS.replicate 129 0x4b)) BS.empty plain
  expectBadKey "rc4 rejects empty key" =<<
    cipherEncrypt env C_RC4 (KeyBytes BS.empty) BS.empty plain
  expectBadParam "rc4 rejects 256-byte key" =<<
    cipherEncrypt env C_RC4 (KeyBytes (BS.replicate 256 0x4b)) BS.empty plain
  expectBadParam "des rejects 7-byte key" =<<
    cipherEncrypt env C_DES_CBC (KeyBytes "1234567") iv8 plain
  expectBadParam "idea rejects 8-byte key" =<<
    cipherEncrypt env C_IDEA_ECB (KeyBytes iv8) BS.empty plain
  expectBadParam "seed rejects 8-byte key" =<<
    cipherEncrypt env C_SEED_ECB (KeyBytes iv8) BS.empty plain
  -- RC2 effective bits: the R2 range is enforced here too, and
  -- distinct widths domain-separate like distinct algorithms.
  expectBadParam "rc2 bits 0 refused" =<<
    cipherEncrypt env (C_RC2_ECB 0) (KeyBytes iv8) BS.empty plain
  expectBadParam "rc2 bits 1025 refused" =<<
    cipherEncrypt env (C_RC2_CBC 1025) (KeyBytes iv8) iv8 plain
  bits1 <- expectOk "rc2 bits 1 accepted" =<<
    cipherEncrypt env (C_RC2_ECB 1) (KeyBytes iv8) BS.empty plain
  bits1024 <- expectOk "rc2 bits 1024 accepted" =<<
    cipherEncrypt env (C_RC2_ECB 1024) (KeyBytes iv8) BS.empty plain
  assertBool "rc2 edge bits separate" (bits1 /= bits1024)
  bits64 <- expectOk "rc2-ecb-64" =<<
    cipherEncrypt env (C_RC2_ECB 64) (KeyBytes iv8) BS.empty plain
  bits128 <- expectOk "rc2-ecb-128" =<<
    cipherEncrypt env (C_RC2_ECB 128) (KeyBytes iv8) BS.empty plain
  assertBool "rc2 bits separate" (bits64 /= bits128)
  -- ECB takes empty IV only; CBC takes its block.
  expectBadParam "des-ecb rejects iv" =<<
    cipherEncrypt env C_DES_ECB (KeyBytes iv8) iv8 plain
  expectBadParam "bf-cbc rejects empty iv" =<<
    cipherEncrypt env C_BLOWFISH_CBC (KeyBytes (BS.replicate 16 0x4b)) BS.empty plain
  expectBadParam "rc4 rejects iv" =<<
    cipherEncrypt env C_RC4 (KeyBytes iv8) iv8 plain
  -- Domain separation: single-DES vs triple-DES, and the two
  -- 16-byte-key 8-byte-block ECB rows, never share test bytes.
  let k8 = KeyBytes iv8
  desCt <- expectOk "des-cbc" =<< cipherEncrypt env C_DES_CBC k8 iv8 plain
  des3Ct <- expectOk "des3-cbc" =<<
    cipherEncrypt env C_DES3_CBC (KeyBytes (BS.replicate 24 0x4b)) iv8 plain
  assertBool "des/des3 separated" (desCt /= des3Ct)
  let k16 = KeyBytes (BS.replicate 16 0x4b)
  castEcb <- expectOk "cast-ecb" =<< cipherEncrypt env C_CAST128_ECB k16 BS.empty plain
  ideaEcb <- expectOk "idea-ecb" =<< cipherEncrypt env C_IDEA_ECB k16 BS.empty plain
  assertBool "cast/idea separated" (castEcb /= ideaEcb)
  where
    plain = "odd-length plaintext, no padding"
    iv8 = BS.replicate 8 0x77
    legacySpecWidths :: [(CipherSpec, [Int])]
    legacySpecWidths =
      [ (C_DES_ECB, [8]), (C_DES_CBC, [8])
      , (C_DES_OFB64, [8]), (C_DES_CFB64, [8]), (C_DES_CFB8, [8])
      , (C_CAST128_ECB, [1, 8, 16]), (C_CAST128_CBC, [1, 8, 16])
      , (C_CAST_ECB, [5]), (C_CAST_CBC, [5])
      , (C_CAST3_ECB, [8]), (C_CAST3_CBC, [8])
      , (C_IDEA_ECB, [16]), (C_IDEA_CBC, [16])
      , (C_SEED_ECB, [16]), (C_SEED_CBC, [16])
      , (C_BLOWFISH_CBC, [4, 16, 56])
      , (C_RC2_ECB 128, [1, 8, 16, 128]), (C_RC2_CBC 128, [1, 8, 16, 128])
      , (C_RC4, [1, 16, 255])
      ]
    roundtripWidths env cspec keyLens =
      mapM_ (roundtripOne env cspec) keyLens
    roundtripOne env cspec keyLen = do
      let key = KeyBytes (BS.replicate keyLen 0x4b)
          iv = BS.replicate (cipherIvLen cspec) 0x77
          label = show cspec ++ "/" ++ show keyLen
      ct <- expectOk ("encrypt " ++ label) =<<
        cipherEncrypt env cspec key iv plain
      assertEqual ("length-preserving " ++ label) (BS.length plain) (BS.length ct)
      pt <- expectOk ("decrypt " ++ label) =<<
        cipherDecrypt env cspec key iv ct
      assertEqual ("reversible " ++ label) plain pt

-- ---------------------------------------------------------------------------

-- | Every RSA spec roundtrips, rejects tampering and wrong keys, and
-- stays domain-separated across digests and against ECDSA.
caseRsaRoundtrip :: IO ()
caseRsaRoundtrip = withSynth "11" $ \env -> do
  mapM_ (roundtrip env) rsaSpecs
  -- Separation: digests and families never share a test signature
  -- over one key and message.
  s256 <- expectOk "sign sha256" =<< sign env (SigRSA_PKCS1v15 D_SHA256) key32 "msg"
  s512 <- expectOk "sign sha512" =<< sign env (SigRSA_PKCS1v15 D_SHA512) key32 "msg"
  assertBool "digests separated" (s256 /= s512)
  sraw <- expectOk "sign raw" =<< sign env SigRSA_Raw key32 "msg"
  assertBool "raw separated" (sraw /= s256)
  ec <- expectOk "sign ecdsa" =<< sign env ecdsaDer key32 "msg"
  assertBool "families separated" (ec /= s256)
  expectAuthFailed "sha512 sig under sha256 rejected" =<<
    verify env (SigRSA_PKCS1v15 D_SHA256) key32 "msg" s512
  where
    rsaSpecs :: [SigSpec]
    rsaSpecs = SigRSA_Raw :
      [ SigRSA_PKCS1v15 alg
      | alg <- [ D_MD5, D_SHA1, D_SHA224, D_SHA256, D_SHA384, D_SHA512
               , D_SHA3_224, D_SHA3_256, D_SHA3_384, D_SHA3_512
               , D_RIPEMD160
               ]
      ]
    roundtrip env sspec = do
      let label = show sspec
      sig <- roundtripSigOn env "msg" sspec
      sig2 <- expectOk ("resign " ++ label) =<< sign env sspec key32 "msg"
      assertEqual ("deterministic " ++ label) sig sig2

-- ---------------------------------------------------------------------------
-- RSA-PSS and RSA-OAEP
-- ---------------------------------------------------------------------------

-- | Every PSS shape roundtrips (salts 0/20/32/64, mixed MGFs),
-- tampering and wrong salts fail, and out-of-bound salts stay
-- unsupported.
casePssRoundtrip :: IO ()
casePssRoundtrip = withSynth "11" $ \env -> do
  mapM_ (roundtrip env) pssSpecs
  -- Separation: salts and MGFs never share a test signature.
  s32 <- expectOk "sign salt32" =<<
    sign env (pss D_SHA256 D_SHA256 32) key32 "msg"
  s20 <- expectOk "sign salt20" =<<
    sign env (pss D_SHA256 D_SHA256 20) key32 "msg"
  assertBool "salts separated" (s32 /= s20)
  smgf <- expectOk "sign mgf512" =<<
    sign env (pss D_SHA256 D_SHA512 32) key32 "msg"
  assertBool "mgfs separated" (s32 /= smgf)
  expectAuthFailed "salt20 sig under salt32 rejected" =<<
    verify env (pss D_SHA256 D_SHA256 32) key32 "msg" s20
  -- Bounds: a negative salt is unsupported, never coerced.
  expectUnsupported "salt negative" =<<
    sign env (pss D_SHA256 D_SHA256 (-1)) key32 "msg"
  expectUnsupported "xof hash" =<<
    sign env (pss D_SHAKE128 D_SHA256 32) key32 "msg"
  where
    pss h m s = SigRSA_PSS (PssParams h m s)
    pssSpecs :: [SigSpec]
    pssSpecs =
      [ pss D_SHA256 D_SHA256 s | s <- [0, 20, 32, 64] ]
      ++ [ pss D_SHA512 D_SHA256 64
         , pss D_SHA1 D_SHA1 20
         , pss D_SHA3_256 D_SHA3_256 32
         ]
    roundtrip env = roundtripSigOn env "msg"

-- | Every X9.31 shape roundtrips (raw 20/32/48/64-byte digests
-- plus digested SHA-1/256/384/512), tampering and cross-shape
-- verifies fail, and off-rule lengths/digests refuse typed (the
-- real backend's provider rule, mirrored).
caseX931Roundtrip :: IO ()
caseX931Roundtrip = withSynth "11" $ \env -> do
  mapM_ (rawRoundtrip env) [20, 32, 48, 64]
  mapM_ (digRoundtrip env) [D_SHA1, D_SHA256, D_SHA384, D_SHA512]
  -- Separation: raw and digested never share a test signature.
  sraw <- expectOk "sign raw" =<<
    sign env (SigRSA_X931 Nothing) key32 (BS.replicate 32 0x41)
  sdig <- expectOk "sign digested" =<<
    sign env (SigRSA_X931 (Just D_SHA256)) key32 (BS.replicate 32 0x41)
  assertBool "raw/digested separated" (sraw /= sdig)
  expectAuthFailed "digested sig under raw rejected" =<<
    verify env (SigRSA_X931 Nothing) key32 (BS.replicate 32 0x41) sdig
  -- Floors: off-rule lengths and digests refuse typed.
  expectBadParam "raw 28-byte refused" =<<
    sign env (SigRSA_X931 Nothing) key32 (BS.replicate 28 0xAA)
  expectBadParam "raw empty refused" =<<
    sign env (SigRSA_X931 Nothing) key32 BS.empty
  expectBadParam "digested SHA-224 refused" =<<
    sign env (SigRSA_X931 (Just D_SHA224)) key32 "message"
  where
    rawRoundtrip env n = do
      let d = BS.pack (take n (cycle [0x31, 0xA7, 0xE2, 0x09]))
          spec' = SigRSA_X931 Nothing
          label = show n ++ "-byte"
      sig <- expectOk ("sign " ++ label) =<< sign env spec' key32 d
      assertEqual ("sig length " ++ label) synthSigLength (BS.length sig)
      expectOk ("verify " ++ label) =<< verify env spec' key32 d sig
      expectAuthFailed ("tampered " ++ label) =<<
        verify env spec' key32 d (BS.map complement sig)
      expectAuthFailed ("wrong key " ++ label) =<<
        verify env spec' otherKey32 d sig
    digRoundtrip env alg = do
      let spec' = SigRSA_X931 (Just alg)
          label = show alg
      sig <- expectOk ("sign " ++ label) =<< sign env spec' key32 "message"
      assertEqual ("sig length " ++ label) synthSigLength (BS.length sig)
      expectOk ("verify " ++ label) =<< verify env spec' key32 "message" sig
      expectAuthFailed ("tampered " ++ label) =<<
        verify env spec' key32 "message" (BS.map complement sig)

-- | Poly1305 tags roundtrip at 16 bytes, bind key and message,
-- and separate from HMAC tags over the same inputs.
casePoly1305Roundtrip :: IO ()
casePoly1305Roundtrip = withSynth "11" $ \env -> do
  tag <- expectOk "mac poly1305" =<< macSign env MacPoly1305 key32 "hello"
  assertEqual "tag width" 16 (BS.length tag)
  tag2 <- expectOk "remac poly1305" =<< macSign env MacPoly1305 key32 "hello"
  assertEqual "deterministic" tag tag2
  ok <- expectOk "verify poly1305" =<< macVerify env MacPoly1305 key32 "hello" tag
  assertBool "roundtrip" ok
  expectAuthFailed "tampered tag" =<<
    macVerify env MacPoly1305 key32 "hello" (BS.map complement tag)
  expectAuthFailed "wrong key" =<<
    macVerify env MacPoly1305 otherKey32 "hello" tag
  hmac <- expectOk "mac hmac-sha256" =<<
    macSign env (MacHMAC D_SHA256 Nothing) key32 "hello"
  assertBool "poly/hmac separated" (BS.take 16 hmac /= tag)

-- | KMAC tags roundtrip at the exact requested length, bind key,
-- message, strength and customization, separate from HMAC tags,
-- and refuse out-of-range lengths.
caseKmacRoundtrip :: IO ()
caseKmacRoundtrip = withSynth "11" $ \env -> do
  tag <- expectOk "mac kmac128" =<<
    macSign env (MacKMAC128 32 "tag") key32 "hello"
  assertEqual "tag width" 32 (BS.length tag)
  tag2 <- expectOk "remac kmac128" =<<
    macSign env (MacKMAC128 32 "tag") key32 "hello"
  assertEqual "deterministic" tag tag2
  ok <- expectOk "verify kmac128" =<<
    macVerify env (MacKMAC128 32 "tag") key32 "hello" tag
  assertBool "roundtrip" ok
  expectAuthFailed "tampered tag" =<<
    macVerify env (MacKMAC128 32 "tag") key32 "hello" (BS.map complement tag)
  expectAuthFailed "wrong key" =<<
    macVerify env (MacKMAC128 32 "tag") otherKey32 "hello" tag
  expectAuthFailed "wrong custom" =<<
    macVerify env (MacKMAC128 32 "other") key32 "hello" tag
  expectSigLenRange "wrong length" =<<
    macVerify env (MacKMAC128 16 "tag") key32 "hello" tag
  hmac <- expectOk "mac hmac-sha256" =<<
    macSign env (MacHMAC D_SHA256 Nothing) key32 "hello"
  assertBool "kmac/hmac separated" (hmac /= tag)
  t256 <- expectOk "mac kmac256" =<<
    macSign env (MacKMAC256 32 "tag") key32 "hello"
  assertEqual "256 width" 32 (BS.length t256)
  assertBool "strengths separated" (t256 /= tag)
  t16 <- expectOk "mac kmac128 short" =<<
    macSign env (MacKMAC128 16 "tag") key32 "hello"
  assertEqual "short width" 16 (BS.length t16)
  expectUnsupported "zero refused" =<<
    macSign env (MacKMAC128 0 "tag") key32 "hello"
  expectUnsupported "over-max refused" =<<
    macSign env (MacKMAC128 257 "tag") key32 "hello"

-- | OAEP envelopes roundtrip, bind the label/hash/MGF/key, and stay
-- unsupported for XOF hashes.
caseAeadRoundtrip :: IO ()
caseAeadRoundtrip = do
  let aspec = AeadSpec "AES-256-GCM" 12 16
      key = key32
      nonce = "nonce1234567"
  withSynth "11" $ \env -> do
    (ct, tag) <- expectOk "seal" =<< aeadEncrypt env aspec key nonce "aad" "input"
    assertEqual "ct length" 5 (BS.length ct)
    assertEqual "tag length" 16 (BS.length tag)
    pt <- expectOk "open" =<< aeadDecrypt env aspec key nonce "aad" ct tag
    assertEqual "roundtrip" "input" pt
    -- Tampering anywhere fails closed.
    expectAuthFailed "tag tamper" =<<
      aeadDecrypt env aspec key nonce "aad" ct (BS.pack [0] <> BS.drop 1 tag)
    expectAuthFailed "ct tamper" =<<
      aeadDecrypt env aspec key nonce "aad" (BS.pack [0] <> BS.drop 1 ct) tag
    expectAuthFailed "aad tamper" =<<
      aeadDecrypt env aspec key nonce "AAX" ct tag
    expectAuthFailed "nonce tamper" =<<
      aeadDecrypt env aspec key "nonce123456X" "aad" ct tag
    expectAuthFailed "short tag" =<<
      aeadDecrypt env aspec key nonce "aad" ct "short"
    -- Bounds: unknown algs unsupported, short keys bad params.
    expectUnsupported "bad alg" =<<
      aeadEncrypt env (AeadSpec "NOPE" 12 16) key nonce "aad" "input"
    expectBadParam "short key" =<<
      aeadEncrypt env aspec (KeyBytes "short") nonce "aad" "input"
    expectBadParam "short nonce" =<<
      aeadEncrypt env aspec key "short" "aad" "input"
  -- Deterministic across same-seed backends.
  withSynth "11" $ \envA -> withSynth "11" $ \envB -> do
    (ctA, tagA) <- expectOk "seal a" =<< aeadEncrypt envA aspec key nonce "aad" "input"
    (ctB, tagB) <- expectOk "seal b" =<< aeadEncrypt envB aspec key nonce "aad" "input"
    assertEqual "deterministic" (ctA, tagA) (ctB, tagB)

-- | CCM twin of 'caseAeadRoundtrip': the synthetic seal/open path
-- serves AES-CCM with the SP 800-38C widths (nonce 7..13, even
-- tags), fails tampering closed, and stays deterministic.
caseAeadCcmRoundtrip :: IO ()
caseAeadCcmRoundtrip = do
  let aspec = AeadSpec "AES-256-CCM" 12 16
      key = key32
      nonce = "nonce1234567"
  withSynth "11" $ \env -> do
    (ct, tag) <- expectOk "ccm seal" =<< aeadEncrypt env aspec key nonce "aad" "input"
    assertEqual "ccm ct length" 5 (BS.length ct)
    assertEqual "ccm tag length" 16 (BS.length tag)
    pt <- expectOk "ccm open" =<< aeadDecrypt env aspec key nonce "aad" ct tag
    assertEqual "ccm roundtrip" "input" pt
    expectAuthFailed "ccm tag tamper" =<<
      aeadDecrypt env aspec key nonce "aad" ct (BS.pack [0] <> BS.drop 1 tag)
    expectAuthFailed "ccm aad tamper" =<<
      aeadDecrypt env aspec key nonce "AAX" ct tag
    expectBadParam "ccm odd tag" =<<
      aeadEncrypt env (AeadSpec "AES-256-CCM" 12 5) key nonce "aad" "input"
    expectBadParam "ccm short nonce" =<<
      aeadEncrypt env (AeadSpec "AES-256-CCM" 6 16) key "short!" "aad" "input"
  withSynth "11" $ \envA -> withSynth "11" $ \envB -> do
    (ctA, tagA) <- expectOk "ccm seal a" =<< aeadEncrypt envA aspec key nonce "aad" "input"
    (ctB, tagB) <- expectOk "ccm seal b" =<< aeadEncrypt envB aspec key nonce "aad" "input"
    assertEqual "ccm deterministic" (ctA, tagA) (ctB, tagB)

-- ---------------------------------------------------------------------------
-- Specials refuse explicitly
-- ---------------------------------------------------------------------------

-- | Every reviewed gap group refuses at the driver with typed
-- 'CryptoUnsupported' (never success, never a silent verdict):
-- stateful exhaustion (sign\/verify\/keygen), unknown-semantics and
-- historical specials, absent-provider primitives, unmapped
-- surfaces, and both recovery effects. Backends never see these
-- effects (driver-otherwise).
caseSpecialsRefuse :: IO ()
caseSpecialsRefuse = withSynth "15" $ \env -> do
  let kOid = ObjectId 91
      res oid
        | oid == kOid = Just (KeyBytes "12345678901234567890")
        | otherwise = Nothing
      mech = MechanismId . mustGeneratedId
      refused label fx = do
        r <- runEffect env res fx
        case r of
          GotCryptoError (CryptoUnsupported _ _) -> pure ()
          other -> assertFailure (label ++ ": expected Unsupported, got: " ++ show other)
      mkSign name = FxSign (mech name) (Just kOid) BS.empty BS.empty
      mkVerify name = FxVerify (mech name) (Just kOid) BS.empty BS.empty BS.empty
      keygen name args = FxGenerateKey (mech name) BS.empty (encodeGenArgs args)
  -- Stateful exhaustion: one-time key state the engine cannot
  -- advance (see source-issues.json GAP-OTP-STATEFUL).
  mapM_ (\name -> do
    refused ("sign " ++ T.unpack name) (mkSign name)
    refused ("verify " ++ T.unpack name) (mkVerify name)
    ) ["CKM_XMSS", "CKM_XMSSMT", "CKM_HSS"]
  mapM_ (\name -> refused ("keygen " ++ T.unpack name) (keygen name (GenBytes 32)))
    ["CKM_XMSS_KEY_PAIR_GEN", "CKM_XMSSMT_KEY_PAIR_GEN", "CKM_HSS_KEY_PAIR_GEN"]
  -- Unknown-semantics / proprietary / historical specials.
  refused "sign ACTI" (mkSign "CKM_ACTI")
  refused "keygen ACTI" (keygen "CKM_ACTI_KEY_GEN" (GenBytes 32))
  refused "sign SECURID" (mkSign "CKM_SECURID")
  refused "sign CMS_SIG" (mkSign "CKM_CMS_SIG")
  refused "sign FORTEZZA" (mkSign "CKM_FORTEZZA_TIMESTAMP")
  refused "digest FASTHASH" (FxDigest (mech "CKM_FASTHASH") BS.empty)
  refused "digest NULL" (FxDigest (mech "CKM_NULL") BS.empty)
  refused "digest VENDOR" (FxDigest (mech "CKM_VENDOR_DEFINED") BS.empty)
  -- Absent-provider primitives (pinned-CLI survey). DES, RC2,
  -- RC4, CAST-128, IDEA, SEED and Blowfish left this group when
  -- the legacy-provider survey landed (see caseLegacyCipherSpecs
  -- and the OpenSSLSpec legacy KATs): the default-provider
  -- survey still shows them absent; the legacy provider carries
  -- them. DES-CBC with empty params stays recipe-refused below.
  rDes <- runEffect env res
    (FxCipher DirEncrypt (mech "CKM_DES_CBC") (Just kOid) BS.empty BS.empty)
  case rDes of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("cipher DES empty params: expected Failed, got: " ++ show other)
  -- Present-but-unmapped surfaces (needs a Raw entry point).
  -- GCM left this group when the AEAD entry points landed (see
  -- caseAeadRoundtrip); AES-KW left it when the wrap entry point
  -- landed (see caseCipherSpecs and the OpenSSLSpec wrap KATs);
  -- DSA left it when the DSA entry points landed (see
  -- caseDsaRoundtrip and the OpenSSLSpec DSA KATs); ML-DSA left
  -- it when the ML-DSA entry points landed (see caseMldsaRoundtrip
  -- and the OpenSSLSpec ML-DSA KATs); SLH-DSA left it when the
  -- SLH-DSA entry points landed (see caseSlhdsaRoundtrip and the
  -- OpenSSLSpec SLH-DSA KATs); TLS-PRF left it when the driver
  -- composition over the HMAC routes landed (see caseTlsPrf and
  -- the RoutingE2ESpec TLS-PRF KATs); empty GCM
  -- params still fail typed at the driver (CryptoFailed recipe
  -- refusal, pinned below).
  -- DH with empty params: mapped but recipe-refused (typed
  -- 'CryptoFailed', never 'CryptoUnsupported', never success).
  rDh <- runEffect env res
    (FxDerive (mech "CKM_DH_PKCS_DERIVE") (Just kOid) Nothing BS.empty BS.empty 32)
  case rDh of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("derive DH empty params: expected Failed, got: " ++ show other)
  -- Recovery effects refuse on synthetic exactly as on real.
  refused "sign-recover"
    (FxSignRecover (mech "CKM_SHA256_HMAC") (Just kOid) BS.empty BS.empty 4)
  refused "verify-recover"
    (FxVerifyRecover (mech "CKM_SHA256_HMAC") (Just kOid) BS.empty BS.empty 4)
  -- GCM with empty params: mapped but recipe-refused (typed
  -- 'CryptoFailed', never 'CryptoUnsupported', never success).
  rGcm <- runEffect env res
    (FxCipher DirEncrypt (mech "CKM_AES_GCM") (Just kOid) BS.empty BS.empty)
  case rGcm of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("cipher GCM empty params: expected Failed, got: " ++ show other)

-- | A freshly built synthetic capability table is published in
-- normal form (GHC #27272: shared thunks that enter a string literal
-- can deadlock concurrent readers on 2 or more capabilities).
caseSynthCapsEvaluated :: IO ()
caseSynthCapsEvaluated = do
  caps <- evaluate (synthCapsBuild ())
  lz <- lazyClosures caps
  assertBool ("synthetic capability table holds " ++ show (length lz)
              ++ " lazy closures, e.g. " ++ show (take 5 lz)) (null lz)

-- | 'forceCaps' enters every String and Int position deeply:
-- names, each name set, an RC2 bit count and the note map's key
-- and value. Each position is armed alone (a throwing tail,
-- reached only by a deep fold) while the rest stay plain and
-- quiet; forcing must fire exactly the armed tracker. Entry is
-- observed rather than read from the heap, so this holds on any
-- flags. The values come from an IORef, so nothing is a
-- compile-time literal.
caseForceCapsCoverage :: IO ()
caseForceCapsCoverage = do
  ref <- newIORef (7 :: Int)
  n <- readIORef ref
  let lazyStr tag = tag ++ show n
      base = BackendCaps
        { bcName = lazyStr "name"
        , bcVersion = lazyStr "version"
        , bcDigests = DigestCaps { dcAlgs = Set.empty, dcMultipart = True, dcXof = False }
        , bcCiphers = CipherCaps
            { ccCiphers = Set.fromList [C_RC2_ECB (n + 1), C_RC2_CBC (n + 2)]
            , ccAead = Set.fromList [lazyStr "aead"] }
        , bcMacs = MacCaps { mcSpecs = Set.fromList [lazyStr "mac"] }
        , bcSigs = SigCaps
            { scSpecs = Set.fromList [lazyStr "sig"]
            , scCurves = Set.fromList [lazyStr "curve"]
            , scPqcSign = Set.empty }
        , bcKems = KemCaps { kcAlgs = Set.empty }
        , bcKdfs = KdfCaps { kcKdfs = Set.fromList [lazyStr "kdf"] }
        , bcParamNotes = Map.fromList [(lazyStr "key", lazyStr "note")]
        }
      armed =
        [ ("bcName", base { bcName = trackedTail "name" "bcName" })
        , ("bcVersion", base { bcVersion = trackedTail "version" "bcVersion" })
        , ("ccAead", base
            { bcCiphers = (bcCiphers base)
              { ccAead = Set.fromList [trackedTail "aead" "ccAead"] } })
        , ("mcSpecs", base
            { bcMacs = MacCaps { mcSpecs = Set.fromList [trackedTail "mac" "mcSpecs"] } })
        , ("scSpecs", base
            { bcSigs = (bcSigs base)
              { scSpecs = Set.fromList [trackedTail "sig" "scSpecs"] } })
        , ("scCurves", base
            { bcSigs = (bcSigs base)
              { scCurves = Set.fromList [trackedTail "curve" "scCurves"] } })
        , ("kcKdfs", base
            { bcKdfs = KdfCaps { kcKdfs = Set.fromList [trackedTail "kdf" "kcKdfs"] } })
        , ("rc2bits", base
            { bcCiphers = (bcCiphers base)
              { ccCiphers = Set.fromList
                  [C_RC2_ECB (trackedInt "rc2bits"), C_RC2_CBC (n + 2)] } })
        , ("notes-key", base
            { bcParamNotes = Map.fromList [(trackedTail "key" "notes-key", lazyStr "note")] })
        , ("notes-value", base
            { bcParamNotes = Map.fromList [(lazyStr "key", trackedTail "note" "notes-value")] })
        ]
  mapM_ (uncurry checkArmed) armed
  before <- lazyClosures =<< evaluate base
  assertBool "control: the unforced record holds thunks" (not (null before))
  forced <- evaluate (forceCaps base)
  after <- lazyClosures forced
  assertBool ("forceCaps left " ++ show (length after)
              ++ " lazy closures, e.g. " ++ show (take 5 after)) (null after)
  where
    -- | The armed tracker sleeps through construction and WHNF, then
    -- fires exactly when forcing reaches its position.
    checkArmed :: String -> BackendCaps -> IO ()
    checkArmed tag caps = do
      pre <- try (evaluate caps)
      case pre of
        Left e -> case fromException e of
          Just (TrackerFired t) ->
            assertFailure ("tracker fired before forcing: " ++ t)
          Nothing -> assertFailure ("unexpected pre-force exception: " ++ show (e :: SomeException))
        Right _ -> pure ()
      post <- try (evaluate (forceCaps caps))
      case post of
        Left e -> case fromException e of
          Just (TrackerFired t)
            | t == tag -> pure ()
            | otherwise -> assertFailure ("wrong tracker fired: " ++ t ++ ", armed " ++ tag)
          Nothing -> assertFailure ("unexpected force exception: " ++ show (e :: SomeException))
        Right _ -> assertFailure ("tracker did not fire: " ++ tag)
