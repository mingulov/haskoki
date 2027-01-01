{- | Synthetic backend: a stable test double behind 'CryptoBackend'.

Versioned deterministic constructions per family, built from
domain-separated FNV-1a accumulation expanded through a splitmix64
finalizer over owned key material, explicit parameters, the backend
seed plus generation sequence, and input. No process addresses, map
ordering, or wall-clock time participate, so the same seed plus the
same call sequence replays exactly.

Shape contracts (exact, no debug prefixes on fixed-length outputs):

* digest: 32 bytes;
* MAC: 32 bytes, verified by recomputation;
* signature: 64 bytes over the signing identity (raw keys sign
  under their own bytes; generated pair halves share one identity,
  so a pair verifies across);
* cipher: length-preserving reversible stream construction
  (wrap specs expand: keyed tag + padded body);
* key generation: explicit byte lengths from the backend's seeded
  sequence; EC pairs as tagged halves;
* resource contexts: @0x01@-versioned key encoding, @0x02@-versioned
  digest encoding, both strict.

Synthetic output is not known-answer evidence for real algorithms.
-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE TypeFamilies #-}
module Haskoki.Engine.Synthetic
  ( -- * Backend tag
    Synthetic (..)
    -- * Versioned randomness
  , Seed (..)
  , OpNumber (..)
  , RngStream (..)
  , deriveStream
  , nextBytes
    -- * Fixtures
  , FixtureMaterial (..)
  , fixtureKey
  , fixtureKeyPair
    -- * Shape contracts
  , synthDigestLength
  , synthDigestLengthFor
  , synthMacLength
  , synthSigLength
  , synthEcdhWidth
  , synthDhWidth
    -- * TEST-ONLY capability builder
  , synthCapsBuild
  ) where


import Control.Applicative ((<|>))
import Control.Concurrent.MVar (MVar, modifyMVar, newMVar, readMVar)
import qualified Data.ByteString as BS
import Data.Bits (xor)
import Data.ByteString (ByteString)
import qualified Data.ByteString.Char8 as BC8
import Data.List (foldl1')
import Data.Map.Strict (Map)
import Data.Maybe (isJust)
import qualified Data.Map.Strict as Map
import qualified Data.Set as Set
import Data.Word (Word32, Word64)

import Haskoki.Registry.SymKeygen (lenDesc, lenOk, symKeygenLens)
import Haskoki.Registry.KeySizes (fips186Sizes)
import Haskoki.Engine.Backend
  ( AeadSpec (..)
  , BackendCaps (..)
  , forceCaps
  , CryptoError (..)
  , CipherCaps (..)
  , CipherSpec (..)
  , cipherIvLenOk
  , CipherWay (..)
  , cfWay
  , cipherFacts
  , cipherKeyLens
  , cipherSpecs
  , macCap
  , sigCap
  , keyMaterialBytes
  , cipherSpecCanon
  , rc2BitsOf
  , CryptoBackend (..)
  , DigestAlg (..)
  , DigestCaps (..)
  , xofServable
  , ecdhCap
  , EcdhSpec (..)
  , dhCap
  , DhSpec (..)
  , slhdsaSets
  , EcSpec (..)
  , KdfCaps (..)
  , KemCaps (..)
  , KemSpec (..)
  , KeyGenSpec (..)
  , KeyMaterial (..)
  , MacCaps (..)
  , MacSpec (..)
  , OaepParams (..)
  , PqcSigAlg (..)
  , RsaCipherParams (..)
  , SigCaps (..)
  , SigSpec (..)
  )
import Haskoki.Bytes (u32be)
import Haskoki.Der
  ( coveredCurveNames
  , edwardsCurveNames
  , montgomeryCurveNames
  )
import qualified Haskoki.Engine.Backend as B
import Haskoki.Engine.Synthetic.Capabilities
import Haskoki.Engine.Synthetic.Framing
import Haskoki.Engine.Synthetic.PureOps
import Haskoki.Recipe.RsaX931 (rsaX931BareDigest)
import Haskoki.Types (EngineResourceId (..))


-- CryptoBackend class instance (primary home)
--
-- The same stable test-double contract, re-targeted: deterministic
-- domain-separated constructions over owned values, now behind the
-- class interface. The instance carries open/close, capabilities,
-- one-shot and multipart digest, MAC and signatures,
-- cipher, and key generation.
-- Surface outside the synthetic set answers 'CryptoUnsupported'
-- per the class law (pinned by @caseUnsupportedRest@).

-- | Backend tag for the synthetic test double.
data Synthetic = Synthetic deriving (Eq, Show)

-- | Backend-private state: fixture seed, registries, next id.
-- The seed lives in an 'MVar' so 'seedRandom' can replace the
-- stream origin (reseed plus counter reset).
data SynthEnv = SynthEnv
  { seSeed :: !(MVar Word64)
  , seCaps :: !BackendCaps
  , seClosed :: !(MVar Bool)
  , seNextId :: !(MVar Word32)
  , seDigests :: !(MVar (Map Word32 (DigestAlg, ByteString)))
  , seHmacs :: !(MVar (Map Word32 (MacSpec, ByteString, ByteString)))
  , seGenCtr :: !(MVar Word64)
  }

instance CryptoBackend Synthetic where
  data BackendEnv Synthetic = SynthBackend !SynthEnv

  backendName _ = "synthetic"

  openBackend seedStr = case parseSeed seedStr of
    Nothing -> pure (B.EngineFail
      (CryptoBadParam "open"
        ("synthetic open wants a decimal seed, got: " ++ show seedStr)))
    Just s -> B.EngineOk . SynthBackend <$> newEnv s
    where
      newEnv :: Word64 -> IO SynthEnv
      newEnv s = SynthEnv
        <$> newMVar s
        <*> pure synthCaps
        <*> newMVar False
        <*> newMVar 1
        <*> newMVar Map.empty
        <*> newMVar Map.empty
        <*> newMVar 0

  closeBackend (SynthBackend env) =
    modifyMVar (seClosed env) $ \wasClosed ->
      if wasClosed
        then pure (True, ())
        else do
          modifyMVar (seDigests env) $ \_ -> pure (Map.empty, ())
          modifyMVar (seHmacs env) $ \_ -> pure (Map.empty, ())
          pure (True, ())

  queryCapabilities (SynthBackend env) = pure (seCaps env)

  digestOneShot be alg msg =
    runGuarded be "digest" (digestSupported be alg) $ \_ ->
      pure (B.EngineOk (classDigest alg msg))

  digestInit be alg = runGuarded be "digestInit" (digestSupported be alg) $ \env -> do
    rid <- allocId env
    modifyMVar (seDigests env) $ \m ->
      pure (Map.insert (unEngineResourceId rid) (alg, BS.empty) m, ())
    pure (B.EngineOk rid)

  digestUpdate (SynthBackend env) rid msg = do
    let n = unEngineResourceId rid
    acc <- modifyMVar (seDigests env) $ \m -> case Map.lookup n m of
      Nothing -> pure (m, Nothing)
      Just (alg, prev) -> pure (Map.insert n (alg, prev <> msg) m, Just ())
    case acc of
      Nothing -> pure (B.EngineFail (CryptoResourceGone "digestUpdate" rid))
      Just () -> pure (B.EngineOk ())

  digestFinal (SynthBackend env) rid = do
    let n = unEngineResourceId rid
    acc <- modifyMVar (seDigests env) $ \m ->
      pure (Map.delete n m, Map.lookup n m)
    case acc of
      Nothing -> pure (B.EngineFail (CryptoResourceGone "digestFinal" rid))
      -- Final honors the INIT algorithm (previously hardcoded
      -- SHA-256, which only SHA-256 inits could reach).
      Just (alg, prev) -> pure (B.EngineOk (classDigest alg prev))

  digestXof be alg msg outLen =
    runGuarded be "digestXof" (xofSupported be alg) $ \_ ->
      pure (B.EngineOk (classXof alg msg outLen))

  macSign be spec key msg = runGuarded be "macSign" (macSupported be spec) $ \_ -> do
    case resolveKeyBytes key of
      B.EngineFail err -> pure (B.EngineFail err)
      B.EngineOk kb -> pure (B.EngineOk (classMac spec kb msg))

  pbkdf2 be alg iters salt key len = runGuarded be "pbkdf2" (macSupported be spec) $ \_ ->
    pure $ case resolveKeyBytes key of
      B.EngineFail err -> B.EngineFail err
      B.EngineOk kb -> B.EngineOk (BS.take len (BS.concat (blocks kb 0 1)))
    where
      spec = MacHMAC alg Nothing
      blocks kb have i
        | have >= len = []
        | otherwise = let b = block kb i in b : blocks kb (have + BS.length b) (i + 1)
      block kb i = foldl1' (\a b -> BS.pack (BS.zipWith xor a b))
        (take iters (drop 1 (iterate (classMac spec kb) (salt <> u32be i))))

  macVerify be spec key msg tag = runGuarded be "macVerify" (macSupported be spec) $ \_ -> do
    case resolveKeyBytes key of
      B.EngineFail err -> pure (B.EngineFail err)
      B.EngineOk kb ->
        let want = classMac spec kb msg
        in pure (if BS.length want /= BS.length tag
          then B.EngineFail (CryptoSigLenRange "macVerify")
          else if ctEq want tag
          then B.EngineOk True
          else B.EngineFail (CryptoAuthFailed "macVerify"))

  hmacInit be spec key = runGuarded be "hmacInit" (macSupported be spec) $ \env ->
    case spec of
      MacHMAC _ _ -> do
        case resolveKeyBytes key of
          B.EngineFail err -> pure (B.EngineFail err)
          B.EngineOk kb -> do
            rid <- allocId env
            modifyMVar (seHmacs env) $ \m ->
              pure (Map.insert (unEngineResourceId rid) (spec, kb, BS.empty) m, ())
            pure (B.EngineOk rid)
      _ -> pure (B.EngineFail (CryptoUnsupported "hmacInit"
        ("non-HMAC spec: " ++ show spec)))

  hmacUpdate (SynthBackend env) rid msg = do
    let n = unEngineResourceId rid
    acc <- modifyMVar (seHmacs env) $ \m -> case Map.lookup n m of
      Nothing -> pure (m, Nothing)
      Just (spec, kb, prev) ->
        pure (Map.insert n (spec, kb, prev <> msg) m, Just ())
    case acc of
      Nothing -> pure (B.EngineFail (CryptoResourceGone "hmacUpdate" rid))
      Just () -> pure (B.EngineOk ())

  hmacFinal (SynthBackend env) rid = do
    let n = unEngineResourceId rid
    acc <- modifyMVar (seHmacs env) $ \m ->
      pure (Map.delete n m, Map.lookup n m)
    case acc of
      Nothing -> pure (B.EngineFail (CryptoResourceGone "hmacFinal" rid))
      Just (spec, kb, prev) -> pure (B.EngineOk (classMac spec kb prev))

  hmacVerify (SynthBackend env) rid tag = do
    let n = unEngineResourceId rid
    acc <- modifyMVar (seHmacs env) $ \m ->
      pure (Map.delete n m, Map.lookup n m)
    case acc of
      Nothing -> pure (B.EngineFail (CryptoResourceGone "hmacVerify" rid))
      Just (spec, kb, prev) ->
        let want = classMac spec kb prev
        in pure (if BS.length want /= BS.length tag
          then B.EngineFail (CryptoSigLenRange "hmacVerify")
          else if ctEq want tag
          then B.EngineOk True
          else B.EngineFail (CryptoAuthFailed "hmacVerify"))

  sign be spec key input = runGuarded be "sign" (sigSupported be spec) $ \_ ->
    let msg = x931Message spec input
    in case dsaFloor spec msg <|> x931Floor spec msg <|> prehashFloor spec msg of
      Just why -> pure (B.EngineFail (CryptoBadParam "sign" why))
      Nothing -> do
        case resolveKeyBytes key of
          B.EngineFail err -> pure (B.EngineFail err)
          B.EngineOk kb ->
            pure (B.EngineOk (classSignFor spec (signIdentity kb) msg))

  verify be spec key input sig = runGuarded be "verify" (sigSupported be spec) $ \_ -> do
    let msg = x931Message spec input
    case resolveKeyBytes key of
      B.EngineFail err -> pure (B.EngineFail err)
      B.EngineOk kb -> case dsaFloor spec msg <|> x931Floor spec msg of
        Just why -> pure (B.EngineFail (CryptoBadParam "verify" why))
        Nothing ->
          if ctEq (classSignFor spec (signIdentity kb) msg) sig
            then pure (B.EngineOk ())
            else pure (B.EngineFail (CryptoAuthFailed "verify"))

  cipherEncrypt be spec key iv input
    | cfWay (cipherFacts spec) `elem` [CipherKw, CipherKwp] = wrapRun be "cipherEncrypt" True spec key iv input
    | otherwise = cipherRun be "cipherEncrypt" classSeal spec key iv input

  cipherDecrypt be spec key iv input
    | cfWay (cipherFacts spec) `elem` [CipherKw, CipherKwp] = wrapRun be "cipherDecrypt" False spec key iv input
    | otherwise = cipherRun be "cipherDecrypt" classOpen spec key iv input

  aeadEncrypt be spec key iv aad input = do
    r <- aeadRun be "aeadEncrypt" True spec key iv aad input BS.empty
    pure $ case r of
      B.EngineFail err -> B.EngineFail err
      B.EngineOk blob -> B.EngineOk (BS.splitAt (BS.length blob - aeadTagLen spec) blob)
  aeadDecrypt be spec key iv aad input tag =
    aeadRun be "aeadDecrypt" False spec key iv aad input tag
  pkeyEncrypt be (RsaOaep params) key input =
    runGuarded be "pkeyEncrypt" (oaepSupported be params) $ \_ -> do
      case resolveKeyBytes key of
        B.EngineFail err -> pure (B.EngineFail err)
        B.EngineOk kb -> case (rsaModulusOf kb, B.digestOutLen (oaepHash params)) of
          (Nothing, _) -> pure (B.EngineFail (CryptoBadKey "pkeyEncrypt"
            "OAEP sealing needs an RSA key"))
          (_, Nothing) -> pure (B.EngineFail (CryptoBadParam "pkeyEncrypt"
            "OAEP needs a fixed-width main hash"))
          (Just n, Just h) -> case classOaepSeal (BS.length n) h (signIdentity kb) params input of
            Just ct -> pure (B.EngineOk ct)
            Nothing -> pure (B.EngineFail (CryptoBadParam "pkeyEncrypt"
              "OAEP input is wider than the modulus allows"))
  pkeyEncrypt be RsaPkcs1 key input =
    runGuarded be "pkeyEncrypt" (pkcs1Supported be) $ \_ -> do
      case resolveKeyBytes key of
        B.EngineFail err -> pure (B.EngineFail err)
        B.EngineOk kb -> case rsaModulusOf kb of
          Nothing -> pure (B.EngineFail (CryptoBadKey "pkeyEncrypt"
            "PKCS#1 v1.5 sealing needs an RSA key"))
          Just n -> case classPkcs1Seal (BS.length n) (signIdentity kb) input of
            Just ct -> pure (B.EngineOk ct)
            Nothing -> pure (B.EngineFail (CryptoBadParam "pkeyEncrypt"
              "PKCS#1 v1.5 input is wider than the modulus allows"))
  pkeyEncrypt be RsaX509 key input =
    runGuarded be "pkeyEncrypt" (x509Supported be) $ \_ -> do
      case resolveKeyBytes key of
        B.EngineFail err -> pure (B.EngineFail err)
        B.EngineOk kb -> case rsaModulusOf kb of
          Nothing -> pure (B.EngineFail (CryptoBadKey "pkeyEncrypt"
            "X.509 sealing needs an RSA key"))
          Just n -> case classX509Seal n input of
            Just ct -> pure (B.EngineOk ct)
            Nothing -> pure (B.EngineFail (CryptoBadParam "pkeyEncrypt"
              "X.509 input is empty or wider than the modulus"))

  pkeyDecrypt be (RsaOaep params) key input =
    runGuarded be "pkeyDecrypt" (oaepSupported be params) $ \_ -> do
      case resolveKeyBytes key of
        B.EngineFail err -> pure (B.EngineFail err)
        B.EngineOk kb -> case (rsaModulusOf kb, B.digestOutLen (oaepHash params)) of
          (Nothing, _) -> pure (B.EngineFail (CryptoBadKey "pkeyDecrypt"
            "OAEP opening needs an RSA key"))
          (_, Nothing) -> pure (B.EngineFail (CryptoBadParam "pkeyDecrypt"
            "OAEP needs a fixed-width main hash"))
          (Just n, Just h)
            | BS.length input /= BS.length n ->
                pure (B.EngineFail (CryptoBadParam "pkeyDecrypt"
                  "OAEP input is not modulus-wide"))
            | otherwise -> case classOaepOpen (BS.length n) h (signIdentity kb) params input of
                Just pt -> pure (B.EngineOk pt)
                Nothing -> pure (B.EngineFail (CryptoAuthFailed "pkeyDecrypt"))
  pkeyDecrypt be RsaPkcs1 key input =
    runGuarded be "pkeyDecrypt" (pkcs1Supported be) $ \_ -> do
      case resolveKeyBytes key of
        B.EngineFail err -> pure (B.EngineFail err)
        B.EngineOk kb -> case rsaModulusOf kb of
          Nothing -> pure (B.EngineFail (CryptoBadKey "pkeyDecrypt"
            "PKCS#1 v1.5 opening needs an RSA key"))
          Just n
            | BS.length input /= BS.length n ->
                pure (B.EngineFail (CryptoBadParam "pkeyDecrypt"
                  "PKCS#1 v1.5 input is not modulus-wide"))
            | otherwise -> case classPkcs1Open (BS.length n) (signIdentity kb) input of
                Just pt -> pure (B.EngineOk pt)
                Nothing -> pure (B.EngineFail (CryptoAuthFailed "pkeyDecrypt"))
  pkeyDecrypt be RsaX509 key input =
    runGuarded be "pkeyDecrypt" (x509Supported be) $ \_ -> do
      case resolveKeyBytes key of
        B.EngineFail err -> pure (B.EngineFail err)
        B.EngineOk kb -> case rsaModulusOf kb of
          Nothing -> pure (B.EngineFail (CryptoBadKey "pkeyDecrypt"
            "X.509 opening needs an RSA key"))
          Just n -> case classX509Open n input of
            Just pt -> pure (B.EngineOk pt)
            Nothing -> pure (B.EngineFail (CryptoBadParam "pkeyDecrypt"
              "X.509 block mismatches the modulus width"))
  kemEncapsulate be spec pub = runGuarded be "kemEncapsulate" (kemSupported be spec) $ \env -> do
    case resolveKeyBytes pub of
      B.EngineFail err -> pure (B.EngineFail err)
      B.EngineOk kb -> case kemHalfOf kb of
        Just (alg, pid, 1)
          | alg == kemAlg spec -> do
              seed <- readMVar (seSeed env)
              pure (B.EngineOk (kemCt seed alg pid, kemSs seed pid))
          | otherwise -> pure (B.EngineFail (CryptoBadKey "kemEncapsulate"
              "KEM parameter set mismatch"))
        _ -> pure (B.EngineFail (CryptoBadKey "kemEncapsulate"
          "not a synthetic KEM public half"))
  kemDecapsulate be spec priv ct = runGuarded be "kemDecapsulate" (kemSupported be spec) $ \env -> do
    case resolveKeyBytes priv of
      B.EngineFail err -> pure (B.EngineFail err)
      B.EngineOk kb -> case kemHalfOf kb of
        Just (alg, pid, 0)
          | alg == kemAlg spec -> do
              seed <- readMVar (seSeed env)
              let good = kemCt seed alg pid
              if BS.length ct /= BS.length good
                then pure (B.EngineFail (CryptoBadParam "kemDecapsulate"
                  "ciphertext length mismatch"))
                else if ctEq good ct
                  then pure (B.EngineOk (kemSs seed pid))
                  else pure (B.EngineFail (CryptoAuthFailed "kemDecapsulate"))
          | otherwise -> pure (B.EngineFail (CryptoBadKey "kemDecapsulate"
              "KEM parameter set mismatch"))
        _ -> pure (B.EngineFail (CryptoBadKey "kemDecapsulate"
          "not a synthetic KEM private half"))

  ecdhDerive be spec priv peer = runGuarded be "ecdhDerive" (ecdhSupported be spec) $ \_ -> do
    case resolveKeyBytes priv of
      B.EngineFail err -> pure (B.EngineFail err)
      B.EngineOk privB -> do
        case resolveKeyBytes peer of
          B.EngineFail err -> pure (B.EngineFail err)
          B.EngineOk peerB ->
            let (agreeBase, agreePeer) = ecdhAgreeInputs privB peerB
            in pure (B.EngineOk (classEcdh spec agreeBase agreePeer))

  dhDerive be spec priv peer = runGuarded be "dhDerive" (dhSupported be spec) $ \_ -> do
    case resolveKeyBytes priv of
      B.EngineFail err -> pure (B.EngineFail err)
      B.EngineOk privB -> do
        case resolveKeyBytes peer of
          B.EngineFail err -> pure (B.EngineFail err)
          B.EngineOk peerB ->
            pure (B.EngineOk (classDh spec (signIdentity privB) peerB))

  -- Deterministic labeled double: 64 pseudorandom bytes over
  -- the base half, opaque to the SPKI parsers, so the finisher
  -- passes the derived object through unstamped (the keygen
  -- opaque-pair precedent). Same base, same double.
  pubFromPriv be priv = runGuarded be "pubFromPriv" Nothing $ \_ -> do
    case resolveKeyBytes priv of
      B.EngineFail err -> pure (B.EngineFail err)
      B.EngineOk privB ->
        pure (B.EngineOk (prfBytes (frame ["haskoki-synth/pub-from-priv/v1", privB]) 64))

  checkKey be _ _ = runGuarded be "checkKey" Nothing $ \_ ->
    pure (B.EngineFail (CryptoUnsupported "checkKey" "synthetic keys have no DER"))

  generateKey be spec = runGuarded be "generateKey" (genSupported be spec) $ \env -> do
    ctr <- modifyMVar (seGenCtr env) $ \c -> pure (c + 1, c)
    seed <- readMVar (seSeed env)
    case spec of
      GenSym label n -> case symKeygenLens label of
        Just lens
          | lenOk lens n ->
              pure (B.EngineOk (KeyBytes (genSymBytes seed ctr (BC8.pack label) n), Nothing))
          | otherwise -> pure (B.EngineFail (CryptoBadParam "generateKey"
              (label ++ " key length must be " ++ lenDesc lens ++ ": " ++ show n)))
        Nothing -> pure (B.EngineFail (CryptoUnsupported "generateKey" ("no such key: " ++ label)))
      GenEC ec
        | genCurveOk (ecCurve ec) ->
            pure (B.EngineOk (genPair seed ctr))
        | otherwise -> pure (B.EngineFail
            (CryptoUnsupported "generateKey" ("not in synthetic set: " ++ show spec)))
      GenRSA bits e
        | bits >= 1024, bits <= 4096, even bits
        , e >= 3, odd e, e < 256 ^ (8 :: Int) ->
            pure (B.EngineOk (genRsaPair seed ctr bits e))
        | otherwise -> pure (B.EngineFail (CryptoBadParam "generateKey"
            ("RSA keygen needs 1024 to 4096 bits and an odd exponent 3..2^64-1: "
              ++ show spec)))
      GenDSAParams p q ->
        pure (B.EngineOk (KeyDer (synthDsaParams seed ctr p q), Nothing))
      GenDSAKeypair {} ->
        pure (B.EngineOk (genPair seed ctr))
      GenDHKeypair {} ->
        pure (B.EngineOk (genPair seed ctr))
      GenDHKeypairSized {} ->
        pure (B.EngineOk (genPair seed ctr))
      GenEdDSAKeypair {} ->
        pure (B.EngineOk (genPair seed ctr))
      GenXDHKeypair {} ->
        pure (B.EngineOk (genPair seed ctr))
      GenMLDSA {} ->
        pure (B.EngineOk (genPair seed ctr))
      GenSLHDSA {} ->
        pure (B.EngineOk (genPair seed ctr))
      GenMLKEM alg -> pure (B.EngineOk (genKemPair seed ctr alg))

  -- Seeded-stream bytes under the generation counter
  -- (same seed plus same call sequence replays; the "random"
  -- label domain-separates from keygen streams).
  randomBytes be n = runGuarded be "randomBytes" Nothing $ \env ->
    if n < 1
      then pure (B.EngineFail (CryptoBadParam "randomBytes"
        ("length must be positive: " ++ show n)))
      else if n > B.generateRandomMaxBytes
        then pure (B.EngineFail (CryptoBadParam "randomBytes"
          ("length longer than " ++ show B.generateRandomMaxBytes ++ " bytes: " ++ show n)))
        else do
        ctr <- modifyMVar (seGenCtr env) $ \c -> pure (c + 1, c)
        seed <- readMVar (seSeed env)
        pure (B.EngineOk (genSymBytes seed ctr "random" n))

  -- Reseed REPLACES the stream origin - the new seed plus a
  -- counter reset - so the same seed plus the same subsequent call
  -- sequence replays byte-identical bytes. Empty seeds are a
  -- vacuous OK (the origin is untouched); oversize seeds are
  -- 'CryptoBadParam', mirroring the 'randomBytes' bounds style.
  -- Concurrency non-contract: the two 'modifyMVar's
  -- below (seed, then counter) are NOT atomic as a pair - a
  -- concurrent 'randomBytes' may observe the new seed with the
  -- old counter. Single-threaded engine use is unaffected.
  seedRandom be seedBytes = runGuarded be "seedRandom" Nothing $ \env ->
    if BS.length seedBytes > B.seedRandomMaxBytes
      then pure (B.EngineFail (CryptoBadParam "seedRandom"
        ("seed longer than " ++ show B.seedRandomMaxBytes ++ " bytes")))
      else if BS.null seedBytes
        then pure (B.EngineOk ())
        else do
          modifyMVar (seSeed env) $ \_ ->
            pure (mix64 (fnv1a64 (frame ["haskoki-synth/seed-random/v1", seedBytes])), ())
          modifyMVar (seGenCtr env) $ \_ -> pure (0, ())
          pure (B.EngineOk ())

  releaseResource (SynthBackend env) rid = do
    modifyMVar (seDigests env) $ \m ->
      pure (Map.delete (unEngineResourceId rid) m, ())
    modifyMVar (seHmacs env) $ \m ->
      pure (Map.delete (unEngineResourceId rid) m, ())

-- | Parse the explicit open seed: a decimal 'Word64', nothing else.
parseSeed :: String -> Maybe Word64
parseSeed s = case reads s of
  [(n, "")] -> Just n
  _ -> Nothing

-- | The synthetic capability set: SHA-256 digest (one-shot and
-- multipart), full-tag HMAC-SHA-256, the 23-spec
-- block-cipher set (AES-256-CBC keeps the original stream bytes),
-- ECDSA P-256/SHA-256 (DER and RAW), symmetric, EC and ML-KEM key
-- generation, and deterministic ML-KEM encapsulation. Advertised
-- whole from slice 1; slices 2-5 fill the implementation behind
-- it.
synthCaps :: BackendCaps
synthCaps = synthCapsBuild ()
{-# NOINLINE synthCaps #-}

-- | The builder behind 'synthCaps', normalized by 'forceCaps' so the
-- shared table holds no thunk for two threads to race on (GHC
-- #27272). Exported only so a test can build a fresh copy and walk
-- it.
synthCapsBuild :: () -> BackendCaps
synthCapsBuild () = forceCaps BackendCaps
  { bcName = "synthetic"
  , bcVersion = "synthetic/1"
  , bcDigests = DigestCaps
      { dcAlgs = Set.fromList synthDigestAlgs, dcXof = True }
  , bcCiphers = CipherCaps { ccCiphers = Set.fromList cipherSpecs }
  , bcMacs = MacCaps { mcSpecs = synthMacSpecs }
  , bcSigs = SigCaps
      { scSpecs = synthSigSpecs
      , scCurves = Set.fromList coveredCurveNames
      }
  , bcKems = KemCaps { kcAlgs = Set.fromList [minBound .. maxBound] }
  , bcKdfs = KdfCaps { kcKdfs = Set.fromList ["ECDH", "ECDH-COFACTOR", "DH"] }
  }
{-# NOINLINE synthCapsBuild #-}

digestSupported :: BackendEnv Synthetic -> DigestAlg -> Maybe String
digestSupported (SynthBackend env) alg
  | Set.member alg (dcAlgs (bcDigests (seCaps env))) = Nothing
  | otherwise = Just ("digest not in synthetic set: " ++ show alg)

xofSupported :: BackendEnv Synthetic -> DigestAlg -> Maybe String
xofSupported (SynthBackend env) alg = xofServable (seCaps env) alg

macSupported :: BackendEnv Synthetic -> MacSpec -> Maybe String
macSupported (SynthBackend env) spec
  | maybe False (`Set.member` mcSpecs (bcMacs (seCaps env))) (macCap spec) = Nothing
  | otherwise = Just ("mac not in synthetic set: " ++ show spec)

sigSupported :: BackendEnv Synthetic -> SigSpec -> Maybe String
sigSupported (SynthBackend env) spec
  | maybe False (`Set.member` scSpecs (bcSigs (seCaps env))) (sigCap spec) = Nothing
  | otherwise = Just ("signature not in synthetic set: " ++ show spec)

-- | ECDH availability: plain and cofactor agreements are served.
ecdhSupported :: BackendEnv Synthetic -> EcdhSpec -> Maybe String
ecdhSupported (SynthBackend env) spec
  | Set.member (ecdhCap spec) (kcKdfs (bcKdfs (seCaps env))) = Nothing
  | otherwise = Just ("ecdh not in synthetic set: " ++ show spec)

dhSupported :: BackendEnv Synthetic -> DhSpec -> Maybe String
dhSupported (SynthBackend env) spec
  | Set.member (dhCap spec) (kcKdfs (bcKdfs (seCaps env))) = Nothing
  | otherwise = Just ("dh not in synthetic set: " ++ show spec)

-- | OAEP availability: fixed-width hash and MGF (XOFs refused),
-- witnessed against the digest set; the label is always servable.
oaepSupported :: BackendEnv Synthetic -> OaepParams -> Maybe String
oaepSupported (SynthBackend env) params
  | Set.member (oaepHash params) (dcAlgs (bcDigests (seCaps env)))
  , Set.member (oaepMgf params) (dcAlgs (bcDigests (seCaps env))) = Nothing
  | otherwise = Just ("oaep not in synthetic set: " ++ show params)

-- | PKCS#1 v1.5 availability: the synthetic backend models v1.5
-- unconditionally (no digest or probe dimension).
pkcs1Supported :: BackendEnv Synthetic -> Maybe String
pkcs1Supported _ = Nothing

-- | X.509 availability: the synthetic backend models raw RSA
-- unconditionally (no digest or probe dimension).
x509Supported :: BackendEnv Synthetic -> Maybe String
x509Supported _ = Nothing

cipherSupported :: BackendEnv Synthetic -> CipherSpec -> Maybe String
cipherSupported (SynthBackend env) spec
  | Set.member (cipherSpecCanon spec) (ccCiphers (bcCiphers (seCaps env))) = Nothing
  | otherwise = Just ("cipher not in synthetic set: " ++ show spec)

-- | Shared encrypt/decrypt path: guard, key resolution, per-spec
-- shape checks ('cipherKeyLens' / 'cipherIvLenOk'), then the
-- length-preserving construction for the direction.
cipherRun :: BackendEnv Synthetic -> String
          -> (CipherSpec -> ByteString -> ByteString -> ByteString -> ByteString)
          -> CipherSpec -> KeyMaterial
          -> ByteString -> ByteString -> IO (B.EngineResult ByteString)
cipherRun be op run spec key iv input =
  runGuarded be op (cipherSupported be spec) $ \_ -> do
    case resolveKeyBytes key of
      B.EngineFail err -> pure (B.EngineFail err)
      B.EngineOk kb
        | BS.length kb `notElem` cipherKeyLens spec ->
            pure (B.EngineFail (CryptoBadParam op
              ("key length " ++ show (BS.length kb)
                ++ " not accepted by " ++ show spec)))
        | not (cipherIvLenOk spec (BS.length iv)) ->
            pure (B.EngineFail (CryptoBadParam op
              ("iv length " ++ show (BS.length iv)
                ++ " not accepted by " ++ show spec)))
        | Just bits <- rc2BitsOf spec, bits < 1 || bits > 1024 ->
            pure (B.EngineFail (CryptoBadParam op
              ("RC2 effective bits " ++ show bits
                ++ " outside 1..1024 (R2 fail-closed)")))
        | cfWay (cipherFacts spec) == CipherXts && BS.length input < 16 ->
            pure (B.EngineFail (CryptoBadParam op
              "XTS input must be at least 16 bytes (IEEE 1619 data unit)"))
        | otherwise -> pure (B.EngineOk (run spec kb iv input))

-- | Synthetic wrap path: same guards as 'cipherRun' plus the wrap
-- geometry (KW: multiple-of-8 input >= 16; KWP: non-empty input;
-- decrypt-side minimum ciphertexts), then the expanding test
-- construction. Decrypt refuses malformed blobs with BadParam
-- and integrity failures with AuthFailed, mirroring the real
-- backend's split.
wrapRun :: BackendEnv Synthetic -> String -> Bool -> CipherSpec -> KeyMaterial
          -> ByteString -> ByteString -> IO (B.EngineResult ByteString)
wrapRun be op enc spec key iv input =
  runGuarded be op (cipherSupported be spec) $ \_ -> do
    case resolveKeyBytes key of
      B.EngineFail err -> pure (B.EngineFail err)
      B.EngineOk kb
        | BS.length kb `notElem` cipherKeyLens spec ->
            pure (B.EngineFail (CryptoBadParam op
              ("key length " ++ show (BS.length kb)
                ++ " not accepted by " ++ show spec)))
        | not (cipherIvLenOk spec (BS.length iv)) ->
            pure (B.EngineFail (CryptoBadParam op
              ("iv length " ++ show (BS.length iv)
                ++ " not accepted by " ++ show spec)))
        | cfWay (cipherFacts spec) == CipherKw && (BS.length input < 16 || BS.length input `mod` 8 /= 0) ->
            pure (B.EngineFail (CryptoBadParam op
              "KW input must be a multiple of 8, at least 16 bytes"))
        | cfWay (cipherFacts spec) == CipherKwp && BS.null input ->
            pure (B.EngineFail (CryptoBadParam op
              "KWP input must be non-empty"))
        | not enc && cfWay (cipherFacts spec) == CipherKw
          && (BS.length input < 24 || BS.length input `mod` 8 /= 0) ->
            pure (B.EngineFail (CryptoBadParam op
              "KW ciphertext must be a multiple of 8, at least 24 bytes"))
        | not enc && cfWay (cipherFacts spec) == CipherKwp
          && (BS.length input < 16 || BS.length input `mod` 8 /= 0) ->
            pure (B.EngineFail (CryptoBadParam op
              "KWP ciphertext must be a multiple of 8, at least 16 bytes"))
        | enc -> pure (B.EngineOk (synthWrapSeal spec kb iv input))
        | otherwise -> case synthWrapOpen spec kb iv input of
            Just pt -> pure (B.EngineOk pt)
            Nothing -> pure (B.EngineFail (CryptoAuthFailed op))

aeadRun :: BackendEnv Synthetic -> String -> Bool -> AeadSpec -> KeyMaterial
  -> ByteString -> ByteString -> ByteString -> ByteString -> IO (B.EngineResult ByteString)
aeadRun be op enc spec key iv aad input tag =
  runGuarded be op (aeadSupported be spec) $ \_ -> do
    case resolveKeyBytes key of
      B.EngineFail err -> pure (B.EngineFail err)
      B.EngineOk kb
        | BS.length kb /= aeadKeyLen (aeadAlg spec) ->
            pure (B.EngineFail (CryptoBadParam op
              ("key length " ++ show (BS.length kb)
                ++ " not accepted by " ++ aeadAlg spec)))
        | aeadTagLen spec `notElem` aeadTagSet (aeadAlg spec) ->
            pure (B.EngineFail (CryptoBadParam op
              ("tag length " ++ show (aeadTagLen spec) ++ " is not approved")))
        | aeadNonceLen spec < fst nonceBounds || aeadNonceLen spec > snd nonceBounds
          || BS.length iv /= aeadNonceLen spec ->
            pure (B.EngineFail (CryptoBadParam op
              ("nonce length " ++ show (BS.length iv)
                ++ " does not match spec " ++ show (aeadNonceLen spec))))
        | not enc && BS.length tag /= aeadTagLen spec ->
            pure (B.EngineFail (CryptoAuthFailed op))
        | enc -> let (ct, tg) = classAeadSeal kb spec iv aad input
                 in pure (B.EngineOk (ct <> tg))
        | otherwise -> case classAeadOpen kb spec iv aad input tag of
            Just pt -> pure (B.EngineOk pt)
            Nothing -> pure (B.EngineFail (CryptoAuthFailed op))
  where
    nonceBounds
      | isCcmAlg (aeadAlg spec) = (7, 13)
      | otherwise = (1, 128)

-- | AEAD support: the three AES-GCM widths, the three
-- AES-CCM widths, and ChaCha20-Poly1305, with sane nonce/tag lengths.
aeadSupported :: BackendEnv Synthetic -> AeadSpec -> Maybe String
aeadSupported _ spec
  | aeadAlg spec `elem` ["AES-128-GCM", "AES-192-GCM", "AES-256-GCM", "AES-128-CCM", "AES-192-CCM", "AES-256-CCM", "ChaCha20-Poly1305"] = Nothing
  | otherwise = Just ("aead not in synthetic set: " ++ show spec)

-- | The bytes of a key. Empty material is BadKey.
resolveKeyBytes :: KeyMaterial -> B.EngineResult ByteString
resolveKeyBytes key
  | BS.null bs = B.EngineFail (CryptoBadKey "key" "empty key material")
  | otherwise = B.EngineOk bs
  where bs = keyMaterialBytes key

genSupported :: BackendEnv Synthetic -> KeyGenSpec -> Maybe String
genSupported _ spec = case spec of
  GenSym label _ | isJust (symKeygenLens label) -> Nothing
  GenEC ec | genCurveOk (ecCurve ec) -> Nothing
  GenRSA {} -> Nothing
  GenDSAParams p q
    | (p, q) `elem` fips186Sizes -> Nothing
  GenDSAKeypair {} -> Nothing
  GenDHKeypair {} -> Nothing
  GenDHKeypairSized {} -> Nothing
  GenEdDSAKeypair name | BC8.unpack name `elem` edwardsCurveNames -> Nothing
  GenXDHKeypair name | BC8.unpack name `elem` montgomeryCurveNames -> Nothing
  GenMLDSA alg | alg `elem` [ML_DSA_44, ML_DSA_65, ML_DSA_87] -> Nothing
  GenSLHDSA alg | alg `elem` slhdsaSets -> Nothing
  GenMLKEM _ -> Nothing
  _ -> Just ("keygen not in synthetic set: " ++ show spec)

kemSupported :: BackendEnv Synthetic -> KemSpec -> Maybe String
kemSupported _ _ = Nothing

-- | Allocate a fresh resource id from the shared counter.
allocId :: SynthEnv -> IO EngineResourceId
allocId env = modifyMVar (seNextId env) $ \n -> pure (n + 1, EngineResourceId n)

-- | Guard-then-run: the capability check answers FIRST (even on a
-- closed backend, so the guard-before-state law is observable), then
-- the closed check, then the call.
runGuarded :: BackendEnv Synthetic -> String -> Maybe String
           -> (SynthEnv -> IO (B.EngineResult a)) -> IO (B.EngineResult a)
runGuarded (SynthBackend env) op miss action = case miss of
  Just why -> pure (B.EngineFail (CryptoUnsupported op why))
  Nothing -> do
    closed <- readMVar (seClosed env)
    if closed
      then pure (B.EngineFail (CryptoInvalidState op "backend is closed"))
      else action env

-- | The raw X9.31 row signs the bare digest, whichever input form
-- the caller used (mirrors the real backend).
x931Message :: SigSpec -> ByteString -> ByteString
x931Message (SigRSA_X931 Nothing) msg = rsaX931BareDigest msg
x931Message _ msg = msg
