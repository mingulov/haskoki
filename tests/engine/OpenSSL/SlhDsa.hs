{- | OpenSSL SLH-DSA cases.
-}
{-# LANGUAGE OverloadedStrings #-}
module OpenSSL.SlhDsa
  ( caseSlhdsa
  , caseRealSlhdsaKeygen
  ) where

import qualified Data.ByteString as BS
import Test.Tasty.HUnit (assertBool, assertEqual, assertFailure)
import Haskoki.Engine.Backend
  ( CryptoBackend (..)
  , KeyGenSpec (..)
  , KeyMaterial (..)
  , PqcSigAlg (..)
  , SigSpec (..)
  , isXofAlg
  , prehashDigestAlg
  )
import Haskoki.Der (slhdsaPkcs8Fields, slhdsaSpkiFields)
import Haskoki.Operation.Prehash (PrehashDigest (..), prehashOutLen)
import OpenSSL.Fixtures
import OpenSSL.SlhDsaVectors

-- sigVer tc271, generic-row legs over backend digests,
-- pure-mode control, per-digest hedged roundtrips).
caseSlhdsa :: IO ()
caseSlhdsa = withBackend $ \env -> do
  let tamper bs = BS.init bs <> BS.singleton (BS.last bs + 1)
  -- ACVP KATs: tcId 266 verifies under its 255-byte context
  -- and mismatches under pure; tampered, truncated, and
  -- overlong sigs mismatch.
  let ctx266 = SigSLHDSA SLH_DSA_SHA2_128s slhAcvpCtx266 True
      pure128s = SigSLHDSA SLH_DSA_SHA2_128s "" True
  expectOk "acvp 266 context" =<<
    verify env ctx266 (KeyDer slhAcvpPub266) slhAcvpMsg266 slhAcvpSig266
  expectAuthFailed "acvp 266 tampered" =<<
    verify env ctx266 (KeyDer slhAcvpPub266) slhAcvpMsg266 (tamper slhAcvpSig266)
  expectSigLenRange "acvp 266 truncated" =<<
    verify env ctx266 (KeyDer slhAcvpPub266) slhAcvpMsg266 (BS.init slhAcvpSig266)
  expectSigLenRange "acvp 266 overlong" =<<
    verify env ctx266 (KeyDer slhAcvpPub266) slhAcvpMsg266 (slhAcvpSig266 <> "\x00")
  expectAuthFailed "acvp 266 under pure" =<<
    verify env pure128s (KeyDer slhAcvpPub266) slhAcvpMsg266 slhAcvpSig266
  -- ACVP tcId 343: pure SHAKE-128s verifies, tampering
  -- mismatches.
  let pureShake128s = SigSLHDSA SLH_DSA_SHAKE_128s "" True
  expectOk "acvp 343 pure" =<<
    verify env pureShake128s (KeyDer slhAcvpPub343) slhAcvpMsg343 slhAcvpSig343
  expectAuthFailed "acvp 343 tampered" =<<
    verify env pureShake128s (KeyDer slhAcvpPub343) slhAcvpMsg343 (tamper slhAcvpSig343)
  -- Overlong contexts refuse unsupported at the backend
  -- guard, never execute.
  let longCtx = SigSLHDSA SLH_DSA_SHA2_128s (BS.replicate 256 0x41) True
  priv128s <- KeyDer <$> loadFixtureFile "slhdsa-sha2-128s-priv.der"
  expectUnsupported "overlong context sign refused" =<<
    sign env longCtx priv128s slhAcvpMsg266
  expectUnsupported "overlong context verify refused" =<<
    verify env longCtx (KeyDer slhAcvpPub266) slhAcvpMsg266 slhAcvpSig266
  -- Garbage keys refuse typed.
  expectBadKey "garbage sign refused" =<<
    sign env pure128s (KeyDer "bogus") slhAcvpMsg266
  expectBadKey "garbage verify refused" =<<
    verify env pure128s (KeyDer "bogus") slhAcvpMsg266 slhAcvpSig266
  -- Cross-set execution refuses typed (the label is a hint;
  -- the shim checks the key's actual keymgmt type name).
  expectBadKey "shake key under sha2 refused" =<< do
    privShake <- KeyDer <$> loadFixtureFile "slhdsa-shake-128s-priv.der"
    sign env pure128s privShake slhAcvpMsg266
  -- Roundtrips per set with fixture keys.
  mapM_ (roundtrip env tamper)
    [ (SLH_DSA_SHA2_128s, "sha2-128s", 7856)
    , (SLH_DSA_SHA2_128f, "sha2-128f", 17088)
    , (SLH_DSA_SHA2_192s, "sha2-192s", 16224)
    , (SLH_DSA_SHA2_192f, "sha2-192f", 35664)
    , (SLH_DSA_SHA2_256s, "sha2-256s", 29792)
    , (SLH_DSA_SHA2_256f, "sha2-256f", 49856)
    , (SLH_DSA_SHAKE_128s, "shake-128s", 7856)
    , (SLH_DSA_SHAKE_128f, "shake-128f", 17088)
    , (SLH_DSA_SHAKE_192s, "shake-192s", 16224)
    , (SLH_DSA_SHAKE_192f, "shake-192f", 35664)
    , (SLH_DSA_SHAKE_256s, "shake-256s", 29792)
    , (SLH_DSA_SHAKE_256f, "shake-256f", 49856)
    ]
  -- HashSLH-DSA pre-hash legs (ACVP preHash groups).
  prehashLegs env tamper
  where
    prehashLegs env tamper = do
      -- Deterministic sigGen byte-match: signing the message
      -- equals the published ACVP signature (the engine
      -- hashes, encodes M', and signs under encoding 0).
      mapM_ katSign
        [ (SLH_DSA_SHA2_128s, PH_SHAKE128, slhPh171Priv, slhPh171Msg, slhPh171Ctx, slhPh171Sig)
        , (SLH_DSA_SHA2_128s, PH_SHA512, slhPh169Priv, slhPh169Msg, slhPh169Ctx, slhPh169Sig)
        , (SLH_DSA_SHA2_128s, PH_SHAKE256, slhPh175Priv, slhPh175Msg, slhPh175Ctx, slhPh175Sig)
        ]
      -- ACVP sigVer: the published signature verifies;
      -- tampered, truncated, and overlong sigs mismatch.
      let v271 = SigSLHDSA_PH SLH_DSA_SHA2_128s PH_SHAKE256 False slhPhV271Ctx True
      expectOk "prehash verify tc271" =<<
        verify env v271 (KeyDer slhPhV271Pub) slhPhV271Msg slhPhV271Sig
      expectAuthFailed "prehash verify tc271 tampered" =<<
        verify env v271 (KeyDer slhPhV271Pub) slhPhV271Msg (tamper slhPhV271Sig)
      expectSigLenRange "prehash verify tc271 truncated" =<<
        verify env v271 (KeyDer slhPhV271Pub) slhPhV271Msg (BS.init slhPhV271Sig)
      expectSigLenRange "prehash verify tc271 overlong" =<<
        verify env v271 (KeyDer slhPhV271Pub) slhPhV271Msg (slhPhV271Sig <> "\x00")
      -- Generic row: backend-hashed digests sign to the same
      -- bytes (the generic path rides the same encoding).
      mapM_ katGeneric
        [ (SLH_DSA_SHA2_128s, PH_SHAKE128, slhPh171Priv, slhPh171Msg, slhPh171Ctx, slhPh171Sig)
        , (SLH_DSA_SHA2_128s, PH_SHA512, slhPh169Priv, slhPh169Msg, slhPh169Ctx, slhPh169Sig)
        , (SLH_DSA_SHA2_128s, PH_SHAKE256, slhPh175Priv, slhPh175Msg, slhPh175Ctx, slhPh175Sig)
        ]
      -- Pure-mode control: pre-hash and pure never verify
      -- across (domain separation, the neg-pure control).
      expectAuthFailed "prehash sig under pure rejected" =<<
        verify env (SigSLHDSA SLH_DSA_SHA2_128s slhPhV271Ctx True)
          (KeyDer slhPhV271Pub) slhPhV271Msg slhPhV271Sig
      expectAuthFailed "pure sig under prehash rejected" =<<
        verify env (SigSLHDSA_PH SLH_DSA_SHA2_128s PH_SHA256 False "" True)
          (KeyDer slhAcvpPub266) slhAcvpMsg266 slhAcvpSig266
      -- Typed refusals: wrong-length generic input refuses
      -- at the engine (defense in depth behind the planner).
      expectBadParam "generic short digest refused" =<<
        sign env (SigSLHDSA_PH SLH_DSA_SHA2_128s PH_SHA256 True "" True)
          (KeyDer slhPh171Priv) "short"
      expectBadParam "generic long digest refused" =<<
        sign env (SigSLHDSA_PH SLH_DSA_SHA2_128s PH_SHA256 True "" True)
          (KeyDer slhPh171Priv) (BS.replicate 33 0)
      -- Width-strict generic verify: a signature over a
      -- malformed M' (off-width digest field) mismatches, never
      -- verifies (the provider accepts any digest width at
      -- encoding 0, so the engine checks first).
      pub128s <- loadFixtureFile "slhdsa-sha2-128s-pub.der"
      let genVerify = SigSLHDSA_PH SLH_DSA_SHA2_128s PH_SHA256 True "" True
      expectAuthFailed "generic empty digest mismatches" =<<
        verify env genVerify (KeyDer pub128s) BS.empty slhGenBadEmptySig
      expectAuthFailed "generic long digest mismatches" =<<
        verify env genVerify (KeyDer pub128s)
          (BS.replicate 33 0xD1) slhGenBadLongSig
      -- Hedged roundtrips over every digest (SHA2-128s,
      -- fixture keys).
      mapM_ roundtripDigest [minBound .. maxBound]
      where
        katSign (alg, digest, privDer, msg, ctx, want) = do
          let label = show alg ++ "/" ++ show digest
              det = SigSLHDSA_PH alg digest False ctx False
          got <- expectOk ("prehash KAT sign " ++ label) =<<
            sign env det (KeyDer privDer) msg
          assertEqual ("prehash KAT bytes " ++ label) want got
        katGeneric (alg, digest, privDer, msg, ctx, want) = do
          let label = show alg ++ "/" ++ show digest
              gen = SigSLHDSA_PH alg digest True ctx False
          ph <- expectOk ("generic digest " ++ label) =<< hashForTest digest msg
          got <- expectOk ("generic KAT sign " ++ label) =<<
            sign env gen (KeyDer privDer) ph
          assertEqual ("generic KAT bytes " ++ label) want got
        hashForTest digest msg =
          let alg = prehashDigestAlg digest
          in if isXofAlg alg
             then digestXof env alg msg (prehashOutLen digest)
             else digestOneShot env alg msg
        roundtripDigest digest = do
          let label = show digest
              hedged = SigSLHDSA_PH SLH_DSA_SHA2_128s digest False "CTX" True
          privDer <- loadFixtureFile "slhdsa-sha2-128s-priv.der"
          pubDer <- loadFixtureFile "slhdsa-sha2-128s-pub.der"
          sig <- expectOk ("prehash roundtrip sign " ++ label) =<<
            sign env hedged (KeyDer privDer) "roundtrip-message"
          expectOk ("prehash roundtrip verify " ++ label) =<<
            verify env hedged (KeyDer pubDer) "roundtrip-message" sig
    roundtrip env tamper (alg, tag, width) = do
      let label = show alg
          hedged = SigSLHDSA alg "" True
          det = SigSLHDSA alg "" False
          ctx = SigSLHDSA alg "CTX" True
      privDer <- loadFixtureFile ("slhdsa-" ++ tag ++ "-priv.der")
      pubDer <- loadFixtureFile ("slhdsa-" ++ tag ++ "-pub.der")
      let priv = KeyDer privDer
          pub = KeyDer pubDer
      -- Hedged roundtrip; hedged signs randomize.
      sigH <- expectOk ("sign hedged " ++ label) =<< sign env hedged priv slhAcvpMsg266
      assertEqual ("hedged width " ++ label) width (BS.length sigH)
      expectOk ("verify hedged " ++ label) =<< verify env hedged pub slhAcvpMsg266 sigH
      sigH2 <- expectOk ("resign hedged " ++ label) =<< sign env hedged priv slhAcvpMsg266
      assertBool ("hedged randomizes " ++ label) (sigH /= sigH2)
      expectAuthFailed ("tampered " ++ label) =<< verify env hedged pub slhAcvpMsg266 (tamper sigH)
      -- Deterministic roundtrip; deterministic signs reproduce.
      sigD <- expectOk ("sign det " ++ label) =<< sign env det priv slhAcvpMsg266
      assertEqual ("det width " ++ label) width (BS.length sigD)
      expectOk ("verify det " ++ label) =<< verify env det pub slhAcvpMsg266 sigD
      sigD2 <- expectOk ("resign det " ++ label) =<< sign env det priv slhAcvpMsg266
      assertEqual ("det reproduces " ++ label) sigD sigD2
      -- Context roundtrip; empty messages serve.
      sigC <- expectOk ("sign ctx " ++ label) =<< sign env ctx priv slhAcvpMsg266
      expectOk ("verify ctx " ++ label) =<< verify env ctx pub slhAcvpMsg266 sigC
      expectAuthFailed ("ctx sig under pure " ++ label) =<<
        verify env hedged pub slhAcvpMsg266 sigC
      sigE <- expectOk ("sign empty " ++ label) =<< sign env hedged priv BS.empty
      expectOk ("verify empty " ++ label) =<< verify env hedged pub BS.empty sigE
-- | SLH-DSA generation: keygen mints usable pairs on all twelve
-- sets (provider PKCS#8 halves with a 4n-byte secret, SPKI
-- halves, agreeing OIDs), and unknown sets refuse typed.
caseRealSlhdsaKeygen :: IO ()
caseRealSlhdsaKeygen = withBackend $ \env -> do
  mapM_ (genPair env)
    [ (SLH_DSA_SHA2_128s, 64, 7856), (SLH_DSA_SHA2_128f, 64, 17088)
    , (SLH_DSA_SHA2_192s, 96, 16224), (SLH_DSA_SHA2_192f, 96, 35664)
    , (SLH_DSA_SHA2_256s, 128, 29792), (SLH_DSA_SHA2_256f, 128, 49856)
    , (SLH_DSA_SHAKE_128s, 64, 7856), (SLH_DSA_SHAKE_128f, 64, 17088)
    , (SLH_DSA_SHAKE_192s, 96, 16224), (SLH_DSA_SHAKE_192f, 96, 35664)
    , (SLH_DSA_SHAKE_256s, 128, 29792), (SLH_DSA_SHAKE_256f, 128, 49856)
    ]
  expectUnsupported "unknown set refused" =<<
    generateKey env (GenSLHDSA ML_DSA_44)
  where
    genPair env (alg, secW, width) = do
      let label = show alg
          sSpec = SigSLHDSA alg "" True
      (privM, mPubM) <- expectOk ("keygen " ++ label) =<< generateKey env (GenSLHDSA alg)
      (privDer, pubDer) <- case (privM, mPubM) of
        (KeyDer priv, Just (KeyDer pub)) -> pure (priv, pub)
        other -> assertFailure ("keygen halves are not DER: " ++ show other)
      case (slhdsaSpkiFields pubDer, slhdsaPkcs8Fields privDer) of
        (Just (pubOid, _), Just (privOid, secret))
          | pubOid == privOid -> assertEqual ("secret width " ++ label) secW (BS.length secret)
        _ -> assertFailure ("keygen halves disagree or do not parse: " ++ label)
      sig <- expectOk ("genkey sign " ++ label) =<< sign env sSpec privM slhAcvpMsg266
      assertEqual ("genkey width " ++ label) width (BS.length sig)
      case mPubM of
        Just pubM -> expectOk ("genkey verify " ++ label) =<<
          verify env sSpec pubM slhAcvpMsg266 sig
        Nothing -> assertFailure ("keygen missing public half: " ++ label)
