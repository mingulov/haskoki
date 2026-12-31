{- | OpenSSL ML-DSA cases.
-}
{-# LANGUAGE OverloadedStrings #-}
module OpenSSL.MlDsa
  ( caseMldsa
  , caseMldsaExternalMu
  , caseMldsaMuGen
  , caseRealMldsaKeygen
  ) where

import qualified Data.ByteString as BS
import Test.Tasty.HUnit (assertBool, assertEqual, assertFailure)
import Haskoki.Engine.Backend
  ( CryptoBackend (..)
  , DigestAlg (D_SHAKE256)
  , KeyGenSpec (..)
  , KeyMaterial (..)
  , PqcSigAlg (..)
  , SigSpec (..)
  , isXofAlg
  , prehashDigestAlg
  )
import Haskoki.Der (mldsaPkcs8Fields, mldsaPrivateDer, mldsaSpkiFields)
import Haskoki.Engine.Driver (runEffect)
import Haskoki.Operation.Effect (CryptoEffect (..), CryptoError (..), CryptoResult (..))
import Haskoki.Operation.Prehash (PrehashDigest (..), prehashOutLen)
import Haskoki.Recipe.MuGen (encodeMuParams)
import Haskoki.Registry.Types (MechanismId (..))
import Haskoki.Types (ObjectId (..))
import OpenSSL.Fixtures
import OpenSSL.MlDsaVectors

-- | External mu (FIPS 204 algorithms 7 and 8): signing
-- mu = H(H(pk, 64) || 0 || len(ctx) || ctx || M, 64) is signing M,
-- so the deterministic signatures are equal byte for byte and each
-- verifies as the other.
caseMldsaExternalMu :: IO ()
caseMldsaExternalMu = withBackend $ \env -> do
  (priv, mPub) <- expectOk "keygen" =<< generateKey env (GenMLDSA ML_DSA_44)
  pub <- maybe (assertFailure "no public half" >> undefined) pure mPub
  spki <- case pub of
    KeyDer der -> pure der
    KeyBytes der -> pure der
    _ -> assertFailure "public half is not DER" >> undefined
  let msg = "external mu message"
      shake bytes = expectOk "shake256" =<< digestXof env D_SHAKE256 bytes 64
      pureDet = SigMLDSA ML_DSA_44 False "" False
      muDet = SigMLDSA ML_DSA_44 True "" False
  -- The raw ML-DSA-44 public key ends its SPKI DER.
  tr <- shake (BS.takeEnd 1312 spki)
  mu <- shake (tr <> BS.pack [0, 0] <> msg)
  sigPure <- expectOk "sign message" =<< sign env pureDet priv msg
  sigMu' <- expectOk "sign mu" =<< sign env muDet priv mu
  assertEqual "same signature" sigPure sigMu'
  expectOk "mu signature verifies over the message" =<<
    verify env pureDet pub msg sigMu'
  expectOk "message signature verifies over mu" =<<
    verify env muDet pub mu sigPure
  expectAuthFailed "other mu" =<< verify env muDet pub (BS.map (+ 1) mu) sigPure
-- External-mu producer legs (experimental G02): TR-leg KATs
-- pinned against hashlib.shake_256 (validated against FIPS
-- 202 B.2; the image CLI cannot fetch SHAKE), handle/TR-leg
-- equivalence over a generated keypair, and the end-to-end
-- proof that the driver's mu signs what the message form
-- signs. Typed refusals close the case.
caseMldsaMuGen :: IO ()
caseMldsaMuGen = withBackend $ \env -> do
  (priv, mPub) <- expectOk "keygen" =<< generateKey env (GenMLDSA ML_DSA_44)
  pub <- maybe (assertFailure "no public half" >> undefined) pure mPub
  spki <- case pub of
    KeyDer der -> pure der
    KeyBytes der -> pure der
    _ -> assertFailure "public half is not DER" >> undefined
  let muMech = MechanismId 0x403b
      pubOid = ObjectId 91
      res oid
        | oid == pubOid = Just pub
        | otherwise = Nothing
      runMu mkey params input =
        runEffect env res (FxMuGen muMech mkey params input)
      expectMu label mkey params input = runMu mkey params input >>= \r ->
        case r of
          GotBytes b -> pure b
          other -> assertFailure ("expected bytes " ++ label ++ ", got " ++ show other)
            >> undefined
      tr1 = BS.replicate 64 7
  v1 <- expectMu "v1" Nothing (encodeMuParams 0 (Just tr1) "ctx") "hello world"
  assertEqual "TR leg with context" (hex "78289c8bc2cfc21085fb7c6aa454247f2b6b2b32276115d82290e3ea94ac5d3c7997ffcaec39c83a0b04127a66997cdf337545d5c681286d3c967841f23f6ba9") v1
  v2 <- expectMu "v2" Nothing (encodeMuParams 0 (Just tr1) BS.empty) BS.empty
  assertEqual "TR leg empty" (hex "f4a9f5046eaf79525c585b5ce5b5e4b980ffb146f809f0746547224faf01e0bbe1650bdc2b4b46a46b57c8c5afd81bacf66bf984e820e29960180f960f6f2fdf") v2
  v3 <- expectMu "v3" Nothing (encodeMuParams 0 (Just (BS.pack [0 .. 63])) (BS.replicate 255 0x41)) "m"
  assertEqual "TR leg max context" (hex "3831777f0a82185b2e726c887d9233f37c7552a4e2fe4dcd33fe9f7f2fb1e3b772122d1ffb2b89fce94e4744028f969ec2a230c58f55bd3158a2dfb16f1a92f8") v3
  -- The handle leg agrees with the TR leg over the same key.
  (_, pk) <- maybe (assertFailure "SPKI malformed" >> undefined) pure (mldsaSpkiFields spki)
  trPub <- expectOk "shake pk" =<< digestXof env D_SHAKE256 pk 64
  h1 <- expectMu "handle" (Just pubOid) (encodeMuParams 405 Nothing "ctx") "hello world"
  t1 <- expectMu "tr-of-pk" Nothing (encodeMuParams 0 (Just trPub) "ctx") "hello world"
  assertEqual "handle leg equals TR leg" t1 h1
  -- End to end: the driver's mu signs what the message form signs.
  let pureDet = SigMLDSA ML_DSA_44 False "" False
      muDet = SigMLDSA ML_DSA_44 True "" False
      msg = "mu end-to-end message"
  muDrv <- expectMu "e2e" (Just pubOid) (encodeMuParams 405 Nothing BS.empty) msg
  sigPure <- expectOk "sign message" =<< sign env pureDet priv msg
  sigMu <- expectOk "sign driver mu" =<< sign env muDet priv muDrv
  assertEqual "same signature" sigPure sigMu
  expectOk "driver-mu signature verifies over the message" =<<
    verify env pureDet pub msg sigMu
  -- Typed refusals: junk params, the handle leg with no key,
  -- an unresolvable key, and a malformed SPKI.
  junk <- runMu Nothing "junk" "hello"
  case junk of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed mu junk, got: " ++ show other)
  noKey <- runMu Nothing (encodeMuParams 405 Nothing BS.empty) "hello"
  case noKey of
    GotCryptoError (CryptoBadKey _ _) -> pure ()
    other -> assertFailure ("expected BadKey mu no-key, got: " ++ show other)
  badOid <- runMu (Just (ObjectId 99)) (encodeMuParams 405 Nothing BS.empty) "hello"
  case badOid of
    GotCryptoError (CryptoBadKey _ _) -> pure ()
    other -> assertFailure ("expected BadKey mu bad-oid, got: " ++ show other)
  badSpki <- runEffect env (const (Just (KeyBytes "bogus")))
    (FxMuGen muMech (Just pubOid) (encodeMuParams 405 Nothing BS.empty) "hello")
  case badSpki of
    GotCryptoError (CryptoBadKey _ _) -> pure ()
    other -> assertFailure ("expected BadKey mu bad-spki, got: " ++ show other)
-- sigVer tc25, generic-row legs over backend digests,
-- pure-mode control, per-digest hedged roundtrips).
caseMldsa :: IO ()
caseMldsa = withBackend $ \env -> do
  let tamper bs = BS.init bs <> BS.singleton (BS.last bs + 1)
  -- Wycheproof KATs: tc1 valid pure per level; tampered,
  -- truncated, and overlong sigs mismatch.
  expectOk "wycheproof 44 tc1" =<<
    verify env mldsa44 (KeyDer mldsaWyPub44) mldsaWyMsg mldsaWySig44
  expectOk "wycheproof 65 tc1" =<<
    verify env mldsa65 (KeyDer mldsaWyPub65) mldsaWyMsg mldsaWySig65
  expectOk "wycheproof 87 tc1" =<<
    verify env mldsa87 (KeyDer mldsaWyPub87) mldsaWyMsg mldsaWySig87
  expectAuthFailed "wycheproof 44 tampered" =<<
    verify env mldsa44 (KeyDer mldsaWyPub44) mldsaWyMsg (tamper mldsaWySig44)
  expectSigLenRange "wycheproof 44 truncated" =<<
    verify env mldsa44 (KeyDer mldsaWyPub44) mldsaWyMsg (BS.init mldsaWySig44)
  expectSigLenRange "wycheproof 44 overlong" =<<
    verify env mldsa44 (KeyDer mldsaWyPub44) mldsaWyMsg (mldsaWySig44 <> "\x00")
  -- Wycheproof tc3: the context signature verifies under its
  -- context and mismatches under pure (domain separation).
  let ctx44 = SigMLDSA ML_DSA_44 False mldsaWyCtx True
  expectOk "wycheproof 44 tc3 context" =<<
    verify env ctx44 (KeyDer mldsaWyPub44) mldsaWyMsg mldsaWySig44Ctx
  expectAuthFailed "wycheproof 44 tc3 under pure" =<<
    verify env mldsa44 (KeyDer mldsaWyPub44) mldsaWyMsg mldsaWySig44Ctx
  expectAuthFailed "wycheproof 44 tc1 under context" =<<
    verify env ctx44 (KeyDer mldsaWyPub44) mldsaWyMsg mldsaWySig44
  -- Overlong contexts (wycheproof tc5 shape) refuse
  -- unsupported at the backend guard, never execute.
  let longCtx = SigMLDSA ML_DSA_44 False (BS.replicate 256 0x41) True
  priv44 <- KeyDer <$> loadFixtureFile "mldsa44-priv.der"
  expectUnsupported "overlong context sign refused" =<<
    sign env longCtx priv44 mldsaWyMsg
  expectUnsupported "overlong context verify refused" =<<
    verify env longCtx (KeyDer mldsaWyPub44) mldsaWyMsg mldsaWySig44
  -- An external mu takes no context (it is inside the mu).
  expectUnsupported "external-mu with a context refused" =<<
    sign env (SigMLDSA ML_DSA_44 True "ctx" True) priv44 mldsaWyMsg
  -- Garbage keys refuse typed.
  expectBadKey "garbage sign refused" =<<
    sign env mldsa44 (KeyDer "bogus") mldsaWyMsg
  expectBadKey "garbage verify refused" =<<
    verify env mldsa44 (KeyDer "bogus") mldsaWyMsg mldsaWySig44
  -- Cross-level execution refuses typed (the label is a hint;
  -- the shim checks the key's actual keymgmt type name).
  expectBadKey "65 key under 44 refused" =<< do
    priv65 <- KeyDer <$> loadFixtureFile "mldsa65-priv.der"
    sign env mldsa44 priv65 mldsaWyMsg
  -- Roundtrips per level with fixture keys.
  mapM_ (roundtrip env tamper)
    [ (ML_DSA_44, "44", 2420)
    , (ML_DSA_65, "65", 3309)
    , (ML_DSA_87, "87", 4627)
    ]
  -- HashML-DSA pre-hash legs (ACVP preHash groups).
  prehashLegs env tamper
  where
    mldsa44 = SigMLDSA ML_DSA_44 False "" True
    mldsa65 = SigMLDSA ML_DSA_65 False "" True
    mldsa87 = SigMLDSA ML_DSA_87 False "" True
    prehashLegs env tamper = do
      -- Deterministic sigGen byte-match: signing the message
      -- equals the published ACVP signature (the engine
      -- hashes, encodes M', and signs under encoding 0).
      mapM_ katSign
        [ (ML_DSA_44, PH_SHA384, mldsaPh29Priv, mldsaPh29Msg, mldsaPh29Ctx, mldsaPh29Sig)
        , (ML_DSA_44, PH_SHA3_224, mldsaPh24Priv, mldsaPh24Msg, mldsaPh24Ctx, mldsaPh24Sig)
        , (ML_DSA_44, PH_SHAKE128, mldsaPh17Priv, mldsaPh17Msg, mldsaPh17Ctx, mldsaPh17Sig)
        , (ML_DSA_65, PH_SHA256, mldsaPh57Priv, mldsaPh57Msg, mldsaPh57Ctx, mldsaPh57Sig)
        , (ML_DSA_87, PH_SHA512, mldsaPh86Priv, mldsaPh86Msg, mldsaPh86Ctx, mldsaPh86Sig)
        ]
      -- ACVP sigVer: the published signature verifies;
      -- tampered, truncated, and overlong sigs mismatch.
      let v25 = SigMLDSA_PH ML_DSA_44 PH_SHA224 False mldsaPhV25Ctx True
      expectOk "prehash verify tc25" =<<
        verify env v25 (KeyDer mldsaPhV25Pub) mldsaPhV25Msg mldsaPhV25Sig
      expectAuthFailed "prehash verify tc25 tampered" =<<
        verify env v25 (KeyDer mldsaPhV25Pub) mldsaPhV25Msg (tamper mldsaPhV25Sig)
      expectSigLenRange "prehash verify tc25 truncated" =<<
        verify env v25 (KeyDer mldsaPhV25Pub) mldsaPhV25Msg (BS.init mldsaPhV25Sig)
      expectSigLenRange "prehash verify tc25 overlong" =<<
        verify env v25 (KeyDer mldsaPhV25Pub) mldsaPhV25Msg (mldsaPhV25Sig <> "\x00")
      -- Generic row: backend-hashed digests sign to the same
      -- bytes (the generic path rides the same encoding).
      mapM_ katGeneric
        [ (ML_DSA_44, PH_SHA384, mldsaPh29Priv, mldsaPh29Msg, mldsaPh29Ctx, mldsaPh29Sig)
        , (ML_DSA_44, PH_SHA3_224, mldsaPh24Priv, mldsaPh24Msg, mldsaPh24Ctx, mldsaPh24Sig)
        , (ML_DSA_44, PH_SHAKE128, mldsaPh17Priv, mldsaPh17Msg, mldsaPh17Ctx, mldsaPh17Sig)
        , (ML_DSA_65, PH_SHA256, mldsaPh57Priv, mldsaPh57Msg, mldsaPh57Ctx, mldsaPh57Sig)
        , (ML_DSA_87, PH_SHA512, mldsaPh86Priv, mldsaPh86Msg, mldsaPh86Ctx, mldsaPh86Sig)
        ]
      -- Pure-mode control: pre-hash and pure never verify
      -- across (domain separation, the neg-pure control).
      expectAuthFailed "prehash sig under pure rejected" =<<
        verify env (SigMLDSA ML_DSA_44 False mldsaPhV25Ctx True)
          (KeyDer mldsaPhV25Pub) mldsaPhV25Msg mldsaPhV25Sig
      expectAuthFailed "pure sig under prehash rejected" =<<
        verify env (SigMLDSA_PH ML_DSA_44 PH_SHA256 False "" True)
          (KeyDer mldsaWyPub44) mldsaWyMsg mldsaWySig44
      -- Typed refusals: wrong-length generic input refuses
      -- at the engine (defense in depth behind the planner).
      expectBadParam "generic short digest refused" =<<
        sign env (SigMLDSA_PH ML_DSA_44 PH_SHA256 True "" True)
          (KeyDer mldsaPh29Priv) "short"
      expectBadParam "generic long digest refused" =<<
        sign env (SigMLDSA_PH ML_DSA_44 PH_SHA256 True "" True)
          (KeyDer mldsaPh29Priv) (BS.replicate 33 0)
      -- Width-strict generic verify: a signature over a
      -- malformed M' (off-width digest field) mismatches, never
      -- verifies (the provider accepts any digest width at
      -- encoding 0, so the engine checks first).
      pub44 <- loadFixtureFile "mldsa44-pub.der"
      let genVerify = SigMLDSA_PH ML_DSA_44 PH_SHA256 True "" True
      expectAuthFailed "generic empty digest mismatches" =<<
        verify env genVerify (KeyDer pub44) BS.empty mldsaGenBadEmptySig
      expectAuthFailed "generic long digest mismatches" =<<
        verify env genVerify (KeyDer pub44)
          (BS.replicate 33 0xD1) mldsaGenBadLongSig
      -- Hedged roundtrips over every digest (44, fixture keys).
      mapM_ roundtripDigest [minBound .. maxBound]
      where
        katSign (alg, digest, privDer, msg, ctx, want) = do
          let label = show alg ++ "/" ++ show digest
              det = SigMLDSA_PH alg digest False ctx False
          got <- expectOk ("prehash KAT sign " ++ label) =<<
            sign env det (KeyDer privDer) msg
          assertEqual ("prehash KAT bytes " ++ label) want got
        katGeneric (alg, digest, privDer, msg, ctx, want) = do
          let label = show alg ++ "/" ++ show digest
              gen = SigMLDSA_PH alg digest True ctx False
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
              hedged = SigMLDSA_PH ML_DSA_44 digest False "CTX" True
          privDer <- loadFixtureFile "mldsa44-priv.der"
          pubDer <- loadFixtureFile "mldsa44-pub.der"
          sig <- expectOk ("prehash roundtrip sign " ++ label) =<<
            sign env hedged (KeyDer privDer) "roundtrip-message"
          expectOk ("prehash roundtrip verify " ++ label) =<<
            verify env hedged (KeyDer pubDer) "roundtrip-message" sig
    roundtrip env tamper (alg, tag, width) = do
      let label = show alg
          hedged = SigMLDSA alg False "" True
          det = SigMLDSA alg False "" False
          ctx = SigMLDSA alg False "CTX" True
      privDer <- loadFixtureFile ("mldsa" ++ tag ++ "-priv.der")
      pubDer <- loadFixtureFile ("mldsa" ++ tag ++ "-pub.der")
      let priv = KeyDer privDer
          pub = KeyDer pubDer
      -- Hedged roundtrip; hedged signs randomize.
      sigH <- expectOk ("sign hedged " ++ label) =<< sign env hedged priv mldsaWyMsg
      assertEqual ("hedged width " ++ label) width (BS.length sigH)
      expectOk ("verify hedged " ++ label) =<< verify env hedged pub mldsaWyMsg sigH
      sigH2 <- expectOk ("resign hedged " ++ label) =<< sign env hedged priv mldsaWyMsg
      assertBool ("hedged randomizes " ++ label) (sigH /= sigH2)
      expectAuthFailed ("tampered " ++ label) =<< verify env hedged pub mldsaWyMsg (tamper sigH)
      -- Deterministic roundtrip; deterministic signs reproduce.
      sigD <- expectOk ("sign det " ++ label) =<< sign env det priv mldsaWyMsg
      assertEqual ("det width " ++ label) width (BS.length sigD)
      expectOk ("verify det " ++ label) =<< verify env det pub mldsaWyMsg sigD
      sigD2 <- expectOk ("resign det " ++ label) =<< sign env det priv mldsaWyMsg
      assertEqual ("det reproduces " ++ label) sigD sigD2
      -- Context roundtrip; empty messages serve.
      sigC <- expectOk ("sign ctx " ++ label) =<< sign env ctx priv mldsaWyMsg
      expectOk ("verify ctx " ++ label) =<< verify env ctx pub mldsaWyMsg sigC
      expectAuthFailed ("ctx sig under pure " ++ label) =<<
        verify env hedged pub mldsaWyMsg sigC
      sigE <- expectOk ("sign empty " ++ label) =<< sign env hedged priv BS.empty
      expectOk ("verify empty " ++ label) =<< verify env hedged pub BS.empty sigE
      -- Flat-expanded import form executes: reassemble the
      -- provider PKCS#8's expanded key as flat PKCS#8 and sign.
      case mldsaPkcs8Fields privDer of
        Just (oid, _seed, expanded) -> do
          let flat = KeyDer (mldsaPrivateDer oid expanded)
          sigF <- expectOk ("sign flat " ++ label) =<< sign env hedged flat mldsaWyMsg
          expectOk ("verify flat " ++ label) =<< verify env hedged pub mldsaWyMsg sigF
        Nothing -> assertFailure ("fixture priv does not parse: " ++ label)
-- | ML-DSA generation: keygen mints usable pairs on all three
-- levels (provider PKCS#8 halves with a 32-byte seed, SPKI
-- halves, agreeing OIDs), and unknown levels refuse typed.
caseRealMldsaKeygen :: IO ()
caseRealMldsaKeygen = withBackend $ \env -> do
  mapM_ (genPair env)
    [ (ML_DSA_44, 2420), (ML_DSA_65, 3309), (ML_DSA_87, 4627) ]
  expectUnsupported "unknown level refused" =<<
    generateKey env (GenMLDSA SLH_DSA_SHA2_128s)
  where
    genPair env (alg, width) = do
      let label = show alg
          mSpec = SigMLDSA alg False "" True
      (privM, mPubM) <- expectOk ("keygen " ++ label) =<< generateKey env (GenMLDSA alg)
      (privDer, pubDer) <- case (privM, mPubM) of
        (KeyDer priv, Just (KeyDer pub)) -> pure (priv, pub)
        other -> assertFailure ("keygen halves are not DER: " ++ show other)
      case (mldsaSpkiFields pubDer, mldsaPkcs8Fields privDer) of
        (Just (pubOid, _), Just (privOid, seed, _))
          | pubOid == privOid -> assertEqual ("seed width " ++ label) 32 (BS.length seed)
        _ -> assertFailure ("keygen halves disagree or do not parse: " ++ label)
      sig <- expectOk ("genkey sign " ++ label) =<< sign env mSpec privM mldsaWyMsg
      assertEqual ("genkey width " ++ label) width (BS.length sig)
      case mPubM of
        Just pubM -> expectOk ("genkey verify " ++ label) =<<
          verify env mSpec pubM mldsaWyMsg sig
        Nothing -> assertFailure ("keygen missing public half: " ++ label)
