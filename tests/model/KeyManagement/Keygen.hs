{- | KeyManagement Keygen: single-key and pair generation plus param planners.
-}
{-# LANGUAGE OverloadedStrings #-}
module KeyManagement.Keygen
  ( caseTlsPremasterKeygen
  , caseSsl3PremasterKeygen
  , casePbkd2Keygen
  , caseAesKeygenEncapsulate
  , caseGenericSecretKeygen
  , caseEcKeypair
  , caseMldsaKeypair
  , caseMldsaSetPlanner
  , caseMldsaStampSeed
  , caseEcKeygenCurves
  , caseRsaKeygen
  , caseRsaModulusBits
  , caseRsaKeygenDistinct
  , caseRsaKeygenBounds
  , caseRsaExponentPlanner
  , caseRsaStampMismatch
  , caseX942ParamSizesPlanner
  , caseDhPkcsParamSizesPlanner
  , caseEcExtraBitsPlanner
  , caseDsaParamSizesPlanner
  , caseDsaDomainPlanner
  , caseDsaGenArgsCodec
  , caseDsaCompatible
  , caseDsaStamp
  , caseDhDomainPlanner
  , caseDhGenArgsCodec
  , caseDhCompatible
  , caseDhStamp
  , caseEdwardsGenArgsCodec
  , caseEdwardsPairPlanner
  , caseEdwardsCompatible
  , caseEdwardsStamp
  , caseMontgomeryGenArgsCodec
  , caseMontgomeryPairPlanner
  , caseMontgomeryCompatible
  , caseMontgomeryStamp
  , caseKeygenUsageDefaults
  ) where

import qualified Data.ByteString as BS
import qualified Data.Map.Strict as Map
import Data.Word (Word64)
import Test.Tasty.HUnit (assertBool, assertEqual, assertFailure)
import Haskoki.Attribute
  ( AttributeResult (..)
  , AttributeType (..)
  , AttributeValue (..)
  , PartialReads (..)
  , getAttributes
  )
import Haskoki.Der
  ( curveTable
  , dhParamsDer
  , dhParamsDerQ
  , dhPrivateDer
  , dhPrivateDerQ
  , dhPublicDer
  , dhPublicDerQ
  , dsaParamsDer
  , dsaPrivateDer
  , dsaPublicDer
  , eddsaPrivateDer
  , eddsaPublicDer
  , montgomeryPrivateDer
  , montgomeryPublicDer
  , parseDhParams
  , parseDsaParams
  , rsaPrivateDer
  , rsaPublicDer
  )
import Haskoki.Engine.Backend
  ( BackendError (..)
  , CryptoBackend (..)
  , DigestAlg (..)
  , EngineResult (..)
  , KeyGenSpec (..)
  , KeyMaterial (..)
  , SigSpec (..)
  )
import Haskoki.Engine.Driver (runEffect)
import Haskoki.Engine.Synthetic (Synthetic (..))
import Haskoki.Model
  ( ObjectState (..)
  )
import Haskoki.Object (resolveHandle)
import Haskoki.Operation.Derive (maxDerivedTotal)
import Haskoki.Operation.Effect (CryptoEffect (..), CryptoResult (..))
import Haskoki.Operation.KeyManagement
  ( GenArgs (..)
  , KeyDeny (..)
  , KeyPlan (..)
  , PendingObject (..)
  , PendingWork (..)
  , aesKeyGenMech
  , ckkAes
  , ckkDes3
  , ckkDsa
  , ckkEc
  , ckkGenericSecret
  , ckkRsa
  , ckkAesXts
  , ckkSha256Hmac
  , ckoDomainParameters
  , ckoPublicKey
  , ckoSecretKey
  , checkKeyTemplate
  , decodeGenArgs
  , dhKeyPairGenMech
  , dsaKeyPairGenMech
  , dsaParameterGenMech
  , ecKeyPairGenMech
  , ecExtraBitsKeyPairGenMech
  , dhPkcsParameterGenMech
  , x9_42DhKeyPairGenMech
  , x9_42DhParameterGenMech
  , edwardsKeyPairGenMech
  , montgomeryKeyPairGenMech
  , encodeGenArgs
  , mldsaKeyPairGenMech
  , finishWork
  , genericSecretKeyGenMech
  , genericSecretKeygenMaxBytes
  , genericSecretKeygenMinBytes
  , keyBytesOf
  , keyPairCompatible
  , pendingFromAttrs
  , planGenerateKey
  , planGenerateKeyPair
  , ssl3PremasterKeyGenMech
  , tlsPremasterKeyGenMech
  , rsaKeyPairGenMech
  , stampPairComponents
  , stampParamsObject
  )
import Haskoki.Outcome
  ( DeltaOp (..)
  , PlanResult (..)
  , PreparedCommit (..)
  , StateDelta (..)
  )
import Haskoki.Registry
  ( MechanismId (..)
  )
import Haskoki.Recipe.Kdf (encodePbkd2Params, maxPbkd2Iters)
import Haskoki.Registry.Generated (ckm_PKCS5_PBKD2)
import Haskoki.Rules (defaultRules)
import Haskoki.Transition (publishDelta)
import Haskoki.Types
  ( ReturnCode (..)
  )
import KeyManagement.Fixtures
import KeyManagement.KeygenSweep
import KeyManagement.Part2Fixtures

-- ---------------------------------------------------------------------------
-- Pre-master keygens (slice 11a, phase 2)
-- ---------------------------------------------------------------------------
import KeyManagement.Templates

-- | TLS/SSL3 pre-master: the 2-byte CK_VERSION parameter is
-- required and its bytes lead the 48-byte generic secret.
caseTlsPremasterKeygen :: IO ()
caseTlsPremasterKeygen = withSynth $ \answer -> do
  m0 <- seedModel
  st <- getSession m0
  (m1, h) <- genPremasterKey answer m0 st tlsPremasterKeyGenMech
    (BS.pack [3, 3]) (premasterTmpl 48)
  Just ost <- pure (resolveHandle m1 h)
  assertEqual "key type"
    (Just (ValULong ckkGenericSecret)) (Map.lookup AttrKeyType (osAttrs ost))
  case keyBytesOf ost of
    Just mat -> do
      assertEqual "pre-master length" 48 (BS.length mat)
      assertEqual "version prefix" (BS.pack [3, 3]) (BS.take 2 mat)
    Nothing -> assertFailure "generated key lacks material"
  -- A missing length defaults to 48; any other length refuses.
  (m2, h2) <- genPremasterKey answer m1 st tlsPremasterKeyGenMech
    (BS.pack [3, 1]) [a | a@(t, _) <- premasterTmpl 48, t /= AttrValueLen]
  Just ost2 <- pure (resolveHandle m2 h2)
  case keyBytesOf ost2 of
    Just mat2 -> do
      assertEqual "default length" 48 (BS.length mat2)
      assertEqual "default version prefix" (BS.pack [3, 1]) (BS.take 2 mat2)
    Nothing -> assertFailure "generated key lacks material"
  case planGenerateKey defaultRules m2 st tlsPremasterKeyGenMech
      (BS.pack [3, 3]) (premasterTmpl 16) of
    KeyDenied deny -> assertEqual "bad length code"
      CKR_TEMPLATE_INCONSISTENT (kdCode deny)
    other -> assertFailure ("16-byte pre-master must refuse: " ++ show other)
  -- The version parameter is required and exactly 2 bytes.
  mapM_ (refuseParams m2 st tlsPremasterKeyGenMech)
    [BS.empty, BS.singleton 3, BS.pack [3, 3, 3]]
  -- A non-generic-secret key type refuses.
  case planGenerateKey defaultRules m2 st tlsPremasterKeyGenMech
      (BS.pack [3, 3]) (sweepTmpl ckkAes 48) of
    KeyDenied deny -> assertEqual "wrong type code"
      CKR_TEMPLATE_INCONSISTENT (kdCode deny)
    other -> assertFailure ("AES-typed pre-master must refuse: " ++ show other)
  where
    refuseParams m st mech params =
      case planGenerateKey defaultRules m st mech params (premasterTmpl 48) of
        KeyDenied deny -> assertEqual ("params code " ++ show params)
          CKR_MECHANISM_PARAM_INVALID (kdCode deny)
        other -> assertFailure
          ("params " ++ show params ++ " must refuse: " ++ show other)

-- | SSL3 pre-master mirrors TLS (same parameter, same shape).
caseSsl3PremasterKeygen :: IO ()
caseSsl3PremasterKeygen = withSynth $ \answer -> do
  m0 <- seedModel
  st <- getSession m0
  (m1, h) <- genPremasterKey answer m0 st ssl3PremasterKeyGenMech
    (BS.pack [3, 0]) (premasterTmpl 48)
  Just ost <- pure (resolveHandle m1 h)
  case keyBytesOf ost of
    Just mat -> do
      assertEqual "pre-master length" 48 (BS.length mat)
      assertEqual "version prefix" (BS.pack [3, 0]) (BS.take 2 mat)
    Nothing -> assertFailure "generated key lacks material"
  case planGenerateKey defaultRules m1 st ssl3PremasterKeyGenMech
      BS.empty (premasterTmpl 48) of
    KeyDenied deny -> assertEqual "null params code"
      CKR_MECHANISM_PARAM_INVALID (kdCode deny)
    other -> assertFailure ("null params must refuse: " ++ show other)

-- | PBKD2 keygen (slice 11b): the v2 frame carries the password
-- inline and the planner mints deterministic generic-secret
-- material through the synthetic backend.
casePbkd2Keygen :: IO ()
casePbkd2Keygen = withSynth $ \answer -> do
  m0 <- seedModel
  st <- getSession m0
  let mech = MechanismId ckm_PKCS5_PBKD2
      frame = encodePbkd2Params 4 4096 "salt" "password"
  (m1, h) <- genPremasterKey answer m0 st mech frame (premasterTmpl 32)
  Just ost <- pure (resolveHandle m1 h)
  mat1 <- case keyBytesOf ost of
    Just mat -> do
      assertEqual "derived length" 32 (BS.length mat)
      pure mat
    Nothing -> assertFailure "generated key lacks material" >> undefined
  (m2, h2) <- genPremasterKey answer m1 st mech frame (premasterTmpl 32)
  Just ost2 <- pure (resolveHandle m2 h2)
  case keyBytesOf ost2 of
    Just mat2 -> assertEqual "deterministic material" mat1 mat2
    Nothing -> assertFailure "generated key lacks material"
  -- Typed secret targets (fast r46 `test_derive_aes_key`): AES-256
  -- plans and mints 32 bytes stamped CKK_AES; off-domain AES
  -- lengths refuse. Every type that derivation makes is a target.
  (mAes, hAes) <- genPremasterKey answer m2 st mech frame (aesTmpl 32)
  Just ostAes <- pure (resolveHandle mAes hAes)
  assertEqual "aes keytype" (Just (ValULong ckkAes))
    (Map.lookup AttrKeyType (osAttrs ostAes))
  case keyBytesOf ostAes of
    Just matAes -> assertEqual "aes length" 32 (BS.length matAes)
    Nothing -> assertFailure "AES target lacks material"
  case planGenerateKey defaultRules mAes st mech frame (aesTmpl 20) of
    KeyDenied deny -> assertEqual "aes-20 code"
      CKR_ATTRIBUTE_VALUE_INVALID (kdCode deny)
    other -> assertFailure ("AES-20 must refuse: " ++ show other)
  case planGenerateKey defaultRules mAes st mech frame (typedTmpl ckkDes3 24) of
    KeyEffect _ _ -> pure ()
    other -> assertFailure ("DES3-24 must plan: " ++ show (voidFx other))
  case planGenerateKey defaultRules mAes st mech frame (typedTmpl ckkAesXts 64) of
    KeyEffect _ _ -> pure ()
    other -> assertFailure ("XTS-64 must plan: " ++ show (voidFx other))
  case planGenerateKey defaultRules mAes st mech frame (typedTmpl ckkSha256Hmac 32) of
    KeyEffect _ _ -> pure ()
    other -> assertFailure ("HMAC target must plan: " ++ show (voidFx other))
  -- A missing length refuses; zero and over-ceiling refuse.
  case planGenerateKey defaultRules m2 st mech frame
      [a | a@(t, _) <- premasterTmpl 32, t /= AttrValueLen] of
    KeyDenied deny -> assertEqual "missing length code"
      CKR_TEMPLATE_INCOMPLETE (kdCode deny)
    other -> assertFailure ("missing length must refuse: " ++ show other)
  mapM_ (refuseLen m2 st mech frame) [0, maxDerivedTotal + 1]
  -- Malformed frames refuse with the parameter code.
  mapM_ (refuseParams m2 st mech)
    [ BS.empty
    , BS.take 30 frame
    , encodePbkd2Params 4 0 "salt" "password"
    , encodePbkd2Params 4 (maxPbkd2Iters + 1) "salt" "password"
    , encodePbkd2Params 99 1 "salt" "password"
    ]
  where
    refuseLen m st mech frame n =
      case planGenerateKey defaultRules m st mech frame (premasterTmpl n) of
        KeyDenied deny -> assertEqual ("length code " ++ show n)
          CKR_ATTRIBUTE_VALUE_INVALID (kdCode deny)
        other -> assertFailure
          ("length " ++ show n ++ " must refuse: " ++ show other)
    refuseParams m st mech params =
      case planGenerateKey defaultRules m st mech params (premasterTmpl 32) of
        KeyDenied deny -> assertEqual ("params code " ++ show params)
          CKR_MECHANISM_PARAM_INVALID (kdCode deny)
        other -> assertFailure
          ("params " ++ show params ++ " must refuse: " ++ show other)
    typedTmpl :: Word64 -> Int -> [(AttributeType, AttributeValue)]
    typedTmpl k n =
      [ (AttrClass, ValULong ckoSecretKey)
      , (AttrKeyType, ValULong k)
      , (AttrValueLen, ValULong (fromIntegral n))
      , (AttrToken, ValBool False)
      ]
    voidFx :: KeyPlan -> String
    voidFx (KeyDenied deny) = "denied: " ++ show (kdCode deny)
    voidFx (KeyImmediate _) = "immediate"
    voidFx (KeyEffect _ _) = "effect"

caseAesKeygenEncapsulate :: IO ()
caseAesKeygenEncapsulate = withSynth $ \_answer -> do
  m0 <- seedModel
  st <- getSession m0
  case planGenerateKey defaultRules m0 st aesKeyGenMech BS.empty (aesTmpl 16 ++
      [(AttrEncapsulate, ValBool True)]) of
    KeyDenied deny -> assertEqual "encapsulate code"
      CKR_TEMPLATE_INCONSISTENT (kdCode deny)
    other -> assertFailure
      ("encapsulate on AES keygen must refuse: " ++ show (voidFx other))
  where
    voidFx :: KeyPlan -> String
    voidFx (KeyDenied deny) = "denied: " ++ show (kdCode deny)
    voidFx (KeyImmediate _) = "immediate"
    voidFx (KeyEffect _ _) = "effect"

caseGenericSecretKeygen :: IO ()
caseGenericSecretKeygen = withSynth $ \answer -> do
  m0 <- seedModel
  st <- getSession m0
  (m1, h) <- genKeyWith answer m0 st genericSecretKeyGenMech (genericTmpl 32)
  Just ost <- pure (resolveHandle m1 h)
  assertEqual "key type" (Just (ValULong ckkGenericSecret)) (Map.lookup AttrKeyType (osAttrs ost))
  case keyBytesOf ost of
    Just mat -> assertEqual "generic-256 material" 32 (BS.length mat)
    Nothing -> assertFailure "generated key lacks material"
  -- Bounds: the 1..1024 window mints, edges refuse.
  (_, long) <- genKeyWith answer m1 st genericSecretKeyGenMech (genericTmpl 1024)
  assertBool "1024-byte secret mints" (long /= h)
  let plan n = planGenerateKey defaultRules m1 st genericSecretKeyGenMech BS.empty (genericTmpl n)
  case plan genericSecretKeygenMinBytes of
    KeyEffect _ _ -> pure ()
    other -> assertFailure ("min length must plan: " ++ show (voidFx other))
  case plan genericSecretKeygenMaxBytes of
    KeyEffect _ _ -> pure ()
    other -> assertFailure ("max length must plan: " ++ show (voidFx other))
  case plan (genericSecretKeygenMinBytes - 1) of
    KeyDenied deny -> assertEqual "zero length code" CKR_KEY_SIZE_RANGE (kdCode deny)
    other -> assertFailure ("zero length must refuse: " ++ show (voidFx other))
  case plan (genericSecretKeygenMaxBytes + 1) of
    KeyDenied deny -> assertEqual "over length code" CKR_KEY_SIZE_RANGE (kdCode deny)
    other -> assertFailure ("over length must refuse: " ++ show (voidFx other))
  assertEqual "ceiling" 1024 genericSecretKeygenMaxBytes
  -- A contradictory key type refuses.
  case planGenerateKey defaultRules m1 st genericSecretKeyGenMech BS.empty
      [ (AttrClass, ValULong ckoSecretKey)
      , (AttrKeyType, ValULong ckkAes)
      , (AttrValueLen, ValULong 16)
      ] of
    KeyDenied deny -> assertEqual "wrong type code" CKR_TEMPLATE_INCONSISTENT (kdCode deny)
    other -> assertFailure ("wrong key type must refuse: " ++ show (voidFx other))
  where
    voidFx :: KeyPlan -> String
    voidFx (KeyDenied deny) = "denied: " ++ show (kdCode deny)
    voidFx (KeyImmediate _) = "immediate"
    voidFx (KeyEffect _ _) = "effect"

caseEcKeypair :: IO ()
caseEcKeypair = withSynth $ \answer -> do
  m0 <- seedModel
  st <- getSession m0
  case planGenerateKeyPair defaultRules m0 st ecKeyPairGenMech ecPubTmpl ecPrivTmpl of
    KeyEffect pw fx -> do
      res <- answer m0 fx
      c <- finishCommit m0 st pw res 2
      pubH <- handleOf (pcOutputs c !! 0)
      privH <- handleOf (pcOutputs c !! 1)
      m1 <- expectRight (publishDelta m0 (pcDelta c))
      Just pub <- pure (resolveHandle m1 pubH)
      Just priv <- pure (resolveHandle m1 privH)
      assertEqual "pub usage" (Just (ValBool True)) (Map.lookup AttrVerify (osAttrs pub))
      assertEqual "priv usage" (Just (ValBool True)) (Map.lookup AttrSign (osAttrs priv))
      case (keyBytesOf pub, keyBytesOf priv) of
        (Just p, Just q) -> do
          assertEqual "pub half length" 69 (BS.length p)
          assertEqual "priv half length" 69 (BS.length q)
          assertEqual "pair magic" "HKS1" (BS.take 4 p)
        _ -> assertFailure "EC halves lack material"
    other -> assertFailure ("EC keypair plan is not an effect: " ++ show other)

caseMldsaKeypair :: IO ()
caseMldsaKeypair = withSynth $ \answer -> do
  m0 <- seedModel
  st <- getSession m0
  case planGenerateKeyPair defaultRules m0 st mldsaKeyPairGenMech mldsaPubTmpl mldsaPrivTmpl of
    KeyEffect pw fx -> do
      res <- answer m0 fx
      c <- finishCommit m0 st pw res 2
      pubH <- handleOf (pcOutputs c !! 0)
      privH <- handleOf (pcOutputs c !! 1)
      m1 <- expectRight (publishDelta m0 (pcDelta c))
      Just pub <- pure (resolveHandle m1 pubH)
      Just priv <- pure (resolveHandle m1 privH)
      assertEqual "pub usage" (Just (ValBool True)) (Map.lookup AttrVerify (osAttrs pub))
      assertEqual "priv usage" (Just (ValBool True)) (Map.lookup AttrSign (osAttrs priv))
      assertEqual "pub set" (Just (ValULong 1)) (Map.lookup AttrParameterSet (osAttrs pub))
      assertEqual "priv set inherited" (Just (ValULong 1)) (Map.lookup AttrParameterSet (osAttrs priv))
      -- Opaque synthetic halves pass through unstamped: no seed.
      assertEqual "no seed stamped" Nothing (Map.lookup AttrSeed (osAttrs priv))
      case (keyBytesOf pub, keyBytesOf priv) of
        (Just p, Just q) -> do
          assertEqual "pair magic" "HKS1" (BS.take 4 p)
          assertBool "halves differ" (p /= q)
        _ -> assertFailure "ML-DSA halves lack material"
    other -> assertFailure ("ML-DSA keypair plan is not an effect: " ++ show other)

caseMldsaSetPlanner :: IO ()
caseMldsaSetPlanner = do
  m0 <- seedModel
  st <- getSession m0
  let argsOf pubT privT =
        case planGenerateKeyPair defaultRules m0 st mldsaKeyPairGenMech pubT privT of
          KeyEffect _ (FxGenerateKey _ _ input) -> Right (decodeGenArgs input)
          KeyDenied (KeyDeny code _) -> Left code
          other -> error ("unexpected plan shape: " ++ show other)
      withSet tmpl n = tmpl ++ [(AttrParameterSet, ValULong n)]
      noSet = filter ((/= AttrParameterSet) . fst) mldsaPubTmpl
  -- Public-side set carries into the effect args.
  assertEqual "44 plans" (Right (Just (GenMlDsa 1)))
    (argsOf mldsaPubTmpl mldsaPrivTmpl)
  assertEqual "87 plans" (Right (Just (GenMlDsa 3)))
    (argsOf (withSet noSet 3) mldsaPrivTmpl)
  -- Private-side set alone also plans.
  assertEqual "private-side set" (Right (Just (GenMlDsa 3)))
    (argsOf noSet (withSet mldsaPrivTmpl 3))
  -- Absent everywhere defaults to 65 (the KEM precedent).
  assertEqual "default 65" (Right (Just (GenMlDsa 2)))
    (argsOf noSet mldsaPrivTmpl)
  -- Disagreement and unknown sets refuse.
  assertEqual "set disagreement" (Left CKR_TEMPLATE_INCONSISTENT)
    (argsOf mldsaPubTmpl (withSet mldsaPrivTmpl 3))
  assertEqual "unknown set" (Left CKR_PARAMETER_SET_NOT_SUPPORTED)
    (argsOf (withSet noSet 7) mldsaPrivTmpl)
  -- The tag-8 frame pins the CKP id big-endian.
  assertEqual "frame tag 8" (BS.pack [8, 0, 2]) (encodeGenArgs (GenMlDsa 2))
  assertEqual "frame roundtrip" (Just (GenMlDsa 3))
    (decodeGenArgs (BS.pack [8, 0, 3]))
  assertEqual "short frame refuses" Nothing
    (decodeGenArgs (BS.pack [8, 0]))

caseMldsaStampSeed :: IO ()
caseMldsaStampSeed = do
  m0 <- seedModel
  st <- getSession m0
  pub44 <- BS.readFile "tests/fixtures/mldsa44-pub.der"
  priv44 <- BS.readFile "tests/fixtures/mldsa44-priv.der"
  priv65 <- BS.readFile "tests/fixtures/mldsa65-priv.der"
  let pub = pendingFromAttrs st (Map.fromList mldsaPubTmpl)
      priv = pendingFromAttrs st (Map.fromList mldsaPrivTmpl)
  case stampPairComponents pub priv pub44 priv44 of
    Just (_, priv') -> case Map.lookup AttrSeed (poAttrs priv') of
      Just (ValBytes seed) -> assertEqual "seed width" 32 (BS.length seed)
      other -> assertFailure ("seed not stamped: " ++ show other)
    Nothing -> assertFailure "agreeing halves must stamp"
  -- Disagreeing or opaque halves pass through unstamped (no
  -- seed), never refused.
  case stampPairComponents pub priv pub44 priv65 of
    Just (_, priv') -> assertEqual "mismatch unstamped" Nothing
      (Map.lookup AttrSeed (poAttrs priv'))
    Nothing -> assertFailure "mismatched halves must pass through"
  case stampPairComponents pub priv "nope" "nope" of
    Just (_, priv') -> assertEqual "garbage unstamped" Nothing
      (Map.lookup AttrSeed (poAttrs priv'))
    Nothing -> assertFailure "opaque halves must pass through"

caseEcKeygenCurves :: IO ()
caseEcKeygenCurves = withSynth $ \answer -> do
  m0 <- seedModel
  st <- getSession m0
  let gen m curve = do
        let (pubT, privT) = ecTmpls curve
        case planGenerateKeyPair defaultRules m st ecKeyPairGenMech pubT privT of
          KeyEffect pw fx -> do
            res <- answer m fx
            c <- finishCommit m st pw res 2
            pubH <- handleOf (pcOutputs c !! 0)
            privH <- handleOf (pcOutputs c !! 1)
            m' <- expectRight (publishDelta m (pcDelta c))
            Just pub <- pure (resolveHandle m' pubH)
            Just priv <- pure (resolveHandle m' privH)
            case (keyBytesOf pub, keyBytesOf priv) of
              (Just p, Just q) -> do
                assertEqual "pair magic" "HKS1" (BS.take 4 p)
                assertBool "halves differ" (p /= q)
              _ -> assertFailure "EC halves lack material"
            pure m'
          other -> assertFailure ("EC plan is not an effect: " ++ show other) >> undefined
  let go m [] = pure m
      go m (c : cs) = do
        m' <- gen m c
        go m' cs
  _ <- go m0 [n | (n, _, _, _) <- curveTable]
  pure ()

caseRsaKeygen :: IO ()
caseRsaKeygen = do
  opened <- openBackend "11" :: IO (EngineResult (BackendEnv Synthetic))
  case opened of
    EngineFail err -> assertFailure ("synthetic open failed: " ++ show err)
    EngineOk env -> do
      let answer m fx = runEffect env (resolverFromModel m) fx
      m0 <- seedModel
      st <- getSession m0
      (m1, pubH, privH) <- case planGenerateKeyPair defaultRules m0 st rsaKeyPairGenMech rsaPubTmpl rsaPrivTmpl of
        KeyEffect pw fx -> do
          res <- answer m0 fx
          c <- finishCommit m0 st pw res 2
          h1 <- handleOf (pcOutputs c !! 0)
          h2 <- handleOf (pcOutputs c !! 1)
          m' <- expectRight (publishDelta m0 (pcDelta c))
          pure (m', h1, h2)
        other -> assertFailure ("RSA plan is not an effect: " ++ show other) >> undefined
      Just pub <- pure (resolveHandle m1 pubH)
      Just priv <- pure (resolveHandle m1 privH)
      -- Components stamped: 256-byte modulus, default exponent.
      n <- case Map.lookup AttrModulus (osAttrs pub) of
        Just (ValBytes bs) -> do
          assertEqual "modulus length" 256 (BS.length bs)
          pure bs
        other -> assertFailure ("pub lacks modulus: " ++ show other) >> undefined
      assertEqual "default exponent"
        (Just (ValBytes (BS.pack [1, 0, 1])))
        (Map.lookup AttrPublicExponent (osAttrs pub))
      -- The public half carries the authoritative size; the private
      -- half carries no size, per PKCS#11 3.2 section 6.1.
      assertEqual "modulus bits stamped"
        (Just (ValULong 2048))
        (Map.lookup AttrModulusBits (osAttrs pub))
      assertBool "modulus bits absent (priv)"
        (Map.notMember AttrModulusBits (osAttrs priv))
      -- The private half carries all eight CRT parts ...
      mapM_ (assertPresent (osAttrs priv))
        [ AttrModulus, AttrPublicExponent, AttrPrivateExponent, AttrPrime1
        , AttrPrime2, AttrExponent1, AttrExponent2, AttrCoefficient
        ]
      -- ... sealed on the read path (sensitive + unextractable template).
      case getAttributes (osAttrs priv) [AttrPrivateExponent, AttrModulus] of
        PartialReads code results -> do
          assertEqual "seal code" CKR_ATTRIBUTE_SENSITIVE code
          assertEqual "private exponent sealed" (Just ResSensitive)
            (lookup AttrPrivateExponent results)
          assertEqual "modulus stays readable"
            (Just (ResOk (ValBytes n))) (lookup AttrModulus results)
      -- The generated pair really signs at the backend.
      case (keyBytesOf pub, keyBytesOf priv) of
        (Just pubB, Just privB) -> do
          sres <- sign env (SigRSA_PKCS1v15 D_SHA256) (KeyDer privB) "rsa-msg"
          sig <- case sres of
            EngineOk s -> pure s
            EngineFail err -> assertFailure ("synth sign failed: " ++ show err) >> undefined
          vres <- verify env (SigRSA_PKCS1v15 D_SHA256) (KeyDer pubB) "rsa-msg" sig
          case vres of
            EngineOk () -> pure ()
            EngineFail err -> assertFailure ("synth verify failed: " ++ show err)
        _ -> assertFailure "RSA halves lack material"
      closeBackend env
  where
    assertPresent attrs t = case Map.lookup t attrs of
      Just (ValBytes bs) | not (BS.null bs) -> pure ()
      other -> assertFailure ("missing component " ++ show t ++ ": " ++ show other)

caseRsaModulusBits :: IO ()
caseRsaModulusBits = withSynth $ \answer -> do
  m0 <- seedModel
  st <- getSession m0
  (m1, pubH, privH) <- case planGenerateKeyPair defaultRules m0 st rsaKeyPairGenMech rsaPubTmpl rsaPrivTmpl of
    KeyEffect pw fx -> do
      res <- answer m0 fx
      c <- finishCommit m0 st pw res 2
      h1 <- handleOf (pcOutputs c !! 0)
      h2 <- handleOf (pcOutputs c !! 1)
      m' <- expectRight (publishDelta m0 (pcDelta c))
      pure (m', h1, h2)
    other -> assertFailure ("RSA plan is not an effect: " ++ show other) >> undefined
  Just pub <- pure (resolveHandle m1 pubH)
  Just priv <- pure (resolveHandle m1 privH)
  assertEqual "public modulus bits"
    (Just (ValULong 2048))
    (Map.lookup AttrModulusBits (osAttrs pub))
  assertBool "private lacks modulus bits"
    (Map.notMember AttrModulusBits (osAttrs priv))
  case getAttributes (osAttrs pub) [AttrModulusBits] of
    PartialReads code results -> do
      assertEqual "public read code" CKR_OK code
      assertEqual "public read value"
        (Just (ResOk (ValULong 2048)))
        (lookup AttrModulusBits results)
  case getAttributes (osAttrs priv) [AttrModulusBits] of
    PartialReads code _ ->
      assertEqual "private read code" CKR_ATTRIBUTE_TYPE_INVALID code
  -- Pub-from-priv stamps the same size from the SPKI half.
  case (Map.lookup AttrModulus (osAttrs pub), Map.lookup AttrPublicExponent (osAttrs pub)) of
    (Just (ValBytes n), Just (ValBytes e)) -> do
      let po = pendingFromAttrs st (Map.fromList
            [(AttrClass, ValULong ckoPublicKey), (AttrKeyType, ValULong ckkRsa)
            , (AttrToken, ValBool False)])
          spki = rsaPublicDer n e
      case finishWork defaultRules m1 st (PwDerivePub po ckkRsa) (GotBytes spki) of
        Immediate c -> do
          let StateDelta ops = pcDelta c
          case [a | DeltaCreateObjectFull _ a _ _ <- ops] of
            [stored] -> assertEqual "derived public modulus bits"
              (Just (ValULong 2048)) (Map.lookup AttrModulusBits stored)
            _ -> assertFailure "derived public arity"
        other -> assertFailure ("derived public finish shape: " ++ show other)
    _ -> assertFailure "generated public lacks components"

caseRsaKeygenDistinct :: IO ()
caseRsaKeygenDistinct = withSynth $ \answer -> do
  m0 <- seedModel
  st <- getSession m0
  let gen m = case planGenerateKeyPair defaultRules m st rsaKeyPairGenMech rsaPubTmpl rsaPrivTmpl of
        KeyEffect pw fx -> do
          res <- answer m fx
          c <- finishCommit m st pw res 2
          h <- handleOf (pcOutputs c !! 0)
          m' <- expectRight (publishDelta m (pcDelta c))
          Just ost <- pure (resolveHandle m' h)
          case Map.lookup AttrModulus (osAttrs ost) of
            Just (ValBytes n) -> pure (m', n)
            other -> assertFailure ("modulus missing: " ++ show other) >> undefined
        other -> assertFailure ("RSA plan is not an effect: " ++ show other) >> undefined
  (m1, n1) <- gen m0
  (_, n2) <- gen m1
  assertBool "sequential pairs differ" (n1 /= n2)

caseRsaKeygenBounds :: IO ()
caseRsaKeygenBounds = do
  opened <- openBackend "11" :: IO (EngineResult (BackendEnv Synthetic))
  case opened of
    EngineFail err -> assertFailure ("synthetic open failed: " ++ show err)
    EngineOk env -> do
      ok <- generateKey env (GenRSA 2048 65537)
      case ok of
        EngineOk (KeyDer priv, Just (KeyDer pub)) -> do
          assertBool "priv DER nonempty" (not (BS.null priv))
          assertBool "pub DER nonempty" (not (BS.null pub))
          assertBool "halves differ" (priv /= pub)
        other -> assertFailure ("2048/65537 must mint: " ++ show other)
      short <- generateKey env (GenRSA 1024 65537)
      case short of
        EngineOk (KeyDer _, Just (KeyDer _)) -> pure ()
        other -> assertFailure ("1024 bits must mint: " ++ show other)
      mapM_ (\bits -> do
        bad <- generateKey env (GenRSA bits 65537)
        case bad of
          EngineFail (BackendBadParam _ _) -> pure ()
          other -> assertFailure (show bits ++ " bits must refuse: " ++ show other))
        [1023, 4097]
      evenE <- generateKey env (GenRSA 2048 4)
      case evenE of
        EngineFail (BackendBadParam _ _) -> pure ()
        other -> assertFailure ("even exponent must refuse: " ++ show other)
      closeBackend env
  -- The planner serves the sizes C_GetMechanismInfo reports.
  m0 <- seedModel
  st <- getSession m0
  let planBits bits =
        let tmpl = (AttrModulusBits, ValULong bits)
              : filter ((/= AttrModulusBits) . fst) rsaPubTmpl
            priv = filter ((/= AttrModulusBits) . fst) rsaPrivTmpl
        in case planGenerateKeyPair defaultRules m0 st rsaKeyPairGenMech tmpl priv of
          KeyEffect _ _ -> Right ()
          KeyDenied (KeyDeny code _) -> Left code
          other -> error ("unexpected plan shape: " ++ show other)
  mapM_ (\bits -> assertEqual (show bits) (Right ()) (planBits bits))
    [1024, 1536, 2048, 2050, 3092, 4096]
  mapM_ (\bits -> assertEqual (show bits) (Left CKR_ATTRIBUTE_VALUE_INVALID) (planBits bits))
    [0, 512, 1023, 1025, 2049, 4097, 8192]

caseRsaExponentPlanner :: IO ()
caseRsaExponentPlanner = do
  m0 <- seedModel
  st <- getSession m0
  let argsOf pubT privT =
        case planGenerateKeyPair defaultRules m0 st rsaKeyPairGenMech pubT privT of
          KeyEffect _ (FxGenerateKey _ _ input) -> Right (decodeGenArgs input)
          KeyDenied (KeyDeny code _) -> Left code
          other -> error ("unexpected plan shape: " ++ show other)
      withExp tmpl e = tmpl ++ [(AttrPublicExponent, ValBytes e)]
  -- Absent on both sides: the 65537 default.
  assertEqual "default exponent" (Right (Just (GenRsa 2048 65537)))
    (argsOf rsaPubTmpl rsaPrivTmpl)
  -- Custom odd exponent carries into the effect args.
  assertEqual "custom exponent" (Right (Just (GenRsa 2048 257)))
    (argsOf (withExp rsaPubTmpl (BS.pack [1, 1])) rsaPrivTmpl)
  -- Private-side exponent alone also plans.
  assertEqual "private-side exponent" (Right (Just (GenRsa 2048 3)))
    (argsOf rsaPubTmpl (withExp rsaPrivTmpl (BS.pack [3])))
  -- Disagreement refuses.
  assertEqual "exponent disagreement" (Left CKR_TEMPLATE_INCONSISTENT)
    (argsOf (withExp rsaPubTmpl (BS.pack [1, 0, 1]))
      (withExp rsaPrivTmpl (BS.pack [3])))
  -- Even exponents refuse.
  assertEqual "even exponent" (Left CKR_ATTRIBUTE_VALUE_INVALID)
    (argsOf (withExp rsaPubTmpl (BS.pack [4])) rsaPrivTmpl)
  -- Overlong exponents refuse.
  assertEqual "overlong exponent" (Left CKR_ATTRIBUTE_VALUE_INVALID)
    (argsOf (withExp rsaPubTmpl (BS.replicate 9 1)) rsaPrivTmpl)

caseRsaStampMismatch :: IO ()
caseRsaStampMismatch = do
  m0 <- seedModel
  st <- getSession m0
  let n = BS.pack [1, 2, 3]
      n2 = BS.pack [4, 5, 6]
      e = BS.pack [1, 0, 1]
      tiny = BS.pack [7]
      pubM = rsaPublicDer n e
      privM = rsaPrivateDer n e tiny tiny tiny tiny tiny tiny
      privM2 = rsaPrivateDer n2 e tiny tiny tiny tiny tiny tiny
      pub = pendingFromAttrs st (Map.fromList rsaPubTmpl)
      priv = pendingFromAttrs st (Map.fromList rsaPrivTmpl)
  case stampPairComponents pub priv pubM privM of
    Just (pub', _) -> assertEqual "modulus stamped"
      (Just (ValBytes n)) (Map.lookup AttrModulus (poAttrs pub'))
    Nothing -> assertFailure "matching halves must stamp"
  assertEqual "mismatched halves refuse" Nothing
    (stampPairComponents pub priv pubM privM2)
  assertEqual "garbage refuses" Nothing
    (stampPairComponents pub priv "nope" "nope")
  -- Non-RSA, non-EC pairs pass through untouched.
  let ecPub = pendingFromAttrs st (Map.fromList ecPubTmpl)
      ecPriv = pendingFromAttrs st (Map.fromList ecPrivTmpl)
  assertEqual "EC opaque passthrough" (Just (ecPub, ecPriv))
    (stampPairComponents ecPub ecPriv "pub" "priv")

caseX942ParamSizesPlanner :: IO ()
caseX942ParamSizesPlanner = do
  m0 <- seedModel
  st <- getSession m0
  let argsOf tmpl =
        case planGenerateKey defaultRules m0 st x9_42DhParameterGenMech BS.empty tmpl of
          KeyEffect _ (FxGenerateKey _ _ input) -> Right (decodeGenArgs input)
          KeyDenied (KeyDeny code _) -> Left code
          other -> error ("unexpected plan shape: " ++ show other)
  -- Explicit served pairs plan (the DSA frame: the driver
  -- runs the DSA entry point (186-2 at 1024/160, 186-4 above)).
  assertEqual "explicit (1024, 160)" (Right (Just (GenDsaParams 1024 160)))
    (argsOf (x942ParamsTmpl 1024 160))
  assertEqual "explicit (2048, 224)" (Right (Just (GenDsaParams 2048 224)))
    (argsOf (x942ParamsTmpl 2048 224))
  assertEqual "explicit (2048, 256)" (Right (Just (GenDsaParams 2048 256)))
    (argsOf (x942ParamsTmpl 2048 256))
  -- A missing subprime is incomplete (the oracle requires it;
  -- DSA keeps the per-L default).
  assertEqual "missing subprime bits" (Left CKR_TEMPLATE_INCOMPLETE)
    (argsOf (filter ((/= AttrSubprimeBits) . fst) (x942ParamsTmpl 2048 256)))
  -- The oracle's minimal template (no class, no key type) plans.
  assertEqual "oracle minimal plans" (Right (Just (GenDsaParams 2048 256)))
    (argsOf [(AttrPrimeBits, ValULong 2048), (AttrSubprimeBits, ValULong 256),
             (AttrToken, ValBool False)])
  -- A DSA-typed template contradicts the mechanism.
  assertEqual "DSA key type refused" (Left CKR_TEMPLATE_INCONSISTENT)
    (argsOf (dsaParamsTmpl 1024))
  -- Missing prime bits are incomplete.
  assertEqual "missing prime bits" (Left CKR_TEMPLATE_INCOMPLETE)
    (argsOf [(AttrToken, ValBool False)])
  -- Unserved sizes are invalid values.
  assertEqual "unserved L" (Left CKR_ATTRIBUTE_VALUE_INVALID)
    (argsOf (x942ParamsTmpl 512 160))
  assertEqual "unserved pair" (Left CKR_TEMPLATE_INCONSISTENT)
    (argsOf (x942ParamsTmpl 2048 160))

caseDhPkcsParamSizesPlanner :: IO ()
caseDhPkcsParamSizesPlanner = do
  m0 <- seedModel
  st <- getSession m0
  let argsOf tmpl =
        case planGenerateKey defaultRules m0 st dhPkcsParameterGenMech BS.empty tmpl of
          KeyEffect _ (FxGenerateKey _ _ input) -> Right (decodeGenArgs input)
          KeyDenied (KeyDeny code _) -> Left code
          other -> error ("unexpected plan shape: " ++ show other)
  -- Explicit served pairs plan (the DSA frame: the driver
  -- runs the DSA entry point (186-2 at 1024/160, 186-4 above),
  -- as for X9.42).
  assertEqual "explicit (1024, 160)" (Right (Just (GenDsaParams 1024 160)))
    (argsOf (dhPkcsParamsTmpl 1024 160))
  assertEqual "explicit (2048, 256)" (Right (Just (GenDsaParams 2048 256)))
    (argsOf (dhPkcsParamsTmpl 2048 256))
  -- A missing subprime defaults from L (the oracle sends
  -- CKA_PRIME_BITS only and expects CKR_OK - unlike X9.42,
  -- which requires the subprime).
  assertEqual "missing subprime defaults" (Right (Just (GenDsaParams 2048 256)))
    (argsOf (filter ((/= AttrSubprimeBits) . fst) (dhPkcsParamsTmpl 2048 256)))
  -- The oracle's minimal template (PRIME_BITS only) plans.
  assertEqual "oracle minimal plans" (Right (Just (GenDsaParams 2048 256)))
    (argsOf [(AttrPrimeBits, ValULong 2048), (AttrToken, ValBool False)])
  -- An X9.42-typed template contradicts the mechanism.
  assertEqual "X9.42 key type refused" (Left CKR_TEMPLATE_INCONSISTENT)
    (argsOf (x942ParamsTmpl 1024 160))
  -- Missing prime bits are incomplete.
  assertEqual "missing prime bits" (Left CKR_TEMPLATE_INCOMPLETE)
    (argsOf [(AttrToken, ValBool False)])
  -- Unserved sizes are invalid values.
  assertEqual "unserved L" (Left CKR_ATTRIBUTE_VALUE_INVALID)
    (argsOf (dhPkcsParamsTmpl 512 160))
  assertEqual "unserved pair" (Left CKR_TEMPLATE_INCONSISTENT)
    (argsOf (dhPkcsParamsTmpl 2048 160))

caseEcExtraBitsPlanner :: IO ()
caseEcExtraBitsPlanner = do
  m0 <- seedModel
  st <- getSession m0
  let argsOf mech = case planGenerateKeyPair defaultRules m0 st mech ecPubTmpl ecPrivTmpl of
        KeyEffect _ (FxGenerateKey _ _ input) -> Right (decodeGenArgs input)
        KeyDenied (KeyDeny code _) -> Left code
        other -> error ("unexpected plan shape: " ++ show other)
  -- The extra-bits mechanism plans exactly like plain EC keygen
  -- (the FIPS 186-5 B.4.2 method is unobservable from outside).
  assertEqual "extra-bits plans like EC"
    (argsOf ecKeyPairGenMech) (argsOf ecExtraBitsKeyPairGenMech)

caseDsaParamSizesPlanner :: IO ()
caseDsaParamSizesPlanner = do
  m0 <- seedModel
  st <- getSession m0
  let argsOf tmpl =
        case planGenerateKey defaultRules m0 st dsaParameterGenMech BS.empty tmpl of
          KeyEffect _ (FxGenerateKey _ _ input) -> Right (decodeGenArgs input)
          KeyDenied (KeyDeny code _) -> Left code
          other -> error ("unexpected plan shape: " ++ show other)
      withN tmpl n = tmpl ++ [(AttrSubprimeBits, ValULong n)]
  -- Served sizes plan with per-L subprime defaults.
  assertEqual "1024 defaults to 160" (Right (Just (GenDsaParams 1024 160)))
    (argsOf (dsaParamsTmpl 1024))
  assertEqual "2048 defaults to 256" (Right (Just (GenDsaParams 2048 256)))
    (argsOf (dsaParamsTmpl 2048))
  assertEqual "3072 defaults to 256" (Right (Just (GenDsaParams 3072 256)))
    (argsOf (dsaParamsTmpl 3072))
  -- Explicit served pairs plan.
  assertEqual "explicit (2048, 224)" (Right (Just (GenDsaParams 2048 224)))
    (argsOf (withN (dsaParamsTmpl 2048) 224))
  assertEqual "explicit (2048, 256)" (Right (Just (GenDsaParams 2048 256)))
    (argsOf (withN (dsaParamsTmpl 2048) 256))
  -- Missing prime bits are incomplete (oracle-pinned).
  assertEqual "missing prime bits" (Left CKR_TEMPLATE_INCOMPLETE)
    (argsOf [(AttrToken, ValBool False)])
  -- Unserved sizes are invalid values.
  assertEqual "unserved L" (Left CKR_ATTRIBUTE_VALUE_INVALID)
    (argsOf (dsaParamsTmpl 512))
  assertEqual "unserved pair" (Left CKR_TEMPLATE_INCONSISTENT)
    (argsOf (withN (dsaParamsTmpl 2048) 160))
  -- Malformed sizes are invalid values.
  assertEqual "malformed prime bits" (Left CKR_ATTRIBUTE_VALUE_INVALID)
    (argsOf [(AttrPrimeBits, ValBool True), (AttrToken, ValBool False)])

caseDsaDomainPlanner :: IO ()
caseDsaDomainPlanner = do
  m0 <- seedModel
  st <- getSession m0
  let argsOf pubT privT =
        case planGenerateKeyPair defaultRules m0 st dsaKeyPairGenMech pubT privT of
          KeyEffect _ (FxGenerateKey _ _ input) -> Right (decodeGenArgs input)
          KeyDenied (KeyDeny code _) -> Left code
          other -> error ("unexpected plan shape: " ++ show other)
      dropT t = filter ((/= t) . fst)
      withT tmpl t v = tmpl ++ [(t, v)]
  -- Happy path frames DER DSS-Parms.
  case argsOf dsaPubTmpl dsaPrivTmpl of
    Right (Just (GenDsaKeypair der)) ->
      assertEqual "DER round-trips" (Just (dsaP, dsaQ, dsaG)) (parseDsaParams der)
    other -> assertFailure ("DSA pair must plan: " ++ show other)
  -- Served size hints alongside the domain are accepted.
  case argsOf (withT dsaPubTmpl AttrPrimeBits (ValULong 2048)) dsaPrivTmpl of
    Right (Just (GenDsaKeypair _)) -> pure ()
    other -> assertFailure ("served size hint must plan: " ++ show other)
  -- Missing parameters are incomplete.
  assertEqual "missing base" (Left CKR_TEMPLATE_INCOMPLETE)
    (argsOf (dropT AttrBase dsaPubTmpl) dsaPrivTmpl)
  assertEqual "missing all" (Left CKR_TEMPLATE_INCOMPLETE)
    (argsOf [(AttrToken, ValBool False)] dsaPrivTmpl)
  -- The field-size probe shape (PRIME_BITS=(1<<32)+1024, no p/q/g)
  -- refuses inconsistent, never incomplete.
  assertEqual "oversized prime bits" (Left CKR_ATTRIBUTE_VALUE_INVALID)
    (argsOf [(AttrPrimeBits, ValULong 4294968320), (AttrToken, ValBool False)]
      [(AttrToken, ValBool False)])
  assertEqual "unserved prime bits" (Left CKR_ATTRIBUTE_VALUE_INVALID)
    (argsOf (withT dsaPubTmpl AttrPrimeBits (ValULong 512)) dsaPrivTmpl)
  assertEqual "unserved subprime bits" (Left CKR_ATTRIBUTE_VALUE_INVALID)
    (argsOf (withT dsaPubTmpl AttrSubprimeBits (ValULong 128)) dsaPrivTmpl)
  -- Disagreement, empty, oversized and malformed parts refuse.
  assertEqual "domain disagreement" (Left CKR_TEMPLATE_INCONSISTENT)
    (argsOf dsaPubTmpl (withT dsaPrivTmpl AttrPrime (ValBytes "other")))
  assertEqual "empty prime" (Left CKR_ATTRIBUTE_VALUE_INVALID)
    (argsOf (withT (dropT AttrPrime dsaPubTmpl) AttrPrime (ValBytes BS.empty)) dsaPrivTmpl)
  assertEqual "oversized prime" (Left CKR_ATTRIBUTE_VALUE_INVALID)
    (argsOf (withT (dropT AttrPrime dsaPubTmpl) AttrPrime (ValBytes (BS.replicate 513 1))) dsaPrivTmpl)
  assertEqual "malformed prime" (Left CKR_ATTRIBUTE_VALUE_INVALID)
    (argsOf (withT (dropT AttrPrime dsaPubTmpl) AttrPrime (ValULong 7)) dsaPrivTmpl)
  -- Private-side agreement plans.
  case argsOf dsaPubTmpl (dsaPrivTmpl ++
      [(AttrPrime, ValBytes dsaP), (AttrSubprime, ValBytes dsaQ), (AttrBase, ValBytes dsaG)]) of
    Right (Just (GenDsaKeypair _)) -> pure ()
    other -> assertFailure ("agreeing priv domain must plan: " ++ show other)

caseDsaGenArgsCodec :: IO ()
caseDsaGenArgsCodec = do
  let rt args = assertEqual ("round-trip " ++ show args) (Just args)
        (decodeGenArgs (encodeGenArgs args))
  rt (GenDsaParams 1024 160)
  rt (GenDsaParams 2048 224)
  rt (GenDsaParams 2048 256)
  rt (GenDsaParams 3072 256)
  rt (GenDsaKeypair (dsaParamsDer dsaP dsaQ dsaG))
  -- Tag bytes are pinned (5 sizes, 6 domain DER).
  assertEqual "params tag" (Just 5) (fst <$> BS.uncons (encodeGenArgs (GenDsaParams 2048 256)))
  assertEqual "keypair tag" (Just 6)
    (fst <$> BS.uncons (encodeGenArgs (GenDsaKeypair "d")))
  -- Short frames, trailing bytes, empty DER and unknown tags fail.
  assertEqual "short params" Nothing (decodeGenArgs (BS.pack [5, 8]))
  assertEqual "params trailing" Nothing
    (decodeGenArgs (encodeGenArgs (GenDsaParams 2048 256) <> "x"))
  assertEqual "short keypair" Nothing (decodeGenArgs (BS.pack [6, 0, 0]))
  assertEqual "keypair trailing" Nothing
    (decodeGenArgs (encodeGenArgs (GenDsaKeypair "der") <> "x"))
  assertEqual "empty keypair DER" Nothing
    (decodeGenArgs (BS.pack [6, 0, 0, 0, 0]))
  assertEqual "unknown tag" Nothing (decodeGenArgs (BS.pack [8, 1, 2, 3]))

caseDsaCompatible :: IO ()
caseDsaCompatible = do
  m0 <- seedModel
  st <- getSession m0
  let pub = pendingFromAttrs st (Map.fromList dsaPubTmpl)
      priv = pendingFromAttrs st (Map.fromList dsaPrivTmpl)
      params = pendingFromAttrs st (Map.fromList (dsaParamsTmpl 2048))
      fx args = FxGenerateKey dsaKeyPairGenMech BS.empty (encodeGenArgs args)
      fxP args = FxGenerateKey dsaParameterGenMech BS.empty (encodeGenArgs args)
      der = dsaParamsDer dsaP dsaQ dsaG
  assertBool "pair/keypair cohere"
    (keyPairCompatible (PwGeneratePair pub priv) (fx (GenDsaKeypair der)))
  assertBool "single/params cohere"
    (keyPairCompatible (PwGenerateKey params) (fxP (GenDsaParams 2048 256)))
  assertBool "pair/params incoherent"
    (not (keyPairCompatible (PwGeneratePair pub priv) (fxP (GenDsaParams 2048 256))))
  assertBool "single/keypair incoherent"
    (not (keyPairCompatible (PwGenerateKey params) (fx (GenDsaKeypair der))))
  -- Coherence is shape-level: any pair-shaped args cohere with a pair.
  assertBool "pair/RSA coherent"
    (keyPairCompatible (PwGeneratePair pub priv) (fx (GenRsa 2048 65537)))
  assertBool "pair/AES incoherent"
    (not (keyPairCompatible (PwGeneratePair pub priv) (fx (GenAes 16))))

caseDsaStamp :: IO ()
caseDsaStamp = do
  m0 <- seedModel
  st <- getSession m0
  let y = BS.pack (0x60 : replicate 127 4)
      x = BS.pack (0x07 : replicate 19 5)
      pubM = dsaPublicDer dsaP dsaQ dsaG y
      privM = dsaPrivateDer dsaP dsaQ dsaG x
      privM2 = dsaPrivateDer dsaQ dsaQ dsaG x
      pub = pendingFromAttrs st (Map.fromList dsaPubTmpl)
      priv = pendingFromAttrs st (Map.fromList dsaPrivTmpl)
  case stampPairComponents pub priv pubM privM of
    Just (pub', priv') -> do
      assertEqual "prime stamped"
        (Just (ValBytes dsaP)) (Map.lookup AttrPrime (poAttrs pub'))
      assertEqual "subprime stamped"
        (Just (ValBytes dsaQ)) (Map.lookup AttrSubprime (poAttrs pub'))
      assertEqual "base stamped"
        (Just (ValBytes dsaG)) (Map.lookup AttrBase (poAttrs pub'))
      assertEqual "priv inherits prime"
        (Just (ValBytes dsaP)) (Map.lookup AttrPrime (poAttrs priv'))
      assertEqual "priv inherits base"
        (Just (ValBytes dsaG)) (Map.lookup AttrBase (poAttrs priv'))
      assertBool "key carries no prime bits"
        (Map.notMember AttrPrimeBits (poAttrs pub'))
      assertBool "key carries no subprime bits"
        (Map.notMember AttrSubprimeBits (poAttrs pub'))
      assertBool "priv carries no prime bits"
        (Map.notMember AttrPrimeBits (poAttrs priv'))
    Nothing -> assertFailure "matching DSA halves must stamp"
  -- Disagreeing and opaque halves pass through unstamped (EC mirror).
  assertEqual "mismatched halves pass through" (Just (pub, priv))
    (stampPairComponents pub priv pubM privM2)
  assertEqual "opaque halves pass through" (Just (pub, priv))
    (stampPairComponents pub priv "HKS1pub" "HKS1priv")
  -- Params objects stamp p/q/g plus true bit widths.
  let params = pendingFromAttrs st (Map.fromList (dsaParamsTmpl 1024))
      mat = dsaParamsDer dsaP dsaQ dsaG
  case stampParamsObject params mat of
    Just po' -> do
      assertEqual "params prime" (Just (ValBytes dsaP))
        (Map.lookup AttrPrime (poAttrs po'))
      assertEqual "params subprime" (Just (ValBytes dsaQ))
        (Map.lookup AttrSubprime (poAttrs po'))
      assertEqual "params base" (Just (ValBytes dsaG))
        (Map.lookup AttrBase (poAttrs po'))
      assertEqual "prime bits" (Just (ValULong 1024))
        (Map.lookup AttrPrimeBits (poAttrs po'))
      assertEqual "subprime bits" (Just (ValULong 160))
        (Map.lookup AttrSubprimeBits (poAttrs po'))
      assertEqual "generated on the token" (Just (ValBool True))
        (Map.lookup AttrLocal (poAttrs po'))
    Nothing -> assertFailure "DER params must stamp"
  -- PKCS #3 domain parameters are prime and base: no subprime, which
  -- callers copy into a key pair template that must refuse it.
  case stampParamsObject (pendingFromAttrs st (Map.fromList (dhPkcsParamsTmpl 1024 160))) mat of
    Just po' -> do
      assertEqual "dh prime" (Just (ValBytes dsaP)) (Map.lookup AttrPrime (poAttrs po'))
      assertEqual "dh base" (Just (ValBytes dsaG)) (Map.lookup AttrBase (poAttrs po'))
      assertEqual "dh has no subprime" Nothing (Map.lookup AttrSubprime (poAttrs po'))
    Nothing -> assertFailure "DH params must stamp"
  -- Opaque material has no components to stamp, only the origin.
  assertEqual "opaque params keep their attributes"
    (Just params { poAttrs = Map.insert AttrLocal (ValBool True) (poAttrs params) })
    (stampParamsObject params "HKS1params")
  -- Non-params classes pass through untouched.
  let secret = pendingFromAttrs st (Map.fromList
        [(AttrClass, ValULong ckoSecretKey), (AttrToken, ValBool False)])
  assertEqual "secret untouched" (Just secret)
    (stampParamsObject secret mat)

caseDhDomainPlanner :: IO ()
caseDhDomainPlanner = do
  m0 <- seedModel
  st <- getSession m0
  let argsOf mech pubT privT =
        case planGenerateKeyPair defaultRules m0 st mech pubT privT of
          KeyEffect _ (FxGenerateKey _ _ input) -> Right (decodeGenArgs input)
          KeyDenied (KeyDeny code _) -> Left code
          other -> error ("unexpected plan shape: " ++ show other)
      dropT t = filter ((/= t) . fst)
      withT tmpl t v = tmpl ++ [(t, v)]
  -- Happy paths frame DER domain params (PKCS#3 without q,
  -- X9.42 with q).
  case argsOf dhKeyPairGenMech dhPubTmpl dhPrivTmpl of
    Right (Just (GenDhKeypair der)) ->
      assertEqual "PKCS#3 round-trips" (Just (dhP, dhG, Nothing)) (parseDhParams der)
    other -> assertFailure ("DH pair must plan: " ++ show other)
  case argsOf x9_42DhKeyPairGenMech dhX942PubTmpl dhX942PrivTmpl of
    Right (Just (GenDhKeypair der)) ->
      assertEqual "X9.42 round-trips" (Just (dhP, dhG, Just dhQ)) (parseDhParams der)
    other -> assertFailure ("X9.42 pair must plan: " ++ show other)
  -- Served size hints alongside the domain are accepted.
  case argsOf dhKeyPairGenMech (withT dhPubTmpl AttrPrimeBits (ValULong 2048)) dhPrivTmpl of
    Right (Just (GenDhKeypair _)) -> pure ()
    other -> assertFailure ("served size hint must plan: " ++ show other)
  -- Missing parameters are incomplete.
  assertEqual "missing base" (Left CKR_TEMPLATE_INCOMPLETE)
    (argsOf dhKeyPairGenMech (dropT AttrBase dhPubTmpl) dhPrivTmpl)
  assertEqual "missing all" (Left CKR_TEMPLATE_INCOMPLETE)
    (argsOf dhKeyPairGenMech [(AttrToken, ValBool False)] dhPrivTmpl)
  assertEqual "x942 missing subprime" (Left CKR_TEMPLATE_INCOMPLETE)
    (argsOf x9_42DhKeyPairGenMech (dropT AttrSubprime dhX942PubTmpl) dhX942PrivTmpl)
  -- The field-size probe shape refuses inconsistent, never incomplete.
  assertEqual "oversized prime bits" (Left CKR_ATTRIBUTE_VALUE_INVALID)
    (argsOf dhKeyPairGenMech
      [(AttrPrimeBits, ValULong 4294968320), (AttrToken, ValBool False)]
      [(AttrToken, ValBool False)])
  assertEqual "unserved prime bits" (Left CKR_ATTRIBUTE_VALUE_INVALID)
    (argsOf dhKeyPairGenMech (withT dhPubTmpl AttrPrimeBits (ValULong 512)) dhPrivTmpl)
  assertEqual "unserved subprime bits" (Left CKR_ATTRIBUTE_VALUE_INVALID)
    (argsOf x9_42DhKeyPairGenMech
      (withT dhX942PubTmpl AttrSubprimeBits (ValULong 128)) dhX942PrivTmpl)
  -- PKCS#3 has no subprime: carrying one is inconsistent.
  assertEqual "pkcs rejects subprime" (Left CKR_TEMPLATE_INCONSISTENT)
    (argsOf dhKeyPairGenMech
      (withT dhPubTmpl AttrSubprime (ValBytes dhQ)) dhPrivTmpl)
  -- Crossed key types refuse.
  assertEqual "pkcs mech x942 templates" (Left CKR_TEMPLATE_INCONSISTENT)
    (argsOf dhKeyPairGenMech dhX942PubTmpl dhX942PrivTmpl)
  assertEqual "x942 mech pkcs templates" (Left CKR_TEMPLATE_INCONSISTENT)
    (argsOf x9_42DhKeyPairGenMech dhPubTmpl dhPrivTmpl)
  -- Disagreement, empty, oversized and malformed parts refuse.
  assertEqual "domain disagreement" (Left CKR_TEMPLATE_INCONSISTENT)
    (argsOf dhKeyPairGenMech dhPubTmpl (withT dhPrivTmpl AttrPrime (ValBytes "other")))
  assertEqual "empty prime" (Left CKR_ATTRIBUTE_VALUE_INVALID)
    (argsOf dhKeyPairGenMech
      (withT (dropT AttrPrime dhPubTmpl) AttrPrime (ValBytes BS.empty)) dhPrivTmpl)
  assertEqual "oversized prime" (Left CKR_ATTRIBUTE_VALUE_INVALID)
    (argsOf dhKeyPairGenMech
      (withT (dropT AttrPrime dhPubTmpl) AttrPrime (ValBytes (BS.replicate 513 1))) dhPrivTmpl)
  assertEqual "malformed prime" (Left CKR_ATTRIBUTE_VALUE_INVALID)
    (argsOf dhKeyPairGenMech
      (withT (dropT AttrPrime dhPubTmpl) AttrPrime (ValULong 7)) dhPrivTmpl)
  -- Private-side agreement plans.
  case argsOf dhKeyPairGenMech dhPubTmpl (dhPrivTmpl ++
      [(AttrPrime, ValBytes dhP), (AttrBase, ValBytes dhG)]) of
    Right (Just (GenDhKeypair _)) -> pure ()
    other -> assertFailure ("agreeing priv domain must plan: " ++ show other)
  -- Structural floor (NIST SP 800-56A rev. 3 section 5.5.1;
  -- the security suite probes prime=1, tiny prime and
  -- generator=0): primes under 512 significant bits and
  -- generators outside 2..p-1 are invalid values, never
  -- incomplete, and never plan.
  assertEqual "prime one" (Left CKR_ATTRIBUTE_VALUE_INVALID)
    (argsOf dhKeyPairGenMech
      (withT (dropT AttrPrime dhPubTmpl) AttrPrime (ValBytes "\x01")) dhPrivTmpl)
  assertEqual "tiny prime" (Left CKR_ATTRIBUTE_VALUE_INVALID)
    (argsOf dhKeyPairGenMech
      (withT (dropT AttrPrime dhPubTmpl) AttrPrime (ValBytes "\x0f")) dhPrivTmpl)
  assertEqual "zero generator" (Left CKR_ATTRIBUTE_VALUE_INVALID)
    (argsOf dhKeyPairGenMech
      (withT (dropT AttrBase dhPubTmpl) AttrBase (ValBytes "\x00")) dhPrivTmpl)
  assertEqual "generator one" (Left CKR_ATTRIBUTE_VALUE_INVALID)
    (argsOf dhKeyPairGenMech
      (withT (dropT AttrBase dhPubTmpl) AttrBase (ValBytes "\x01")) dhPrivTmpl)
  assertEqual "generator at prime" (Left CKR_ATTRIBUTE_VALUE_INVALID)
    (argsOf dhKeyPairGenMech
      (withT (dropT AttrBase dhPubTmpl) AttrBase (ValBytes dhP)) dhPrivTmpl)
  assertEqual "short prime" (Left CKR_ATTRIBUTE_VALUE_INVALID)
    (argsOf dhKeyPairGenMech
      (withT (dropT AttrPrime dhPubTmpl) AttrPrime
        (ValBytes (BS.pack (0x80 : replicate 62 1)))) dhPrivTmpl)
  assertEqual "zero-padded tiny prime" (Left CKR_ATTRIBUTE_VALUE_INVALID)
    (argsOf dhKeyPairGenMech
      (withT (dropT AttrPrime dhPubTmpl) AttrPrime
        (ValBytes (BS.replicate 63 0 <> "\x0f"))) dhPrivTmpl)
  case argsOf dhKeyPairGenMech
      (withT (dropT AttrPrime dhPubTmpl) AttrPrime
        (ValBytes (BS.pack (0x80 : replicate 63 1)))) dhPrivTmpl of
    Right (Just (GenDhKeypair _)) -> pure ()
    other -> assertFailure ("512-bit floor prime must plan: " ++ show other)
  assertEqual "x942 generator above prime" (Left CKR_ATTRIBUTE_VALUE_INVALID)
    (argsOf x9_42DhKeyPairGenMech
      (withT (dropT AttrBase dhX942PubTmpl) AttrBase (ValBytes (dhP <> "\x01")))
      dhX942PrivTmpl)
  assertEqual "x942 subprime one" (Left CKR_ATTRIBUTE_VALUE_INVALID)
    (argsOf x9_42DhKeyPairGenMech
      (withT (dropT AttrSubprime dhX942PubTmpl) AttrSubprime (ValBytes "\x01"))
      dhX942PrivTmpl)

caseDhGenArgsCodec :: IO ()
caseDhGenArgsCodec = do
  let rt args = assertEqual ("round-trip " ++ show args) (Just args)
        (decodeGenArgs (encodeGenArgs args))
  rt (GenDhKeypair (dhParamsDer dhP dhG))
  rt (GenDhKeypair (dhParamsDerQ dhP dhG dhQ))
  -- Tag byte is pinned (10 DH keypair domain DER).
  assertEqual "keypair tag" (Just 10)
    (fst <$> BS.uncons (encodeGenArgs (GenDhKeypair "d")))
  -- Short frames, trailing bytes, empty DER and unknown tags fail.
  assertEqual "short keypair" Nothing (decodeGenArgs (BS.pack [10, 0, 0]))
  assertEqual "keypair trailing" Nothing
    (decodeGenArgs (encodeGenArgs (GenDhKeypair "der") <> "x"))
  assertEqual "empty keypair DER" Nothing
    (decodeGenArgs (BS.pack [10, 0, 0, 0, 0]))
  assertEqual "unknown tag" Nothing (decodeGenArgs (BS.pack [11, 1, 2, 3]))

caseDhCompatible :: IO ()
caseDhCompatible = do
  m0 <- seedModel
  st <- getSession m0
  let pub = pendingFromAttrs st (Map.fromList dhPubTmpl)
      priv = pendingFromAttrs st (Map.fromList dhPrivTmpl)
      params = pendingFromAttrs st (Map.fromList (dsaParamsTmpl 2048))
      fx args = FxGenerateKey dhKeyPairGenMech BS.empty (encodeGenArgs args)
      fxP args = FxGenerateKey dsaParameterGenMech BS.empty (encodeGenArgs args)
      der = dhParamsDer dhP dhG
  assertBool "pair/keypair cohere"
    (keyPairCompatible (PwGeneratePair pub priv) (fx (GenDhKeypair der)))
  assertBool "single/keypair incoherent"
    (not (keyPairCompatible (PwGenerateKey params) (fx (GenDhKeypair der))))
  assertBool "pair/params incoherent"
    (not (keyPairCompatible (PwGeneratePair pub priv) (fxP (GenDsaParams 2048 256))))

caseDhStamp :: IO ()
caseDhStamp = do
  m0 <- seedModel
  st <- getSession m0
  let y = BS.pack (0x60 : replicate 255 4)
      x = BS.pack (0x07 : replicate 31 5)
      pubM = dhPublicDer dhP dhG y
      privM = dhPrivateDer dhP dhG x
      privM2 = dhPrivateDer dhQ dhG x
      pubX = dhPublicDerQ dhP dhG dhQ y
      privX = dhPrivateDerQ dhP dhG dhQ x
      pub = pendingFromAttrs st (Map.fromList dhPubTmpl)
      priv = pendingFromAttrs st (Map.fromList dhPrivTmpl)
      pub9 = pendingFromAttrs st (Map.fromList dhX942PubTmpl)
      priv9 = pendingFromAttrs st (Map.fromList dhX942PrivTmpl)
  case stampPairComponents pub priv pubM privM of
    Just (pub', priv') -> do
      assertEqual "prime stamped"
        (Just (ValBytes dhP)) (Map.lookup AttrPrime (poAttrs pub'))
      assertEqual "base stamped"
        (Just (ValBytes dhG)) (Map.lookup AttrBase (poAttrs pub'))
      assertEqual "no subprime stamped"
        Nothing (Map.lookup AttrSubprime (poAttrs pub'))
      assertEqual "priv inherits prime"
        (Just (ValBytes dhP)) (Map.lookup AttrPrime (poAttrs priv'))
      assertEqual "priv inherits base"
        (Just (ValBytes dhG)) (Map.lookup AttrBase (poAttrs priv'))
      assertBool "key carries no prime bits"
        (Map.notMember AttrPrimeBits (poAttrs pub'))
      assertBool "priv carries no prime bits"
        (Map.notMember AttrPrimeBits (poAttrs priv'))
    Nothing -> assertFailure "matching DH halves must stamp"
  case stampPairComponents pub9 priv9 pubX privX of
    Just (pub', _) ->
      assertEqual "x942 subprime stamped"
        (Just (ValBytes dhQ)) (Map.lookup AttrSubprime (poAttrs pub'))
    Nothing -> assertFailure "matching X9.42 halves must stamp"
  -- Disagreeing and opaque halves pass through unstamped.
  assertEqual "mismatched halves pass through" (Just (pub, priv))
    (stampPairComponents pub priv pubM privM2)
  assertEqual "opaque halves pass through" (Just (pub, priv))
    (stampPairComponents pub priv "HKS1pub" "HKS1priv")

caseEdwardsGenArgsCodec :: IO ()
caseEdwardsGenArgsCodec = do
  let rt args = assertEqual ("round-trip " ++ show args) (Just args)
        (decodeGenArgs (encodeGenArgs args))
  rt (GenEdwardsKeypair "Ed25519")
  rt (GenEdwardsKeypair "Ed448")
  -- Tag byte is pinned (7 Edwards keypair curve name).
  assertEqual "keypair tag" (Just 7)
    (fst <$> BS.uncons (encodeGenArgs (GenEdwardsKeypair "Ed25519")))
  -- Short frames and empty names fail.
  assertEqual "short keypair" Nothing (decodeGenArgs (BS.singleton 7))
  assertEqual "unknown tag" Nothing (decodeGenArgs (BS.pack [8, 1, 2, 3]))

caseEdwardsPairPlanner :: IO ()
caseEdwardsPairPlanner = do
  m0 <- seedModel
  st <- getSession m0
  let argsOf pubT privT =
        case planGenerateKeyPair defaultRules m0 st edwardsKeyPairGenMech pubT privT of
          KeyEffect _ (FxGenerateKey _ _ input) -> Right (decodeGenArgs input)
          KeyDenied (KeyDeny code _) -> Left code
          other -> error ("unexpected plan shape: " ++ show other)
      dropT t = filter ((/= t) . fst)
      withT tmpl t v = tmpl ++ [(t, v)]
      setParams tmpl curve =
        withT (dropT AttrEcParams tmpl) AttrEcParams (ValBytes curve)
  -- Happy path frames the curve name (both curves).
  case argsOf edPubTmpl edPrivTmpl of
    Right (Just (GenEdwardsKeypair "Ed25519")) -> pure ()
    other -> assertFailure ("Ed25519 pair must plan: " ++ show other)
  case argsOf (setParams edPubTmpl "Ed448") edPrivTmpl of
    Right (Just (GenEdwardsKeypair "Ed448")) -> pure ()
    other -> assertFailure ("Ed448 pair must plan: " ++ show other)
  -- Missing curve is incomplete.
  assertEqual "missing params" (Left CKR_TEMPLATE_INCOMPLETE)
    (argsOf (dropT AttrEcParams edPubTmpl) edPrivTmpl)
  assertEqual "missing all" (Left CKR_TEMPLATE_INCOMPLETE)
    (argsOf [(AttrToken, ValBool False)] edPrivTmpl)
  -- Foreign curves refuse mechanism-invalid (the EC precedent),
  -- never incomplete: the template names a curve the mechanism
  -- cannot serve.
  assertEqual "weierstrass refused" (Left CKR_CURVE_NOT_SUPPORTED)
    (argsOf (setParams edPubTmpl "P-256") edPrivTmpl)
  assertEqual "garbage refused" (Left CKR_DOMAIN_PARAMS_INVALID)
    (argsOf (setParams edPubTmpl "nope") edPrivTmpl)
  -- Disagreement and malformed parts refuse.
  assertEqual "curve disagreement" (Left CKR_TEMPLATE_INCONSISTENT)
    (argsOf edPubTmpl (withT edPrivTmpl AttrEcParams (ValBytes "Ed448")))
  assertEqual "malformed params" (Left CKR_ATTRIBUTE_VALUE_INVALID)
    (argsOf (withT (dropT AttrEcParams edPubTmpl) AttrEcParams (ValULong 7)) edPrivTmpl)
  assertEqual "malformed priv params" (Left CKR_ATTRIBUTE_VALUE_INVALID)
    (argsOf edPubTmpl (withT edPrivTmpl AttrEcParams (ValULong 7)))
  -- Private-side agreement plans; key-type contradiction refuses.
  case argsOf edPubTmpl (withT edPrivTmpl AttrEcParams (ValBytes "Ed25519")) of
    Right (Just (GenEdwardsKeypair "Ed25519")) -> pure ()
    other -> assertFailure ("agreeing priv curve must plan: " ++ show other)
  assertEqual "key-type contradiction" (Left CKR_TEMPLATE_INCONSISTENT)
    (argsOf (withT (dropT AttrKeyType edPubTmpl) AttrKeyType (ValULong ckkEc)) edPrivTmpl)

caseEdwardsCompatible :: IO ()
caseEdwardsCompatible = do
  m0 <- seedModel
  st <- getSession m0
  let pub = pendingFromAttrs st (Map.fromList edPubTmpl)
      priv = pendingFromAttrs st (Map.fromList edPrivTmpl)
      fx args = FxGenerateKey edwardsKeyPairGenMech BS.empty (encodeGenArgs args)
  assertBool "pair/edwards cohere"
    (keyPairCompatible (PwGeneratePair pub priv) (fx (GenEdwardsKeypair "Ed25519")))
  assertBool "single/edwards incoherent"
    (not (keyPairCompatible (PwGenerateKey pub) (fx (GenEdwardsKeypair "Ed25519"))))
  -- Coherence is shape-level: any pair-shaped args cohere with a pair.
  assertBool "pair/RSA coherent"
    (keyPairCompatible (PwGeneratePair pub priv) (fx (GenRsa 2048 65537)))
  assertBool "pair/AES incoherent"
    (not (keyPairCompatible (PwGeneratePair pub priv) (fx (GenAes 16))))

caseEdwardsStamp :: IO ()
caseEdwardsStamp = do
  m0 <- seedModel
  st <- getSession m0
  let pubM = eddsaPublicDer ed19OidBytes edPoint19
      privM = eddsaPrivateDer ed19OidBytes edSeed19
      privM48 = eddsaPrivateDer ed48OidBytes (BS.replicate 57 9)
      pub = pendingFromAttrs st (Map.fromList edPubTmpl)
      priv = pendingFromAttrs st (Map.fromList edPrivTmpl)
  case stampPairComponents pub priv pubM privM of
    Just (pub', priv') -> do
      assertEqual "point stamped raw"
        (Just (ValBytes edPoint19)) (Map.lookup AttrEcPoint (poAttrs pub'))
      assertEqual "pub params kept"
        (Just (ValBytes "Ed25519")) (Map.lookup AttrEcParams (poAttrs pub'))
      assertEqual "priv inherits params"
        (Just (ValBytes "Ed25519")) (Map.lookup AttrEcParams (poAttrs priv'))
    Nothing -> assertFailure "matching Edwards halves must stamp"
  -- Disagreeing and opaque halves pass through unstamped (EC mirror).
  assertEqual "mismatched halves pass through" (Just (pub, priv))
    (stampPairComponents pub priv pubM privM48)
  assertEqual "opaque halves pass through" (Just (pub, priv))
    (stampPairComponents pub priv "HKS1pub" "HKS1priv")

caseMontgomeryGenArgsCodec :: IO ()
caseMontgomeryGenArgsCodec = do
  let rt args = assertEqual ("round-trip " ++ show args) (Just args)
        (decodeGenArgs (encodeGenArgs args))
  rt (GenMontgomeryKeypair "X25519")
  rt (GenMontgomeryKeypair "X448")
  -- Tag byte is pinned (15 Montgomery keypair curve name).
  assertEqual "keypair tag" (Just 15)
    (fst <$> BS.uncons (encodeGenArgs (GenMontgomeryKeypair "X25519")))
  -- Short frames and empty names fail.
  assertEqual "short keypair" Nothing (decodeGenArgs (BS.singleton 15))
  assertEqual "unknown tag" Nothing (decodeGenArgs (BS.pack [16, 1, 2, 3]))

caseMontgomeryPairPlanner :: IO ()
caseMontgomeryPairPlanner = do
  m0 <- seedModel
  st <- getSession m0
  let argsOf pubT privT =
        case planGenerateKeyPair defaultRules m0 st montgomeryKeyPairGenMech pubT privT of
          KeyEffect _ (FxGenerateKey _ _ input) -> Right (decodeGenArgs input)
          KeyDenied (KeyDeny code _) -> Left code
          other -> error ("unexpected plan shape: " ++ show other)
      dropT t = filter ((/= t) . fst)
      withT tmpl t v = tmpl ++ [(t, v)]
      setParams tmpl curve =
        withT (dropT AttrEcParams tmpl) AttrEcParams (ValBytes curve)
  -- Happy path frames the curve name (both curves).
  case argsOf xdPubTmpl xdPrivTmpl of
    Right (Just (GenMontgomeryKeypair "X25519")) -> pure ()
    other -> assertFailure ("X25519 pair must plan: " ++ show other)
  case argsOf (setParams xdPubTmpl "X448") xdPrivTmpl of
    Right (Just (GenMontgomeryKeypair "X448")) -> pure ()
    other -> assertFailure ("X448 pair must plan: " ++ show other)
  -- Missing curve is incomplete.
  assertEqual "missing params" (Left CKR_TEMPLATE_INCOMPLETE)
    (argsOf (dropT AttrEcParams xdPubTmpl) xdPrivTmpl)
  assertEqual "missing all" (Left CKR_TEMPLATE_INCOMPLETE)
    (argsOf [(AttrToken, ValBool False)] xdPrivTmpl)
  -- Foreign curves refuse mechanism-invalid (the Edwards
  -- precedent), never incomplete: the template names a curve
  -- the mechanism cannot serve.
  assertEqual "weierstrass refused" (Left CKR_CURVE_NOT_SUPPORTED)
    (argsOf (setParams xdPubTmpl "P-256") xdPrivTmpl)
  assertEqual "edwards refused" (Left CKR_CURVE_NOT_SUPPORTED)
    (argsOf (setParams xdPubTmpl "Ed25519") xdPrivTmpl)
  assertEqual "garbage refused" (Left CKR_DOMAIN_PARAMS_INVALID)
    (argsOf (setParams xdPubTmpl "nope") xdPrivTmpl)
  -- Disagreement and malformed parts refuse.
  assertEqual "curve disagreement" (Left CKR_TEMPLATE_INCONSISTENT)
    (argsOf xdPubTmpl (withT xdPrivTmpl AttrEcParams (ValBytes "X448")))
  assertEqual "malformed params" (Left CKR_ATTRIBUTE_VALUE_INVALID)
    (argsOf (withT (dropT AttrEcParams xdPubTmpl) AttrEcParams (ValULong 7)) xdPrivTmpl)
  assertEqual "malformed priv params" (Left CKR_ATTRIBUTE_VALUE_INVALID)
    (argsOf xdPubTmpl (withT xdPrivTmpl AttrEcParams (ValULong 7)))
  -- Private-side agreement plans; key-type contradiction refuses.
  case argsOf xdPubTmpl (withT xdPrivTmpl AttrEcParams (ValBytes "X25519")) of
    Right (Just (GenMontgomeryKeypair "X25519")) -> pure ()
    other -> assertFailure ("agreeing priv curve must plan: " ++ show other)
  assertEqual "key-type contradiction" (Left CKR_TEMPLATE_INCONSISTENT)
    (argsOf (withT (dropT AttrKeyType xdPubTmpl) AttrKeyType (ValULong ckkEc)) xdPrivTmpl)

caseMontgomeryCompatible :: IO ()
caseMontgomeryCompatible = do
  m0 <- seedModel
  st <- getSession m0
  let pub = pendingFromAttrs st (Map.fromList xdPubTmpl)
      priv = pendingFromAttrs st (Map.fromList xdPrivTmpl)
      fx args = FxGenerateKey montgomeryKeyPairGenMech BS.empty (encodeGenArgs args)
  assertBool "pair/montgomery cohere"
    (keyPairCompatible (PwGeneratePair pub priv) (fx (GenMontgomeryKeypair "X25519")))
  assertBool "single/montgomery incoherent"
    (not (keyPairCompatible (PwGenerateKey pub) (fx (GenMontgomeryKeypair "X25519"))))
  -- Coherence is shape-level: any pair-shaped args cohere with a pair.
  assertBool "pair/RSA coherent"
    (keyPairCompatible (PwGeneratePair pub priv) (fx (GenRsa 2048 65537)))
  assertBool "pair/AES incoherent"
    (not (keyPairCompatible (PwGeneratePair pub priv) (fx (GenAes 16))))

caseMontgomeryStamp :: IO ()
caseMontgomeryStamp = do
  m0 <- seedModel
  st <- getSession m0
  let pubM = montgomeryPublicDer x19OidBytes xPoint19
      privM = montgomeryPrivateDer x19OidBytes xScalar19
      privM48 = montgomeryPrivateDer x48OidBytes (BS.replicate 56 9)
      pub = pendingFromAttrs st (Map.fromList xdPubTmpl)
      priv = pendingFromAttrs st (Map.fromList xdPrivTmpl)
  case stampPairComponents pub priv pubM privM of
    Just (pub', priv') -> do
      assertEqual "point stamped raw"
        (Just (ValBytes xPoint19)) (Map.lookup AttrEcPoint (poAttrs pub'))
      assertEqual "pub params kept"
        (Just (ValBytes "X25519")) (Map.lookup AttrEcParams (poAttrs pub'))
      assertEqual "priv inherits params"
        (Just (ValBytes "X25519")) (Map.lookup AttrEcParams (poAttrs priv'))
    Nothing -> assertFailure "matching Montgomery halves must stamp"
  -- Disagreeing and opaque halves pass through unstamped (EC mirror).
  assertEqual "mismatched halves pass through" (Just (pub, priv))
    (stampPairComponents pub priv pubM privM48)
  assertEqual "opaque halves pass through" (Just (pub, priv))
    (stampPairComponents pub priv "HKS1pub" "HKS1priv")

caseKeygenUsageDefaults :: IO ()
caseKeygenUsageDefaults = do
  -- Minimal templates (the oracle's DSA leg shape: p/q/g only, empty
  -- private side) mint keys that can do what their class and type
  -- have a mechanism for, and nothing else.
  let minimal =
        [ (AttrClass, ValULong ckoPublicKey)
        , (AttrPrime, ValBytes dsaP)
        , (AttrSubprime, ValBytes dsaQ)
        , (AttrBase, ValBytes dsaG)
        ]
      usage =
        [ AttrEncrypt, AttrDecrypt, AttrSign, AttrVerify, AttrSignRecover, AttrVerifyRecover
        , AttrWrap, AttrUnwrap, AttrEncapsulate, AttrDecapsulate, AttrDerive ]
      permitted po = [t | t <- usage, Map.lookup t (poAttrs po) == Just (ValBool True)]
  m0 <- seedModel
  st <- getSession m0
  case planGenerateKeyPair defaultRules m0 st dsaKeyPairGenMech minimal [] of
    KeyEffect (PwGeneratePair pub priv) _ -> do
      assertEqual "pub usage" [AttrVerify] (permitted pub)
      assertEqual "priv usage" [AttrSign] (permitted priv)
    other -> assertFailure ("minimal pair must plan: " ++ show other)
  -- Explicit values win, including FALSE.
  case planGenerateKeyPair defaultRules m0 st dsaKeyPairGenMech minimal
      [(AttrSign, ValBool False)] of
    KeyEffect (PwGeneratePair _ priv) _ -> assertEqual "explicit false kept"
      (Just (ValBool False)) (Map.lookup AttrSign (poAttrs priv))
    other -> assertFailure ("explicit pair must plan: " ++ show other)
  case checkKeyTemplate ckoDomainParameters ckkDsa
      [(AttrClass, ValULong ckoDomainParameters), (AttrPrimeBits, ValULong 1024)] of
    Right attrs -> mapM_
      (\t -> assertEqual ("params skip " ++ show t) Nothing
        (Map.lookup t attrs))
      usage
    Left deny -> assertFailure ("params template must check: " ++ show deny)
  -- Flags the template rule forbids stay absent (AES secrets forbid
  -- the encapsulate pair).
  case planGenerateKey defaultRules m0 st aesKeyGenMech BS.empty [(AttrValueLen, ValULong 16)] of
    KeyEffect (PwGenerateKey po) _ -> do
      assertEqual "aes usage"
        [AttrEncrypt, AttrDecrypt, AttrSign, AttrVerify, AttrWrap, AttrUnwrap]
        (permitted po)
      assertEqual "encapsulate stays absent" Nothing
        (Map.lookup AttrEncapsulate (poAttrs po))
      assertEqual "decapsulate stays absent" Nothing
        (Map.lookup AttrDecapsulate (poAttrs po))
    other -> assertFailure ("minimal AES keygen must plan: " ++ show other)
