{- | KeyManagement Premaster: allowed-matrix, key-type gates and EC stamping.
-}
{-# LANGUAGE OverloadedStrings #-}
module KeyManagement.Premaster
  ( caseInitAllowedMechanisms
  , caseDeriveAllowedMechanisms
  , caseWrapAllowedMechanisms
  , caseKemAllowedMechanisms
  , caseInitKeyTypeMatrix
  , caseInitClassConfusion
  , caseUnwrapRefusesAsymmetric
  , caseEcPointStamped
  , caseEcOpaqueBareCopy
  , caseEcParamsDisagree
  ) where

import Data.Maybe (isNothing)
import qualified Data.ByteString as BS
import qualified Data.Map.Strict as Map
import Test.Tasty.HUnit
  ( assertEqual
  , assertFailure
  )
import Haskoki.Attribute
  ( AttributeType (..)
  , AttributeValue (..)
  )
import Haskoki.Attribute.Generated (mustKeyTypeId)
import Haskoki.Der (ecPublicDer)
import Haskoki.Model
  ( ObjectState (..)
  )
import Haskoki.Object (resolveHandle)
import Haskoki.Operation
  ( CipherSpec (..)
  , InitArgs (..)
  , InitOutcome (..)
  , KeyPolicy (..)
  , OpEnv (..)
  , emptySessionOps
  , initOperation
  )
import Haskoki.Operation.Derive
  ( encodeDeriveParams
  , planDerive
  )
import Haskoki.Operation.Effect
  ( CryptoEffect (..)
  )
import Haskoki.Operation.Kem
  ( KemAlg (..)
  , kemCtLen
  , mlKemKeyPairGenMech
  , mlKemMech
  , planKemDecaps
  , planKemEncaps
  )
import Haskoki.Operation.KeyManagement
  ( KeyDeny (..)
  , KeyPlan (..)
  , PendingObject (..)
  , aesCbcMech
  , aesKeyGenMech
  , aesKwMech
  , ecdhAesKwMech
  , ckkAes
  , ckkDes3
  , ckkEc
  , ckkGenericSecret
  , ckkMlKem
  , ckkRsa
  , ckoPublicKey
  , ckoSecretKey
  , ecKeyPairGenMech
  , finishWork
  , genericSecretKeyGenMech
  , pendingFromAttrs
  , planGenerateKeyPair
  , planUnwrapKey
  , planWrapKey
  , publishPending
  , rsaOaepMech
  , stampPairComponents
  )
import Haskoki.Outcome
  ( NativeOutput (..)
  , PlanResult (..)
  , PreparedCommit (..)
  )
import Haskoki.Registry (MechanismId (..), Operation (..), behaviorRoutes, curatedRegistry, mkCapabilities)
import Haskoki.Recipe.ByteOps (encodeByteOpsParams)
import Haskoki.Recipe.Ike (encodeIkeParams)
import Haskoki.Recipe.RsaOaep (encodeOaepParams)
import Haskoki.Recipe.WrapComp (encodeWrapCompEcdhParams)
import Haskoki.Registry.Generated
  ( ckm_AES_CCM
  , ckm_AES_XCBC_MAC
  , ckm_DES3_MAC
  , ckm_DES3_MAC_GENERAL
  , ckm_SHA256
  , ckm_SHA256_RSA_PKCS
  )
import Haskoki.Registry.KeyMatrix (matrixKeyTypes)
import Haskoki.Request (OutputIntent (..), OutputRegion (..))
import Haskoki.Rules (defaultRules)
import Haskoki.Transition (publishDelta)
import Haskoki.Types
  ( ExternalHandle (..)
  , ReturnCode (..)
  )
import KeyManagement.Fixtures
import KeyManagement.Part2Fixtures

-- ---------------------------------------------------------------------------
-- Pre-master keygens (slice 11a, phase 2)
-- ---------------------------------------------------------------------------
import KeyManagement.Templates

caseInitAllowedMechanisms :: IO ()
caseInitAllowedMechanisms = withSynth $ \answer -> do
  mSeed <- seedModel
  m0 <- loginUser mSeed
  st <- getSession m0
  let listed = le64 (unMech hmacSha256Mech)
      other = le64 (unMech aesCbcMech)
  (m1, listedH) <- genKeyWith answer m0 st genericSecretKeyGenMech
    (genericTmpl 32 ++ [(AttrAllowedMechanisms, ValBytes listed)])
  (m2, otherH) <- genKeyWith answer m1 st genericSecretKeyGenMech
    (genericTmpl 32 ++ [(AttrAllowedMechanisms, ValBytes other)])
  (m3, freeH) <- genKeyWith answer m2 st genericSecretKeyGenMech
    (genericTmpl 32)
  let env = OpEnv
        { oeRegistry = curatedRegistry
        , oeCaps = mkCapabilities [(hmacSha256Mech, OpSign)]
        , oeModel = m3
        }
      mkSign h = InitArgs
        { iaOp = OpSign
        , iaMech = hmacSha256Mech
        , iaParams = BS.empty
        , iaKey = Just (KeyPolicy h [OpSign] False)
        , iaCipher = Nothing
        , iaRecover = Nothing
        }
  let (_, okListed) = initOperation env emptySessionOps st (mkSign listedH)
  assertEqual "listed mech inits" CKR_OK (ioCode okListed)
  let (_, denyOther) = initOperation env emptySessionOps st (mkSign otherH)
  assertEqual "unlisted mech refused" CKR_KEY_FUNCTION_NOT_PERMITTED
    (ioCode denyOther)
  let (_, okFree) = initOperation env emptySessionOps st (mkSign freeH)
  assertEqual "unlisted key inits" CKR_OK (ioCode okFree)
  where
    unMech (MechanismId w) = w

-- | The derive base and the concat-key aux refuse a mechanism
-- outside their allowed list; a listed mechanism still derives.
caseDeriveAllowedMechanisms :: IO ()
caseDeriveAllowedMechanisms = do
  m0 <- seedModel
  st <- getSession m0
  let openTmpl =
        [ (AttrClass, ValULong ckoSecretKey)
        , (AttrKeyType, ValULong ckkGenericSecret)
        , (AttrToken, ValBool False)
        , (AttrDerive, ValBool True)
        , (AttrSensitive, ValBool False)
        , (AttrExtractable, ValBool True)
        ]
      listed = allowedList [extractMech]
      otherList = allowedList [hmacSha256Mech]
  (m1, listedH) <- plantKey m0 st
    (openTmpl ++ [(AttrAllowedMechanisms, listed)]) (BS.pack [0 .. 31])
  (m2, otherH) <- plantKey m1 st
    (openTmpl ++ [(AttrAllowedMechanisms, otherList)]) (BS.pack [32 .. 63])
  (m3, listedAuxH) <- plantKey m2 st
    (openTmpl ++ [(AttrAllowedMechanisms, allowedList [concatKeyMech])])
    (BS.pack [64 .. 95])
  (m4, otherAuxH) <- plantKey m3 st
    (openTmpl ++ [(AttrAllowedMechanisms, otherList)]) (BS.pack [96 .. 127])
  (m5, concatBaseH) <- plantKey m4 st
    (openTmpl ++ [(AttrAllowedMechanisms, allowedList [concatKeyMech])])
    (BS.pack [128 .. 159])
  (m6, ikeBaseH) <- plantKey m5 st
    (openTmpl ++ [(AttrAllowedMechanisms, allowedList [ike1Mech])])
    (BS.pack [160 .. 191])
  (m7, ikeAuxListedH) <- plantKey m6 st
    (openTmpl ++ [(AttrAllowedMechanisms, allowedList [ike1Mech])])
    (BS.pack [192 .. 223])
  let kid :: Int -> [(AttributeType, AttributeValue)]
      kid n =
        [ (AttrClass, ValULong ckoSecretKey)
        , (AttrKeyType, ValULong ckkGenericSecret)
        , (AttrValueLen, ValULong (fromIntegral n))
        , (AttrToken, ValBool False)
        ]
      plans label mech base frame tmpl =
        case planDerive m7 st mech base (encodeDeriveParams frame [tmpl]) of
          KeyEffect _ (FxDerive _ _ _ _ _ got) -> pure got
          other -> assertFailure (label ++ " must plan, got: " ++ show other) >> undefined
      refuses label mech base frame tmpl =
        case planDerive m7 st mech base (encodeDeriveParams frame [tmpl]) of
          KeyDenied (KeyDeny code _) ->
            assertEqual label CKR_KEY_FUNCTION_NOT_PERMITTED code
          other -> assertFailure (label ++ " must deny, got: " ++ show other)
      fExt = encodeByteOpsParams 0 0 BS.empty
  refuses "unlisted base extract" extractMech otherH fExt (kid 1)
  _ <- plans "listed base extract" extractMech listedH fExt (kid 1)
  let listedAuxN = fromIntegral (unExternalHandle listedAuxH)
      otherAuxN = fromIntegral (unExternalHandle otherAuxH)
      ikeAuxListedN = fromIntegral (unExternalHandle ikeAuxListedH)
  refuses "unlisted aux concat-key" concatKeyMech concatBaseH
    (encodeByteOpsParams otherAuxN 0 BS.empty) (kid 64)
  _ <- plans "listed aux concat-key" concatKeyMech concatBaseH
    (encodeByteOpsParams listedAuxN 0 BS.empty) (kid 64)
  refuses "unlisted aux IKEv1-PRF" ike1Mech ikeBaseH
    (encodeIkeParams 4 0 7 otherAuxN ikeNi ikeNr 0) (kid 32)
  _ <- plans "listed aux IKEv1-PRF" ike1Mech ikeBaseH
    (encodeIkeParams 4 0 7 ikeAuxListedN ikeNi ikeNr 0) (kid 32)
  pure ()

-- | The wrapping key (secret, RSA and EC-composition rows) and the
-- unwrapping key refuse a mechanism outside their allowed list; a
-- listed mechanism still plans.
caseWrapAllowedMechanisms :: IO ()
caseWrapAllowedMechanisms = withSynth $ \answer -> do
  m0 <- seedModel >>= loginUser
  st <- getSession m0
  let otherList = allowedList [aesCbcMech]
      kwTmpl extra = aesTmpl 32 ++ [(AttrWrap, ValBool True), (AttrUnwrap, ValBool True)] ++ extra
  (m1, kwListedH) <- genAesKey answer m0 st
    (kwTmpl [(AttrAllowedMechanisms, allowedList [aesKwMech])])
  (m2, kwOtherH) <- genAesKey answer m1 st (kwTmpl [(AttrAllowedMechanisms, otherList)])
  (m3, targetH) <- genAesKey answer m2 st (aesTmpl 16)
  let unwrapTmpl =
        [ (AttrClass, ValULong ckoSecretKey)
        , (AttrKeyType, ValULong ckkAes)
        , (AttrToken, ValBool False)
        ]
      refusesWrap label mech wrapH =
        case planWrapKey m3 st mech BS.empty wrapH targetH IntentNull of
          KeyDenied (KeyDeny code _) ->
            assertEqual label CKR_KEY_FUNCTION_NOT_PERMITTED code
          other -> assertFailure (label ++ " must deny, got: " ++ show other)
      plansWrap label mech wrapH =
        case planWrapKey m3 st mech BS.empty wrapH targetH IntentNull of
          KeyDenied deny -> assertFailure (label ++ " must plan, got: " ++ show deny)
          _ -> pure ()
      refusesUnwrap label mech wrapH blob =
        case planUnwrapKey m3 st mech BS.empty wrapH blob unwrapTmpl of
          KeyDenied (KeyDeny code _) ->
            assertEqual label CKR_KEY_FUNCTION_NOT_PERMITTED code
          other -> assertFailure (label ++ " must deny, got: " ++ show other)
      plansUnwrap label mech wrapH blob =
        case planUnwrapKey m3 st mech BS.empty wrapH blob unwrapTmpl of
          KeyDenied deny -> assertFailure (label ++ " must plan, got: " ++ show deny)
          _ -> pure ()
  refusesWrap "unlisted AES wrap" aesKwMech kwOtherH
  plansWrap "listed AES wrap" aesKwMech kwListedH
  refusesUnwrap "unlisted AES unwrap" aesKwMech kwOtherH (BS.replicate 24 0)
  plansUnwrap "listed AES unwrap" aesKwMech kwListedH (BS.replicate 24 0)
  -- RSA row: OAEP wrap takes the public half, unwrap the private.
  let oaep = encodeOaepParams "SHA256" "SHA256" BS.empty
      rsaPubListed = rsaPubTmpl ++ [(AttrWrap, ValBool True), (AttrUnwrap, ValBool True), (AttrAllowedMechanisms, allowedList [rsaOaepMech])]
      rsaPrivListed = rsaPrivTmpl ++ [(AttrWrap, ValBool True), (AttrUnwrap, ValBool True), (AttrAllowedMechanisms, allowedList [rsaOaepMech])]
      rsaPubOther = rsaPubTmpl ++ [(AttrWrap, ValBool True), (AttrUnwrap, ValBool True), (AttrAllowedMechanisms, otherList)]
      rsaPrivOther = rsaPrivTmpl ++ [(AttrWrap, ValBool True), (AttrUnwrap, ValBool True), (AttrAllowedMechanisms, otherList)]
  (m4, rsaPubListedH, rsaPrivListedH) <- genRsaPair answer m3 st rsaPubListed rsaPrivListed
  (m5, rsaPubOtherH, rsaPrivOtherH) <- genRsaPair answer m4 st rsaPubOther rsaPrivOther
  let refusesRsaWrap label wrapH =
        case planWrapKey m5 st rsaOaepMech oaep wrapH targetH IntentNull of
          KeyDenied (KeyDeny code _) ->
            assertEqual label CKR_KEY_FUNCTION_NOT_PERMITTED code
          other -> assertFailure (label ++ " must deny, got: " ++ show other)
      plansRsaWrap label wrapH =
        case planWrapKey m5 st rsaOaepMech oaep wrapH targetH IntentNull of
          KeyDenied deny -> assertFailure (label ++ " must plan, got: " ++ show deny)
          _ -> pure ()
      refusesRsaUnwrap label wrapH =
        case planUnwrapKey m5 st rsaOaepMech oaep wrapH (BS.replicate 256 0) unwrapTmpl of
          KeyDenied (KeyDeny code _) ->
            assertEqual label CKR_KEY_FUNCTION_NOT_PERMITTED code
          other -> assertFailure (label ++ " must deny, got: " ++ show other)
      plansRsaUnwrap label wrapH =
        case planUnwrapKey m5 st rsaOaepMech oaep wrapH (BS.replicate 256 0) unwrapTmpl of
          KeyDenied deny -> assertFailure (label ++ " must plan, got: " ++ show deny)
          _ -> pure ()
  refusesRsaWrap "unlisted RSA wrap" rsaPubOtherH
  plansRsaWrap "listed RSA wrap" rsaPubListedH
  refusesRsaUnwrap "unlisted RSA unwrap" rsaPrivOtherH
  plansRsaUnwrap "listed RSA unwrap" rsaPrivListedH
  -- EC-composition row: wrap takes the public half, unwrap the private.
  let compParams = encodeWrapCompEcdhParams 0 BS.empty 128
      ecPubListed = ecPubTmpl ++ [(AttrWrap, ValBool True), (AttrUnwrap, ValBool True), (AttrAllowedMechanisms, allowedList [ecdhAesKwMech])]
      ecPrivListed = ecPrivTmpl ++ [(AttrWrap, ValBool True), (AttrUnwrap, ValBool True), (AttrAllowedMechanisms, allowedList [ecdhAesKwMech])]
      ecPubOther = ecPubTmpl ++ [(AttrWrap, ValBool True), (AttrUnwrap, ValBool True), (AttrAllowedMechanisms, otherList)]
      ecPrivOther = ecPrivTmpl ++ [(AttrWrap, ValBool True), (AttrUnwrap, ValBool True), (AttrAllowedMechanisms, otherList)]
      genEcPair m pubT privT =
        case planGenerateKeyPair st ecKeyPairGenMech pubT privT of
          KeyEffect pw fx -> do
            res <- answer m fx
            c <- finishCommit m st pw res 2
            pub <- handleOf (pcOutputs c !! 0)
            priv <- handleOf (pcOutputs c !! 1)
            m' <- expectRight (publishDelta m (pcDelta c))
            pure (m', pub, priv)
          other -> assertFailure ("EC keypair plan is not an effect: " ++ show other) >> undefined
  (m6, ecPubListedH, ecPrivListedH) <- genEcPair m5 ecPubListed ecPrivListed
  (m7, ecPubOtherH, ecPrivOtherH) <- genEcPair m6 ecPubOther ecPrivOther
  let refusesEcWrap label wrapH =
        case planWrapKey m7 st ecdhAesKwMech compParams wrapH targetH IntentNull of
          KeyDenied (KeyDeny code _) ->
            assertEqual label CKR_KEY_FUNCTION_NOT_PERMITTED code
          other -> assertFailure (label ++ " must deny, got: " ++ show other)
      plansEcWrap label wrapH =
        case planWrapKey m7 st ecdhAesKwMech compParams wrapH targetH IntentNull of
          KeyDenied deny -> assertFailure (label ++ " must plan, got: " ++ show deny)
          _ -> pure ()
      refusesEcUnwrap label wrapH =
        case planUnwrapKey m7 st ecdhAesKwMech compParams wrapH (BS.replicate 93 0) unwrapTmpl of
          KeyDenied (KeyDeny code _) ->
            assertEqual label CKR_KEY_FUNCTION_NOT_PERMITTED code
          other -> assertFailure (label ++ " must deny, got: " ++ show other)
      plansEcUnwrap label wrapH =
        case planUnwrapKey m7 st ecdhAesKwMech compParams wrapH (BS.replicate 93 0) unwrapTmpl of
          KeyDenied deny -> assertFailure (label ++ " must plan, got: " ++ show deny)
          _ -> pure ()
  refusesEcWrap "unlisted EC-comp wrap" ecPubOtherH
  plansEcWrap "listed EC-comp wrap" ecPubListedH
  refusesEcUnwrap "unlisted EC-comp unwrap" ecPrivOtherH
  plansEcUnwrap "listed EC-comp unwrap" ecPrivListedH
  pure ()

-- | The KEM encapsulate and decapsulate keys refuse a mechanism
-- outside their allowed list; a listed mechanism still plans.
caseKemAllowedMechanisms :: IO ()
caseKemAllowedMechanisms = withSynth $ \answer -> do
  m0 <- seedModel >>= loginUser
  st <- getSession m0
  let otherList = allowedList [aesCbcMech]
      listed = allowedList [mlKemMech]
      genPair m pubT privT =
        case planGenerateKeyPair st mlKemKeyPairGenMech pubT privT of
          KeyEffect pw fx -> do
            res <- answer m fx
            c <- finishCommit m st pw res 2
            pub <- handleOf (pcOutputs c !! 0)
            priv <- handleOf (pcOutputs c !! 1)
            m' <- expectRight (publishDelta m (pcDelta c))
            pure (m', pub, priv)
          other -> assertFailure ("KEM keypair plan is not an effect: " ++ show other) >> undefined
  (m1, pubListedH, privListedH) <- genPair m0
    (kemPubTmpl ++ [(AttrAllowedMechanisms, listed)])
    (kemPrivTmpl ++ [(AttrAllowedMechanisms, listed)])
  (m2, pubOtherH, privOtherH) <- genPair m1
    (kemPubTmpl ++ [(AttrAllowedMechanisms, otherList)])
    (kemPrivTmpl ++ [(AttrAllowedMechanisms, otherList)])
  let ctLen = kemCtLen ML_KEM_768
      intent = IntentBuffer (fromIntegral ctLen)
  case planKemEncaps m2 st mlKemMech pubOtherH ML_KEM_768 secretTmpl intent of
    KeyDenied (KeyDeny code _) ->
      assertEqual "unlisted encaps" CKR_KEY_FUNCTION_NOT_PERMITTED code
    other -> assertFailure ("unlisted encaps must deny, got: " ++ show other)
  ct <- case planKemEncaps m2 st mlKemMech pubListedH ML_KEM_768 secretTmpl intent of
    KeyEffect pw fx -> do
      res <- answer m2 fx
      c <- finishCommit m2 st pw res 1
      case pcOutputs c of
        (NativeOutput (RegionBytes "ciphertext" _) ct0 : _) -> pure ct0
        _ -> assertFailure "no ciphertext output" >> undefined
    other -> assertFailure ("listed encaps must plan, got: " ++ show other) >> undefined
  case planKemDecaps m2 st mlKemMech privOtherH ML_KEM_768 ct secretTmpl of
    KeyDenied (KeyDeny code _) ->
      assertEqual "unlisted decaps" CKR_KEY_FUNCTION_NOT_PERMITTED code
    other -> assertFailure ("unlisted decaps must deny, got: " ++ show other)
  case planKemDecaps m2 st mlKemMech privListedH ML_KEM_768 ct secretTmpl of
    KeyEffect _ _ -> pure ()
    other -> assertFailure ("listed decaps must plan, got: " ++ show other)

des3macMech :: MechanismId
des3macMech = MechanismId ckm_DES3_MAC

des3macGenMech :: MechanismId
des3macGenMech = MechanismId ckm_DES3_MAC_GENERAL

sha256Mech :: MechanismId
sha256Mech = MechanismId ckm_SHA256

aesCcmMech :: MechanismId
aesCcmMech = MechanismId ckm_AES_CCM

caseInitKeyTypeMatrix :: IO ()
caseInitKeyTypeMatrix = withSynth $ \answer -> do
  mSeed <- seedModel
  m0 <- loginUser mSeed
  st <- getSession m0
  -- All keys carry sign, verify, AND encrypt usage: a usage-first
  -- check would admit every leg below, so each refusal proves the
  -- matrix fired (type before usage).
  (m1, aesH) <- genKeyWith answer m0 st aesKeyGenMech
    [ (AttrClass, ValULong ckoSecretKey)
    , (AttrKeyType, ValULong ckkAes)
    , (AttrValueLen, ValULong 16)
    , (AttrToken, ValBool False)
    , (AttrSign, ValBool True)
    , (AttrVerify, ValBool True)
    , (AttrEncrypt, ValBool True)
    ]
  (m2, genH) <- genKeyWith answer m1 st genericSecretKeyGenMech (genericTmpl 32)
  (m3a, des3H) <- genDes3Key answer m2 st (des3Tmpl 24)
  (m3, aes192H) <- genKeyWith answer m3a st aesKeyGenMech
    [ (AttrClass, ValULong ckoSecretKey)
    , (AttrKeyType, ValULong ckkAes)
    , (AttrValueLen, ValULong 24)
    , (AttrToken, ValBool False)
    , (AttrSign, ValBool True)
    ]
  let env = OpEnv
        { oeRegistry = curatedRegistry
        , oeCaps = mkCapabilities
            [ (hmacSha256Mech, OpSign)
            , (aesCbcMech, OpEncrypt)
            , (des3macMech, OpSign)
            , (des3macMech, OpVerify)
            , (MechanismId ckm_AES_XCBC_MAC, OpSign)
            ]
        , oeModel = m3
        }
      mkSign h = InitArgs
        { iaOp = OpSign
        , iaMech = hmacSha256Mech
        , iaParams = BS.empty
        , iaKey = Just (KeyPolicy h [OpSign] False)
        , iaCipher = Nothing
        , iaRecover = Nothing
        }
      mkEnc h = InitArgs
        { iaOp = OpEncrypt
        , iaMech = aesCbcMech
        , iaParams = iv16
        , iaKey = Just (KeyPolicy h [OpEncrypt] False)
        , iaCipher = Just (CipherSpec 16 False)
        , iaRecover = Nothing
        }
      mkMacSign h = InitArgs
        { iaOp = OpSign
        , iaMech = des3macMech
        , iaParams = BS.empty
        , iaKey = Just (KeyPolicy h [OpSign] False)
        , iaCipher = Nothing
        , iaRecover = Nothing
        }
      mkMacVerify h = InitArgs
        { iaOp = OpVerify
        , iaMech = des3macMech
        , iaParams = BS.empty
        , iaKey = Just (KeyPolicy h [OpVerify] False)
        , iaCipher = Nothing
        , iaRecover = Nothing
        }
  let (_, signGen) = initOperation env emptySessionOps st (mkSign genH)
  assertEqual "HMAC sign with generic key" CKR_OK (ioCode signGen)
  let (_, signAes) = initOperation env emptySessionOps st (mkSign aesH)
  assertEqual "HMAC sign with AES key" CKR_KEY_TYPE_INCONSISTENT (ioCode signAes)
  let (_, encAes) = initOperation env emptySessionOps st (mkEnc aesH)
  assertEqual "AES-CBC encrypt with AES key" CKR_OK (ioCode encAes)
  let (_, encGen) = initOperation env emptySessionOps st (mkEnc genH)
  assertEqual "AES-CBC encrypt with generic key" CKR_KEY_TYPE_INCONSISTENT (ioCode encGen)
  let (_, macSignDes3) = initOperation env emptySessionOps st (mkMacSign des3H)
  assertEqual "3DES-MAC sign with DES3 key" CKR_OK (ioCode macSignDes3)
  let (_, macSignAes) = initOperation env emptySessionOps st (mkMacSign aesH)
  assertEqual "3DES-MAC sign with AES key" CKR_KEY_TYPE_INCONSISTENT (ioCode macSignAes)
  let (_, macVerifyDes3) = initOperation env emptySessionOps st (mkMacVerify des3H)
  assertEqual "3DES-MAC verify with DES3 key" CKR_OK (ioCode macVerifyDes3)
  let (_, macVerifyGen) = initOperation env emptySessionOps st (mkMacVerify genH)
  assertEqual "3DES-MAC verify with generic key" CKR_KEY_TYPE_INCONSISTENT (ioCode macVerifyGen)
  -- AES-XCBC-MAC is for AES-128 only (RFC 3566).
  let (_, xcbc) = initOperation env emptySessionOps st
        (mkMacSign aes192H) { iaMech = MechanismId ckm_AES_XCBC_MAC }
  assertEqual "XCBC-MAC with AES-192" CKR_KEY_SIZE_RANGE (ioCode xcbc)
  -- Every mechanism names the keys that it takes, so none is accepted at
  -- Init and refused later.
  assertEqual "mechanisms without key types" []
    [ (m, op)
    | (m, op) <- behaviorRoutes curatedRegistry
    , op `elem` [OpSign, OpVerify, OpSignRecover, OpVerifyRecover, OpEncrypt, OpDecrypt]
    , isNothing (matrixKeyTypes m op)
    ]
  -- Direct matrix pins.
  assertEqual "hmac row" (Just [ckkGenericSecret, mustKeyTypeId "CKK_SHA256_HMAC"])
    (matrixKeyTypes hmacSha256Mech OpSign)
  assertEqual "des3mac row" (Just [ckkDes3, mustKeyTypeId "CKK_DES2"]) (matrixKeyTypes des3macMech OpSign)
  assertEqual "des3mac row verify" (Just [ckkDes3, mustKeyTypeId "CKK_DES2"]) (matrixKeyTypes des3macMech OpVerify)
  assertEqual "des3mac general row" (Just [ckkDes3, mustKeyTypeId "CKK_DES2"]) (matrixKeyTypes des3macGenMech OpSign)
  assertEqual "des3mac general row verify" (Just [ckkDes3, mustKeyTypeId "CKK_DES2"]) (matrixKeyTypes des3macGenMech OpVerify)
  assertEqual "cbc row" (Just [ckkAes]) (matrixKeyTypes aesCbcMech OpEncrypt)
  assertEqual "ccm row" (Just [ckkAes]) (matrixKeyTypes aesCcmMech OpEncrypt)
  assertEqual "ccm row decrypt" (Just [ckkAes]) (matrixKeyTypes aesCcmMech OpDecrypt)
  assertEqual "digest unmatrices" Nothing (matrixKeyTypes sha256Mech OpDigest)
  assertEqual "off-op unmatrices" Nothing (matrixKeyTypes hmacSha256Mech OpEncrypt)
  -- Legacy objects without a key type skip the matrix (the seam).
  let legacyAttrs = Map.fromList
        [ (AttrClass, ValULong ckoSecretKey)
        , (AttrToken, ValBool False)
        ]
  (m4, legacyH) <- case publishPending m3 st [pendingFromAttrs st legacyAttrs] of
    Left deny -> assertFailure ("plant must publish: " ++ show deny) >> undefined
    Right (delta, [h]) -> do
      m' <- expectRight (publishDelta m3 delta)
      pure (m', h)
    Right _ -> assertFailure "plant must mint one handle" >> undefined
  let env3 = env { oeModel = m4 }
      (_, signLegacy) = initOperation env3 emptySessionOps st (mkSign legacyH)
  assertEqual "untyped legacy key skips matrix" CKR_OK (ioCode signLegacy)

-- | A secret-class object carrying an asymmetric key type (or a
-- public-class object carrying a secret type) refuses at Init
-- with the key-type code on reviewed rows, even with the usage
-- mark set; coherent keys still init.
caseInitClassConfusion :: IO ()
caseInitClassConfusion = withSynth $ \answer -> do
  mSeed <- seedModel
  m0 <- loginUser mSeed
  st <- getSession m0
  let rsaSignMech = MechanismId ckm_SHA256_RSA_PKCS
  (m1, confusedH) <- plantKey m0 st
    [ (AttrClass, ValULong ckoSecretKey)
    , (AttrKeyType, ValULong ckkRsa)
    , (AttrToken, ValBool False)
    , (AttrSign, ValBool True)
    ] (BS.pack [0 .. 15])
  (m2, flippedH) <- plantKey m1 st
    [ (AttrClass, ValULong ckoPublicKey)
    , (AttrKeyType, ValULong ckkAes)
    , (AttrToken, ValBool False)
    , (AttrEncrypt, ValBool True)
    ] (BS.pack [0 .. 15])
  (m3, rsaPubH, rsaPrivH) <- genRsaPair answer m2 st
    (rsaPubTmpl ++ [(AttrVerify, ValBool True)])
    (rsaPrivTmpl ++ [(AttrSign, ValBool True)])
  (m4, aesH) <- genAesKey answer m3 st (aesTmpl 16)
  let env = OpEnv
        { oeRegistry = curatedRegistry
        , oeCaps = mkCapabilities
            [ (rsaSignMech, OpSign)
            , (rsaSignMech, OpVerify)
            , (aesCbcMech, OpEncrypt)
            ]
        , oeModel = m4
        }
      mkRsaSign h = InitArgs
        { iaOp = OpSign
        , iaMech = rsaSignMech
        , iaParams = BS.empty
        , iaKey = Just (KeyPolicy h [OpSign] False)
        , iaCipher = Nothing
        , iaRecover = Nothing
        }
      mkEnc h = InitArgs
        { iaOp = OpEncrypt
        , iaMech = aesCbcMech
        , iaParams = iv16
        , iaKey = Just (KeyPolicy h [OpEncrypt] False)
        , iaCipher = Just (CipherSpec 16 False)
        , iaRecover = Nothing
        }
  let (_, denyConfused) = initOperation env emptySessionOps st (mkRsaSign confusedH)
  assertEqual "secret-class RSA key refuses sign" CKR_KEY_TYPE_INCONSISTENT
    (ioCode denyConfused)
  let (_, denyFlipped) = initOperation env emptySessionOps st (mkEnc flippedH)
  assertEqual "public-class AES key refuses encrypt" CKR_KEY_TYPE_INCONSISTENT
    (ioCode denyFlipped)
  let (_, okRsa) = initOperation env emptySessionOps st (mkRsaSign rsaPrivH)
  assertEqual "RSA private key signs" CKR_OK (ioCode okRsa)
  let (_, okAes) = initOperation env emptySessionOps st (mkEnc aesH)
  assertEqual "AES key encrypts" CKR_OK (ioCode okAes)
  _ <- pure (rsaPubH, m1, m2, m3)
  pure ()

-- | An unwrap template asking for a secret-class object with an
-- asymmetric key type refuses inconsistent; the coherent
-- template over the same blob still plans.
caseUnwrapRefusesAsymmetric :: IO ()
caseUnwrapRefusesAsymmetric = withSynth $ \answer -> do
  m0 <- seedModel >>= loginUser
  st <- getSession m0
  (m1, wrapH) <- genAesKey answer m0 st
    (aesTmpl 32 ++ [(AttrWrap, ValBool True), (AttrUnwrap, ValBool True)])
  (m2, targetH) <- genAesKey answer m1 st (aesTmpl 16)
  blob <- case planWrapKey m2 st aesKwMech BS.empty wrapH targetH (IntentBuffer 24) of
    KeyEffect pw fx -> do
      res <- answer m2 fx
      case finishWork defaultRules m2 st pw res of
        Immediate c -> case pcOutputs c of
          [NativeOutput (RegionBytes "wrapped" _) bs] -> pure bs
          o -> assertFailure ("wrap outputs one blob, got: " ++ show o) >> undefined
        other -> assertFailure ("wrap finish must commit, got: " ++ show other) >> undefined
    other -> assertFailure ("wrap plan is not an effect: " ++ show other) >> undefined
  let mkTmpl kty =
        [ (AttrClass, ValULong ckoSecretKey)
        , (AttrKeyType, ValULong kty)
        , (AttrToken, ValBool False)
        ]
  mapM_ (\(tag, kty) ->
    case planUnwrapKey m2 st aesKwMech BS.empty wrapH blob (mkTmpl kty) of
      KeyDenied (KeyDeny code _) ->
        assertEqual ("reject code " ++ tag) CKR_TEMPLATE_INCONSISTENT code
      other -> assertFailure ("must deny, got (" ++ tag ++ "): " ++ show other))
    [ ("RSA", ckkRsa)
    , ("EC", ckkEc)
    , ("ML-KEM", ckkMlKem)
    ]
  case planUnwrapKey m2 st aesKwMech BS.empty wrapH blob (mkTmpl ckkAes) of
    KeyEffect _ _ -> pure ()
    other -> assertFailure ("coherent unwrap must plan, got: " ++ show other)

caseEcPointStamped :: IO ()
caseEcPointStamped = do
  m0 <- seedModel
  st <- getSession m0
  let p256oid = hex "06082a8648ce3d030107"
      point = BS.pack (0x04 : [1 .. 64])
      spki = ecPublicDer p256oid point
      ecPub = pendingFromAttrs st (Map.fromList ecPubTmpl)
      ecPriv = pendingFromAttrs st (Map.fromList ecPrivTmpl)
      barePriv = pendingFromAttrs st (Map.delete AttrEcParams (Map.fromList ecPrivTmpl))
  -- A parseable EC SPKI stamps CKA_EC_POINT (DER OCTET STRING
  -- of the uncompressed point) on the public half; a private
  -- half lacking CKA_EC_PARAMS inherits the public curve,
  -- and its other attributes are unchanged.
  case stampPairComponents ecPub barePriv spki "opaque-priv" of
    Just (pub', priv') -> do
      -- CKA_EC_POINT is the DER OCTET STRING of the point
      -- (0x04 0x41 header over the 65 uncompressed bytes).
      assertEqual "EC_POINT stamped"
        (Just (ValBytes ("\x04\x41" <> point))) (Map.lookup AttrEcPoint (poAttrs pub'))
      assertEqual "EC_PARAMS inherited"
        (Just (ValBytes "P-256")) (Map.lookup AttrEcParams (poAttrs priv'))
      assertEqual "other private attrs unchanged"
        (Map.delete AttrEcParams (poAttrs ecPriv))
        (Map.delete AttrEcParams (poAttrs priv'))
    Nothing -> assertFailure "EC SPKI halves must stamp"
  -- Equal values pass through untouched.
  case stampPairComponents ecPub ecPriv spki "opaque-priv" of
    Just (_, priv') ->
      assertEqual "equal params untouched" (poAttrs ecPriv) (poAttrs priv')
    Nothing -> assertFailure "EC SPKI halves must stamp"
  -- Opaque halves (synthetic HKS1 frames) pass through: no
  -- EC_POINT, no rejection.
  assertEqual "opaque passthrough" (Just (ecPub, ecPriv))
    (stampPairComponents ecPub ecPriv "pub" "priv")

caseEcOpaqueBareCopy :: IO ()
caseEcOpaqueBareCopy = do
  m0 <- seedModel
  st <- getSession m0
  let ecPub = pendingFromAttrs st (Map.fromList ecPubTmpl)
      barePriv = pendingFromAttrs st (Map.delete AttrEcParams (Map.fromList ecPrivTmpl))
  -- Opaque halves with a bare private template: the
  -- template-derived copy still lands CKA_EC_PARAMS on the
  -- private half, without stamping CKA_EC_POINT on it.
  case stampPairComponents ecPub barePriv "pub" "priv" of
    Just (_, priv') -> do
      assertEqual "opaque bare priv inherits params"
        (Just (ValBytes "P-256")) (Map.lookup AttrEcParams (poAttrs priv'))
      assertEqual "no EC_POINT on opaque bare priv"
        Nothing (Map.lookup AttrEcPoint (poAttrs priv'))
    Nothing -> assertFailure "opaque halves must pass through"

caseEcParamsDisagree :: IO ()
caseEcParamsDisagree = withSynth $ \answer -> do
  m0 <- seedModel
  st <- getSession m0
  let dropT t = filter ((/= t) . fst)
      disagreePriv = (AttrEcParams, ValBytes "P-384") : dropT AttrEcParams ecPrivTmpl
      barePrivTmpl = dropT AttrEcParams ecPrivTmpl
  -- Disagreeing halves refuse at plan time, before any driver
  -- call: the public result is CKR_TEMPLATE_INCONSISTENT.
  case planGenerateKeyPair st ecKeyPairGenMech ecPubTmpl disagreePriv of
    KeyDenied (KeyDeny code _) ->
      assertEqual "disagreeing curves refuse" CKR_TEMPLATE_INCONSISTENT code
    other -> assertFailure ("disagreeing curves must refuse at plan time: " ++ show other)
  -- Equal values are accepted.
  case planGenerateKeyPair st ecKeyPairGenMech ecPubTmpl ecPrivTmpl of
    KeyEffect _ _ -> pure ()
    other -> assertFailure ("equal curves must plan: " ++ show other)
  -- A private template lacking CKA_EC_PARAMS plans, and the
  -- minted private object carries the public curve.
  case planGenerateKeyPair st ecKeyPairGenMech ecPubTmpl barePrivTmpl of
    KeyEffect pw fx -> do
      res <- answer m0 fx
      c <- finishCommit m0 st pw res 2
      pubH <- handleOf (pcOutputs c !! 0)
      privH <- handleOf (pcOutputs c !! 1)
      m' <- expectRight (publishDelta m0 (pcDelta c))
      Just pub <- pure (resolveHandle m' pubH)
      Just priv <- pure (resolveHandle m' privH)
      assertEqual "minted public keeps the curve"
        (Just (ValBytes "P-256")) (Map.lookup AttrEcParams (osAttrs pub))
      assertEqual "minted private carries the curve"
        (Just (ValBytes "P-256")) (Map.lookup AttrEcParams (osAttrs priv))
    other -> assertFailure ("lacking private params must plan: " ++ show other)
