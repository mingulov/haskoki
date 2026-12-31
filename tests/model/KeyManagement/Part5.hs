{- | KeyManagement Part5: real-backend keygen and KEM halves.
-}
{-# LANGUAGE OverloadedStrings #-}
module KeyManagement.Part5
  ( caseRealEcKeygen
  , caseRealRsaKeygen
  , caseRealX942Paramgen
  , caseRealDhPkcsParamgen
  , caseRealDsaParamgen
  , caseDsaParamgenRefusesUsage
  , caseKeygenRefusesValue
  , caseRealDsaKeygen
  , caseRealDhKeygen
  , caseRealEcKeygen384
  , caseRealEcKeygen521
  , caseRealAesKem
  , caseKemWrongKeyType
  , caseKemAesTemplate
  , caseKemStampsOutputHistory
  , caseKemKeygenParamSet
  ) where

import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import qualified Data.Map.Strict as Map
import Test.Tasty.HUnit (assertBool, assertEqual, assertFailure)
import Haskoki.Attribute
  ( AttributeType (..)
  , AttributeValue (..)
  , decodeValue
  )
import Haskoki.Der (dhSpkiFields, mlkemPkcs8Fields, mlkemSpkiFields)
import Haskoki.Engine.Backend
  ( CryptoBackend (..)
  , DhSpec (..)
  , DigestAlg (..)
  , EcSpec (..)
  , EngineResult (..)
  , KeyMaterial (..)
  , SigSpec (..)
  )
import Haskoki.Model
  ( ObjectState (..)
  )
import Haskoki.Object
  ( planFindObjects
  , planGetAttributes
  , resolveHandle
  )
import Haskoki.Operation.Effect
  ( CryptoError (..)
  , CryptoResult (..)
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
  , aesKeyGenMech
  , ckkAes
  , ckkDh
  , ckkDsa
  , ckkGenericSecret
  , ckkMlKem
  , ckkRsa
  , ckkX9_42Dh
  , ckoDomainParameters
  , ckoPublicKey
  , ckoSecretKey
  , dhKeyPairGenMech
  , dsaKeyPairGenMech
  , dsaParameterGenMech
  , ecKeyPairGenMech
  , dhPkcsParameterGenMech
  , x9_42DhParameterGenMech
  , finishWork
  , keyBytesOf
  , planGenerateKey
  , planGenerateKeyPair
  , rsaKeyPairGenMech
  )
import Haskoki.Outcome
  ( NativeOutput (..)
  , PlanResult (..)
  , PreparedCommit (..)
  , Rejection (..)
  , StateDelta (..)
  )
import Haskoki.Request (OutputIntent (..), OutputRegion (..))
import Haskoki.Rules (defaultRules)
import Haskoki.Transition (publishDelta)
import Haskoki.Types
  ( ExternalHandle (..)
  , ReturnCode (..)
  )
import KeyManagement.CreationStamping
import KeyManagement.Fixtures
import KeyManagement.Part2Fixtures
import KeyManagement.Part4

-- ---------------------------------------------------------------------------
-- Part 5: real-backend proofs (implemented capabilities only)
-- ---------------------------------------------------------------------------
import KeyManagement.Templates

caseRealEcKeygen :: IO ()
caseRealEcKeygen = withRealEnv $ \env -> do
  m0 <- seedModel
  st <- getSession m0
  let answer = answerReal env
  (m1, pubH, privH) <- case planGenerateKeyPair defaultRules m0 st ecKeyPairGenMech ecPubTmpl ecPrivTmpl of
    KeyEffect pw fx -> do
      res <- answer m0 fx
      c <- finishCommit m0 st pw res 2
      h1 <- handleOf (pcOutputs c !! 0)
      h2 <- handleOf (pcOutputs c !! 1)
      m' <- expectRight (publishDelta m0 (pcDelta c))
      pure (m', h1, h2)
    other -> assertFailure ("EC plan is not an effect: " ++ show other) >> undefined
  Just pub <- pure (resolveHandle m1 pubH)
  Just priv <- pure (resolveHandle m1 privH)
  case (keyBytesOf pub, keyBytesOf priv) of
    (Just pubB, Just privB) -> do
      assertBool "real pub DER nonempty" (not (BS.null pubB))
      assertBool "real priv DER nonempty" (not (BS.null privB))
      assertBool "halves differ" (pubB /= privB)
      -- The generated pair really signs: ECDSA roundtrip at the backend.
      sres <- sign env (SigECDSA (EcSpec "P-256" "DER") (Just D_SHA256))
        (KeyDer privB) "ec-msg"
      sig <- case sres of
        EngineOk s -> pure s
        EngineFail err -> assertFailure ("real sign failed: " ++ show err) >> undefined
      vres <- verify env (SigECDSA (EcSpec "P-256" "DER") (Just D_SHA256))
        (KeyDer pubB) "ec-msg" sig
      case vres of
        EngineOk () -> pure ()
        EngineFail err -> assertFailure ("real verify failed: " ++ show err)
    _ -> assertFailure "real EC halves lack material"

caseRealRsaKeygen :: IO ()
caseRealRsaKeygen = withRealEnv $ \env -> do
  m0 <- seedModel
  st <- getSession m0
  let answer = answerReal env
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
  -- The native halves carry real DER; stamped components match.
  case (keyBytesOf pub, keyBytesOf priv) of
    (Just pubB, Just privB) -> do
      assertBool "real pub DER nonempty" (not (BS.null pubB))
      assertBool "real priv DER nonempty" (not (BS.null privB))
      assertBool "halves differ" (pubB /= privB)
      case Map.lookup AttrModulus (osAttrs pub) of
        Just (ValBytes n) -> assertEqual "real modulus length" 256 (BS.length n)
        other -> assertFailure ("real pub lacks modulus: " ++ show other)
      assertEqual "real default exponent"
        (Just (ValBytes (BS.pack [1, 0, 1])))
        (Map.lookup AttrPublicExponent (osAttrs pub))
      -- The generated pair really signs: RSA v1.5 roundtrip at the backend.
      sres <- sign env (SigRSA_PKCS1v15 D_SHA256) (KeyDer privB) "rsa-msg"
      sig <- case sres of
        EngineOk s -> pure s
        EngineFail err -> assertFailure ("real sign failed: " ++ show err) >> undefined
      vres <- verify env (SigRSA_PKCS1v15 D_SHA256) (KeyDer pubB) "rsa-msg" sig
      case vres of
        EngineOk () -> pure ()
        EngineFail err -> assertFailure ("real verify failed: " ++ show err)
    _ -> assertFailure "real RSA halves lack material"

-- A generated base is an unsigned integer, not a prime-width field:
-- DER strips leading zero octets, so valid g can be shorter than p.
-- All three parameter-generation mechanisms use DSA P/Q/G generation.
assertDomainGenerator :: ByteString -> ByteString -> ByteString -> IO ()
assertDomainGenerator p q g = do
  assertBool "base has a nonempty minimal unsigned encoding"
    (not (BS.null g) && BS.head g /= 0)
  let pInt = unsigned p
      qInt = unsigned q
      gInt = unsigned g
  assertBool "subprime is between one and prime" (1 < qInt && qInt < pInt)
  assertBool "base is between one and prime minus one" (1 < gInt && gInt < pInt - 1)
  assertEqual "subprime divides prime minus one" 0 ((pInt - 1) `mod` qInt)
  assertEqual "base is in the subprime-order subgroup" 1 (powerMod gInt qInt pInt)
  where
    unsigned :: ByteString -> Integer
    unsigned = BS.foldl' (\acc octet -> acc * 256 + fromIntegral octet) 0

    powerMod :: Integer -> Integer -> Integer -> Integer
    powerMod base power modulus = go 1 (base `mod` modulus) power
      where
        go acc _ 0 = acc
        go acc factor n =
          go (if odd n then (acc * factor) `mod` modulus else acc)
            ((factor * factor) `mod` modulus) (n `div` 2)

caseRealX942Paramgen :: IO ()
caseRealX942Paramgen = withRealEnv $ \env -> do
  m0 <- seedModel
  st <- getSession m0
  let answer = answerReal env
  (m1, h) <- case planGenerateKey defaultRules m0 st x9_42DhParameterGenMech BS.empty (x942ParamsTmpl 1024 160) of
    KeyEffect pw fx -> do
      res <- answer m0 fx
      c <- finishCommit m0 st pw res 1
      h' <- handleOf (pcOutputs c !! 0)
      m' <- expectRight (publishDelta m0 (pcDelta c))
      pure (m', h')
    other -> assertFailure ("X9.42 paramgen plan is not an effect: " ++ show other) >> undefined
  Just ost <- pure (resolveHandle m1 h)
  assertEqual "params class" (Just (ValULong ckoDomainParameters))
    (Map.lookup AttrClass (osAttrs ost))
  assertEqual "params key type" (Just (ValULong ckkX9_42Dh))
    (Map.lookup AttrKeyType (osAttrs ost))
  case (Map.lookup AttrPrime (osAttrs ost), Map.lookup AttrSubprime (osAttrs ost),
      Map.lookup AttrBase (osAttrs ost)) of
    (Just (ValBytes p), Just (ValBytes q), Just (ValBytes g)) -> do
      assertEqual "prime width" 128 (BS.length p)
      assertEqual "subprime width" 20 (BS.length q)
      assertDomainGenerator p q g
      assertEqual "prime bits" (Just (ValULong 1024))
        (Map.lookup AttrPrimeBits (osAttrs ost))
      assertEqual "subprime bits" (Just (ValULong 160))
        (Map.lookup AttrSubprimeBits (osAttrs ost))
    other -> assertFailure ("real params lack components: " ++ show other)

caseRealDhPkcsParamgen :: IO ()
caseRealDhPkcsParamgen = withRealEnv $ \env -> do
  m0 <- seedModel
  st <- getSession m0
  let answer = answerReal env
  (m1, h) <- case planGenerateKey defaultRules m0 st dhPkcsParameterGenMech BS.empty (dhPkcsParamsTmpl 1024 160) of
    KeyEffect pw fx -> do
      res <- answer m0 fx
      c <- finishCommit m0 st pw res 1
      h' <- handleOf (pcOutputs c !! 0)
      m' <- expectRight (publishDelta m0 (pcDelta c))
      pure (m', h')
    other -> assertFailure ("DH PKCS paramgen plan is not an effect: " ++ show other) >> undefined
  Just ost <- pure (resolveHandle m1 h)
  assertEqual "params class" (Just (ValULong ckoDomainParameters))
    (Map.lookup AttrClass (osAttrs ost))
  assertEqual "params key type" (Just (ValULong ckkDh))
    (Map.lookup AttrKeyType (osAttrs ost))
  -- PKCS #3 parameters: prime and base, no subprime to copy.
  assertEqual "no subprime" Nothing (Map.lookup AttrSubprime (osAttrs ost))
  case (Map.lookup AttrPrime (osAttrs ost), Map.lookup AttrBase (osAttrs ost)) of
    (Just (ValBytes p), Just (ValBytes g)) -> do
      assertEqual "prime width" 128 (BS.length p)
      assertBool "base in range" (not (BS.null g) && BS.length g <= BS.length p && g /= p)
      assertEqual "prime bits" (Just (ValULong 1024))
        (Map.lookup AttrPrimeBits (osAttrs ost))
    other -> assertFailure ("real params lack components: " ++ show other)

caseRealDsaParamgen :: IO ()
caseRealDsaParamgen = withRealEnv $ \env -> do
  m0 <- seedModel
  st <- getSession m0
  let answer = answerReal env
  (m1, h) <- case planGenerateKey defaultRules m0 st dsaParameterGenMech BS.empty (dsaParamsTmpl 1024) of
    KeyEffect pw fx -> do
      res <- answer m0 fx
      c <- finishCommit m0 st pw res 1
      h' <- handleOf (pcOutputs c !! 0)
      m' <- expectRight (publishDelta m0 (pcDelta c))
      pure (m', h')
    other -> assertFailure ("DSA paramgen plan is not an effect: " ++ show other) >> undefined
  Just ost <- pure (resolveHandle m1 h)
  assertEqual "params class" (Just (ValULong ckoDomainParameters))
    (Map.lookup AttrClass (osAttrs ost))
  assertEqual "params key type" (Just (ValULong ckkDsa))
    (Map.lookup AttrKeyType (osAttrs ost))
  case (Map.lookup AttrPrime (osAttrs ost), Map.lookup AttrSubprime (osAttrs ost),
      Map.lookup AttrBase (osAttrs ost)) of
    (Just (ValBytes p), Just (ValBytes q), Just (ValBytes g)) -> do
      assertEqual "prime width" 128 (BS.length p)
      assertEqual "subprime width" 20 (BS.length q)
      assertDomainGenerator p q g
      assertEqual "prime bits" (Just (ValULong 1024))
        (Map.lookup AttrPrimeBits (osAttrs ost))
      assertEqual "subprime bits" (Just (ValULong 160))
        (Map.lookup AttrSubprimeBits (osAttrs ost))
    other -> assertFailure ("real params lack components: " ++ show other)

caseDsaParamgenRefusesUsage :: IO ()
caseDsaParamgenRefusesUsage = do
  m0 <- seedModel
  st <- getSession m0
  -- Domain parameters are not keys: a usage flag in the template
  -- refuses inconsistent, like create (#114 follow-up).
  case planGenerateKey defaultRules m0 st dsaParameterGenMech BS.empty
      ((AttrSign, ValBool True) : dsaParamsTmpl 1024) of
    KeyDenied (KeyDeny code _) ->
      assertEqual "usage params code" CKR_TEMPLATE_INCONSISTENT code
    other -> assertFailure ("usage params must deny, got: " ++ show other)

-- | A generated key takes no CKA_VALUE: supplying key material to
-- C_GenerateKey refuses inconsistent.
caseKeygenRefusesValue :: IO ()
caseKeygenRefusesValue = do
  m0 <- seedModel
  st <- getSession m0
  case planGenerateKey defaultRules m0 st aesKeyGenMech BS.empty
      ((AttrValue, ValBytes (BS.replicate 16 0x51)) : aesTmpl 16) of
    KeyDenied (KeyDeny code _) ->
      assertEqual "value keygen code" CKR_TEMPLATE_INCONSISTENT code
    other -> assertFailure ("value keygen must deny, got: " ++ show other)

caseRealDsaKeygen :: IO ()
caseRealDsaKeygen = withRealEnv $ \env -> do
  m0 <- seedModel
  st <- getSession m0
  let answer = answerReal env
  (m1, ph) <- case planGenerateKey defaultRules m0 st dsaParameterGenMech BS.empty (dsaParamsTmpl 1024) of
    KeyEffect pw fx -> do
      res <- answer m0 fx
      c <- finishCommit m0 st pw res 1
      h' <- handleOf (pcOutputs c !! 0)
      m' <- expectRight (publishDelta m0 (pcDelta c))
      pure (m', h')
    other -> assertFailure ("DSA paramgen plan is not an effect: " ++ show other) >> undefined
  Just post <- pure (resolveHandle m1 ph)
  (p, q, g) <- case (Map.lookup AttrPrime (osAttrs post),
      Map.lookup AttrSubprime (osAttrs post), Map.lookup AttrBase (osAttrs post)) of
    (Just (ValBytes p), Just (ValBytes q), Just (ValBytes g)) -> pure (p, q, g)
    other -> assertFailure ("real params lack components: " ++ show other) >> undefined
  let pubT =
        [ (AttrClass, ValULong ckoPublicKey)
        , (AttrKeyType, ValULong ckkDsa)
        , (AttrPrime, ValBytes p)
        , (AttrSubprime, ValBytes q)
        , (AttrBase, ValBytes g)
        , (AttrToken, ValBool False)
        , (AttrVerify, ValBool True)
        ]
  (m2, pubH, privH) <- case planGenerateKeyPair defaultRules m1 st dsaKeyPairGenMech pubT dsaPrivTmpl of
    KeyEffect pw fx -> do
      res <- answer m1 fx
      c <- finishCommit m1 st pw res 2
      h1 <- handleOf (pcOutputs c !! 0)
      h2 <- handleOf (pcOutputs c !! 1)
      m' <- expectRight (publishDelta m1 (pcDelta c))
      pure (m', h1, h2)
    other -> assertFailure ("DSA plan is not an effect: " ++ show other) >> undefined
  Just pub <- pure (resolveHandle m2 pubH)
  Just priv <- pure (resolveHandle m2 privH)
  case (keyBytesOf pub, keyBytesOf priv) of
    (Just pubB, Just privB) -> do
      assertBool "real pub DER nonempty" (not (BS.null pubB))
      assertBool "real priv DER nonempty" (not (BS.null privB))
      assertBool "halves differ" (pubB /= privB)
      assertEqual "priv inherits prime" (Just (ValBytes p))
        (Map.lookup AttrPrime (osAttrs priv))
      -- The generated pair really signs: DSA-SHA256 roundtrip at the backend.
      sres <- sign env (SigDSA "DER" (Just D_SHA256)) (KeyDer privB) "dsa-msg"
      sig <- case sres of
        EngineOk s -> pure s
        EngineFail err -> assertFailure ("real sign failed: " ++ show err) >> undefined
      vres <- verify env (SigDSA "DER" (Just D_SHA256)) (KeyDer pubB) "dsa-msg" sig
      case vres of
        EngineOk () -> pure ()
        EngineFail err -> assertFailure ("real verify failed: " ++ show err)
      yRead <- case planGetAttributes m2 st pubH [AttrValue] of
        Immediate c -> case pcOutputs c of
          [o] -> case decodeValue AttrValue (outBytes o) of
            Just (ValBytes y) -> pure y
            _ -> assertFailure "generated DSA value undecodable" >> undefined
          _ -> assertFailure "generated DSA read arity" >> undefined
        Reject rej -> assertFailure ("generated DSA read rejected: " ++ show (rejCode rej)) >> undefined
        Execute _ _ -> assertFailure "generated DSA read must not execute" >> undefined
      hits <- case planFindObjects defaultRules m2 st
        [ (AttrClass, ValULong ckoPublicKey)
        , (AttrKeyType, ValULong ckkDsa)
        , (AttrValue, ValBytes yRead)
        ] of
        Immediate fc -> mapM handleOf (pcOutputs fc)
        Reject rej -> assertFailure ("generated DSA find rejected: " ++ show (rejCode rej)) >> undefined
        Execute _ _ -> assertFailure "generated DSA find must not execute" >> undefined
      assertEqual "generated DSA find by read-back" [pubH] hits
    _ -> assertFailure "real DSA halves lack material"

caseRealDhKeygen :: IO ()
caseRealDhKeygen = withRealEnv $ \env -> do
  m0 <- seedModel
  st <- getSession m0
  let answer = answerReal env
      pubT =
        [ (AttrClass, ValULong ckoPublicKey)
        , (AttrKeyType, ValULong ckkDh)
        , (AttrPrime, ValBytes dhRealP)
        , (AttrBase, ValBytes dhG)
        , (AttrToken, ValBool False)
        , (AttrDerive, ValBool True)
        ]
      mint m n = case planGenerateKeyPair defaultRules m st dhKeyPairGenMech pubT dhPrivTmpl of
        KeyEffect pw fx -> do
          res <- answer m fx
          c <- finishCommit m st pw res n
          h1 <- handleOf (pcOutputs c !! 0)
          h2 <- handleOf (pcOutputs c !! 1)
          m' <- expectRight (publishDelta m (pcDelta c))
          pure (m', h1, h2)
        other -> assertFailure ("DH plan is not an effect: " ++ show other) >> undefined
  (m1, pubHA, privHA) <- mint m0 2
  (m2, pubHB, privHB) <- mint m1 2
  Just pubA <- pure (resolveHandle m2 pubHA)
  Just privA <- pure (resolveHandle m2 privHA)
  Just pubB <- pure (resolveHandle m2 pubHB)
  Just privB <- pure (resolveHandle m2 privHB)
  case (keyBytesOf pubA, keyBytesOf privA, keyBytesOf pubB, keyBytesOf privB) of
    (Just pubBA, Just privBA, Just pubBB, Just privBB) -> do
      assertBool "halves differ" (pubBA /= privBA)
      assertEqual "priv inherits prime" (Just (ValBytes dhRealP))
        (Map.lookup AttrPrime (osAttrs privA))
      assertEqual "priv inherits base" (Just (ValBytes dhG))
        (Map.lookup AttrBase (osAttrs privA))
      -- The generated pairs really agree: cross-derive both ways.
      yA <- case dhSpkiFields pubBA of
        Just (_, _, _, y) -> pure y
        Nothing -> assertFailure "SPKI A failed to parse" >> undefined
      yB <- case dhSpkiFields pubBB of
        Just (_, _, _, y) -> pure y
        Nothing -> assertFailure "SPKI B failed to parse" >> undefined
      rab <- dhDerive env DhPlain (KeyDer privBA) (KeyDer yB)
      sAB <- case rab of
        EngineOk s -> pure s
        EngineFail err -> assertFailure ("real derive A->B failed: " ++ show err) >> undefined
      rba <- dhDerive env DhPlain (KeyDer privBB) (KeyDer yA)
      sBA <- case rba of
        EngineOk s -> pure s
        EngineFail err -> assertFailure ("real derive B->A failed: " ++ show err) >> undefined
      assertEqual "agreement commutes" sAB sBA
      -- The shim left-pads the agreement to the prime byte
      -- width, so every draw fills all 256 bytes exactly (a
      -- leading zero byte is kept, not stripped).
      assertBool "secret nonempty" (not (BS.null sAB))
      assertEqual "secret fills prime width" 256 (BS.length sAB)
      let checkGenerated pubH label = do
            yRead <- case planGetAttributes m2 st pubH [AttrValue] of
              Immediate c -> case pcOutputs c of
                [o] -> case decodeValue AttrValue (outBytes o) of
                  Just (ValBytes y) -> pure y
                  _ -> assertFailure ("generated DH value undecodable: " ++ label) >> undefined
                _ -> assertFailure ("generated DH read arity: " ++ label) >> undefined
              Reject rej -> assertFailure ("generated DH read rejected: " ++ label ++ ": " ++ show (rejCode rej)) >> undefined
              Execute _ _ -> assertFailure ("generated DH read must not execute: " ++ label) >> undefined
            hits <- case planFindObjects defaultRules m2 st
              [ (AttrClass, ValULong ckoPublicKey)
              , (AttrKeyType, ValULong ckkDh)
              , (AttrValue, ValBytes yRead)
              ] of
              Immediate fc -> mapM handleOf (pcOutputs fc)
              Reject rej -> assertFailure ("generated DH find rejected: " ++ label ++ ": " ++ show (rejCode rej)) >> undefined
              Execute _ _ -> assertFailure ("generated DH find must not execute: " ++ label) >> undefined
            assertEqual ("generated DH find by read-back: " ++ label) [pubH] hits
      checkGenerated pubHA "A"
      checkGenerated pubHB "B"
    _ -> assertFailure "real DH halves lack material"

caseRealEcKeygen384 :: IO ()
caseRealEcKeygen384 = withRealEnv $ \env -> do
  m0 <- seedModel
  st <- getSession m0
  let answer = answerReal env
      (pubT, privT) = ecTmpls "P-384"
  (m1, pubH, privH) <- case planGenerateKeyPair defaultRules m0 st ecKeyPairGenMech pubT privT of
    KeyEffect pw fx -> do
      res <- answer m0 fx
      c <- finishCommit m0 st pw res 2
      h1 <- handleOf (pcOutputs c !! 0)
      h2 <- handleOf (pcOutputs c !! 1)
      m' <- expectRight (publishDelta m0 (pcDelta c))
      pure (m', h1, h2)
    other -> assertFailure ("P-384 plan is not an effect: " ++ show other) >> undefined
  Just pub <- pure (resolveHandle m1 pubH)
  Just priv <- pure (resolveHandle m1 privH)
  case (keyBytesOf pub, keyBytesOf priv) of
    (Just pubB, Just privB) -> do
      assertBool "real pub DER nonempty" (not (BS.null pubB))
      assertBool "real priv DER nonempty" (not (BS.null privB))
      sres <- sign env (SigECDSA (EcSpec "P-384" "DER") (Just D_SHA384))
        (KeyDer privB) "ec384-msg"
      sig <- case sres of
        EngineOk s -> pure s
        EngineFail err -> assertFailure ("real sign failed: " ++ show err) >> undefined
      vres <- verify env (SigECDSA (EcSpec "P-384" "DER") (Just D_SHA384))
        (KeyDer pubB) "ec384-msg" sig
      case vres of
        EngineOk () -> pure ()
        EngineFail err -> assertFailure ("real verify failed: " ++ show err)
    _ -> assertFailure "real P-384 halves lack material"

caseRealEcKeygen521 :: IO ()
caseRealEcKeygen521 = withRealEnv $ \env -> do
  m0 <- seedModel
  st <- getSession m0
  let answer = answerReal env
      (pubT, privT) = ecTmpls "P-521"
  (m1, pubH, privH) <- case planGenerateKeyPair defaultRules m0 st ecKeyPairGenMech pubT privT of
    KeyEffect pw fx -> do
      res <- answer m0 fx
      c <- finishCommit m0 st pw res 2
      h1 <- handleOf (pcOutputs c !! 0)
      h2 <- handleOf (pcOutputs c !! 1)
      m' <- expectRight (publishDelta m0 (pcDelta c))
      pure (m', h1, h2)
    other -> assertFailure ("P-521 plan is not an effect: " ++ show other) >> undefined
  Just pub <- pure (resolveHandle m1 pubH)
  Just priv <- pure (resolveHandle m1 privH)
  case (keyBytesOf pub, keyBytesOf priv) of
    (Just pubB, Just privB) -> do
      assertBool "real pub DER nonempty" (not (BS.null pubB))
      assertBool "real priv DER nonempty" (not (BS.null privB))
      sres <- sign env (SigECDSA (EcSpec "P-521" "DER") (Just D_SHA512))
        (KeyDer privB) "ec521-msg"
      sig <- case sres of
        EngineOk s -> pure s
        EngineFail err -> assertFailure ("real sign failed: " ++ show err) >> undefined
      vres <- verify env (SigECDSA (EcSpec "P-521" "DER") (Just D_SHA512))
        (KeyDer pubB) "ec521-msg" sig
      case vres of
        EngineOk () -> pure ()
        EngineFail err -> assertFailure ("real verify failed: " ++ show err)
    _ -> assertFailure "real P-521 halves lack material"

caseRealAesKem :: IO ()
caseRealAesKem = withRealEnv $ \env -> do
  m0 <- seedModel >>= loginUser
  st <- getSession m0
  let answer = answerReal env
  (m1, fakeH) <- plantKey m0 st
    [ (AttrClass, ValULong ckoPublicKey)
    , (AttrKeyType, ValULong ckkMlKem)
    , (AttrKemAlg, ValULong 768)
    , (AttrToken, ValBool False)
    , (AttrEncapsulate, ValBool True)
    ] "not-a-real-kem-key"
  -- AES keygen: real via the native DRBG surface; one
  -- object lands carrying 32 fresh bytes.
  case planGenerateKey defaultRules m1 st aesKeyGenMech BS.empty (aesTmpl 32) of
    KeyEffect pw fx -> do
      res <- answer m1 fx
      c <- finishCommit m1 st pw res 1
      h <- handleOf (pcOutputs c !! 0)
      m2 <- expectRight (publishDelta m1 (pcDelta c))
      Just ost <- pure (resolveHandle m2 h)
      Just mat <- pure (keyBytesOf ost)
      assertEqual "real AES-256 material length" 32 (BS.length mat)
    other -> assertFailure ("AES keygen plan is not an effect: " ++ show other)
  -- ML-KEM keygen through the real backend mints a usable
  -- pair (provider DER halves, agreeing OIDs, 64-byte seed
  -- stamped, set tag kept); encaps/decaps round-trip; a
  -- corrupt KEM key fails closed as a bad key (GENERAL_ERROR),
  -- never unsupported.
  (m2, realPubH, realPrivH) <- genKemPair answer m1 st
  Just realPub <- pure (resolveHandle m2 realPubH)
  Just realPriv <- pure (resolveHandle m2 realPrivH)
  Just pubDer <- pure (keyBytesOf realPub)
  Just privDer <- pure (keyBytesOf realPriv)
  case (mlkemSpkiFields pubDer, mlkemPkcs8Fields privDer) of
    (Just (pubOid, _), Just (privOid, seed, _))
      | pubOid == privOid -> assertEqual "real seed width" 64 (BS.length seed)
    _ -> assertFailure "real KEM halves disagree or do not parse"
  assertEqual "real set tag" (Just (ValULong 2))
    (Map.lookup AttrParameterSet (osAttrs realPub))
  (m3, ct, ss) <- runEncaps answer m2 st realPubH
  assertEqual "real ct length" (kemCtLen KemMl768) (BS.length ct)
  assertEqual "real ss length" 32 (BS.length ss)
  case planKemDecaps m3 st mlKemMech realPrivH KemMl768 ct secretTmpl of
    KeyEffect pw fx -> do
      res <- answer m3 fx
      c <- finishCommit m3 st pw res 1
      h <- handleOf (pcOutputs c !! 0)
      m4 <- expectRight (publishDelta m3 (pcDelta c))
      Just ost <- pure (resolveHandle m4 h)
      assertEqual "real decaps recovers" (Just ss) (keyBytesOf ost)
    other -> assertFailure ("real decaps must plan: " ++ show other)
  case planKemEncaps m1 st mlKemMech fakeH KemMl768 secretTmpl
      (IntentBuffer (fromIntegral (kemCtLen KemMl768))) of
    KeyEffect pw fx -> do
      res <- answer m1 fx
      case res of
        GotCryptoError (CryptoBadKey _ _) -> pure ()
        other -> assertFailure ("must be a bad key, got: " ++ show other)
      case finishWork defaultRules m1 st pw res of
        Reject r -> do
          assertEqual "code" CKR_FUNCTION_FAILED (rejCode r)
          assertEqual "zero objects" (StateDelta []) (rejDelta r)
        other -> assertFailure ("must reject, got: " ++ show other)
    other -> assertFailure ("must plan an effect, got: " ++ show other)

caseKemWrongKeyType :: IO ()
caseKemWrongKeyType = withSynth $ \answer -> do
  m0 <- seedModel >>= loginUser
  st <- getSession m0
  (m1, aesH) <- genAesKey answer m0 st wrapKeyTmpl
  (m2, pubH, _) <- genKemPair answer m1 st
  let ctLen = kemCtLen KemMl768
      intent = IntentBuffer (fromIntegral ctLen)
  -- A wrong-typed key refuses TYPE_INCONSISTENT (the deep
  -- mismatch), even carrying usage flags.
  case planKemEncaps m2 st mlKemMech aesH KemMl768 secretTmpl intent of
    KeyDenied (KeyDeny code _) ->
      assertEqual "encaps wrong-type code" CKR_KEY_TYPE_INCONSISTENT code
    other -> assertFailure ("must deny, got: " ++ show other)
  case planKemDecaps m2 st mlKemMech aesH KemMl768 (BS.replicate ctLen 0) secretTmpl of
    KeyDenied (KeyDeny code _) ->
      assertEqual "decaps wrong-type code" CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT code
    other -> assertFailure ("must deny, got: " ++ show other)
  -- A right-typed key on another set refuses PERMITTED (the
  -- usage-class refusal, not a type contradiction).
  case planKemEncaps m2 st mlKemMech pubH KemMl512 secretTmpl intent of
    KeyDenied (KeyDeny code _) ->
      assertEqual "encaps wrong-set code" CKR_KEY_FUNCTION_NOT_PERMITTED code
    other -> assertFailure ("must deny, got: " ++ show other)
  -- An unknown handle refuses handle-invalid.
  case planKemEncaps m2 st mlKemMech (ExternalHandle 9999) KemMl768 secretTmpl intent of
    KeyDenied (KeyDeny code _) ->
      assertEqual "encaps bad-handle code" CKR_KEY_HANDLE_INVALID code
    other -> assertFailure ("must deny, got: " ++ show other)

caseKemAesTemplate :: IO ()
caseKemAesTemplate = withSynth $ \answer -> do
  m0 <- seedModel >>= loginUser
  st <- getSession m0
  (m1, pubH, privH) <- genKemPair answer m0 st
  let aesKemTmpl =
        [ (AttrClass, ValULong ckoSecretKey)
        , (AttrKeyType, ValULong ckkAes)
        , (AttrValueLen, ValULong 32)
        , (AttrToken, ValBool False)
        , (AttrExtractable, ValBool True)
        ]
      ctLen = kemCtLen KemMl768
  -- Encaps against an AES template mints an AES-256 object
  -- carrying the 32-byte secret.
  (m2, ct) <- case planKemEncaps m1 st mlKemMech pubH KemMl768 aesKemTmpl
      (IntentBuffer (fromIntegral ctLen)) of
    KeyEffect pw fx -> do
      res <- answer m1 fx
      c <- finishCommit m1 st pw res 1
      hh <- handleOf (pcOutputs c !! 1)
      m' <- expectRight (publishDelta m1 (pcDelta c))
      Just ost <- pure (resolveHandle m' hh)
      assertEqual "secret keytype" (Just (ValULong ckkAes))
        (Map.lookup AttrKeyType (osAttrs ost))
      case keyBytesOf ost of
        Just ss -> assertEqual "secret length" 32 (BS.length ss)
        Nothing -> assertFailure "AES secret lacks material"
      case pcOutputs c !! 0 of
        NativeOutput (RegionBytes "ciphertext" _) bytes -> pure (m', bytes)
        o -> assertFailure ("no ciphertext: " ++ show o) >> undefined
    other -> assertFailure ("must plan, got: " ++ show other) >> undefined
  -- Decaps against an AES template likewise mints AES-256.
  case planKemDecaps m2 st mlKemMech privH KemMl768 ct aesKemTmpl of
    KeyEffect pw fx -> do
      res <- answer m2 fx
      c <- finishCommit m2 st pw res 1
      hh <- handleOf (pcOutputs c !! 0)
      m' <- expectRight (publishDelta m2 (pcDelta c))
      Just ost <- pure (resolveHandle m' hh)
      assertEqual "decaps keytype" (Just (ValULong ckkAes))
        (Map.lookup AttrKeyType (osAttrs ost))
    other -> assertFailure ("must plan, got: " ++ show other)
  -- Any other explicit secret type refuses inconsistent.
  let rsaTmpl = (AttrKeyType, ValULong ckkRsa) :
        filter ((/= AttrKeyType) . fst) aesKemTmpl
  case planKemEncaps m1 st mlKemMech pubH KemMl768 rsaTmpl
      (IntentBuffer (fromIntegral ctLen)) of
    KeyDenied (KeyDeny code _) ->
      assertEqual "rsa template code" CKR_TEMPLATE_INCONSISTENT code
    other -> assertFailure ("must deny, got: " ++ show other)
  -- Mechanism-contributed attributes refuse inconsistent on
  -- both entries (the finisher would otherwise silently
  -- overwrite caller bytes with the real secret).
  let injected = (AttrValue, ValBytes "injected") : aesKemTmpl
  case planKemEncaps m1 st mlKemMech pubH KemMl768 injected
      (IntentBuffer (fromIntegral ctLen)) of
    KeyDenied (KeyDeny code _) ->
      assertEqual "encaps injection code" CKR_TEMPLATE_INCONSISTENT code
    other -> assertFailure ("must deny, got: " ++ show other)
  case planKemDecaps m2 st mlKemMech privH KemMl768 ct injected of
    KeyDenied (KeyDeny code _) ->
      assertEqual "decaps injection code" CKR_TEMPLATE_INCONSISTENT code
    other -> assertFailure ("must deny, got: " ++ show other)
  -- An AES template without CKA_VALUE_LEN proceeds (the 32 is
  -- mechanism-determined, supplied upfront for the presence
  -- rule rather than refused).
  let noLen = filter ((/= AttrValueLen) . fst) aesKemTmpl
  case planKemEncaps m1 st mlKemMech pubH KemMl768 noLen
      (IntentBuffer (fromIntegral ctLen)) of
    KeyEffect _ _ -> pure ()
    other -> assertFailure ("must plan, got: " ++ show other)

-- | KEM outputs stamp creation history: minimal templates mint
-- defaulted protection plus false history and origin on both the
-- encapsulate and decapsulate paths, for generic-secret and AES-256
-- shapes; explicit flags win without forging history; history rows
-- in the caller template refuse.
caseKemStampsOutputHistory :: IO ()
caseKemStampsOutputHistory = withSynth $ \answer -> do
  m0 <- seedModel >>= loginUser
  st <- getSession m0
  (m1, pubH, privH) <- genKemPair answer m0 st
  let ctLen = kemCtLen KemMl768
      intent = IntentBuffer (fromIntegral ctLen)
      minimalGeneric = bareSecretTmpl ckkGenericSecret 32
      minimalAes = bareSecretTmpl ckkAes 32
      explicit = minimalGeneric ++ [(AttrSensitive, ValBool True), (AttrExtractable, ValBool True)]
  (m2, ct) <- case planKemEncaps m1 st mlKemMech pubH KemMl768 minimalGeneric intent of
    KeyEffect pw fx -> do
      res <- answer m1 fx
      c <- finishCommit m1 st pw res 1
      hh <- handleOf (pcOutputs c !! 1)
      m' <- expectRight (publishDelta m1 (pcDelta c))
      Just ost <- pure (resolveHandle m' hh)
      assertKemHistory "encaps generic" (osAttrs ost) False True
      case pcOutputs c !! 0 of
        NativeOutput (RegionBytes "ciphertext" _) bytes -> pure (m', bytes)
        o -> assertFailure ("no ciphertext: " ++ show o) >> undefined
    other -> assertFailure ("encaps must plan, got: " ++ show other) >> undefined
  m3 <- case planKemDecaps m2 st mlKemMech privH KemMl768 ct minimalGeneric of
    KeyEffect pw fx -> do
      res <- answer m2 fx
      c <- finishCommit m2 st pw res 1
      hh <- handleOf (pcOutputs c !! 0)
      m' <- expectRight (publishDelta m2 (pcDelta c))
      Just ost <- pure (resolveHandle m' hh)
      assertKemHistory "decaps generic" (osAttrs ost) False True
      pure m'
    other -> assertFailure ("decaps must plan, got: " ++ show other) >> undefined
  (m4, ctAes) <- case planKemEncaps m3 st mlKemMech pubH KemMl768 minimalAes intent of
    KeyEffect pw fx -> do
      res <- answer m3 fx
      c <- finishCommit m3 st pw res 1
      hh <- handleOf (pcOutputs c !! 1)
      m' <- expectRight (publishDelta m3 (pcDelta c))
      Just ost <- pure (resolveHandle m' hh)
      assertEqual "encaps aes keytype" (Just (ValULong ckkAes))
        (Map.lookup AttrKeyType (osAttrs ost))
      assertKemHistory "encaps aes" (osAttrs ost) False True
      case pcOutputs c !! 0 of
        NativeOutput (RegionBytes "ciphertext" _) bytes -> pure (m', bytes)
        o -> assertFailure ("no ciphertext: " ++ show o) >> undefined
    other -> assertFailure ("encaps aes must plan, got: " ++ show other) >> undefined
  m5 <- case planKemDecaps m4 st mlKemMech privH KemMl768 ctAes minimalAes of
    KeyEffect pw fx -> do
      res <- answer m4 fx
      c <- finishCommit m4 st pw res 1
      hh <- handleOf (pcOutputs c !! 0)
      m' <- expectRight (publishDelta m4 (pcDelta c))
      Just ost <- pure (resolveHandle m' hh)
      assertKemHistory "decaps aes" (osAttrs ost) False True
      pure m'
    other -> assertFailure ("decaps aes must plan, got: " ++ show other) >> undefined
  case planKemEncaps m5 st mlKemMech pubH KemMl768 explicit intent of
    KeyEffect pw fx -> do
      res <- answer m5 fx
      c <- finishCommit m5 st pw res 1
      hh <- handleOf (pcOutputs c !! 1)
      m6 <- expectRight (publishDelta m5 (pcDelta c))
      Just ost <- pure (resolveHandle m6 hh)
      assertKemHistory "encaps explicit" (osAttrs ost) True True
      case planKemDecaps m6 st mlKemMech privH KemMl768 ct explicit of
        KeyEffect pw2 fx2 -> do
          res2 <- answer m6 fx2
          c2 <- finishCommit m6 st pw2 res2 1
          hh2 <- handleOf (pcOutputs c2 !! 0)
          m7 <- expectRight (publishDelta m6 (pcDelta c2))
          Just ost2 <- pure (resolveHandle m7 hh2)
          assertKemHistory "decaps explicit" (osAttrs ost2) True True
        other2 -> assertFailure ("decaps explicit must plan, got: " ++ show other2)
    other -> assertFailure ("encaps explicit must plan, got: " ++ show other)
  let forged = (AttrAlwaysSensitive, ValBool True) : minimalGeneric
  case planKemEncaps m5 st mlKemMech pubH KemMl768 forged intent of
    KeyDenied (KeyDeny code _) ->
      assertEqual "encaps history code" CKR_ATTRIBUTE_READ_ONLY code
    other -> assertFailure ("encaps history must deny, got: " ++ show other)
  case planKemDecaps m5 st mlKemMech privH KemMl768 ct forged of
    KeyDenied (KeyDeny code _) ->
      assertEqual "decaps history code" CKR_ATTRIBUTE_READ_ONLY code
    other -> assertFailure ("decaps history must deny, got: " ++ show other)

caseKemKeygenParamSet :: IO ()
caseKemKeygenParamSet = withSynth $ \answer -> do
  m0 <- seedModel >>= loginUser
  st <- getSession m0
  let setT tmpl v = (AttrParameterSet, ValULong v) :
        filter ((/= AttrParameterSet) . fst) tmpl
      noAlg tmpl = filter ((/= AttrKemAlg) . fst) tmpl
      gen pubT privT = planGenerateKeyPair defaultRules m0 st
        mlKemKeyPairGenMech pubT privT
  -- CKA_PARAMETER_SET selects the set (1/2/3 -> 512/768/1024);
  -- the minted halves carry both the numeric tag and the CKP id.
  mapM_ (\(ckp, alg) -> do
    let pubT = setT (noAlg kemPubTmpl) ckp
        privT = setT (noAlg kemPrivTmpl) ckp
    case gen pubT privT of
      KeyEffect pw fx -> do
        res <- answer m0 fx
        c <- finishCommit m0 st pw res 2
        pubH <- handleOf (pcOutputs c !! 0)
        privH <- handleOf (pcOutputs c !! 1)
        m' <- expectRight (publishDelta m0 (pcDelta c))
        Just pub <- pure (resolveHandle m' pubH)
        Just priv <- pure (resolveHandle m' privH)
        assertEqual ("alg tag " ++ show alg) (Just (ValULong alg))
          (Map.lookup AttrKemAlg (osAttrs pub))
        assertEqual ("ckp tag " ++ show alg) (Just (ValULong ckp))
          (Map.lookup AttrParameterSet (osAttrs priv))
        assertBool ("halves differ " ++ show alg)
          (keyBytesOf pub /= keyBytesOf priv)
      other -> assertFailure ("must plan: " ++ show other))
    [(1, 512), (2, 768), (3, 1024)]
  -- An unknown set is not supported.
  case gen (setT (noAlg kemPubTmpl) 7) (noAlg kemPrivTmpl) of
    KeyDenied (KeyDeny code _) ->
      assertEqual "unknown set code" CKR_PARAMETER_SET_NOT_SUPPORTED code
    other -> assertFailure ("must deny, got: " ++ show other)
  -- Disagreeing templates refuse inconsistent.
  case gen (setT (noAlg kemPubTmpl) 1) (setT (noAlg kemPrivTmpl) 2) of
    KeyDenied (KeyDeny code _) ->
      assertEqual "disagree code" CKR_TEMPLATE_INCONSISTENT code
    other -> assertFailure ("must deny, got: " ++ show other)
  -- A template contradicting itself refuses inconsistent.
  let contra = (AttrKemAlg, ValULong 512) : setT (noAlg kemPubTmpl) 2
  case gen contra (noAlg kemPrivTmpl) of
    KeyDenied (KeyDeny code _) ->
      assertEqual "self-contradiction code" CKR_TEMPLATE_INCONSISTENT code
    other -> assertFailure ("must deny, got: " ++ show other)
  -- CKA_DERIVE stamps false on KEM halves (no derive
  -- operation exists): explicit-true refuses, and minted
  -- halves read back false (the oracle's derive-false leg
  -- only passes on an explicit false, not a missing flag).
  let withDerive tmpl = (AttrDerive, ValBool True) : tmpl
  case gen (withDerive (setT (noAlg kemPubTmpl) 2)) (noAlg kemPrivTmpl) of
    KeyDenied (KeyDeny code _) ->
      assertEqual "pub derive code" CKR_TEMPLATE_INCONSISTENT code
    other -> assertFailure ("must deny, got: " ++ show other)
  case gen (setT (noAlg kemPubTmpl) 2) (withDerive (noAlg kemPrivTmpl)) of
    KeyDenied (KeyDeny code _) ->
      assertEqual "priv derive code" CKR_TEMPLATE_INCONSISTENT code
    other -> assertFailure ("must deny, got: " ++ show other)
  case gen (setT (noAlg kemPubTmpl) 2) (setT (noAlg kemPrivTmpl) 2) of
    KeyEffect pw fx -> do
      res <- answer m0 fx
      c <- finishCommit m0 st pw res 2
      pubH <- handleOf (pcOutputs c !! 0)
      privH <- handleOf (pcOutputs c !! 1)
      m' <- expectRight (publishDelta m0 (pcDelta c))
      Just pub <- pure (resolveHandle m' pubH)
      Just priv <- pure (resolveHandle m' privH)
      assertEqual "minted pub derive false" (Just (ValBool False))
        (Map.lookup AttrDerive (osAttrs pub))
      assertEqual "minted priv derive false" (Just (ValBool False))
        (Map.lookup AttrDerive (osAttrs priv))
    other -> assertFailure ("must plan: " ++ show other)
