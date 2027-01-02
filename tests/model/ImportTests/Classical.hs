{- | ImportTests Classical: RSA, EC, Edwards and generic reads.
-}
{-# LANGUAGE OverloadedStrings #-}
module ImportTests.Classical
  ( caseBadEddsaValue
  , caseBadPoint
  , caseClassTypePairs
  , caseCurveNameParams
  , caseCurveTableAgreement
  , caseEcExecutes
  , caseEcPrivate
  , caseEcPublic
  , caseEcScalarOrderWidths
  , caseEcScalarValueBound
  , caseEddsaDerGoldens
  , caseEddsaDerReaders
  , caseEddsaPrivate
  , caseEddsaPublic
  , caseEdwardsTableAgreement
  , caseForeignCurve
  , caseNoValueAttribute
  , caseOffCurvePoints
  , casePartialEddsa
  , casePartialRsa
  , casePublicValueCopy
  , casePublicValueFind
  , casePublicValueReads
  , caseRawValueOfStoredDer
  , caseRawValueReads
  , caseReadFindAgreement
  , caseRsaExecutes
  , caseRsaImportModulusBits
  , caseRsaPrivate
  , caseRsaPublic
  , caseSealedComponents
  , caseSecretRefusesAsymmetric
  , caseSecretRequiresKeyType
  , caseSeedMatchesValue
  , caseUncheckedKeyIsNotStored
  , caseSeedOnlyImport
  , caseValueConflict
  , caseViewForFindAgreement
  , caseViewNamesAllCurves
  ) where

import Control.Applicative ((<|>))
import Data.Bits (complement)
import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import qualified Data.ByteString.Char8 as BS8
import qualified Data.Map.Strict as Map
import qualified Data.Set as Set
import Data.Either (isLeft, isRight)
import Data.Maybe (isJust)
import Test.Tasty.HUnit
  ( assertBool
  , assertEqual
  , assertFailure
  )

import Haskoki.Attribute
  ( AttributeResult (..)
  , AttributeType (..)
  , AttributeValue (..)
  , PartialReads (..)
  , decodeValue
  , getAttributes
  )
import Haskoki.Attribute.Generated (keyTypeNameById)
import Haskoki.Der
  ( curveCoordLen
  , curveNameOf
  , curveOidOfParams
  , curveOrderLen
  , curveOrderOfOid
  , curveTable
  , derOctet
  , ecPrivateDer
  , ecPublicDer
  , eddsaPkcs8Fields
  , octetPkcs8Der
  , bareSpkiDer
  , eddsaSpkiFields
  , edwardsNameOfOid
  , edwardsOidOfParams
  , edwardsTable
  , edwardsWidthsOfParams
  , montgomeryOidOfParams
  , montgomeryTable
  , spkiPoint
  , unwrapEcPoint
  , unwrapRawPoint
  )
import Haskoki.Engine.Backend
  ( CryptoBackend (..)
  , DigestAlg (..)
  , EcSpec (..)
  , EngineResult (..)
  , KeyMaterial (..)
  , SigSpec (..)
  )
import Haskoki.Engine.Computed (fillComputed, settleComputed)
import Haskoki.Engine.OpenSSL4 (OpenSSL4 (..))
import Haskoki.FFI.Standard (checkImportedKey, decodeNativeValue, ecParamsFromWire, ecParamsToWire, nativeFromCanonical)
import Haskoki.Model
  ( Model
  , ObjectState (..)
  , SessionState (..)
  )
import Haskoki.Object
  ( isAsymmetricKeyType
  , planCopyObject
  , planCreateObject
  , planGetAttributes
  , readView
  , resolveHandle
  , viewForFind
  )
import Haskoki.Operation.Derive (encodeDeriveParams, planDerive, pubPrivMech)
import Haskoki.Operation.Effect (CryptoResult (..))
import Haskoki.Operation.KeyManagement
  ( KeyPlan (..)
  , ckoPrivateKey
  , ckoPublicKey
  , ckoSecretKey
  , ckkAes
  , ckkDh
  , ckkDsa
  , ckkEc
  , ckkEcEdwards
  , ckkEcMontgomery
  , ckkMlDsa
  , ckkMlKem
  , ckkRsa
  , ckkSlhDsa
  , ckkX9_42Dh
  )
import Haskoki.Outcome
  (DeltaOp (..), ModelFault (..), NativeOutput (..), PlanResult (..),
   PreparedCommit (..), Rejection (..), StateDelta (..))
import Haskoki.Transition (publishDelta)
import Haskoki.Types
  ( ObjectId (..)
  , Revision (..)
  , ExternalHandle
  , ReturnCode (..)
  )
import CertImportBattery (rsaD, rsaN, rsaP, rsaQinv)
import ImportTests.Common
import SeededModel
  ( rsaPrivTmpl
  , rsaPubTmpl
  , loginUser
  , plantKey
  , finishCommit
  )

-- | Raw SEC1 P-256 private half (version, scalar, params, public point).
pubPrivSec1P256 :: ByteString
pubPrivSec1P256 =
  hex "30770201010420" <> BS.replicate 32 0x51
    <> hex "a00a06082a8648ce3d030107a14403420004" <> BS.replicate 64 0x52

-- | Copy one object, publish it, and return the copy handle.
doCopy :: Model -> SessionState -> ExternalHandle -> [(AttributeType, AttributeValue)]
  -> IO (Model, ExternalHandle)
doCopy m st h tmpl = case planCopyObject m st h tmpl of
  Immediate c -> do
    m' <- expectRight (publishDelta m (pcDelta c))
    h2 <- case pcOutputs c of
      [o] -> handleOf o
      _ -> assertFailure "copy outputs arity" >> undefined
    pure (m', h2)
  Reject rej -> assertFailure ("copy must succeed, got: " ++ show (rejCode rej)) >> undefined
  Execute _ _ -> assertFailure "copy must not execute" >> undefined

ecParamsP256 :: ByteString
ecParamsP256 = hex "06082a8648ce3d030107"

ecPrivTmpl :: [(AttributeType, AttributeValue)]
ecPrivTmpl =
  [ (AttrClass, ValULong ckoPrivateKey)
  , (AttrKeyType, ValULong ckkEc)
  , (AttrToken, ValBool False)
  , (AttrEcParams, ValBytes ecParamsP256)
  , (AttrValue, ValBytes ecScalar)
  ]

ecPubTmpl :: [(AttributeType, AttributeValue)]
ecPubTmpl =
  [ (AttrClass, ValULong ckoPublicKey)
  , (AttrKeyType, ValULong ckkEc)
  , (AttrToken, ValBool False)
  , (AttrEcParams, ValBytes ecParamsP256)
  , (AttrEcPoint, ValBytes ecPointWrapped)
  ]

caseRsaPrivate :: IO ()
caseRsaPrivate = do
  m0 <- seedModel
  st <- getSession m0
  (_, _, attrs) <- doCreate m0 st rsaPrivTmpl
  der <- storedValue attrs
  assertEqual "PKCS#8 golden" rsaP8Gold der
  assertEqual "modulus kept" (Just (ValBytes rsaN)) (Map.lookup AttrModulus attrs)
  assertEqual "coefficient kept" (Just (ValBytes rsaQinv)) (Map.lookup AttrCoefficient attrs)

caseRsaPublic :: IO ()
caseRsaPublic = do
  m0 <- seedModel
  st <- getSession m0
  (_, _, attrs) <- doCreate m0 st rsaPubTmpl
  der <- storedValue attrs
  assertEqual "SPKI golden" rsaSpkiGold der

caseRsaImportModulusBits :: IO ()
caseRsaImportModulusBits = do
  m0 <- seedModel
  st <- getSession m0
  (_, _, pubAttrs) <- doCreate m0 st rsaPubTmpl
  -- The size is output only: a template may not carry it, even right.
  mapM_ (\bits -> expectReject CKR_TEMPLATE_INCONSISTENT
      (planCreateObject m0 st (rsaPubTmpl ++ [(AttrModulusBits, ValULong bits)])))
    [2048, 1024]
  assertEqual "public modulus bits"
    (Just (ValULong 2048))
    (Map.lookup AttrModulusBits pubAttrs)
  case getAttributes pubAttrs [AttrModulusBits] of
    PartialReads code results -> do
      assertEqual "public read code" CKR_OK code
      assertEqual "public read value"
        (Just (ResOk (ValULong 2048)))
        (lookup AttrModulusBits results)
  (_, _, privAttrs) <- doCreate m0 st rsaPrivTmpl
  assertBool "private lacks modulus bits"
    (Map.notMember AttrModulusBits privAttrs)
  case getAttributes privAttrs [AttrModulusBits] of
    PartialReads code _ ->
      assertEqual "private read code" CKR_ATTRIBUTE_TYPE_INVALID code

caseEcPrivate :: IO ()
caseEcPrivate = do
  m0 <- seedModel
  st <- getSession m0
  (_, _, attrs) <- doCreate m0 st ecPrivTmpl
  der <- storedValue attrs
  assertEqual "no-pub PKCS#8 golden" ecP8NoPubGold der

caseEcPublic :: IO ()
caseEcPublic = do
  m0 <- seedModel
  st <- getSession m0
  (_, _, attrs) <- doCreate m0 st ecPubTmpl
  der <- storedValue attrs
  assertEqual "SPKI golden" ecSpkiGold der
  assertEqual "point kept" (Just (ValBytes ecPointWrapped)) (Map.lookup AttrEcPoint attrs)

-- | EC private scalars are order-width quantities (SEC1 section 2.3.6):
-- a 161-bit order on a 160-bit field admits 21-byte scalars, and
-- a 51-byte order on a 52-byte field refuses 52-byte scalars.
-- (Order widths measured against the pinned libcrypto through
-- the sign-width battery.)
caseEcScalarOrderWidths :: IO ()
caseEcScalarOrderWidths = do
  m0 <- seedModel
  st <- getSession m0
  let tmpl oidHex scalar =
        [ (AttrClass, ValULong ckoPrivateKey)
        , (AttrKeyType, ValULong ckkEc)
        , (AttrToken, ValBool False)
        , (AttrEcParams, ValBytes (hex oidHex))
        , (AttrValue, ValBytes scalar)
        ]
      oid160r1 = "06052b81040008"
      oid409k1 = "06052b81040024"
  _ <- doCreate m0 st (tmpl oid160r1 (BS.singleton 1 <> BS.replicate 19 0 <> BS.singleton 1))
  _ <- doCreate m0 st (tmpl oid160r1 (BS.replicate 20 0x11))
  expectReject CKR_ATTRIBUTE_VALUE_INVALID
    (planCreateObject m0 st (tmpl oid160r1 (BS.replicate 22 0x11)))
  _ <- doCreate m0 st (tmpl oid409k1 (BS.replicate 51 0x11))
  expectReject CKR_ATTRIBUTE_VALUE_INVALID
    (planCreateObject m0 st (tmpl oid409k1 (BS.replicate 52 0x11)))

-- | The scalar bound measures the integer, not the byte string
-- (spec big-integer has no minimal-encoding rule): zero-padded
-- values load, all-zero (d=0) refuses, and over-wide integers
-- refuse. Range above that (d < n) is NOT validated here -
-- see the range-validation follow-up; d=n currently loads, pinned
-- below so the follow-up flips it deliberately.
caseEcScalarValueBound :: IO ()
caseEcScalarValueBound = do
  m0 <- seedModel
  st <- getSession m0
  let tmpl oidHex scalar =
        [ (AttrClass, ValULong ckoPrivateKey)
        , (AttrKeyType, ValULong ckkEc)
        , (AttrToken, ValBool False)
        , (AttrEcParams, ValBytes (hex oidHex))
        , (AttrValue, ValBytes scalar)
        ]
      oid160r1 = "06052b81040008"
      oid409k1 = "06052b81040024"
      order160r1 = hex "0100000000000000000001f4c8f927aed3ca752257"
  -- Padded d=1 on sect409k1 (52 bytes, integer fits 51): loads.
  (_, _, padAttrs) <- doCreate m0 st (tmpl oid409k1 (BS.replicate 51 0 <> BS.singleton 1))
  -- Normalization: padded and minimal encodings of one integer
  -- store byte-identical DER (order-width scalar), so padding
  -- can never blow past the store record limit downstream.
  (_, _, minAttrs) <- doCreate m0 st (tmpl oid409k1 (BS.singleton 1))
  padDer <- storedValue padAttrs
  minDer <- storedValue minAttrs
  assertEqual "padded and minimal store identically" minDer padDer
  -- All-zero scalar (d=0): refuses (no positive integer value).
  expectReject CKR_ATTRIBUTE_VALUE_INVALID
    (planCreateObject m0 st (tmpl oid160r1 (BS.replicate 20 0)))
  -- d=n refuses (1 <= d < n enforced); d=n-1 and the 2^160
  -- boundary load.
  expectReject CKR_ATTRIBUTE_VALUE_INVALID
    (planCreateObject m0 st (tmpl oid160r1 order160r1))
  let sub1 = hex "0100000000000000000001f4c8f927aed3ca752256"
      pow160 = BS.singleton 1 <> BS.replicate 20 0
  _ <- doCreate m0 st (tmpl oid160r1 sub1)
  _ <- doCreate m0 st (tmpl oid160r1 pow160)
  pure ()

casePublicValueReads :: IO ()
casePublicValueReads = do
  m0 <- seedModel
  st <- getSession m0
  let readValue m h = case planGetAttributes m st h [AttrValue] of
        Immediate c -> case pcOutputs c of
          [o] -> pure (decodeValue AttrValue (outBytes o))
          _ -> assertFailure "read outputs arity" >> undefined
        Reject rej -> assertFailure ("read rejected: " ++ show (rejCode rej)) >> undefined
        Execute _ _ -> assertFailure "read must not execute" >> undefined
  -- Public halves read back under bare minimal templates; the
  -- private half carries an explicit readable mark since absent
  -- flags report unextractable on private keys.
  (m1, hDh, _) <- doCreate m0 st dhPubTmpl
  vDh <- readValue m1 hDh
  assertEqual "DH pub reads y" (Just (ValBytes dhY)) vDh
  (m2, hDsa, _) <- doCreate m1 st dsaPubTmpl
  vDsa <- readValue m2 hDsa
  assertEqual "DSA pub reads y" (Just (ValBytes dsaY)) vDsa
  (m3, hPriv, _) <- doCreate m2 st
    (dhPrivTmpl ++ [(AttrExtractable, ValBool True)])
  vPriv <- readValue m3 hPriv
  assertEqual "DH priv reads x" (Just (ValBytes dhX)) vPriv

casePublicValueFind :: IO ()
casePublicValueFind = do
  m0 <- seedModel
  st <- getSession m0
  (m1, hDh, attrsDh) <- doCreate m0 st dhPubTmpl
  (m2, hDsa, attrsDsa) <- doCreate m1 st dsaPubTmpl
  (m3, hQ, attrsQ) <- doCreate m2 st dhX942PubTmpl
  (m4, hRsa, _) <- doCreate m3 st rsaPubTmpl
  assertEqual "DH stored stays SPKI" (Just (ValBytes dhSpkiGold))
    (Map.lookup AttrValue attrsDh)
  assertEqual "DSA stored stays SPKI" (Just (ValBytes dsaSpkiGold))
    (Map.lookup AttrValue attrsDsa)
  assertEqual "X9.42 stored stays SPKI" (Just (ValBytes dhQSpkiGold))
    (Map.lookup AttrValue attrsQ)
  let readValue h = case planGetAttributes m4 st h [AttrValue] of
        Immediate c -> case pcOutputs c of
          [o] -> pure (decodeValue AttrValue (outBytes o))
          _ -> assertFailure "read outputs arity" >> undefined
        Reject rej -> assertFailure ("read rejected: " ++ show (rejCode rej)) >> undefined
        Execute _ _ -> assertFailure "read must not execute" >> undefined
      findValue kty v = doFind m4 st
        [ (AttrClass, ValULong ckoPublicKey)
        , (AttrKeyType, ValULong kty)
        , (AttrValue, v)
        ]
  vDh <- readValue hDh
  assertEqual "DH pub reads y" (Just (ValBytes dhY)) vDh
  hitsDh <- findValue ckkDh (ValBytes dhY)
  assertEqual "DH pub find by read-back y" [hDh] hitsDh
  derDh <- findValue ckkDh (ValBytes dhSpkiGold)
  assertEqual "DH pub find by stored DER misses" [] derDh
  vDsa <- readValue hDsa
  assertEqual "DSA pub reads y" (Just (ValBytes dsaY)) vDsa
  hitsDsa <- findValue ckkDsa (ValBytes dsaY)
  assertEqual "DSA pub find by read-back y" [hDsa] hitsDsa
  derDsa <- findValue ckkDsa (ValBytes dsaSpkiGold)
  assertEqual "DSA pub find by stored DER misses" [] derDsa
  vQ <- readValue hQ
  assertEqual "X9.42 pub reads y" (Just (ValBytes dhQY)) vQ
  hitsQ <- findValue ckkX9_42Dh (ValBytes dhQY)
  assertEqual "X9.42 pub find by read-back y" [hQ] hitsQ
  derQ <- findValue ckkX9_42Dh (ValBytes dhQSpkiGold)
  assertEqual "X9.42 pub find by stored DER misses" [] derQ
  -- Positive control: a verbatim stored component still finds.
  hitsRsa <- doFind m4 st
    [ (AttrClass, ValULong ckoPublicKey)
    , (AttrKeyType, ValULong ckkRsa)
    , (AttrModulus, ValBytes rsaN)
    ]
  assertEqual "RSA pub find by modulus" [hRsa] hitsRsa

casePublicValueCopy :: IO ()
casePublicValueCopy = do
  m0 <- seedModel
  st <- getSession m0
  (m1, hDh, srcDh) <- doCreate m0 st dhPubTmpl
  srcDerDh <- storedValue srcDh
  assertEqual "DH source stored is SPKI" dhSpkiGold srcDerDh
  (m2, hDhCopy) <- doCopy m1 st hDh [(AttrValue, ValBytes dhY)]
  Just dstDh <- pure (resolveHandle m2 hDhCopy)
  dstDerDh <- storedValue (osAttrs dstDh)
  assertEqual "DH copy keeps the DER" srcDerDh dstDerDh
  expectReject CKR_ATTRIBUTE_READ_ONLY
    (planCopyObject m2 st hDh [(AttrValue, ValBytes wrongDhY)])
  (m3, hDsa, srcDsa) <- doCreate m2 st dsaPubTmpl
  srcDerDsa <- storedValue srcDsa
  assertEqual "DSA source stored is SPKI" dsaSpkiGold srcDerDsa
  (m4, hDsaCopy) <- doCopy m3 st hDsa [(AttrValue, ValBytes dsaY)]
  Just dstDsa <- pure (resolveHandle m4 hDsaCopy)
  dstDerDsa <- storedValue (osAttrs dstDsa)
  assertEqual "DSA copy keeps the DER" srcDerDsa dstDerDsa
  expectReject CKR_ATTRIBUTE_READ_ONLY
    (planCopyObject m4 st hDsa [(AttrValue, ValBytes wrongDsaY)])
  where
    wrongDhY = BS.map complement dhY
    wrongDsaY = BS.map complement dsaY

-- | Read one attribute of an object through the planner; 'Nothing'
-- when the object does not have it.
readAttr :: Model -> SessionState -> ExternalHandle -> AttributeType -> IO (Maybe AttributeValue)
readAttr m st h t = case planGetAttributes m st h [t] of
  Immediate c -> case pcOutputs c of
    [o] -> pure (decodeValue t (outBytes o))
    _ -> assertFailure "read outputs arity" >> undefined
  Reject rej -> do
    assertEqual ("absent read code " ++ show t) CKR_ATTRIBUTE_TYPE_INVALID (rejCode rej)
    pure Nothing
  Execute _ _ -> assertFailure "read must not execute" >> undefined

-- | Import templates paired with the value each key type's attribute
-- table defines, for every key type that has a @CKA_VALUE@.
rawValueImports :: IO [(String, [(AttributeType, AttributeValue)], ByteString)]
rawValueImports = do
  mldsa <- mapM (\(tag, _, _) -> do
    (oid, pub, seed, sk, _) <- loadMldsaHalves tag
    pure [ ("mldsa-priv-" ++ tag, mldsaPrivTmpl oid sk, sk)
         , ("mldsa-seed-priv-" ++ tag, mldsaPrivTmpl oid sk ++ [(AttrSeed, ValBytes seed)], sk)
         , ("mldsa-pub-" ++ tag, mldsaPubTmpl oid pub, pub)
         ]) mldsaOids
  mlkem <- mapM (\(tag, _, _) -> do
    (oid, ek, seed, dk, _) <- loadMlkemHalves tag
    pure [ ("mlkem-priv-" ++ tag, mlkemPrivTmpl oid dk, dk)
         , ("mlkem-seed-priv-" ++ tag, mlkemPrivTmpl oid dk ++ [(AttrSeed, ValBytes seed)], dk)
         , ("mlkem-pub-" ++ tag, mlkemPubTmpl oid ek, ek)
         ]) mlkemOids
  (ckp, _, slhRaw) <- loadSlhdsaHalves "sha2-128s"
  let slhPub = BS.drop 32 slhRaw
      set t v = map (\(t', v') -> (t', if t' == t then ValBytes v else v'))
  pure $ concat mldsa ++ concat mlkem ++
    [ ("ec-priv", ecPrivTmpl, ecScalar)
    , ("ed25519-priv", eddsaPrivTmpl, ed19Seed)
    , ("ed448-priv", set AttrEcParams ed48Oid (set AttrValue ed48Seed eddsaPrivTmpl), ed48Seed)
    , ("x25519-priv", xdhPrivTmpl, x19Scalar)
    , ("x448-priv", set AttrEcParams x48Oid (set AttrValue x48Scalar xdhPrivTmpl), x48Scalar)
    -- Integers read back without leading zero octets.
    , ("dsa-priv", dsaPrivTmpl, BS.dropWhile (== 0) dsaX)
    , ("dh-priv", dhPrivTmpl, dhX)
    , ("x942-priv", dhX942PrivTmpl, dhQX)
    , ("slhdsa-priv", slhdsaPrivTmpl (fromIntegral ckp) slhRaw, slhRaw)
    , ("slhdsa-pub",
        [ (AttrClass, ValULong ckoPublicKey)
        , (AttrKeyType, ValULong ckkSlhDsa)
        , (AttrToken, ValBool False)
        , (AttrParameterSet, ValULong (fromIntegral ckp))
        , (AttrValue, ValBytes slhPub)
        ], slhPub)
    ]

-- | An import reads back the value it was given, a find by that value
-- hits, and a copy may restate it without changing the stored key.
-- Sealing still wins over the conversion.
caseRawValueReads :: IO ()
caseRawValueReads = do
  m0 <- seedModel
  st <- getSession m0
  imports <- rawValueImports
  mapM_ (\(label, tmpl, raw) -> do
    (m1, h, attrs) <- doCreate m0 st (tmpl ++ [(AttrExtractable, ValBool True)])
    got <- readAttr m1 st h AttrValue
    assertBool ("reads the raw value: " ++ label) (got == Just (ValBytes raw))
    hits <- doFind m1 st [(AttrValue, ValBytes raw)]
    assertEqual ("find by the raw value: " ++ label) [h] hits
    (m2, h2) <- doCopy m1 st h [(AttrValue, ValBytes raw)]
    assertBool ("copy keeps the stored key: " ++ label)
      (fmap (Map.lookup AttrValue . osAttrs) (resolveHandle m2 h2)
        == Just (Map.lookup AttrValue attrs))
    if lookup AttrClass tmpl == Just (ValULong ckoPrivateKey)
      then do
        (m3, hS, _) <- doCreate m0 st
          (tmpl ++ [(AttrSensitive, ValBool True), (AttrExtractable, ValBool True)])
        expectReject CKR_ATTRIBUTE_SENSITIVE (planGetAttributes m3 st hS [AttrValue])
      else pure ()) imports

-- | Generated and unwrapped keys, and objects in existing stores,
-- hold the DER the provider emits; those forms convert too.
caseRawValueOfStoredDer :: IO ()
caseRawValueOfStoredDer = do
  mldsa <- mapM (\(tag, _, _) -> do
    (_, pub, _, sk, pubDer) <- loadMldsaHalves tag
    privDer <- BS.readFile ("tests/fixtures/mldsa" ++ tag ++ "-priv.der")
    pure [ (ckoPrivateKey, ckkMlDsa, privDer, sk), (ckoPublicKey, ckkMlDsa, pubDer, pub) ])
    mldsaOids
  mlkem <- mapM (\(tag, _, _) -> do
    (_, ek, _, dk, pubDer) <- loadMlkemHalves tag
    privDer <- BS.readFile ("tests/fixtures/mlkem" ++ tag ++ "-priv.der")
    pure [ (ckoPrivateKey, ckkMlKem, privDer, dk), (ckoPublicKey, ckkMlKem, pubDer, ek) ])
    mlkemOids
  (_, _, slhRaw) <- loadSlhdsaHalves "shake-256f"
  slhPriv <- BS.readFile "tests/fixtures/slhdsa-shake-256f-priv.der"
  slhPub <- BS.readFile "tests/fixtures/slhdsa-shake-256f-pub.der"
  let view cls kty der = Map.lookup AttrValue (readView (Map.fromList
        [ (AttrClass, ValULong cls), (AttrKeyType, ValULong kty)
        , (AttrValue, ValBytes der) ]))
      ecScalarOf = BS.replicate 32 0x51
      ecPkcs8 = hex "308187020100301306072a8648ce3d020106082a8648ce3d030107046d306b0201010420"
        <> ecScalarOf <> hex "a14403420004" <> BS.replicate 64 0x52
  mapM_ (\(cls, kty, der, raw) ->
    assertBool ("raw value of class " ++ show cls ++ " type " ++ show kty)
      (view cls kty der == Just (ValBytes raw)))
    (concat mldsa ++ concat mlkem ++
    [ (ckoPrivateKey, ckkEc, pubPrivSec1P256, ecScalarOf)
    , (ckoPrivateKey, ckkEc, ecPkcs8, ecScalarOf)
    , (ckoPrivateKey, ckkSlhDsa, slhPriv, slhRaw)
    , (ckoPublicKey, ckkSlhDsa, slhPub, BS.drop 64 slhRaw)
    ])
  -- Secret keys and other classes keep their bytes, DER-looking or not.
  assertEqual "secret value untouched" (Just (ValBytes ed19P8Gold))
    (view ckoSecretKey ckkAes ed19P8Gold)
  -- A PKCS#8 that carries only the seed has no key value to report.
  assertEqual "seed-only PKCS#8 has no value" Nothing
    (view ckoPrivateKey ckkMlDsa
      (hex "3034020100300b06096086480165030403110422" <> hex "8020" <> BS.replicate 32 7))

-- | Key types whose attribute tables define no @CKA_VALUE@ report it
-- as absent and never match on the DER the engine keeps.
caseNoValueAttribute :: IO ()
caseNoValueAttribute = do
  m0 <- seedModel
  st <- getSession m0
  mapM_ (\(label, tmpl) -> do
    (m1, h, attrs) <- doCreate m0 st (tmpl ++ [(AttrExtractable, ValBool True)])
    got <- readAttr m1 st h AttrValue
    assertEqual ("no value: " ++ label) Nothing got
    der <- storedValue attrs
    hits <- doFind m1 st [(AttrValue, ValBytes der)]
    assertEqual ("stored DER never matches: " ++ label) [] hits
    expectReject CKR_ATTRIBUTE_READ_ONLY
      (planCopyObject m1 st h [(AttrValue, ValBytes der)]))
    [ ("rsa-pub", rsaPubTmpl)
    , ("rsa-priv", rsaPrivTmpl)
    , ("ec-pub", ecPubTmpl)
    , ("edwards-pub", eddsaPubTmpl)
    , ("montgomery-pub", xdhPubTmpl)
    ]

-- | Run the engine check a template needs, then plan it: the two
-- steps of C_CreateObject.
checkedCreate :: BackendEnv OpenSSL4 -> Model -> SessionState
  -> [(AttributeType, AttributeValue)] -> IO PlanResult
checkedCreate env m st tmpl =
  either Reject (planCreateObject m st) <$> checkImportedKey env tmpl

-- | Private templates of every seeded parameter set: label, template
-- without seed, the seed, and the expanded value.
seededImports :: IO [(String, [(AttributeType, AttributeValue)], ByteString, ByteString)]
seededImports = do
  dsa <- mapM (\(tag, _, _) -> do
    (oid, _, seed, sk, _) <- loadMldsaHalves tag
    pure ("ML-DSA-" ++ tag, mldsaPrivTmpl oid sk, seed, sk)) mldsaOids
  kem <- mapM (\(tag, _, _) -> do
    (oid, _, seed, dk, _) <- loadMlkemHalves tag
    pure ("ML-KEM-" ++ tag, mlkemPrivTmpl oid dk, seed, dk)) mlkemOids
  pure (dsa ++ kem)

-- | A seed next to a value must expand to that value; otherwise one
-- object would hold two different keys. A wrong length is a bad
-- attribute value. A value without a seed needs no check.
caseSeedMatchesValue :: IO ()
caseSeedMatchesValue = withRealEnv $ \env -> do
  m0 <- seedModel
  st <- getSession m0
  imports <- seededImports
  mapM_ (\(label, tmpl, seed, _) -> do
    let withSeed s = tmpl ++ [(AttrSeed, ValBytes s)]
        foreignSeed = BS.map complement seed
    expectCreated env (label ++ ": matching seed") =<< checkedCreate env m0 st (withSeed seed)
    expectCreated env (label ++ ": no seed") =<< checkedCreate env m0 st tmpl
    foreignOne <- checkedCreate env m0 st (withSeed foreignSeed)
    settled <- case foreignOne of
      Immediate c -> settleComputed env (pcDelta c)
      _ -> assertFailure (label ++ ": the plan takes any seed of the right length") >> undefined
    case settled of
      Left (FaultKeySeed _) -> pure ()
      _ -> assertFailure (label ++ ": a foreign seed was stored")
    mapM_ (\s -> expectReject CKR_ATTRIBUTE_VALUE_INVALID
        =<< checkedCreate env m0 st (withSeed s))
      [BS.empty, BS.drop 1 seed, seed <> "\0"]) imports
  where
    expectCreated env label res = case res of
      Immediate c -> do
        assertEqual label CKR_OK (pcCode c)
        kept <- settleComputed env (pcDelta c)
        assertBool (label ++ ": stored") (isRight kept)
      Reject rej -> assertFailure (label ++ ": refused " ++ show (rejCode rej))
      Execute _ _ -> assertFailure (label ++ ": must not execute")

-- | An engine that cannot answer, here because it is closed, says nothing
-- about a key: it is not stored, and the fault keeps the engine's error.
caseUncheckedKeyIsNotStored :: IO ()
caseUncheckedKeyIsNotStored = do
  m0 <- seedModel
  st <- getSession m0
  (closed, imports) <- withRealEnv $ \env -> do
    imports <- seededImports
    planned <- mapM (\(label, tmpl, seed, _) -> mapM (\(what, t) ->
        (,) (label ++ what) <$> checkedCreate env m0 st t)
      [ (" with its seed", tmpl ++ [(AttrSeed, ValBytes seed)])
      , (" with a foreign seed", tmpl ++ [(AttrSeed, ValBytes (BS.map complement seed))])
      , (" without a seed", tmpl) ]) imports
    aes <- checkedCreate env m0 st
      [ (AttrClass, ValULong 4), (AttrKeyType, ValULong 0x1f), (AttrValue, ValBytes (BS.replicate 16 0))
      , (AttrCheckValue, ValBytes (BS.pack [0x66, 0xe9, 0x4b])) ]
    pure (env, ("AES with its check value", aes) : concat planned)
  mapM_ (\(label, res) -> case res of
    Immediate c -> do
      settled <- settleComputed closed (pcDelta c)
      case settled of
        Left (FaultEngine _) -> pure ()
        Left other -> assertFailure (label ++ ": " ++ show other)
        Right _ -> assertFailure (label ++ ": stored")
    _ -> assertFailure (label ++ ": no plan")) imports
  -- A read does not say that the key has no check value.
  let aesKey = ObjectState
        { osId = ObjectId 1, osRevision = Revision 0, osOwner = Nothing, osSlot = ssSlot st
        , osAttrs = Map.fromList [ (AttrClass, ValULong 4), (AttrKeyType, ValULong 0x1f)
            , (AttrValue, ValBytes (BS.replicate 16 0)) ] }
  filled <- fillComputed closed [AttrCheckValue] aesKey
  assertBool "the read keeps the error" (isLeft filled)

-- | A seed without a value stores the same object as the seed next
-- to its expanded value. SLH-DSA defines no seed import, so it still
-- needs the value.
caseSeedOnlyImport :: IO ()
caseSeedOnlyImport = withRealEnv $ \env -> do
  m0 <- seedModel
  st <- getSession m0
  imports <- seededImports
  mapM_ (\(label, tmpl, seed, value) -> do
    let noValue = filter ((/= AttrValue) . fst) tmpl
        seedOnly = noValue ++ [(AttrSeed, ValBytes seed)]
    res <- checkedCreate env m0 st seedOnly
    attrs <- case res of
      Immediate c -> case pcDelta c of
        StateDelta (DeltaCreateObjectFull _ stored _ _ : _) -> pure stored
        _ -> assertFailure (label ++ ": no object created") >> undefined
      Reject rej -> assertFailure (label ++ ": refused " ++ show (rejReasons rej)) >> undefined
      Execute _ _ -> assertFailure (label ++ ": must not execute") >> undefined
    assertBool (label ++ ": value reads back")
      (Map.lookup AttrValue (readView attrs) == Just (ValBytes value))
    (_, _, both) <- doCreate m0 st (tmpl ++ [(AttrSeed, ValBytes seed)])
    assertBool (label ++ ": same object as seed plus value") (attrs == both)
    expectReject CKR_ATTRIBUTE_VALUE_INVALID =<< checkedCreate env m0 st
      (noValue ++ [(AttrSeed, ValBytes (BS.drop 1 seed))])
    expectReject CKR_TEMPLATE_INCOMPLETE =<< checkedCreate env m0 st noValue) imports
  (ckp, _, slhRaw) <- loadSlhdsaHalves "sha2-128s"
  expectReject CKR_TEMPLATE_INCONSISTENT =<< checkedCreate env m0 st
    (filter ((/= AttrValue) . fst) (slhdsaPrivTmpl (fromIntegral ckp) slhRaw)
      ++ [(AttrSeed, ValBytes (BS.take 48 slhRaw))])

-- | A public point must lie on its curve: checked for every served
-- Weierstrass and Edwards curve with the public key of scalar 1 and
-- a point one bit away. Every X25519/X448 value of the right width
-- is a valid u-coordinate, so those stay accepted.
caseOffCurvePoints :: IO ()
caseOffCurvePoints = withRealEnv $ \env -> do
  m0 <- seedModel
  st <- getSession m0
  let set t v = map (\(t', v') -> (t', if t' == t then ValBytes v else v'))
      create tmpl = checkedCreate env m0 st tmpl
      onCurve label res = case res of
        Immediate c -> assertEqual (label ++ " on curve") CKR_OK (pcCode c)
        Reject rej -> assertFailure (label ++ " on curve: " ++ show (rejReasons rej))
        Execute _ _ -> assertFailure (label ++ ": must not execute")
      offCurve label res = case res of
        Reject rej -> assertEqual (label ++ " off curve") CKR_ATTRIBUTE_VALUE_INVALID (rejCode rej)
        _ -> assertFailure (label ++ " off curve: accepted")
      flipLast p = BS.init p <> BS.singleton (complement (BS.last p))
  mapM_ (\(name, oid, _, orderW) -> do
    let scalar = BS.replicate (orderW - 1) 0 <> BS.singleton 1
        label = BS8.unpack name
    r <- pubFromPriv env (KeyDer (ecPrivateDer oid scalar))
    point <- case r of
      EngineOk spki | Just p <- spkiPoint spki -> pure p
      other -> assertFailure (label ++ ": no public key: " ++ show other) >> undefined
    let tmpl p = set AttrEcParams oid (set AttrEcPoint (derOctet p) ecPubTmpl)
    onCurve label =<< create (tmpl point)
    offCurve label =<< create (tmpl (flipLast point))) curveTable
  mapM_ (\(name, oid, w, _) -> do
    let label = BS8.unpack name
        tmpl p = set AttrEcParams oid (set AttrEcPoint p eddsaPubTmpl)
    -- Public keys of several seeds cover both signs of x.
    mapM_ (\b -> do
      r <- pubFromPriv env (KeyDer (octetPkcs8Der oid (BS.replicate w b)))
      case r of
        EngineOk spki | Just (_, p) <- eddsaSpkiFields spki -> onCurve label =<< create (tmpl p)
        other -> assertFailure (label ++ ": no public key: " ++ show other)) [1 .. 8]
    -- y = 2 has no matching x on either curve; all-ones exceeds the field.
    mapM_ (\p -> offCurve label =<< create (tmpl p))
      [BS.singleton 2 <> BS.replicate (w - 1) 0, BS.replicate w 0xff]) edwardsTable
  onCurve "X25519" =<< create xdhPubTmpl
  onCurve "X25519" =<< create (set AttrEcPoint (BS.singleton 2 <> BS.replicate 31 0) xdhPubTmpl)

-- | A public or private object needs an asymmetric key type.
caseClassTypePairs :: IO ()
caseClassTypePairs = do
  m0 <- seedModel
  st <- getSession m0
  mapM_ (\(cls, kty) ->
    expectReject CKR_TEMPLATE_INCONSISTENT (planCreateObject m0 st
      [ (AttrClass, ValULong cls), (AttrKeyType, ValULong kty)
      , (AttrToken, ValBool False), (AttrValue, ValBytes (BS.replicate 16 7)) ]))
    [ (cls, kty) | cls <- [ckoPublicKey, ckoPrivateKey]
    , kty <- filter (not . isAsymmetricKeyType)
        [k | k <- [0 .. 0x80], isJust (keyTypeNameById k)] ]

caseReadFindAgreement :: IO ()
caseReadFindAgreement = do
  m0 <- seedModel
  st <- getSession m0
  (m1, hDh, _) <- doCreate m0 st dhPubTmpl
  (m2, hDsa, _) <- doCreate m1 st dsaPubTmpl
  (m3, hQ, _) <- doCreate m2 st dhX942PubTmpl
  (m4, hRsa, _) <- doCreate m3 st rsaPubTmpl
  (m5, hEc, _) <- doCreate m4 st ecPubTmpl
  let readOne h t = case planGetAttributes m5 st h [t] of
        Immediate c -> case pcOutputs c of
          [o] -> pure (decodeValue t (outBytes o))
          _ -> assertFailure "read outputs arity" >> undefined
        Reject rej -> assertFailure ("read rejected: " ++ show (rejCode rej)) >> undefined
        Execute _ _ -> assertFailure "read must not execute" >> undefined
      check h kty t label = do
        mv <- readOne h t
        case mv of
          Nothing -> assertFailure ("unreadable: " ++ label) >> undefined
          Just v -> do
            hits <- doFind m5 st
              [ (AttrClass, ValULong ckoPublicKey)
              , (AttrKeyType, ValULong kty)
              , (t, v)
              ]
            assertEqual ("find agrees with read: " ++ label) [h] hits
  check hDh ckkDh AttrValue "dh-value"
  check hDsa ckkDsa AttrValue "dsa-value"
  check hQ ckkX9_42Dh AttrValue "x942-value"
  check hRsa ckkRsa AttrModulus "rsa-modulus"
  check hEc ckkEc AttrEcParams "ec-params"
  -- FFI-codec leg: a pub-from-priv EC key stores the curve OID.
  -- The read-back params travel the C-ABI encoding path
  -- (canonical bytes to wire, wire to template value) and the
  -- read-back bytes still find the object. A fresh model keeps
  -- the exact-hit assertion free of the P-256 fixture above.
  d0 <- seedModel >>= loginUser
  stD <- getSession d0
  let oid = hex "06082a8648ce3d030107"
      point = BS.pack (0x04 : [1 .. 64])
      spki = ecPublicDer oid point
      privT =
        [ (AttrClass, ValULong ckoPrivateKey)
        , (AttrKeyType, ValULong ckkEc)
        , (AttrToken, ValBool False)
        ]
      tmpl =
        [ (AttrClass, ValULong ckoPublicKey)
        , (AttrKeyType, ValULong ckkEc)
        , (AttrToken, ValBool False)
        ]
      blob = encodeDeriveParams BS.empty [tmpl]
  (d1, privH) <- plantKey d0 stD privT pubPrivSec1P256
  case planDerive d1 stD pubPrivMech privH blob of
    KeyEffect pw _fx -> do
      c <- finishCommit d1 stD pw (GotBytes spki) 1
      h <- handleOf (pcOutputs c !! 0)
      d2 <- expectRight (publishDelta d1 (pcDelta c))
      Just ost <- pure (resolveHandle d2 h)
      assertEqual "derived params stored stay OID"
        (Just (ValBytes oid)) (Map.lookup AttrEcParams (osAttrs ost))
      canon <- case planGetAttributes d2 stD h [AttrEcParams] of
        Immediate pc -> case pcOutputs pc of
          [o] -> pure (outBytes o)
          _ -> assertFailure "params read outputs arity" >> undefined
        Reject rej -> assertFailure ("params read rejected: " ++ show (rejCode rej)) >> undefined
        Execute _ _ -> assertFailure "params read must not execute" >> undefined
      wire <- case nativeFromCanonical AttrEcParams canon of
        Just w -> pure w
        Nothing -> assertFailure "params wire undecodable" >> undefined
      assertEqual "derived params wire stays the OID" oid wire
      tmplVal <- case decodeNativeValue AttrEcParams wire of
        Just v -> pure v
        Nothing -> assertFailure "params template undecodable" >> undefined
      assertEqual "derived params template decodes to the curve name"
        (ValBytes "P-256") tmplVal
      hits <- doFind d2 stD
        [ (AttrClass, ValULong ckoPublicKey)
        , (AttrKeyType, ValULong ckkEc)
        , (AttrEcParams, tmplVal)
        ]
      assertEqual "derived find by read-back params hits" [h] hits
    other -> assertFailure ("pubpriv plan is not an effect: " ++ show other)

caseViewNamesAllCurves :: IO ()
caseViewNamesAllCurves = do
  -- Every served curve OID reads as its engine name through the
  -- shared view, in step with the FFI wire decoder; stored names
  -- and foreign OIDs pass through untouched. The per-table
  -- agreement tests pin the table contents against hardcoded
  -- vectors; this pins the view coverage over the tables.
  let entries = [(name, oid) | (name, oid, _, _) <- curveTable]
        ++ [(name, oid) | (name, oid, _, _) <- edwardsTable]
        ++ [(name, oid) | (name, oid, _) <- montgomeryTable]
      stored params = Map.fromList
        [ (AttrClass, ValULong ckoPublicKey)
        , (AttrKeyType, ValULong ckkEc)
        , (AttrEcParams, params)
        ]
  assertBool "served curves non-empty" (not (null entries))
  mapM_ (\(name, oid) -> do
    assertEqual ("view names " ++ BS8.unpack name)
      (Just (ValBytes name))
      (Map.lookup AttrEcParams (readView (stored (ValBytes oid))))
    assertEqual ("ffi names " ++ BS8.unpack name)
      name (ecParamsFromWire oid)
    assertEqual ("view keeps stored name " ++ BS8.unpack name)
      (Just (ValBytes name))
      (Map.lookup AttrEcParams (readView (stored (ValBytes name))))
    ) entries
  let foreignOid = hex "06012a"
  assertEqual "view keeps a foreign OID"
    (Just (ValBytes foreignOid))
    (Map.lookup AttrEcParams (readView (stored (ValBytes foreignOid))))
  assertEqual "view keeps a non-bytes shape"
    (Just (ValULong 7))
    (Map.lookup AttrEcParams (readView (stored (ValULong 7))))

caseViewForFindAgreement :: IO ()
caseViewForFindAgreement = do
  -- The conditional find view agrees with the full read view on
  -- every named attribute, over every projection-affected shape
  -- (exhaustive over the named-attribute subsets, so the property
  -- holds by enumeration, not sampling); unnamed projections stay
  -- skipped, pinning the find fast path.
  let oid = hex "06082a8648ce3d030107"
      pub kty rest = Map.fromList
        ([ (AttrClass, ValULong ckoPublicKey)
         , (AttrKeyType, ValULong kty)
         ] ++ rest)
      fixtures =
        [ ("dh", pub ckkDh [(AttrValue, ValBytes dhSpkiGold)])
        , ("dsa", pub ckkDsa [(AttrValue, ValBytes dsaSpkiGold)])
        , ("x942", pub ckkX9_42Dh [(AttrValue, ValBytes dhQSpkiGold)])
        , ("rsa", pub ckkRsa [(AttrModulus, ValBytes rsaN)])
        , ("ec-name", pub ckkEc [(AttrEcParams, ValBytes "P-256")])
        , ("ec-oid", pub ckkEc [(AttrEcParams, ValBytes oid)])
        , ("ec-priv-oid", Map.fromList
            [ (AttrClass, ValULong ckoPrivateKey)
            , (AttrKeyType, ValULong ckkEc)
            , (AttrEcParams, ValBytes oid)
            ])
        ]
      subsets = [[], [AttrValue], [AttrEcParams], [AttrValue, AttrEcParams]]
  mapM_ (\(label, attrs) -> mapM_ (\names ->
    mapM_ (\t -> assertEqual
      ("view agrees: " ++ label ++ " " ++ show t)
      (Map.lookup t (readView attrs))
      (Map.lookup t (viewForFind (Set.fromList names) attrs)))
    names) subsets) fixtures
  let dhAttrs = Map.fromList
        [ (AttrClass, ValULong ckoPublicKey)
        , (AttrKeyType, ValULong ckkDh)
        , (AttrValue, ValBytes dhSpkiGold)
        ]
      ecOidAttrs = Map.fromList
        [ (AttrClass, ValULong ckoPublicKey)
        , (AttrKeyType, ValULong ckkEc)
        , (AttrEcParams, ValBytes oid)
        ]
  assertEqual "value stays stored when unnamed"
    (Just (ValBytes dhSpkiGold))
    (Map.lookup AttrValue (viewForFind Set.empty dhAttrs))
  assertEqual "params stay stored when unnamed"
    (Just (ValBytes oid))
    (Map.lookup AttrEcParams (viewForFind Set.empty ecOidAttrs))
  assertEqual "value projects when named"
    (Map.lookup AttrValue (readView dhAttrs))
    (Map.lookup AttrValue (viewForFind (Set.singleton AttrValue) dhAttrs))

-- | Edwards fixtures: CLI-generated Ed25519/Ed448 keys (pinned
-- @openssl genpkey@); the DER goldens are openssl-emitted bytes,
-- so golden equality is an independent cross-check of the
-- assembly, not self-agreement.
ed19Oid :: ByteString
ed19Oid = hex "06032b6570"

ed19Point :: ByteString
ed19Point = hex $ concat
  ["e3066819aa9f7d91c3c4ebad5584adeef588d8a1cbf2a09a8081d41cc5183402"
  ]

ed19Seed :: ByteString
ed19Seed = hex $ concat
  ["e48c12f6fd3bd16c24e972eab3910d1053a23f9db0113d10d0835223f638dd05"
  ]

ed19P8Gold :: ByteString
ed19P8Gold = hex $ concat
  ["302e020100300506032b657004220420e48c12f6fd3bd16c24e972eab3910d1053a23f9db0113d10d0835223f638dd05"
  ]

ed48Oid :: ByteString
ed48Oid = hex "06032b6571"

ed48Point :: ByteString
ed48Point = hex $ concat
  ["86328bf04c3d241a0f05968cee630c68cdd2e2378a2f63e01ec215a661c7f83dddfddc788c1102a2529c68b8d3c0155e"
  ,"c9e263561e2545d280"
  ]

ed48Seed :: ByteString
ed48Seed = hex $ concat
  ["8217a8d0ea3724199e10d866da9b2f582ce7c9a8aa37ad7763df96d48c210c1c3ef3fe87ad7ce40306f70747dfee39a7"
  ,"99cd1a0ecb1481f9e1"
  ]

ed48SpkiGold :: ByteString
ed48SpkiGold = hex $ concat
  ["3043300506032b6571033a0086328bf04c3d241a0f05968cee630c68cdd2e2378a2f63e01ec215a661c7f83dddfddc78"
  ,"8c1102a2529c68b8d3c0155ec9e263561e2545d280"
  ]

ed48P8Gold :: ByteString
ed48P8Gold = hex $ concat
  ["3047020100300506032b6571043b04398217a8d0ea3724199e10d866da9b2f582ce7c9a8aa37ad7763df96d48c210c1c"
  ,"3ef3fe87ad7ce40306f70747dfee39a799cd1a0ecb1481f9e1"
  ]

eddsaPrivTmpl :: [(AttributeType, AttributeValue)]
eddsaPrivTmpl =
  [ (AttrClass, ValULong ckoPrivateKey)
  , (AttrKeyType, ValULong ckkEcEdwards)
  , (AttrToken, ValBool False)
  , (AttrEcParams, ValBytes ed19Oid)
  , (AttrValue, ValBytes ed19Seed)
  ]

eddsaPubTmpl :: [(AttributeType, AttributeValue)]
eddsaPubTmpl =
  [ (AttrClass, ValULong ckoPublicKey)
  , (AttrKeyType, ValULong ckkEcEdwards)
  , (AttrToken, ValBool False)
  , (AttrEcParams, ValBytes ed19Oid)
  , (AttrEcPoint, ValBytes ed19Point)
  ]

caseEddsaDerGoldens :: IO ()
caseEddsaDerGoldens = do
  assertEqual "Ed25519 SPKI golden" ed19SpkiGold
    (bareSpkiDer ed19Oid ed19Point)
  assertEqual "Ed448 SPKI golden" ed48SpkiGold
    (bareSpkiDer ed48Oid ed48Point)
  assertEqual "Ed25519 PKCS#8 golden" ed19P8Gold
    (octetPkcs8Der ed19Oid ed19Seed)
  assertEqual "Ed448 PKCS#8 golden" ed48P8Gold
    (octetPkcs8Der ed48Oid ed48Seed)
  assertEqual "table rows" [("Ed25519", ed19Oid, 32, 64), ("Ed448", ed48Oid, 57, 114)]
    edwardsTable
  assertEqual "Ed25519 widths" (Just (32, 64)) (edwardsWidthsOfParams ed19Oid)
  assertEqual "Ed448 widths" (Just (57, 114)) (edwardsWidthsOfParams ed48Oid)
  assertEqual "P-256 has no Edwards widths" Nothing
    (edwardsWidthsOfParams (hex "06082a8648ce3d030107"))
  assertEqual "garbage has no Edwards widths" Nothing
    (edwardsWidthsOfParams "nope")
  -- Point unwrap: raw RFC 8032 bytes pass through; a DER OCTET
  -- STRING wrapper unwraps; widths are enforced either way.
  assertEqual "raw point passes" (Just ed19Point)
    (unwrapRawPoint 32 ed19Point)
  assertEqual "wrapped point unwraps" (Just ed19Point)
    (unwrapRawPoint 32 (BS.pack [0x04, 0x20] <> ed19Point))
  assertEqual "wrapped Ed448 unwraps" (Just ed48Point)
    (unwrapRawPoint 57 (BS.pack [0x04, 0x39] <> ed48Point))
  assertEqual "short raw refuses" Nothing
    (unwrapRawPoint 32 (BS.take 31 ed19Point))
  assertEqual "long raw refuses" Nothing
    (unwrapRawPoint 32 (ed19Point <> BS.singleton 0x00))
  assertEqual "wrong-width wrap refuses" Nothing
    (unwrapRawPoint 32 (BS.pack [0x04, 0x39] <> ed48Point))
  assertEqual "truncated wrap refuses" Nothing
    (unwrapRawPoint 32 (BS.pack [0x04, 0x20] <> BS.take 31 ed19Point))
  assertEqual "garbage refuses" Nothing
    (unwrapRawPoint 32 "nope")

caseEddsaDerReaders :: IO ()
caseEddsaDerReaders = do
  -- The openssl-emitted goldens parse back to the fixture
  -- components (independent cross-check of the
  -- keygen-stamping readers).
  assertEqual "Ed25519 SPKI fields" (Just (ed19Oid, ed19Point))
    (eddsaSpkiFields ed19SpkiGold)
  assertEqual "Ed448 SPKI fields" (Just (ed48Oid, ed48Point))
    (eddsaSpkiFields ed48SpkiGold)
  assertEqual "Ed25519 PKCS#8 fields" (Just (ed19Oid, ed19Seed))
    (eddsaPkcs8Fields ed19P8Gold)
  assertEqual "Ed448 PKCS#8 fields" (Just (ed48Oid, ed48Seed))
    (eddsaPkcs8Fields ed48P8Gold)
  -- Malformed input refuses.
  assertEqual "truncated SPKI" Nothing
    (eddsaSpkiFields (BS.take (BS.length ed19SpkiGold - 1) ed19SpkiGold))
  assertEqual "truncated PKCS#8" Nothing
    (eddsaPkcs8Fields (BS.take 10 ed19P8Gold))
  assertEqual "garbage SPKI" Nothing (eddsaSpkiFields "nope")
  assertEqual "garbage PKCS#8" Nothing (eddsaPkcs8Fields "nope")
  assertEqual "wrong tag" Nothing
    (eddsaSpkiFields (BS.cons 0x31 (BS.drop 1 ed19SpkiGold)))
  -- Foreign algorithms refuse (OID membership, not shape).
  assertEqual "EC SPKI refuses" Nothing (eddsaSpkiFields ecSpkiGold)
  assertEqual "DSA SPKI refuses" Nothing (eddsaSpkiFields dsaSpkiGold)

caseEddsaPrivate :: IO ()
caseEddsaPrivate = do
  m0 <- seedModel
  st <- getSession m0
  (_, _, attrs) <- doCreate m0 st eddsaPrivTmpl
  der <- storedValue attrs
  assertEqual "PKCS#8 golden" ed19P8Gold der
  assertEqual "params kept" (Just (ValBytes ed19Oid)) (Map.lookup AttrEcParams attrs)
  -- Engine-name params (the post-wire form) assemble identically.
  let named = map (\(t, v) -> if t == AttrEcParams then (t, ValBytes "Ed25519") else (t, v)) eddsaPrivTmpl
  (_, _, attrsN) <- doCreate m0 st named
  derN <- storedValue attrsN
  assertEqual "named-params PKCS#8 golden" ed19P8Gold derN

caseEddsaPublic :: IO ()
caseEddsaPublic = do
  m0 <- seedModel
  st <- getSession m0
  (_, _, attrs) <- doCreate m0 st eddsaPubTmpl
  der <- storedValue attrs
  assertEqual "SPKI golden" ed19SpkiGold der
  assertEqual "point kept" (Just (ValBytes ed19Point)) (Map.lookup AttrEcPoint attrs)
  -- A DER OCTET STRING wrapper around the point unwraps to the
  -- same golden (maximal coverage: some providers emit it).
  let wrapped = map (\(t, v) -> if t == AttrEcPoint
        then (t, ValBytes (BS.pack [0x04, 0x20] <> ed19Point)) else (t, v)) eddsaPubTmpl
  (_, _, attrsW) <- doCreate m0 st wrapped
  derW <- storedValue attrsW
  assertEqual "wrapped-point SPKI golden" ed19SpkiGold derW

casePartialEddsa :: IO ()
casePartialEddsa = do
  m0 <- seedModel
  st <- getSession m0
  let noParams = filter ((/= AttrEcParams) . fst) eddsaPrivTmpl
  expectReject CKR_TEMPLATE_INCOMPLETE (planCreateObject m0 st noParams)
  let noSeed = filter ((/= AttrValue) . fst) eddsaPrivTmpl
  expectReject CKR_TEMPLATE_INCOMPLETE (planCreateObject m0 st noSeed)
  let noPoint = filter ((/= AttrEcPoint) . fst) eddsaPubTmpl
  expectReject CKR_TEMPLATE_INCOMPLETE (planCreateObject m0 st noPoint)

caseBadEddsaValue :: IO ()
caseBadEddsaValue = do
  m0 <- seedModel
  st <- getSession m0
  let setT tmpl t v = (t, v) : filter ((/= t) . fst) tmpl
      p256 = hex "06082a8648ce3d030107"
  -- Off-width seed/point refuse invalid.
  expectReject CKR_ATTRIBUTE_VALUE_INVALID (planCreateObject m0 st
    (setT eddsaPrivTmpl AttrValue (ValBytes (BS.take 31 ed19Seed))))
  expectReject CKR_ATTRIBUTE_VALUE_INVALID (planCreateObject m0 st
    (setT eddsaPrivTmpl AttrValue (ValBytes (ed19Seed <> BS.singleton 0))))
  expectReject CKR_ATTRIBUTE_VALUE_INVALID (planCreateObject m0 st
    (setT eddsaPubTmpl AttrEcPoint (ValBytes (BS.take 31 ed19Point))))
  -- A foreign curve refuses CURVE_NOT_SUPPORTED (the EC precedent).
  expectReject CKR_CURVE_NOT_SUPPORTED (planCreateObject m0 st
    (setT eddsaPrivTmpl AttrEcParams (ValBytes p256)))
  expectReject CKR_CURVE_NOT_SUPPORTED (planCreateObject m0 st
    (setT eddsaPubTmpl AttrEcParams (ValBytes p256)))
  -- An explicit value next to public components contradicts.
  expectReject CKR_TEMPLATE_INCONSISTENT (planCreateObject m0 st
    (eddsaPubTmpl ++ [(AttrValue, ValBytes "x")]))

-- | The curveName form (a PrintableString) names the same curves as
-- the OIDs and passes the wire unchanged, both ways; other strings name
-- no curve.
caseCurveNameParams :: IO ()
caseCurveNameParams = do
  let printable t = BS.pack [0x13, fromIntegral (length t)] <> BS8.pack t
      oidOf p = edwardsOidOfParams p <|> montgomeryOidOfParams p
  mapM_ (\(curveName, name) -> do
      let form = printable curveName
      assertEqual (curveName ++ " in") form (ecParamsFromWire form)
      assertEqual (curveName ++ " out") form (ecParamsToWire form)
      assertEqual curveName (Just (BS8.pack name)) (curveNameOf form)
      assertBool (curveName ++ " has an OID") (isJust (oidOf form))
      assertEqual (curveName ++ " as OID") (oidOf (BS8.pack name)) (oidOf form))
    [ ("edwards25519", "Ed25519"), ("edwards448", "Ed448")
    , ("curve25519", "X25519"), ("curve448", "X448")
    ]
  mapM_ (\other -> do
      assertEqual "passes through" other (ecParamsFromWire other)
      assertEqual "names no curve" Nothing (oidOf other))
    [ printable "prime256v1", printable "curve25519x", BS8.pack "curve25519"
    , BS.pack [0x13, 0x0b] <> BS8.pack "curve25519" ]

caseEdwardsTableAgreement :: IO ()
caseEdwardsTableAgreement = do
  -- The core Edwards table and the FFI wire mapping agree both
  -- ways (the EC agreement precedent); anything else passes
  -- through untouched.
  let curves =
        [ ("Ed25519", "06032b6570", 32, 64)
        , ("Ed448", "06032b6571", 57, 114)
        ]
  mapM_ (\(name, oid, seedW, sigW) -> do
    assertEqual ("core resolves " ++ name) (Just (hex oid)) (edwardsOidOfParams (BS8.pack name))
    assertEqual ("core resolves DER " ++ name) (Just (hex oid)) (edwardsOidOfParams (hex oid))
    assertEqual ("core names " ++ name) (Just (BS8.pack name)) (edwardsNameOfOid (hex oid))
    assertEqual ("core widths " ++ name) (Just (seedW, sigW)) (edwardsWidthsOfParams (hex oid))
    assertEqual ("ffi emits " ++ name) (hex oid) (ecParamsToWire (BS8.pack name))
    assertEqual ("ffi parses " ++ name) (BS8.pack name) (ecParamsFromWire (hex oid))
    ) curves

casePartialRsa :: IO ()
casePartialRsa = do
  m0 <- seedModel
  st <- getSession m0
  let tmpl = filter ((/= AttrPrime1) . fst) rsaPrivTmpl
  expectReject CKR_TEMPLATE_INCOMPLETE (planCreateObject m0 st tmpl)

caseForeignCurve :: IO ()
caseForeignCurve = do
  m0 <- seedModel
  st <- getSession m0
  -- brainpoolP160r1 OID (DER): a real curve we do not execute
  -- (uncollected by the oracle, so outside the covered set).
  let foreignOid = hex "06092b2403030208010101"
      tmpl = (AttrEcParams, ValBytes foreignOid)
        : filter ((/= AttrEcParams) . fst) ecPubTmpl
  expectReject CKR_CURVE_NOT_SUPPORTED (planCreateObject m0 st tmpl)
  -- Bytes that name no curve at all, as C_GenerateKeyPair answers them.
  mapM_ (\bad -> expectReject CKR_DOMAIN_PARAMS_INVALID (planCreateObject m0 st
      ((AttrEcParams, ValBytes (hex bad))
        : filter ((/= AttrEcParams) . fst) ecPubTmpl)))
    [ "0600"              -- empty OID
    , "06092b24030302"    -- truncated OID
    , "3003020101"        -- explicit parameters
    , "13096e6f20737563686372" -- a curve name string
    , "0603ffffff"             -- an OID whose last number does not end
    , "06032b8001"             -- a number with a leading zero octet
    ]

caseBadPoint :: IO ()
caseBadPoint = do
  m0 <- seedModel
  st <- getSession m0
  let raw = BS.drop 2 ecPointWrapped
      bads =
        [ ("unwrapped", raw)
        , ("trailing garbage", ecPointWrapped <> "zz")
        , ("short body", BS.pack [0x04, 0x22] <> BS.pack [0x02] <> BS.replicate 32 0x11)
        , ("infinity", BS.pack [0x04, 0x01, 0x00])
        , ("empty", BS.empty)
        ]
  -- A whole point in the compressed form is a form that we do not
  -- serve, not a wrong value.
  expectReject CKR_TEMPLATE_INCONSISTENT (planCreateObject m0 st
    ((AttrEcPoint, ValBytes (BS.pack [0x04, 0x21, 0x02] <> BS.replicate 32 0x11))
      : filter ((/= AttrEcPoint) . fst) ecPubTmpl))
  mapM_ (\(label, point) -> do
    let tmpl = (AttrEcPoint, ValBytes point)
          : filter ((/= AttrEcPoint) . fst) ecPubTmpl
    case planCreateObject m0 st tmpl of
      Reject rej -> assertEqual ("bad point " ++ label) CKR_ATTRIBUTE_VALUE_INVALID (rejCode rej)
      Immediate _ -> assertFailure ("bad point accepted: " ++ label)
      Execute _ _ -> assertFailure ("bad point executed: " ++ label)
    ) bads
  -- The unwrapper agrees directly: garbage in, Nothing out.
  assertBool "unwrap rejects garbage" (unwrapEcPoint 32 "zz" == Nothing)
  assertBool "curve rejects garbage" (curveOidOfParams "P-999" == Nothing)

caseValueConflict :: IO ()
caseValueConflict = do
  m0 <- seedModel
  st <- getSession m0
  let tmpl = (AttrValue, ValBytes "opaque") : rsaPrivTmpl
  expectReject CKR_TEMPLATE_INCONSISTENT (planCreateObject m0 st tmpl)

caseSealedComponents :: IO ()
caseSealedComponents = do
  let attrs = Map.fromList
        [ (AttrSensitive, ValBool True)
        , (AttrModulus, ValBytes rsaN)
        , (AttrPrivateExponent, ValBytes rsaD)
        , (AttrPrime1, ValBytes rsaP)
        , (AttrValue, ValBytes rsaP8Gold)
        ]
      PartialReads code results = getAttributes attrs
        [AttrModulus, AttrPrivateExponent, AttrPrime1, AttrValue]
  assertEqual "sealed code" CKR_ATTRIBUTE_SENSITIVE code
  assertEqual "modulus readable"
    (Just (ResOk (ValBytes rsaN))) (lookup AttrModulus results)
  assertEqual "private exponent sealed"
    (Just ResSensitive) (lookup AttrPrivateExponent results)
  assertEqual "prime sealed"
    (Just ResSensitive) (lookup AttrPrime1 results)
  assertEqual "value sealed"
    (Just ResSensitive) (lookup AttrValue results)

caseCurveTableAgreement :: IO ()
caseCurveTableAgreement = do
  -- The core OID table and the FFI wire mapping agree both ways on
  -- all 22 oracle-collected curves (OID bytes verified against the
  -- oracle's own table); anything else passes through untouched.
  -- (name, DER OID hex, coordinate width, order width)
  let curves =
        [ ("P-256", "06082a8648ce3d030107", 32, 32)
        , ("P-384", "06052b81040022", 48, 48)
        , ("P-521", "06052b81040023", 66, 66)
        , ("secp160r1", "06052b81040008", 20, 21)
        , ("secp160r2", "06052b8104001e", 20, 21)
        , ("secp160k1", "06052b81040009", 20, 21)
        , ("secp192k1", "06052b8104001f", 24, 24)
        , ("secp192r1", "06082a8648ce3d030101", 24, 24)
        , ("secp224k1", "06052b81040020", 28, 29)
        , ("secp224r1", "06052b81040021", 28, 28)
        , ("secp256k1", "06052b8104000a", 32, 32)
        , ("brainpoolP224r1", "06092b2403030208010105", 28, 28)
        , ("brainpoolP256r1", "06092b2403030208010107", 32, 32)
        , ("brainpoolP320r1", "06092b2403030208010109", 40, 40)
        , ("brainpoolP384r1", "06092b240303020801010b", 48, 48)
        , ("brainpoolP512r1", "06092b240303020801010d", 64, 64)
        , ("sect283k1", "06052b81040010", 36, 36)
        , ("sect283r1", "06052b81040011", 36, 36)
        , ("sect409k1", "06052b81040024", 52, 51)
        , ("sect409r1", "06052b81040025", 52, 52)
        , ("sect571k1", "06052b81040026", 72, 72)
        , ("sect571r1", "06052b81040027", 72, 72)
        ]
  mapM_ (\(name, oid, width, orderW) -> do
    assertEqual ("core resolves " ++ name) (Just (hex oid)) (curveOidOfParams (BS8.pack name))
    assertEqual ("core resolves DER " ++ name) (Just (hex oid)) (curveOidOfParams (hex oid))
    assertEqual ("core width " ++ name) (Just width) (curveCoordLen (hex oid))
    assertEqual ("core order width " ++ name) (Just orderW) (curveOrderLen (hex oid))
    case curveOrderOfOid (hex oid) of
      Nothing -> assertFailure ("core order missing " ++ name)
      Just orderBytes -> do
        assertEqual ("order byte length " ++ name) orderW (BS.length orderBytes)
        case BS.uncons orderBytes of
          Just (top, _) -> assertBool ("order minimal " ++ name) (top /= 0)
          Nothing -> assertFailure ("order empty " ++ name)
    assertEqual ("ffi emits " ++ name) (hex oid) (ecParamsToWire (BS8.pack name))
    assertEqual ("ffi parses " ++ name) (BS8.pack name) (ecParamsFromWire (hex oid))
    ) curves
  -- Spot check against the independently transcribed OpenSSLSpec
  -- fixture (same SEC 2 value, different transcription).
  assertEqual "160r1 order matches engine fixture"
    (Just (hex "0100000000000000000001F4C8F927AED3CA752257"))
    (curveOrderOfOid (hex "06052b81040008"))

caseEcExecutes :: IO ()
caseEcExecutes = withRealEnv $ \env -> do
  m0 <- seedModel
  st <- getSession m0
  (m1, _, privAttrs) <- doCreate m0 st ecPrivTmpl
  privDer <- storedValue privAttrs
  (_, _, pubAttrs) <- doCreate m1 st ecPubTmpl
  pubDer <- storedValue pubAttrs
  let ecSpec = SigECDSA (EcSpec "P-256" "RAW") (Just D_SHA256)
  sres <- sign env ecSpec (KeyDer privDer) "import-msg"
  sig <- case sres of
    EngineOk s -> pure s
    EngineFail err -> assertFailure ("imported EC sign failed: " ++ show err) >> undefined
  assertEqual "raw signature length" 64 (BS.length sig)
  vres <- verify env ecSpec (KeyDer pubDer) "import-msg" sig
  case vres of
    EngineOk () -> pure ()
    EngineFail err -> assertFailure ("imported EC verify failed: " ++ show err)

caseRsaExecutes :: IO ()
caseRsaExecutes = withRealEnv $ \env -> do
  m0 <- seedModel
  st <- getSession m0
  (m1, _, privAttrs) <- doCreate m0 st rsaPrivTmpl
  privDer <- storedValue privAttrs
  (_, _, pubAttrs) <- doCreate m1 st rsaPubTmpl
  pubDer <- storedValue pubAttrs
  let rsaSpec = SigRSA_PKCS1v15 D_SHA256
  sres <- sign env rsaSpec (KeyDer privDer) "import-msg"
  sig <- case sres of
    EngineOk s -> pure s
    EngineFail err -> assertFailure ("imported RSA sign failed: " ++ show err) >> undefined
  vres <- verify env rsaSpec (KeyDer pubDer) "import-msg" sig
  case vres of
    EngineOk () -> pure ()
    EngineFail err -> assertFailure ("imported RSA verify failed: " ++ show err)

-- The rsaN/E/D/P/Q/Dp/Dq/Qinv blobs live in CertImportBattery.

ecScalar :: ByteString
ecScalar = hex $ concat
    [ "5bc5fc2e1cb344d11de202ea057cbfd5da5f9a9a54a83fda363e5742b044366c"
    ]

ecPointWrapped :: ByteString
ecPointWrapped = hex $ concat
    [ "044104a113ffac941b89a293f5bb308496c60f74732c92b5724a97191ba3f76d"
    , "afa9b00ba279852742b80f7e8bc51f7fd41b368d1c611c391a4abd0559ddf16b"
    , "63ee01"
    ]

rsaP8Gold :: ByteString
rsaP8Gold = hex $ concat
    [ "308204bd020100300d06092a864886f70d0101010500048204a7308204a30201"
    , "000282010100bf249542389ea0de381c11c04c7777e6c56106165ec581cc378e"
    , "6f9022cd2b4fefd66e575e7043004afef1e4916177cea097cef02d4f09de587d"
    , "869840cd75eca6adb70c19824f9a8a573c9ac337876cd2c490e6c5d69a686386"
    , "009d54d13f1b1be0a71055f23717d81bdc060c29d0ec7a6d8280a677ab92d65c"
    , "9b64981300e4a4eb60e4180189362c964ba3d55ca2db2d2998331ea0e87ab44d"
    , "577fe85337179f02cf8d71404b4f8bd99e4e3e636c45ceea91e7660165f35451"
    , "ee15fd44b42a5eee7552aaccc25737be7f3d43542a43cc46b39fb127608c5a05"
    , "5327d339855e838995295160067a417cc8c3095ee012bf078da33c71becae36b"
    , "9805c174f35702030100010282010002147aaaa8fabcedbe219165e22478ac62"
    , "6079befb92b2fa0f1960886a8088b9f5765966b4fde16a1ae6d1a8b6eb9f1b4e"
    , "0468e43f31f97daf167fef9f363d297144e4558adf855092b47bfc83d1a7b51c"
    , "f40ba449e9d9c34cb5f4181788b162f0f78db4854d934b91f6a25079ddbdf572"
    , "2847ea70cff8e62a540152e3bec2873598079bf1965083cca686d500ab2867c4"
    , "3db553dd2894a3014fa30814f58966b7f91e71b9c6928f41d22587daa3a939b4"
    , "09b9aeac3765404b0b3a890000c2e3480d90950529f73df1340f69cc8be3c69d"
    , "ef997524a3883cc618f51a81130842f094b95699d093acb3e8c59a9a65b96810"
    , "1f6220638265e398f8f65ba6363ca502818100f38edb79d7c425b930bee769f1"
    , "7aa3cc565f6e0a72b7fd0c734a0257960213f5c5c5d16887e80d0d8c9136daa8"
    , "55e26e38319f7cd5f454b875e9eff1c9a6dc88753a65d825d079d1fd9b8d1843"
    , "e250793279877e1db7bd932b09473a1973ce710f5179baf192a17052a66c5247"
    , "205bdad49fb48938b6590d5f2154820337498b02818100c8e8439d64764eaff4"
    , "f6bf45bc56df3280d3c5aeedae00f0099f3d169db75f3a0105900eef944f120f"
    , "0d49d63d623e07b6feafa043914bf8e4ae243a9f82b853dc1e347b262a250423"
    , "d1f53f097cdce6677813a277f8eca15b5a61acb08bbdc2042a0457492f09488a"
    , "b22936aa8e098798484a230f3c4d27294589d4c8a1bee502818017e28b9d804e"
    , "6910a73a21819f3fd2ae684e05819acc76517140f1c7db1b2b0ff02c3d240e27"
    , "f097c2903f1be4643fc765556079a295ca7528831f97cb99c488d14e3fcc99b0"
    , "bf319bb85476ebb95700fbb5355765dcae07afb1c23d6d5f91003f6b530fc53f"
    , "06fbf7ef0032756d33f4dae32a96466c83812f321a9281743b8f0281810080b9"
    , "00096a02bb2bd5e1fa6f2ddae32ab28bfd0eb54e555f766ac673251e062f5dd4"
    , "3896b93de6e3852d586fa1e8be21a747cb32fdd7ac3b8e195d310a5e70c79a32"
    , "e8213734ad7ed78c807ba112955e325127136396e3d606780438e6ecc1e9fb4d"
    , "0876fc76dc95d3f78e9c6dee8f80873b59f4d8a02436c124c2c8c8bb89590281"
    , "803cefd2574cbb2056d55f71c3fe82090a9797c6c038d1ef045e0373081801f4"
    , "e468f7822b9580bcd21aac3c601a330ca745978cd01761cbccf29201086defab"
    , "1f08ec5024b60b79ed839dbf43c9c35a07da5cf8163fc4c57a1e06b20378077d"
    , "abfb54e39d56bf2a4d478187829ec00236001f1503a903482246a21aac1c04ae"
    , "4f"
    ]

rsaSpkiGold :: ByteString
rsaSpkiGold = hex $ concat
    [ "30820122300d06092a864886f70d01010105000382010f003082010a02820101"
    , "00bf249542389ea0de381c11c04c7777e6c56106165ec581cc378e6f9022cd2b"
    , "4fefd66e575e7043004afef1e4916177cea097cef02d4f09de587d869840cd75"
    , "eca6adb70c19824f9a8a573c9ac337876cd2c490e6c5d69a686386009d54d13f"
    , "1b1be0a71055f23717d81bdc060c29d0ec7a6d8280a677ab92d65c9b64981300"
    , "e4a4eb60e4180189362c964ba3d55ca2db2d2998331ea0e87ab44d577fe85337"
    , "179f02cf8d71404b4f8bd99e4e3e636c45ceea91e7660165f35451ee15fd44b4"
    , "2a5eee7552aaccc25737be7f3d43542a43cc46b39fb127608c5a055327d33985"
    , "5e838995295160067a417cc8c3095ee012bf078da33c71becae36b9805c174f3"
    , "570203010001"
    ]

ecP8NoPubGold :: ByteString
ecP8NoPubGold = hex $ concat
    [ "3041020100301306072a8648ce3d020106082a8648ce3d030107042730250201"
    , "0104205bc5fc2e1cb344d11de202ea057cbfd5da5f9a9a54a83fda363e5742b0"
    , "44366c"
    ]

-- | A secret-class import carrying an asymmetric key type refuses
-- inconsistent (every served asymmetric type); a secret type with
-- the same shape still imports.
caseSecretRefusesAsymmetric :: IO ()
caseSecretRefusesAsymmetric = do
  m0 <- seedModel
  st <- getSession m0
  let mkTmpl kty =
        [ (AttrClass, ValULong ckoSecretKey)
        , (AttrKeyType, ValULong kty)
        , (AttrToken, ValBool False)
        , (AttrValue, ValBytes (BS.pack [0 .. 15]))
        ]
  mapM_ (\(tag, kty) ->
    case planCreateObject m0 st (mkTmpl kty) of
      Reject rej -> assertEqual ("reject code " ++ tag)
        CKR_TEMPLATE_INCONSISTENT (rejCode rej)
      Immediate _ -> assertFailure ("must reject, created: " ++ tag)
      Execute _ _ -> assertFailure ("must reject, executes: " ++ tag))
    [ ("RSA", ckkRsa)
    , ("EC", ckkEc)
    , ("DSA", ckkDsa)
    , ("DH", ckkDh)
    , ("X9.42 DH", ckkX9_42Dh)
    , ("EC Edwards", ckkEcEdwards)
    , ("EC Montgomery", ckkEcMontgomery)
    , ("ML-KEM", ckkMlKem)
    , ("ML-DSA", ckkMlDsa)
    , ("SLH-DSA", ckkSlhDsa)
    ]
  _ <- doCreate m0 st (mkTmpl ckkAes)
  pure ()

-- | A secret key without CKA_KEY_TYPE refuses CKR_TEMPLATE_INCOMPLETE
-- (PKCS#11 v3.2 common key attributes, footnote 1): the same template
-- with the type commits. Issue #95.
caseSecretRequiresKeyType :: IO ()
caseSecretRequiresKeyType = do
  m0 <- seedModel
  st <- getSession m0
  let tmpl =
        [ (AttrClass, ValULong ckoSecretKey)
        , (AttrToken, ValBool False)
        , (AttrSensitive, ValBool False)
        , (AttrExtractable, ValBool True)
        , (AttrValue, ValBytes (BS.pack [0 .. 15]))
        ]
  expectReject CKR_TEMPLATE_INCOMPLETE (planCreateObject m0 st tmpl)
  _ <- doCreate m0 st (tmpl ++ [(AttrKeyType, ValULong ckkAes)])
  pure ()
