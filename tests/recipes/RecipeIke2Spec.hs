{- | IKEv2 multi-key recipe pins (experimental M01) and resumption
pins (experimental R01).

'Haskoki.Recipe.Ike2' owns the canonical codec, parameter
validation, and the multi-key row; 'Haskoki.Operation.Derive'
owns admission (including the SK-array resolution onto
'fxKeys'); 'Haskoki.Engine.Driver' owns the
params-to-execution mapping. This spec pins all three against
the table: the table shape, id resolution, codec identity, the
parameter matrix (PRF range, flags, handle count, ceilings),
the shared PRF mechanism map and base key types, one
planDerive accept\/deny set, and the driver mapping.
-}
{-# LANGUAGE OverloadedStrings #-}
module RecipeIke2Spec (spec) where

import qualified Data.ByteString as BS
import qualified Data.Map.Strict as Map
import Data.Word (Word64)
import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (assertBool, assertEqual, assertFailure, testCase)

import Haskoki.Attribute (AttributeType (..), AttributeValue (..))
import Haskoki.Engine.Backend (DigestAlg (..))
import Haskoki.Engine.Driver (Ike2Exec (..), ike2ParamsFor)
import Haskoki.FFI.NativeParams (ike2MultiStructToCanonical, ike2ResumeStructToCanonical)
import Haskoki.Model
  ( HandleBinding (..)
  , Model (..)
  , ObjectState (..)
  , emptyModel
  )
import Haskoki.Operation.Derive
  ( encodeDeriveParams
  , planDerive
  )
import Haskoki.Operation.Effect (CryptoEffect (..))
import Haskoki.Operation.KeyManagement
  ( KeyDeny (..)
  , KeyPlan (..)
  , PendingWork (..)
  , ckkEc
  , ckkGenericSecret
  , ckkSha256Hmac
  , ckoSecretKey
  )
import Haskoki.Recipe.Ike (ikeBaseKeyOk, ikePrfCodeFor, maxIkeMaterial)
import Haskoki.Recipe.Ike2
import Haskoki.Registry.Experimental.Generated (xckm_IKE2_PRF_MULTI_KEY_DERIVE, xckm_IKE2_PRF_RESUME_DERIVE)
import Haskoki.Registry.Generated
  ( ckm_AES_ECB
  , ckm_MD2_HMAC
  , ckm_SHA256
  , ckm_SHA256_HMAC
  , ckm_SHA384_HMAC
  )
import Haskoki.Registry.Types (MechanismId (..))
import Haskoki.Rules (experimentalRules)
import Haskoki.Types
  ( ExternalHandle (..)
  , ObjectId (..)
  , ReturnCode (..)
  , Revision (..)
  , SlotId (..)
  )
import TestSession (testSession)

spec :: TestTree
spec = testGroup "IKEv2 multi-key recipe"
  [ testCase "table: two rows with kinds" caseTable
  , testCase "lookup: the ids resolve, others do not" caseLookup
  , testCase "codec identity" caseCodec
  , testCase "params: multi-key matrix" caseParams
  , testCase "PRF mechanisms map to codes" casePrfCodes
  , testCase "base key types" caseBaseTypes
  , testCase "planDerive: accept and deny" casePlan
  , testCase "driver maps the pair to the exec tuple" caseDriverMap
  , testCase "native structs translate" caseNative
  , testCase "resume codec identity" caseResumeCodec
  , testCase "resume params: matrix" caseResumeParams
  , testCase "resume planDerive: accept and deny" caseResumePlan
  , testCase "resume driver maps the pair" caseResumeDriverMap
  , testCase "resume native structs translate" caseResumeNative
  ]

multiMech :: MechanismId
multiMech = MechanismId xckm_IKE2_PRF_MULTI_KEY_DERIVE

resumeMech :: MechanismId
resumeMech = MechanismId xckm_IKE2_PRF_RESUME_DERIVE

resolveMulti :: IO Ike2Recipe
resolveMulti = case ike2RecipeFor multiMech of
  Just r -> pure r
  Nothing -> assertFailure "multi-key recipe must resolve"

resolveResume :: IO Ike2Recipe
resolveResume = case ike2RecipeFor resumeMech of
  Just r -> pure r
  Nothing -> assertFailure "resume recipe must resolve"

caseTable :: IO ()
caseTable = assertEqual "two rows" expected
  [(ik2Name r, ik2Kind r) | r <- ike2Recipes]
  where
    expected = [ ("CKM_IKE2_PRF_MULTI_KEY_DERIVE", Ike2MultiKey)
               , ("CKM_IKE2_PRF_RESUME_DERIVE", Ike2Resume)
               ]

caseLookup :: IO ()
caseLookup = do
  resolveMulti >> pure ()
  resolveResume >> pure ()
  assertEqual "other id" Nothing (ike2RecipeFor (MechanismId 0x56))

caseCodec :: IO ()
caseCodec = do
  let frame = encodeIke2MultiParams 4 False [405, 406]
        (BS.replicate 16 1) (BS.replicate 16 2)
  assertEqual "roundtrip"
    (Just (4, 0, [405, 406], BS.replicate 16 1, BS.replicate 16 2))
    (decodeIke2MultiParams frame)
  let plus = encodeIke2MultiParams 4 True [405] BS.empty BS.empty
  assertEqual "prf+ roundtrip"
    (Just (4, 1, [405], BS.empty, BS.empty))
    (decodeIke2MultiParams plus)

caseParams :: IO ()
caseParams = do
  r <- resolveMulti
  let ni = BS.replicate 16 1
      nr = BS.replicate 16 2
  -- Valid shapes.
  assertBool "prf valid"
    (ike2MultiParamsValid r (encodeIke2MultiParams 4 False [405] ni nr))
  assertBool "prf+ valid"
    (ike2MultiParamsValid r (encodeIke2MultiParams 4 True [405, 406] ni nr))
  assertBool "prf 0 structurally valid (planner denies PARAM_INVALID)"
    (ike2MultiParamsValid r (encodeIke2MultiParams 0 False [405] ni nr))
  assertBool "sixteen handles valid"
    (ike2MultiParamsValid r
      (encodeIke2MultiParams 4 False [405 .. 420] ni nr))
  -- Refused shapes.
  assertBool "prf code range"
    (not (ike2MultiParamsValid r (encodeIke2MultiParams 14 False [405] ni nr)))
  assertBool "flags range"
    (not (ike2MultiParamsValid r
      (BS.singleton 4 <> BS.singleton 2 <> BS.drop 2
        (encodeIke2MultiParams 4 False [405] ni nr))))
  assertBool "zero handles refused"
    (not (ike2MultiParamsValid r (encodeIke2MultiParams 4 False [] ni nr)))
  assertBool "seventeen handles refused"
    (not (ike2MultiParamsValid r
      (encodeIke2MultiParams 4 False [405 .. 421] ni nr)))
  assertBool "zero handle refused"
    (not (ike2MultiParamsValid r (encodeIke2MultiParams 4 False [405, 0] ni nr)))
  assertBool "truncation refused"
    (not (ike2MultiParamsValid r
      (BS.take 5 (encodeIke2MultiParams 4 False [405] ni nr))))
  assertBool "trailing refused"
    (not (ike2MultiParamsValid r
      (encodeIke2MultiParams 4 False [405] ni nr <> "x")))
  assertBool "ceiling refused"
    (not (ike2MultiParamsValid r
      (encodeIke2MultiParams 4 False [405] (BS.replicate (maxIkeMaterial + 1) 1) BS.empty)))

casePrfCodes :: IO ()
casePrfCodes = do
  -- The multi-key row rides the served IKE HMAC space.
  assertEqual "SHA256_HMAC code" (Just 4) (ikePrfCodeFor (MechanismId ckm_SHA256_HMAC))
  assertEqual "SHA384_HMAC code" (Just 5) (ikePrfCodeFor (MechanismId ckm_SHA384_HMAC))
  assertEqual "bare digest refused" Nothing (ikePrfCodeFor (MechanismId ckm_SHA256))
  assertEqual "AES is no PRF" Nothing (ikePrfCodeFor (MechanismId ckm_AES_ECB))
  assertEqual "unserved HMAC is no PRF" Nothing (ikePrfCodeFor (MechanismId ckm_MD2_HMAC))

caseBaseTypes :: IO ()
caseBaseTypes = do
  -- The explicit token policy: generic-secret or HMAC keys, base and SK alike.
  assertBool "generic secret ok" (ikeBaseKeyOk ckkGenericSecret)
  assertBool "hmac ok" (ikeBaseKeyOk ckkSha256Hmac)
  assertBool "ec refused" (not (ikeBaseKeyOk ckkEc))

-- planDerive pins (light model harness: base + two SK secret keys)
-- ---------------------------------------------------------------------------

baseOid :: ObjectId
baseOid = ObjectId 44

baseHandle :: ExternalHandle
baseHandle = ExternalHandle 404

sk1Oid :: ObjectId
sk1Oid = ObjectId 45

sk1Handle :: ExternalHandle
sk1Handle = ExternalHandle 405

sk2Oid :: ObjectId
sk2Oid = ObjectId 46

sk2Handle :: ExternalHandle
sk2Handle = ExternalHandle 406

mkSecret :: ObjectId -> Word64 -> BS.ByteString -> Bool -> ObjectState
mkSecret oid kty mat canDerive = ObjectState
  { osId = oid
  , osRevision = Revision 1
  , osAttrs = Map.fromList
      [ (AttrClass, ValULong ckoSecretKey)
      , (AttrKeyType, ValULong kty)
      , (AttrPrivate, ValBool False)
      , (AttrDerive, ValBool canDerive)
      , (AttrValue, ValBytes mat)
      ]
  , osOwner = Nothing
  , osSlot = SlotId 7
  }

mkMultiModel :: Word64 -> Bool -> Model
mkMultiModel baseType canDerive = emptyModel
  { mObjects = Map.fromList
      [ (baseOid, mkSecret baseOid baseType "secret" canDerive)
      , (sk1Oid, mkSecret sk1Oid ckkGenericSecret "sk0key" True)
      , (sk2Oid, mkSecret sk2Oid ckkGenericSecret "sk1key" True)
      ]
  , mHandles = Map.fromList
      [ (baseHandle, HandleBinding baseOid)
      , (sk1Handle, HandleBinding sk1Oid)
      , (sk2Handle, HandleBinding sk2Oid)
      ]
  }

derivedTmpl :: Int -> [(AttributeType, AttributeValue)]
derivedTmpl n =
  [ (AttrClass, ValULong ckoSecretKey)
  , (AttrKeyType, ValULong ckkGenericSecret)
  , (AttrValueLen, ValULong (fromIntegral n))
  , (AttrToken, ValBool False)
  ]

derivedTmplNoLen :: [(AttributeType, AttributeValue)]
derivedTmplNoLen =
  [ (AttrClass, ValULong ckoSecretKey)
  , (AttrKeyType, ValULong ckkGenericSecret)
  , (AttrToken, ValBool False)
  ]

derivedTmplNoType :: Int -> [(AttributeType, AttributeValue)]
derivedTmplNoType n =
  [ (AttrClass, ValULong ckoSecretKey)
  , (AttrValueLen, ValULong (fromIntegral n))
  , (AttrToken, ValBool False)
  ]

multiFrame :: BS.ByteString
multiFrame = encodeIke2MultiParams 4 False [405, 406]
  (BS.replicate 16 1) (BS.replicate 16 2)

multiPlusFrame :: BS.ByteString
multiPlusFrame = encodeIke2MultiParams 4 True [405, 406]
  (BS.replicate 16 1) (BS.replicate 16 2)

expectDeny :: String -> ReturnCode -> KeyPlan -> IO ()
expectDeny label code plan = case plan of
  KeyDenied (KeyDeny c _) -> assertEqual ("deny " ++ label) code c
  other -> assertFailure ("expected denial, got " ++ show other)

casePlan :: IO ()
casePlan = do
  let m = mkMultiModel ckkGenericSecret True
      mh = mkMultiModel ckkSha256Hmac True
  -- Accepted: PRF multi over a generic base; the SK array resolves
  -- onto fxKeys in order; the missing length defaults to the width.
  case planDerive experimentalRules m testSession multiMech baseHandle
      (encodeDeriveParams multiFrame [derivedTmplNoLen]) of
    KeyEffect _ (FxDeriveMulti mech (Just oid) keys params info total) -> do
      assertEqual "mech" multiMech mech
      assertEqual "base" baseOid oid
      assertEqual "sk array" [sk1Oid, sk2Oid] keys
      assertEqual "params" multiFrame params
      assertEqual "info empty" BS.empty info
      assertEqual "default width" 32 total
    other -> assertFailure ("expected effect, got " ++ show other)
  -- Accepted: PRF multi truncates left under an explicit short length.
  case planDerive experimentalRules m testSession multiMech baseHandle
      (encodeDeriveParams multiFrame [derivedTmpl 16]) of
    KeyEffect _ (FxDeriveMulti _ (Just oid) keys _ _ total) -> do
      assertEqual "base" baseOid oid
      assertEqual "sk array" [sk1Oid, sk2Oid] keys
      assertEqual "total" 16 total
    other -> assertFailure ("expected effect, got " ++ show other)
  -- Accepted: PRF multi over an HMAC base.
  case planDerive experimentalRules mh testSession multiMech baseHandle
      (encodeDeriveParams multiFrame [derivedTmpl 32]) of
    KeyEffect _ (FxDeriveMulti mech (Just oid) _ _ _ total) -> do
      assertEqual "mech" multiMech mech
      assertEqual "base" baseOid oid
      assertEqual "total" 32 total
    other -> assertFailure ("expected effect, got " ++ show other)
  -- Accepted: PRF+ multi with an explicit length.
  case planDerive experimentalRules m testSession multiMech baseHandle
      (encodeDeriveParams multiPlusFrame [derivedTmpl 48]) of
    KeyEffect _ (FxDeriveMulti mech (Just oid) keys _ _ total) -> do
      assertEqual "mech" multiMech mech
      assertEqual "base" baseOid oid
      assertEqual "sk array" [sk1Oid, sk2Oid] keys
      assertEqual "total" 48 total
    other -> assertFailure ("expected effect, got " ++ show other)
  -- Accepted: the missing key type defaults to generic secret.
  case planDerive experimentalRules m testSession multiMech baseHandle
      (encodeDeriveParams multiFrame [derivedTmplNoType 32]) of
    KeyEffect (PwDerive _ _) (FxDeriveMulti _ _ _ _ _ total) ->
      assertEqual "total" 32 total
    other -> assertFailure ("expected effect, got " ++ show other)
  -- Malformed frames refuse with the params code.
  expectDeny "junk params" CKR_MECHANISM_PARAM_INVALID
    (planDerive experimentalRules m testSession multiMech baseHandle
      (encodeDeriveParams "junk" [derivedTmpl 32]))
  -- An unmapped PRF selector refuses with the spec code.
  expectDeny "unmapped prf" CKR_MECHANISM_PARAM_INVALID
    (planDerive experimentalRules m testSession multiMech baseHandle
      (encodeDeriveParams (encodeIke2MultiParams 0 False [405]
        (BS.replicate 16 1) (BS.replicate 16 2)) [derivedTmpl 32]))
  -- An unknown SK handle refuses typed.
  expectDeny "unknown sk" CKR_KEY_HANDLE_INVALID
    (planDerive experimentalRules m testSession multiMech baseHandle
      (encodeDeriveParams (encodeIke2MultiParams 4 False [405, 999]
        (BS.replicate 16 1) (BS.replicate 16 2)) [derivedTmpl 32]))
  -- A wrong-typed SK refuses typed.
  let mEcSk = m { mObjects = Map.adjust
        (\o -> o { osAttrs = Map.insert AttrKeyType (ValULong ckkEc) (osAttrs o) })
        sk2Oid (mObjects m) }
  expectDeny "ec sk" CKR_KEY_TYPE_INCONSISTENT
    (planDerive experimentalRules mEcSk testSession multiMech baseHandle
      (encodeDeriveParams multiFrame [derivedTmpl 32]))
  -- An SK without the derive mark refuses typed.
  let mSealedSk = m { mObjects = Map.adjust
        (\o -> o { osAttrs = Map.insert AttrDerive (ValBool False) (osAttrs o) })
        sk2Oid (mObjects m) }
  expectDeny "sealed sk" CKR_KEY_FUNCTION_NOT_PERMITTED
    (planDerive experimentalRules mSealedSk testSession multiMech baseHandle
      (encodeDeriveParams multiFrame [derivedTmpl 32]))
  -- PRF output past the width refuses typed.
  expectDeny "prf over width" CKR_KEY_SIZE_RANGE
    (planDerive experimentalRules m testSession multiMech baseHandle
      (encodeDeriveParams multiFrame [derivedTmpl 33]))
  -- PRF+ without a length refuses incomplete.
  expectDeny "prf+ no length" CKR_TEMPLATE_INCOMPLETE
    (planDerive experimentalRules m testSession multiMech baseHandle
      (encodeDeriveParams multiPlusFrame [derivedTmplNoLen]))
  -- PRF+ past 255 widths refuses typed (SHA-256: 8160).
  expectDeny "prf+ over ceiling" CKR_KEY_SIZE_RANGE
    (planDerive experimentalRules m testSession multiMech baseHandle
      (encodeDeriveParams multiPlusFrame [derivedTmpl 8161]))
  -- A non-derive-marked base refuses typed.
  expectDeny "sealed base" CKR_KEY_FUNCTION_NOT_PERMITTED
    (planDerive experimentalRules (mkMultiModel ckkGenericSecret False)
      testSession multiMech baseHandle
      (encodeDeriveParams multiFrame [derivedTmpl 32]))
  -- A wrong-typed base refuses typed.
  expectDeny "ec base" CKR_KEY_TYPE_INCONSISTENT
    (planDerive experimentalRules (mkMultiModel ckkEc True)
      testSession multiMech baseHandle
      (encodeDeriveParams multiFrame [derivedTmpl 32]))

caseDriverMap :: IO ()
caseDriverMap = do
  assertEqual "prf pair decodes"
    (Just (Ike2Exec Ike2MultiKey D_SHA256 False (BS.replicate 16 1) (BS.replicate 16 2)))
    (ike2ParamsFor multiMech multiFrame)
  assertEqual "prf+ pair decodes"
    (Just (Ike2Exec Ike2MultiKey D_SHA256 True (BS.replicate 16 1) (BS.replicate 16 2)))
    (ike2ParamsFor multiMech multiPlusFrame)
  assertEqual "junk refused" Nothing
    (ike2ParamsFor multiMech "junk")

caseNative :: IO ()
caseNative = do
  let ni = BS.replicate 16 1
      nr = BS.replicate 16 2
  -- The PRF id, the plus flag, the handle array, and the nonces ride.
  assertEqual "multi translates"
    (Just (encodeIke2MultiParams 4 False [405, 406] ni nr))
    (ike2MultiStructToCanonical ckm_SHA256_HMAC False [405, 406] ni nr)
  assertEqual "plus translates"
    (Just (encodeIke2MultiParams 4 True [405] ni nr))
    (ike2MultiStructToCanonical ckm_SHA256_HMAC True [405] ni nr)
  assertEqual "unmapped PRF marks code 0"
    (Just (encodeIke2MultiParams 0 False [405] ni nr))
    (ike2MultiStructToCanonical ckm_AES_ECB False [405] ni nr)
  assertEqual "empty array refuses" Nothing
    (ike2MultiStructToCanonical ckm_SHA256_HMAC False [] ni nr)
  assertEqual "zero handle refuses" Nothing
    (ike2MultiStructToCanonical ckm_SHA256_HMAC False [405, 0] ni nr)

resumeFrame :: BS.ByteString
resumeFrame = encodeIke2ResumeParams 4 (BS.replicate 16 1) (BS.replicate 16 2)

caseResumeCodec :: IO ()
caseResumeCodec = assertEqual "roundtrip"
  (Just (4, BS.replicate 16 1, BS.replicate 16 2))
  (decodeIke2ResumeParams resumeFrame)

caseResumeParams :: IO ()
caseResumeParams = do
  r <- resolveResume
  let ni = BS.replicate 16 1
      nr = BS.replicate 16 2
  assertBool "valid"
    (ike2ResumeParamsValid r (encodeIke2ResumeParams 4 ni nr))
  assertBool "prf 0 structurally valid (planner denies PARAM_INVALID)"
    (ike2ResumeParamsValid r (encodeIke2ResumeParams 0 ni nr))
  assertBool "prf code range"
    (not (ike2ResumeParamsValid r (encodeIke2ResumeParams 14 ni nr)))
  assertBool "truncation refused"
    (not (ike2ResumeParamsValid r (BS.take 5 (encodeIke2ResumeParams 4 ni nr))))
  assertBool "trailing refused"
    (not (ike2ResumeParamsValid r (encodeIke2ResumeParams 4 ni nr <> "x")))
  assertBool "ceiling refused"
    (not (ike2ResumeParamsValid r
      (encodeIke2ResumeParams 4 (BS.replicate (maxIkeMaterial + 1) 1) BS.empty)))

caseResumePlan :: IO ()
caseResumePlan = do
  let m = mkMultiModel ckkGenericSecret True
      mh = mkMultiModel ckkSha256Hmac True
  -- Accepted: resumption over a generic base; the missing length
  -- fills to exactly one PRF width.
  case planDerive experimentalRules m testSession resumeMech baseHandle
      (encodeDeriveParams resumeFrame [derivedTmplNoLen]) of
    KeyEffect _ (FxDerive mech (Just oid) Nothing params info total) -> do
      assertEqual "mech" resumeMech mech
      assertEqual "base" baseOid oid
      assertEqual "params" resumeFrame params
      assertEqual "info empty" BS.empty info
      assertEqual "one width" 32 total
    other -> assertFailure ("expected effect, got " ++ show other)
  -- Accepted: resumption over an HMAC base.
  case planDerive experimentalRules mh testSession resumeMech baseHandle
      (encodeDeriveParams resumeFrame [derivedTmplNoLen]) of
    KeyEffect _ (FxDerive _ (Just oid) Nothing _ _ total) -> do
      assertEqual "base" baseOid oid
      assertEqual "one width" 32 total
    other -> assertFailure ("expected effect, got " ++ show other)
  -- Malformed frames refuse with the params code.
  expectDeny "junk params" CKR_MECHANISM_PARAM_INVALID
    (planDerive experimentalRules m testSession resumeMech baseHandle
      (encodeDeriveParams "junk" [derivedTmplNoLen]))
  -- An unmapped PRF selector refuses with the spec code.
  expectDeny "unmapped prf" CKR_MECHANISM_PARAM_INVALID
    (planDerive experimentalRules m testSession resumeMech baseHandle
      (encodeDeriveParams (encodeIke2ResumeParams 0
        (BS.replicate 16 1) (BS.replicate 16 2)) [derivedTmplNoLen]))
  -- Any explicit length refuses inconsistent, even the width itself.
  expectDeny "explicit width" CKR_TEMPLATE_INCONSISTENT
    (planDerive experimentalRules m testSession resumeMech baseHandle
      (encodeDeriveParams resumeFrame [derivedTmpl 32]))
  expectDeny "explicit short" CKR_TEMPLATE_INCONSISTENT
    (planDerive experimentalRules m testSession resumeMech baseHandle
      (encodeDeriveParams resumeFrame [derivedTmpl 16]))
  -- A non-derive-marked base refuses typed.
  expectDeny "sealed base" CKR_KEY_FUNCTION_NOT_PERMITTED
    (planDerive experimentalRules (mkMultiModel ckkGenericSecret False)
      testSession resumeMech baseHandle
      (encodeDeriveParams resumeFrame [derivedTmplNoLen]))
  -- A wrong-typed base refuses typed.
  expectDeny "ec base" CKR_KEY_TYPE_INCONSISTENT
    (planDerive experimentalRules (mkMultiModel ckkEc True)
      testSession resumeMech baseHandle
      (encodeDeriveParams resumeFrame [derivedTmplNoLen]))

caseResumeDriverMap :: IO ()
caseResumeDriverMap = do
  assertEqual "pair decodes"
    (Just (Ike2Exec Ike2Resume D_SHA256 False (BS.replicate 16 1) (BS.replicate 16 2)))
    (ike2ParamsFor resumeMech resumeFrame)
  assertEqual "junk refused" Nothing
    (ike2ParamsFor resumeMech "junk")

caseResumeNative :: IO ()
caseResumeNative = do
  let ni = BS.replicate 16 1
      nr = BS.replicate 16 2
  assertEqual "resume translates"
    (Just (encodeIke2ResumeParams 4 ni nr))
    (ike2ResumeStructToCanonical ckm_SHA256_HMAC ni nr)
  assertEqual "unmapped PRF marks code 0"
    (Just (encodeIke2ResumeParams 0 ni nr))
    (ike2ResumeStructToCanonical ckm_AES_ECB ni nr)
