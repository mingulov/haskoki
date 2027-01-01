{- | OTP recipe tests.

The OTP group: @CKM_HOTP@ executes HOTP (RFC 4226) as a keyed
sign\/verify MAC over HMAC-SHA1 with @hotp-params\/1@ parameters
(@counter:u64be digits:u64be@, 6-8 digits); @CKM_HOTP_KEY_GEN@
mints 16-64 byte secrets (synthetic-only, like @CKM_AES_KEY_GEN@).
@CKM_ACTI@\/@CKM_ACTI_KEY_GEN@ and the stateful-signature families
stay catalog-only (planned, with reasons).

'Haskoki.Recipe.Otp' owns the group's canonical codec, parameter
validation, RFC 4226 dynamic truncation, keygen bounds, and
mechanism table; these tests pin the recipe and its three
consumers:

* the model init path enforces HOTP parameters ('validateInit',
  'CKR_MECHANISM_PARAM_INVALID');
* the driver maps (mechanism, params) to (counter, digits)
  ('hotpParamsFor') and executes the HMAC-SHA1-plus-truncate
  composition over the backend MAC route;
* the keygen planner mints HOTP secrets from @CKA_VALUE_LEN@
  templates ('planGenerateKey');
* engines execute the pinned KATs (RoutingE2ESpec RFC 4226 vectors
  on the real backend, SyntheticSpec constructions).
-}
{-# LANGUAGE OverloadedStrings #-}
module RecipeOtpSpec (spec) where

import qualified Data.ByteString as BS
import qualified Data.Map.Strict as Map
import Data.Word (Word64)
import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (assertBool, assertEqual, assertFailure, testCase)

import HexBytes (hex)
import Haskoki.Attribute (AttributeType (..), AttributeValue (..))
import Haskoki.Bytes (u64be)
import Haskoki.Engine.Driver (hotpParamsFor)
import Haskoki.Model (emptyModel)
import Haskoki.Object.Otp (OtpUse (..), otpDefaults, otpUse)
import Haskoki.Operation
  ( CryptoEffect (..)
  , InitArgs (..)
  , InitOutcome (..)
  , KeyPolicy (..)
  , OpEnv (..)
  , emptySessionOps
  , initOperation
  )
import Haskoki.Operation.KeyManagement
  ( GenArgs (..)
  , KeyDeny (..)
  , KeyPlan (..)
  , ckkAes
  , ckkHotp
  , ckoSecretKey
  , decodeGenArgs
  , hotpKeyGenMech
  , planGenerateKey
  )
import Haskoki.FFI.NativeParams (OtpEntry (..), otpEntriesToCanonical)
import Haskoki.Recipe.Otp
  ( OtpRecipe (..)
  , OtpRequest (..)
  , decodeHotpParams
  , decodeOtpRequest
  , encodeOtpRequest
  , encodeHotpCounter
  , encodeHotpParams
  , hotpCodec
  , hotpCodecFor
  , hotpKeygenMaxBytes
  , hotpKeygenMinBytes
  , hotpParamsValid
  , hotpRecipeFor
  , hotpRecipes
  , hotpTruncate
  )
import Haskoki.Registry
  ( MechanismId (..)
  , Operation (..)
  , ParameterCodec (..)
  , curatedRegistry
  , mkCapabilities
  )
import Haskoki.Registry.Generated (ckm_HOTP, ckm_SHA_1_HMAC)
import Haskoki.Types
  ( ExternalHandle (..)
  , ReturnCode (..)
  )
import TestSession (testSession)

spec :: TestTree
spec = testGroup "OTP recipe"
  [ testCase "table: one row" caseTable
  , testCase "lookup: HOTP resolves, others do not" caseLookup
  , testCase "codec identity" caseCodec
  , testCase "params: layout and round-trip" caseParamsCodec
  , testCase "params: validity" caseParamsValid
  , testCase "native CK_OTP_PARAMS entries translate" caseNativeEntries
  , testCase "a request against the attributes of the key" caseOtpUse
  , testCase "truncate: RFC 4226 pins" caseTruncate
  , testCase "keygen geometry" caseKeygenGeometry
  , testCase "init enforces parameters" caseInitParams
  , testCase "driver maps params" caseDriverMap
  , testCase "keygen planning accepts the HOTP template" caseKeygenPlan
  , testCase "keygen planning refuses bad templates" caseKeygenRefuse
  ]

-- ---------------------------------------------------------------------------
-- Helpers
-- ---------------------------------------------------------------------------
hotpMech :: MechanismId
hotpMech = MechanismId ckm_HOTP

recipeOf :: OtpRecipe
recipeOf = case hotpRecipeFor hotpMech of
  Just r -> r
  Nothing -> error "test recipe missing: CKM_HOTP"

-- ---------------------------------------------------------------------------
-- Table + lookup + codec
-- ---------------------------------------------------------------------------

caseTable :: IO ()
caseTable = do
  assertEqual "recipe count" 1 (length hotpRecipes)
  case hotpRecipes of
    (r : _) -> assertEqual "row name" "CKM_HOTP" (otpName r)
    [] -> assertFailure "hotpRecipes empty"

caseLookup :: IO ()
caseLookup = do
  case hotpRecipeFor hotpMech of
    Nothing -> assertFailure "HOTP unresolved"
    Just r -> assertEqual "lookup" "CKM_HOTP" (otpName r)
  assertEqual "KEY_GEN has no sign recipe" Nothing
    (hotpRecipeFor hotpKeyGenMech)
  assertEqual "unknown id has no recipe" Nothing
    (hotpRecipeFor (MechanismId 0x4712))
  assertEqual "HMAC-SHA1 has no HOTP recipe" Nothing
    (hotpRecipeFor (MechanismId ckm_SHA_1_HMAC))

caseCodec :: IO ()
caseCodec = do
  assertEqual "codec" (ParameterCodec "hotp-params" 1) hotpCodec
  assertEqual "row codec" hotpCodec (hotpCodecFor recipeOf)

-- ---------------------------------------------------------------------------
-- Params codec + validity
-- ---------------------------------------------------------------------------

-- | (counter, digits) round-trip samples, edges included.
codecSamples :: [(Word64, Int)]
codecSamples =
  [ (0, 6)
  , (1, 6)
  , (9, 6)
  , (42, 7)
  , (0xffffffff, 8)
  , (0xffffffffffffffff, 6)
  , (0xffffffffffffffff, 8)
  ]

caseParamsCodec :: IO ()
caseParamsCodec = do
  assertEqual "layout pin"
    (hex "0000000000000001" <> hex "0000000000000006")
    (encodeHotpParams 1 6)
  assertEqual "counter pin" (hex "0000000000000001") (encodeHotpCounter 1)
  mapM_ (\(c, d) -> assertEqual ("round-trip " ++ show (c, d))
    (Just (c, d)) (decodeHotpParams (encodeHotpParams c d))) codecSamples
  assertEqual "empty rejected" Nothing (decodeHotpParams BS.empty)
  assertEqual "short rejected" Nothing
    (decodeHotpParams (hex "0000000000000001"))
  assertEqual "long rejected" Nothing
    (decodeHotpParams (encodeHotpParams 1 6 <> "x"))
  mapM_ (\d -> assertEqual ("digits rejected " ++ show d) Nothing
    (decodeHotpParams (u64be 3 <> u64be d))) [0, 1, 5, 9, 10, 0xffffffff]

caseParamsValid :: IO ()
caseParamsValid = do
  let r = recipeOf
  mapM_ (\(c, d) -> assertBool ("valid " ++ show (c, d))
    (hotpParamsValid r (encodeHotpParams c d))) codecSamples
  assertBool "empty invalid" (not (hotpParamsValid r BS.empty))
  assertBool "short invalid"
    (not (hotpParamsValid r (hex "0000000000000001")))
  assertBool "digits 5 invalid"
    (not (hotpParamsValid r (hex "0000000000000003" <> hex "0000000000000005")))

caseTruncate :: IO ()
caseTruncate = do
  -- RFC 4226 Appendix D key "12345678901234567890": the HMAC-SHA1
  -- bytes below come from the independent Python hmac oracle.
  assertEqual "counter 0" (Just "755224")
    (hotpTruncate (hex "cc93cf18508d94934c64b65d8ba7667fb7cde4b0") 6)
  assertEqual "counter 1" (Just "287082")
    (hotpTruncate (hex "75a48a19d4cbe100644e8ac1397eea747a2d33ab") 6)
  assertEqual "leading zero kept" (Just "026920")
    (hotpTruncate (hex "543c61f8f9aeb35f6dbc3a6847c3fe288cc0ee4c") 6)
  assertEqual "7 digits" (Just "4755224")
    (hotpTruncate (hex "cc93cf18508d94934c64b65d8ba7667fb7cde4b0") 7)
  assertEqual "8 digits" (Just "84755224")
    (hotpTruncate (hex "cc93cf18508d94934c64b65d8ba7667fb7cde4b0") 8)
  assertEqual "digits 5 refused" Nothing
    (hotpTruncate (hex "cc93cf18508d94934c64b65d8ba7667fb7cde4b0") 5)
  assertEqual "digits 9 refused" Nothing
    (hotpTruncate (hex "cc93cf18508d94934c64b65d8ba7667fb7cde4b0") 9)
  assertEqual "short mac refused" Nothing
    (hotpTruncate (hex "cc93cf18508d94934c64b65d8ba7667fb7cde4") 6)

caseKeygenGeometry :: IO ()
caseKeygenGeometry = do
  assertEqual "min bytes" 16 hotpKeygenMinBytes
  assertEqual "max bytes" 64 hotpKeygenMaxBytes

-- ---------------------------------------------------------------------------
-- Init path
-- ---------------------------------------------------------------------------

testEnv :: OpEnv
testEnv = OpEnv
  { oeRegistry = curatedRegistry
  , oeCaps = mkCapabilities [(hotpMech, OpSign), (hotpMech, OpVerify)]
  , oeModel = emptyModel
  }

-- | Unknown handle: valid parameters proceed PAST the parameter check
-- to key resolution ('CKR_KEY_HANDLE_INVALID', proving acceptance);
-- bad parameters stop at 'CKR_MECHANISM_PARAM_INVALID' (PKCS#11 v3.1
-- section 5.1.6: invalid parameters supplied to the mechanism).
badKey :: KeyPolicy
badKey = KeyPolicy (ExternalHandle 999) [OpSign, OpVerify] False

runInit :: InitArgs -> ReturnCode
runInit args = ioCode (snd (initOperation testEnv emptySessionOps testSession args))

caseInitParams :: IO ()
caseInitParams = do
  assertEqual "empty refused" CKR_MECHANISM_PARAM_INVALID
    (runInit (InitArgs OpSign hotpMech BS.empty (Just badKey) Nothing Nothing))
  assertEqual "short refused" CKR_MECHANISM_PARAM_INVALID
    (runInit (InitArgs OpSign hotpMech "x" (Just badKey) Nothing Nothing))
  assertEqual "bad digits refused" CKR_MECHANISM_PARAM_INVALID
    (runInit (InitArgs OpSign hotpMech
      (hex "0000000000000003" <> hex "0000000000000005")
      (Just badKey) Nothing Nothing))
  assertEqual "good passes params" CKR_KEY_HANDLE_INVALID
    (runInit (InitArgs OpSign hotpMech (encodeHotpParams 3 6)
      (Just badKey) Nothing Nothing))
  assertEqual "verify good passes params" CKR_KEY_HANDLE_INVALID
    (runInit (InitArgs OpVerify hotpMech (encodeHotpParams 3 8)
      (Just badKey) Nothing Nothing))

-- ---------------------------------------------------------------------------
-- Driver mapping
-- ---------------------------------------------------------------------------

caseDriverMap :: IO ()
caseDriverMap = do
  assertEqual "params decode" (Just (7, 8))
    (hotpParamsFor hotpMech (encodeHotpParams 7 8))
  assertEqual "bad params" Nothing
    (hotpParamsFor hotpMech "x")
  assertEqual "bad digits" Nothing
    (hotpParamsFor hotpMech (encodeHotpParams 7 9))
  assertEqual "wrong mech" Nothing
    (hotpParamsFor (MechanismId 0x4712) (encodeHotpParams 7 6))
  assertEqual "KEY_GEN is not a sign mech" Nothing
    (hotpParamsFor hotpKeyGenMech (encodeHotpParams 7 6))

-- ---------------------------------------------------------------------------
-- Keygen planning
-- ---------------------------------------------------------------------------

hotpTmpl :: Int -> [(AttributeType, AttributeValue)]
hotpTmpl n =
  [ (AttrClass, ValULong ckoSecretKey)
  , (AttrKeyType, ValULong ckkHotp)
  , (AttrValueLen, ValULong (fromIntegral n))
  , (AttrToken, ValBool False)
  , (AttrPrivate, ValBool True)
  , (AttrSensitive, ValBool True)
  , (AttrExtractable, ValBool True)
  , (AttrSign, ValBool True)
  , (AttrVerify, ValBool True)
  ]

caseKeygenPlan :: IO ()
caseKeygenPlan =
  mapM_ (\n -> case planGenerateKey testSession hotpKeyGenMech BS.empty (hotpTmpl n) of
    KeyEffect _ (FxGenerateKey m params input)
      | m == hotpKeyGenMech
      , BS.null params
      , decodeGenArgs input == Just (GenBytes n) -> pure ()
    other -> assertFailure ("length " ++ show n ++ ": " ++ show other)
    ) [16, 20, 64]

denyCode :: KeyPlan -> IO ReturnCode
denyCode plan = case plan of
  KeyDenied (KeyDeny code _) -> pure code
  other -> assertFailure ("expected denial, got: " ++ show other)

caseKeygenRefuse :: IO ()
caseKeygenRefuse = do
  assertEqual "8 bytes refused" CKR_ATTRIBUTE_VALUE_INVALID =<< denyCode
    (planGenerateKey testSession hotpKeyGenMech BS.empty (hotpTmpl 8))
  assertEqual "15 bytes refused" CKR_ATTRIBUTE_VALUE_INVALID =<< denyCode
    (planGenerateKey testSession hotpKeyGenMech BS.empty (hotpTmpl 15))
  assertEqual "65 bytes refused" CKR_ATTRIBUTE_VALUE_INVALID =<< denyCode
    (planGenerateKey testSession hotpKeyGenMech BS.empty (hotpTmpl 65))
  assertEqual "missing length incomplete" CKR_TEMPLATE_INCOMPLETE =<< denyCode
    (planGenerateKey testSession hotpKeyGenMech BS.empty
      (filter ((/= AttrValueLen) . fst) (hotpTmpl 20)))
  -- A missing class defaults to the mechanism's class (no longer
  -- incomplete); the classless HOTP template plans.
  case planGenerateKey testSession hotpKeyGenMech BS.empty
      (filter ((/= AttrClass) . fst) (hotpTmpl 20)) of
    KeyEffect _ _ -> pure ()
    other -> assertFailure ("classless HOTP must plan, got: " ++ show other)
  assertEqual "HOTP sign mech is not keygen" CKR_MECHANISM_INVALID =<< denyCode
    (planGenerateKey testSession hotpMech BS.empty (hotpTmpl 20))
  assertEqual "unknown mech is not keygen" CKR_MECHANISM_INVALID =<< denyCode
    (planGenerateKey testSession (MechanismId 0x4712) BS.empty (hotpTmpl 20))
  -- A CKK_AES key type contradicts the HOTP keygen mechanism.
  assertEqual "wrong key type refused" CKR_TEMPLATE_INCONSISTENT =<< denyCode
    (planGenerateKey testSession hotpKeyGenMech BS.empty
      [ (AttrClass, ValULong ckoSecretKey)
      , (AttrKeyType, ValULong ckkAes)
      , (AttrValueLen, ValULong 20)
      ])

-- | The entries of CK_OTP_PARAMS become one request: each type at most
-- once, a counter of 8 bytes (big endian), and no type that is not an
-- input. What the key makes of it is 'caseOtpUse'.
caseNativeEntries :: IO ()
caseNativeEntries = do
  let ctr n = OtpCounter (encodeHotpCounter n)
      none = OtpRequest Nothing Nothing 0 Nothing []
      request = (>>= decodeOtpRequest) . otpEntriesToCanonical
  assertEqual "no entries" (Just none) (request [])
  assertEqual "a counter" (Just none { orCounter = Just 0 }) (request [ctr 0])
  assertEqual "every entry"
    (Just (OtpRequest (Just 0x0102030405060708) (Just 8) 0x20 (Just 1) [1, 2, 3]))
    (request [ OtpOther 3, OtpOutputLength 8, OtpOther 1, ctr 0x0102030405060708
             , OtpFlags 0x20, OtpOutputFormat 1, OtpOther 2 ])
  mapM_ (\(tag, entries) -> assertEqual tag Nothing (request entries))
    [ ("short counter", [OtpCounter (BS.replicate 4 0)])
    , ("long counter", [OtpCounter (BS.replicate 9 0)])
    , ("two counters", [ctr 1, ctr 2])
    , ("two lengths", [OtpOutputLength 6, OtpOutputLength 6])
    , ("two PINs", [OtpOther 1, OtpOther 1])
    , ("CK_OTP_VALUE", [ctr 1, OtpOther 0])
    , ("an unknown type", [ctr 1, OtpOther 8]) ]

-- | What a request means for a key: the recipe's parameters, and the
-- counter when it is the one of the key.
caseOtpUse :: IO ()
caseOtpUse = do
  let key more = Map.fromList more `Map.union` Map.insert AttrOtpCounter
        (ValBytes (encodeHotpCounter 41)) otpDefaults
      none = OtpRequest Nothing Nothing 0 Nothing []
      given = none { orCounter = Just 7 }
      ask verify k req = let u = otpUse verify k (encodeOtpRequest req)
        in (decodeHotpParams (ouParams u), ouCounter u)
      refused = (Nothing, Nothing)
      rule n = [(AttrOtpCounterRequirement, ValULong n)]
  assertEqual "the counter of the key" (Just (41, 6), Just 41) (ask False (key []) none)
  assertEqual "a given counter" (Just (7, 6), Nothing) (ask False (key []) given)
  assertEqual "ignored" (Just (41, 6), Just 41) (ask False (key (rule 0)) given)
  assertEqual "mandatory" (Just (7, 6), Nothing) (ask False (key (rule 2)) given)
  assertEqual "mandatory and missing" refused (ask False (key (rule 2)) none)
  assertEqual "verify takes the given one" (Just (7, 6), Nothing) (ask True (key (rule 0)) given)
  assertEqual "verify without one" refused (ask True (key []) none)
  assertEqual "the length of the key" (Just (7, 8), Nothing)
    (ask False (key [(AttrOtpLength, ValULong 8)]) given)
  assertEqual "the length of the caller" (Just (7, 7), Nothing)
    (ask False (key [(AttrOtpLength, ValULong 8)]) given { orDigits = Just 7 })
  assertEqual "a length that HOTP has not" refused (ask False (key []) none { orDigits = Just 9 })
  assertEqual "a huge length" refused (ask False (key []) given { orDigits = Just maxBound })
  -- A key of the class CKO_SECRET_KEY has no OTP attributes.
  assertEqual "a key without a counter" refused (ask False Map.empty none)
  assertEqual "it takes a given one" (Just (7, 6), Nothing) (ask False Map.empty given)
  mapM_ (\p -> assertEqual ("no attribute ignores parameter " ++ show p) refused
          (ask False Map.empty given { orOthers = [p] })) [1, 2, 3]
  mapM_ (\p -> assertEqual ("an OTP key ignores parameter " ++ show p) (Just (7, 6), Nothing)
          (ask False (key []) given { orOthers = [p] })) [1, 2, 3]
  assertEqual "parameters of the recipe stay" (OtpUse (encodeHotpParams 3 8) Nothing)
    (otpUse False (key []) (encodeHotpParams 3 8))
