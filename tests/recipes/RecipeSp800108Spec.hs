{- | SP 800-108 recipe tests.

Three header mechanisms, @CKM_SP800_108_COUNTER_KDF@,
@CKM_SP800_108_FEEDBACK_KDF@, @CKM_SP800_108_DOUBLE_PIPELINE_KDF@
(NIST SP 800-108 section 5.1\/5.2\/5.3 over an HMAC PRF). Parameters
are the canonical frame (@sp800-params\/1@: the PRF, the IV and the
pieces of the PRF input in the caller's order); the mode rides
the mechanism. The output length arrives via the derived
template's @CKA_VALUE_LEN@, capped by 'maxSp800Total', and must
fit the DKM-length width (L does not fit = typed refusal).

'Haskoki.Recipe.Sp800108' owns the canonical codec, parameter
validation, and mechanism table; these tests pin the recipe and
its consumers:

* the derive planner accepts SP 800-108 frames ('planDerive')
  with the output ceiling and the L-fit check, and denies
  malformed frames;
* the driver maps the covered (mechanism, params) triple to its
  execution tuple ('sp800ParamsFor' agrees with the recipe
  table);
* engines execute the pinned construction (RoutingE2ESpec vectors
  against the pinned libcrypto, SyntheticSpec constructions).
-}
{-# LANGUAGE OverloadedStrings #-}
module RecipeSp800108Spec (spec) where

import qualified Data.ByteString as BS
import qualified Data.Map.Strict as Map
import Data.Word (Word64)
import qualified Data.Text as T
import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (assertEqual, assertFailure, testCase)

import Haskoki.Attribute (AttributeType (..), AttributeValue (..))
import Haskoki.Attribute.Generated (mustKeyTypeId)
import Haskoki.Engine.Backend (DigestAlg (..))
import Haskoki.Engine.Driver (Sp800Exec (..), Sp800Prf (..), sp800ParamsFor)
import Haskoki.FFI.NativeParams (sp800StructToCanonical)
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
  , ckkGenericSecret
  , ckoSecretKey
  )
import Haskoki.Recipe.Sp800108
  ( Sp800Int (..)
  , Sp800LengthOf (..)
  , Sp800Mode (..)
  , Sp800Params (..)
  , Sp800Recipe (..)
  , Sp800Segment (..)
  , decodeSp800Lens
  , decodeSp800Params
  , encodeSp800Lens
  , encodeSp800Params
  , maxSp800Fixed
  , maxSp800Total
  , sp800Codec
  , sp800CodecFor
  , sp800ParamsValid
  , sp800PrfCodeFor
  , sp800RecipeFor
  , sp800Recipes
  )
import Haskoki.Registry (MechanismId (..))
import Haskoki.Registry.Generated
  ( mustGeneratedId
  , ckm_AES_CMAC
  , ckm_BLAKE2B_256_HMAC
  , ckm_MD2_HMAC
  , ckm_MD5_HMAC
  , ckm_SHA256_HMAC
  , ckm_SHA256_HMAC_GENERAL
  , ckm_SHA256_RSA_PKCS
  , ckm_SP800_108_COUNTER_KDF
  , ckm_SP800_108_DOUBLE_PIPELINE_KDF
  , ckm_SP800_108_FEEDBACK_KDF
  )
import Haskoki.Registry.Types (ParameterCodec (..))
import Haskoki.Rules (defaultRules)
import Haskoki.Types
  ( ExternalHandle (..)
  , Generation (..)
  , ObjectId (..)
  , ReturnCode (..)
  , Revision (..)
  , SlotId (..)
  )
import Sp800Frame (sp800Frame, sp800FrameInput)
import TestSession (testSession)

spec :: TestTree
spec = testGroup "SP800-108 recipe"
  [ testCase "table: three rows with modes" caseTable
  , testCase "lookup: ids resolve, others do not" caseLookup
  , testCase "codec identity" caseCodec
  , testCase "params: valid and refused shapes" caseParams
  , testCase "PRF mechanisms map to codes" casePrfCodes
  , testCase "struct profile translates" caseStruct
  , testCase "planDerive: accept and deny" casePlan
  , testCase "driver maps the pair to the exec tuple" caseDriverMap
  ]

caseTable :: IO ()
caseTable = do
  assertEqual "recipe count" 3 (length sp800Recipes)
  let modes = [(rsName r, rsMode r) | r <- sp800Recipes]
  assertEqual "row modes"
    [ ("CKM_SP800_108_COUNTER_KDF" :: T.Text, Sp800Counter)
    , ("CKM_SP800_108_FEEDBACK_KDF", Sp800Feedback)
    , ("CKM_SP800_108_DOUBLE_PIPELINE_KDF", Sp800DoublePipeline)
    ] modes

caseLookup :: IO ()
caseLookup = do
  let yes :: Word64 -> T.Text -> IO ()
      yes mid name = case sp800RecipeFor (MechanismId mid) of
        Nothing -> assertFailure (T.unpack name ++ " unresolved")
        Just r -> assertEqual ("lookup " ++ T.unpack name) name (rsName r)
  yes ckm_SP800_108_COUNTER_KDF "CKM_SP800_108_COUNTER_KDF"
  yes ckm_SP800_108_FEEDBACK_KDF "CKM_SP800_108_FEEDBACK_KDF"
  yes ckm_SP800_108_DOUBLE_PIPELINE_KDF "CKM_SP800_108_DOUBLE_PIPELINE_KDF"
  yes (mustGeneratedId "CKM_SP800_108_COUNTER_KDF") "CKM_SP800_108_COUNTER_KDF"
  assertEqual "unknown id has no recipe" Nothing
    (sp800RecipeFor (MechanismId 0x4712))
  assertEqual "RSA has no SP800 recipe" Nothing
    (sp800RecipeFor (MechanismId ckm_SHA256_RSA_PKCS))

caseCodec :: IO ()
caseCodec = do
  assertEqual "sp800 codec" (ParameterCodec "sp800-params" 1) sp800Codec
  case sp800RecipeFor (MechanismId ckm_SP800_108_COUNTER_KDF) of
    Nothing -> assertFailure "COUNTER unresolved"
    Just r -> assertEqual "codec row" sp800Codec (sp800CodecFor r)

-- | The oracle-profile frame: HMAC-SHA256 (code 4), 32-bit
-- counter, 32-bit length, the label/0x00/context fixed input.
oracleFrame :: BS.ByteString
oracleFrame = sp800Frame 4 32 32 BS.empty oracleFixed

oracleFixed :: BS.ByteString
oracleFixed = "SP800-108 test label" <> "\x00" <> "SP800-108 test context"

-- | One recipe row by mechanism.
rowOf :: Word64 -> IO Sp800Recipe
rowOf mid = maybe (assertFailure "row unresolved") pure (sp800RecipeFor (MechanismId mid))

caseParams :: IO ()
caseParams = do
  let big = Sp800Int False
      small = Sp800Int True
      every = Sp800Params 14 (BS.pack [0 .. 15])
        [ Sp800Bytes "a", Sp800Iteration Nothing, Sp800Count (small 8)
        , Sp800Length Sp800Segments (big 24), Sp800Bytes ""
        , Sp800Iteration (Just (big 32)), Sp800Length Sp800Keys (small 16) ]
  assertEqual "round-trip" (Just (Sp800Params 4 BS.empty (sp800FrameInput 32 32 oracleFixed)))
    (decodeSp800Params oracleFrame)
  assertEqual "every segment round-trips" (Just every)
    (decodeSp800Params (encodeSp800Params every))
  -- PRF codes are the kdfCodeDigest space (1..13) plus AES-CMAC
  -- (14); 0 and 15+ refuse. Widths are one of 8/16/24/32 bits.
  let refuses label frame = assertEqual (label ++ " refuses") Nothing (decodeSp800Params frame)
  refuses "prf 0" (sp800Frame 0 32 32 BS.empty oracleFixed)
  refuses "prf 15" (sp800Frame 15 32 32 BS.empty oracleFixed)
  mapM_ (\w -> assertEqual ("width " ++ show w) True
    (decodeSp800Params (sp800Frame 4 w w BS.empty oracleFixed) /= Nothing)) [8, 16, 24, 32]
  mapM_ (\w -> refuses ("width " ++ show w) (sp800Frame 4 w 32 BS.empty oracleFixed)) [7, 33, 64]
  refuses "truncated" (BS.take (BS.length oracleFrame - 1) oracleFrame)
  refuses "short" (BS.take 3 oracleFrame)
  refuses "unknown segment" (oracleFrame <> "x")
  refuses "over-ceiling bytes"
    (sp800Frame 4 32 32 BS.empty (BS.replicate (maxSp800Fixed + 1) 0x41))
  -- The rules of the modes.
  counter <- rowOf ckm_SP800_108_COUNTER_KDF
  feedback <- rowOf ckm_SP800_108_FEEDBACK_KDF
  pipeline <- rowOf ckm_SP800_108_DOUBLE_PIPELINE_KDF
  let check label want row iv input = assertEqual label want
        (sp800ParamsValid row (encodeSp800Params (Sp800Params 4 iv input)))
      iter = Sp800Iteration (Just (big 32))
      chain = Sp800Iteration Nothing
      count = Sp800Count (big 32)
      len = Sp800Length Sp800Keys (big 32)
  check "counter mode" True counter "" [iter]
  check "counter mode, any order" True counter "" [len, Sp800Bytes "x", iter]
  check "counter mode with an IV" False counter "iv" [iter]
  check "counter mode without a format" False counter "" [chain]
  check "counter mode with a second counter" False counter "" [iter, count]
  check "no iteration variable" False counter "" [Sp800Bytes "x", len]
  check "two iteration variables" False counter "" [iter, iter]
  check "two lengths" False counter "" [iter, len, len]
  check "feedback" True feedback "iv" [chain, count, len]
  check "feedback without a counter" True feedback "" [chain]
  check "feedback with two counters" False feedback "" [chain, count, count]
  check "feedback with a format" False feedback "" [iter]
  check "double pipeline" True pipeline "" [chain, count, len]
  check "double pipeline with an IV" False pipeline "iv" [chain]
  check "double pipeline with a format" False pipeline "" [iter]
  assertEqual "junk refused" False (sp800ParamsValid counter "junk")
  -- The key lengths of an effect.
  assertEqual "one key sends no lengths" BS.empty (encodeSp800Lens [48])
  assertEqual "one key has the total" (Just [48]) (decodeSp800Lens 48 BS.empty)
  assertEqual "several keys" (Just [16, 32]) (decodeSp800Lens 48 (encodeSp800Lens [16, 32]))
  assertEqual "another total" Nothing (decodeSp800Lens 47 (encodeSp800Lens [16, 32]))
  assertEqual "output ceiling" 65536 maxSp800Total
  assertEqual "fixed ceiling" 65536 maxSp800Fixed

casePrfCodes :: IO ()
casePrfCodes = do
  assertEqual "sha256 hmac" (Just 4)
    (sp800PrfCodeFor (MechanismId ckm_SHA256_HMAC))
  assertEqual "general names the same prf" (Just 4)
    (sp800PrfCodeFor (MechanismId ckm_SHA256_HMAC_GENERAL))
  assertEqual "md5 hmac" (Just 1)
    (sp800PrfCodeFor (MechanismId ckm_MD5_HMAC))
  assertEqual "rsa is no prf" Nothing
    (sp800PrfCodeFor (MechanismId ckm_SHA256_RSA_PKCS))
  assertEqual "unserved hmac is no prf" Nothing
    (sp800PrfCodeFor (MechanismId ckm_MD2_HMAC))
  assertEqual "blake hmac has no code" Nothing
    (sp800PrfCodeFor (MechanismId ckm_BLAKE2B_256_HMAC))

caseStruct :: IO ()
caseStruct = do
  let input = sp800FrameInput 32 32 oracleFixed
      iv = BS.pack [0 .. 15]
  assertEqual "hmac prf" (Just (encodeSp800Params (Sp800Params 4 iv input)))
    (sp800StructToCanonical ckm_SHA256_HMAC input iv)
  assertEqual "general names the same prf" (Just oracleFrame)
    (sp800StructToCanonical ckm_SHA256_HMAC_GENERAL input BS.empty)
  assertEqual "aes-cmac prf" (Just (encodeSp800Params (Sp800Params 14 BS.empty input)))
    (sp800StructToCanonical ckm_AES_CMAC input BS.empty)
  assertEqual "rsa is no prf" Nothing (sp800StructToCanonical ckm_SHA256_RSA_PKCS input BS.empty)
  assertEqual "unserved hmac is no prf" Nothing (sp800StructToCanonical ckm_MD2_HMAC input BS.empty)

-- planDerive pins (light model harness: one secret base key + handle)
-- ---------------------------------------------------------------------------

baseOid :: ObjectId
baseOid = ObjectId 43

baseHandle :: ExternalHandle
baseHandle = ExternalHandle 403

mkBaseModel :: BS.ByteString -> Bool -> Model
mkBaseModel mat canDerive = emptyModel
  { mObjects = Map.fromList [(baseOid, ost)]
  , mHandles = Map.fromList [(baseHandle, HandleBinding baseOid (Generation 1))]
  }
  where
    ost = ObjectState
      { osId = baseOid
      , osRevision = Revision 1
      , osGeneration = Generation 1
      , osAttrs = Map.fromList
          [ (AttrClass, ValULong ckoSecretKey)
          , (AttrKeyType, ValULong ckkGenericSecret)
          , (AttrPrivate, ValBool False)
          , (AttrDerive, ValBool canDerive)
          , (AttrValue, ValBytes mat)
          ]
      , osOwner = Nothing
      , osSlot = SlotId 7
      }

-- | The base model with its key type replaced.
mkTypedModel :: T.Text -> Model
mkTypedModel kty =
  let m = mkBaseModel "secret-secret-se" True
      retype o = o { osAttrs = Map.insert AttrKeyType
                       (ValULong (mustKeyTypeId kty)) (osAttrs o) }
  in m { mObjects = Map.map retype (mObjects m) }

derivedTmpl :: Int -> [(AttributeType, AttributeValue)]
derivedTmpl n =
  [ (AttrClass, ValULong ckoSecretKey)
  , (AttrKeyType, ValULong ckkGenericSecret)
  , (AttrValueLen, ValULong (fromIntegral n))
  , (AttrToken, ValBool False)
  ]

counterMech :: MechanismId
counterMech = MechanismId ckm_SP800_108_COUNTER_KDF

expectDeny :: String -> ReturnCode -> KeyPlan -> IO ()
expectDeny label code plan = case plan of
  KeyDenied (KeyDeny c _) -> assertEqual ("deny " ++ label) code c
  other -> assertFailure ("expected denial, got " ++ show other)

caseDriverMap :: IO ()
caseDriverMap = do
  assertEqual "covered pair decodes"
    (Just (Sp800Exec Sp800Counter (Sp800Hmac D_SHA256) 32 BS.empty
      (sp800FrameInput 32 32 oracleFixed)))
    (sp800ParamsFor counterMech oracleFrame)
  assertEqual "junk refuses" Nothing (sp800ParamsFor counterMech "junk")
  assertEqual "other mechanism uncovered" Nothing
    (sp800ParamsFor (MechanismId ckm_SHA256_RSA_PKCS) oracleFrame)
  assertEqual "unknown id uncovered" Nothing
    (sp800ParamsFor (MechanismId 0x4712) oracleFrame)

casePlan :: IO ()
casePlan = do
  let m = mkBaseModel "secret" True
  -- Accepted: the oracle-profile frame plus a VALUE_LEN template.
  case planDerive defaultRules m testSession counterMech baseHandle
      (encodeDeriveParams oracleFrame [derivedTmpl 16]) of
    KeyEffect _ (FxDerive mech (Just oid) Nothing params info total) -> do
      assertEqual "mech" counterMech mech
      assertEqual "base" baseOid oid
      assertEqual "params" oracleFrame params
      assertEqual "info empty" BS.empty info
      assertEqual "total" 16 total
    other -> assertFailure ("expected effect, got " ++ show other)
  -- Malformed frames refuse typed.
  expectDeny "junk params" CKR_MECHANISM_PARAM_INVALID
    (planDerive defaultRules m testSession counterMech baseHandle
      (encodeDeriveParams "junk" [derivedTmpl 16]))
  -- Output past the ceiling refuses typed.
  expectDeny "over ceiling" CKR_ARGUMENTS_BAD
    (planDerive defaultRules m testSession counterMech baseHandle
      (encodeDeriveParams oracleFrame [derivedTmpl (maxSp800Total + 1)]))
  -- A total whose bit-length does not fit the L width refuses
  -- typed (320 bits need more than 8).
  let narrow = sp800Frame 4 32 8 BS.empty oracleFixed
  expectDeny "L does not fit" CKR_KEY_SIZE_RANGE
    (planDerive defaultRules m testSession counterMech baseHandle
      (encodeDeriveParams narrow [derivedTmpl 40]))
  -- Counter mode past 2^r - 1 iterations refuses typed (256
  -- blocks need more than 8 counter bits; the counter never
  -- wraps).
  let short = sp800Frame 4 8 32 BS.empty oracleFixed
  expectDeny "counter does not fit" CKR_KEY_SIZE_RANGE
    (planDerive defaultRules m testSession counterMech baseHandle
      (encodeDeriveParams short [derivedTmpl 8192]))
  -- The base key fits the PRF: an HMAC key type goes with its own
  -- HMAC, and AES-CMAC takes an AES key.
  let cmacFrame = sp800Frame 14 32 32 BS.empty oracleFixed
      planWith kty frame =
        planDerive defaultRules (mkTypedModel kty) testSession counterMech
          baseHandle (encodeDeriveParams frame [derivedTmpl 16])
      accepts label plan = case plan of
        KeyEffect _ _ -> pure ()
        other -> assertFailure (label ++ ": " ++ show other)
  accepts "sha256 hmac key" (planWith "CKK_SHA256_HMAC" oracleFrame)
  accepts "aes key with cmac" (planWith "CKK_AES" cmacFrame)
  expectDeny "other hmac key type" CKR_KEY_TYPE_INCONSISTENT
    (planWith "CKK_SHA512_HMAC" oracleFrame)
  expectDeny "aes key with hmac" CKR_KEY_TYPE_INCONSISTENT
    (planWith "CKK_AES" oracleFrame)
  expectDeny "generic key with cmac" CKR_KEY_TYPE_INCONSISTENT
    (planWith "CKK_GENERIC_SECRET" cmacFrame)
  -- A non-derivable base refuses at the key check.
  expectDeny "no derive flag" CKR_KEY_FUNCTION_NOT_PERMITTED
    (planDerive defaultRules (mkBaseModel "secret" False) testSession
      counterMech baseHandle
      (encodeDeriveParams oracleFrame [derivedTmpl 16]))
