{- | KMAC-shape recipe tests (experimental E01).

The two enabled experimental KMAC rows (@CKM_KMAC128@/@CKM_KMAC256@)
share one parameter shape over @CK_KMAC_PARAMS@: the params-carried
key handle, the exact tag length, and the customization string.
'Haskoki.Recipe.Kmac' owns the canonical codec, parameter
validation, output lengths, and mechanism table; these tests pin
the recipe and its two consumers:

* the model init path enforces per-mechanism KMAC parameters plus
  the params/init handle equality ('validateInit',
  'CKR_MECHANISM_PARAM_INVALID'), and the stable registry refuses
  the ids outright ('CKR_MECHANISM_INVALID');
* the driver maps every covered (mechanism, params) pair to its
  backend 'MacSpec' ('kmacSpecFor' agrees with the recipe table,
  threading the length and customization).
-}
{-# LANGUAGE OverloadedStrings #-}
module RecipeKmacSpec (spec) where

import qualified Data.ByteString as BS
import Data.Word (Word64)
import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (assertBool, assertEqual, testCase)

import Haskoki.Engine.Backend (MacSpec (..))
import Haskoki.Engine.Driver (kmacSpecFor)
import Haskoki.Model (emptyModel)
import Haskoki.Operation
  ( InitArgs (..)
  , InitOutcome (..)
  , KeyPolicy (..)
  , OpEnv (..)
  , emptySessionOps
  , initOperation
  )
import Haskoki.Recipe.Kmac
  ( KmacRecipe (..)
  , decodeKmacParams
  , encodeKmacParams
  , kmacCodec
  , kmacCodecFor
  , kmacParamsKey
  , kmacParamsValid
  , kmacKeyLenValid
  , kmacRecipeFor
  , kmacRecipes
  , maxKmacCustom
  , maxKmacKey
  , maxKmacOut
  , minKmacKey
  , minKmacOut
  )
import Haskoki.Registry
  ( MechanismId (..)
  , Operation (..)
  , ParameterCodec (..)
  , curatedRegistry
  , mkCapabilities
  )
import Haskoki.Registry.Experimental (experimentalRegistry)
import Haskoki.Registry.Experimental.Generated
  ( xckm_KMAC128
  , xckm_KMAC256
  )
import Haskoki.Types
  ( ExternalHandle (..)
  , ReturnCode (..)
  )
import TestSession (testSession)

spec :: TestTree
spec = testGroup "RecipeKmac"
  [ testCase "codec rides both rows" caseCodec
  , testCase "frame round-trips" caseRoundTrip
  , testCase "validation matrix" caseValidation
  , testCase "table resolves both ids only" caseTable
  , testCase "params key extracts" caseKey
  , testCase "init enforces KMAC params and handle equality" caseInitParams
  , testCase "stable registry refuses the ids" caseStableRefuses
  , testCase "driver maps every recipe to its MacSpec" caseDriverMap
  ]

caseCodec :: IO ()
caseCodec = do
  assertEqual "codec" (ParameterCodec "kmac-params" 1) kmacCodec
  assertEqual "row count" 2 (length kmacRecipes)
  mapM_ (\r -> assertEqual ("codec for " ++ show (krName r))
    kmacCodec (kmacCodecFor r)) kmacRecipes
  assertEqual "min out" 1 minKmacOut
  assertEqual "max out" 256 maxKmacOut
  assertEqual "max custom" 512 maxKmacCustom
  assertEqual "min key" 4 minKmacKey
  assertEqual "max key" 512 maxKmacKey
  mapM_ (\n -> assertBool ("key valid " ++ show n) (kmacKeyLenValid n)) [4, 32, 512]
  mapM_ (\n -> assertBool ("key refused " ++ show n) (not (kmacKeyLenValid n))) [0, 3, 513]

caseRoundTrip :: IO ()
caseRoundTrip = do
  let frame = encodeKmacParams 7 32 "tag"
  assertEqual "decode" (Just (7, 32, "tag")) (decodeKmacParams frame)
  let empty = encodeKmacParams 9 16 BS.empty
  assertEqual "decode empty custom" (Just (9, 16, BS.empty))
    (decodeKmacParams empty)

caseValidation :: IO ()
caseValidation = do
  let r128 = KmacRecipe "CKM_KMAC128" 128
      r256 = KmacRecipe "CKM_KMAC256" 256
  assertEqual "table rows" [r128, r256] kmacRecipes
  -- Valid frames pass on either row (the row selects the strength,
  -- the frame carries length and customization).
  assertBool "valid 128" (kmacParamsValid r128 (encodeKmacParams 7 32 "tag"))
  assertBool "valid 256" (kmacParamsValid r256 (encodeKmacParams 7 64 BS.empty))
  assertBool "min length" (kmacParamsValid r128 (encodeKmacParams 7 1 BS.empty))
  assertBool "max length" (kmacParamsValid r128 (encodeKmacParams 7 256 BS.empty))
  -- Zero selects XOF mode: refused (no XOF calls exist).
  assertBool "zero refused"
    (not (kmacParamsValid r128 (encodeKmacParams 7 0 BS.empty)))
  -- Over-max refused (the token restriction).
  assertBool "over-max refused"
    (not (kmacParamsValid r128 (encodeKmacParams 7 257 BS.empty)))
  -- Over-ceiling customization refused.
  assertBool "custom ceiling"
    (not (kmacParamsValid r128
      (encodeKmacParams 7 32 (BS.replicate (maxKmacCustom + 1) 0))))
  assertBool "custom at ceiling"
    (kmacParamsValid r128
      (encodeKmacParams 7 32 (BS.replicate maxKmacCustom 0)))
  -- Malformed frames refuse: empty, truncated, trailing bytes.
  assertBool "empty refused" (not (kmacParamsValid r128 BS.empty))
  let good = encodeKmacParams 7 32 "tag"
  assertBool "truncated refused"
    (not (kmacParamsValid r128 (BS.take (BS.length good - 1) good)))
  assertBool "trailing refused"
    (not (kmacParamsValid r128 (good <> "x")))

caseTable :: IO ()
caseTable = do
  assertEqual "128 resolves" (Just (KmacRecipe "CKM_KMAC128" 128))
    (kmacRecipeFor (MechanismId xckm_KMAC128))
  assertEqual "256 resolves" (Just (KmacRecipe "CKM_KMAC256" 256))
    (kmacRecipeFor (MechanismId xckm_KMAC256))
  -- Stable ids never resolve here (separation: the experimental
  -- table answers experimental ids only).
  assertEqual "sha256-hmac absent" Nothing
    (kmacRecipeFor (MechanismId 0x251))
  assertEqual "external-mu absent" Nothing
    (kmacRecipeFor (MechanismId 0x403c))
  assertEqual "unknown absent" Nothing
    (kmacRecipeFor (MechanismId 0x4712))

caseKey :: IO ()
caseKey = do
  assertEqual "key extracts" (Just 7)
    (kmacParamsKey (encodeKmacParams 7 32 "tag"))
  assertEqual "malformed has no key" (Nothing :: Maybe Word64)
    (kmacParamsKey BS.empty)

kmac128Mech, kmac256Mech :: MechanismId
kmac128Mech = MechanismId xckm_KMAC128
kmac256Mech = MechanismId xckm_KMAC256

testEnv :: OpEnv
testEnv = OpEnv
  { oeRegistry = experimentalRegistry
  , oeCaps = mkCapabilities
      [ (kmac128Mech, OpSign), (kmac128Mech, OpVerify)
      , (kmac256Mech, OpSign), (kmac256Mech, OpVerify)
      ]
  , oeModel = emptyModel
  }

stableEnv :: OpEnv
stableEnv = OpEnv
  { oeRegistry = curatedRegistry
  , oeCaps = mkCapabilities
      [ (kmac128Mech, OpSign), (kmac256Mech, OpSign) ]
  , oeModel = emptyModel
  }

-- | Unknown handle: valid parameters proceed PAST the parameter check
-- to key resolution ('CKR_KEY_HANDLE_INVALID', proving acceptance);
-- bad parameters stop at 'CKR_MECHANISM_PARAM_INVALID'.
badKey :: KeyPolicy
badKey = KeyPolicy (ExternalHandle 999) [OpSign] False

runInit :: OpEnv -> InitArgs -> ReturnCode
runInit env args = ioCode (snd (initOperation env emptySessionOps testSession args))

caseInitParams :: IO ()
caseInitParams = do
  let valid = encodeKmacParams 999 32 "tag"
  assertEqual "valid passes params" CKR_KEY_HANDLE_INVALID
    (runInit testEnv (InitArgs OpSign kmac128Mech valid (Just badKey) Nothing Nothing))
  assertEqual "256 valid passes params" CKR_KEY_HANDLE_INVALID
    (runInit testEnv (InitArgs OpSign kmac256Mech valid (Just badKey) Nothing Nothing))
  assertEqual "verify valid passes params" CKR_KEY_HANDLE_INVALID
    (runInit testEnv (InitArgs OpVerify kmac128Mech valid (Just badKey) Nothing Nothing))
  -- Params handle must equal the init handle.
  assertEqual "handle mismatch refused" CKR_MECHANISM_PARAM_INVALID
    (runInit testEnv (InitArgs OpSign kmac128Mech
      (encodeKmacParams 7 32 "tag") (Just badKey) Nothing Nothing))
  -- Length matrix.
  assertEqual "zero refused" CKR_MECHANISM_PARAM_INVALID
    (runInit testEnv (InitArgs OpSign kmac128Mech
      (encodeKmacParams 999 0 BS.empty) (Just badKey) Nothing Nothing))
  assertEqual "over-max refused" CKR_MECHANISM_PARAM_INVALID
    (runInit testEnv (InitArgs OpSign kmac128Mech
      (encodeKmacParams 999 257 BS.empty) (Just badKey) Nothing Nothing))
  assertEqual "empty refused" CKR_MECHANISM_PARAM_INVALID
    (runInit testEnv (InitArgs OpSign kmac128Mech
      BS.empty (Just badKey) Nothing Nothing))

caseStableRefuses :: IO ()
caseStableRefuses = do
  let valid = encodeKmacParams 999 32 "tag"
  -- The stable registry has no behavior for the ids: unknown
  -- mechanism, even with valid parameters and willing caps.
  assertEqual "stable refuses 128" CKR_MECHANISM_INVALID
    (runInit stableEnv (InitArgs OpSign kmac128Mech valid (Just badKey) Nothing Nothing))
  assertEqual "stable refuses 256" CKR_MECHANISM_INVALID
    (runInit stableEnv (InitArgs OpSign kmac256Mech valid (Just badKey) Nothing Nothing))

caseDriverMap :: IO ()
caseDriverMap = do
  assertEqual "driver 128"
    (Just (MacKMAC128 32 "tag"))
    (kmacSpecFor kmac128Mech (encodeKmacParams 999 32 "tag"))
  assertEqual "driver 256"
    (Just (MacKMAC256 64 BS.empty))
    (kmacSpecFor kmac256Mech (encodeKmacParams 999 64 BS.empty))
  assertEqual "driver rejects bad length" Nothing
    (kmacSpecFor kmac128Mech (encodeKmacParams 999 0 BS.empty))
  assertEqual "driver rejects empty" Nothing
    (kmacSpecFor kmac128Mech BS.empty)
  assertEqual "driver rejects foreign id" Nothing
    (kmacSpecFor (MechanismId 0x251) (encodeKmacParams 999 32 "tag"))
