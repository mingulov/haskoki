{- | AES-GCM AEAD recipe tests.

The single-row GCM group: caller-supplied IV (1..128 bytes),
NIST SP 800-38D tag widths, AAD bound at seal ('gcm-params/1':
tag length, IV length, IV, AAD). 'Haskoki.Recipe.Gcm' owns the
canonical codec and parameter validation; these tests pin the
recipe and its two consumers:

* the model init path enforces GCM parameters ('validateInit',
  'CKR_MECHANISM_PARAM_INVALID');
* the driver maps every covered (mechanism, key length, params)
  triple to its backend 'AeadSpec' ('aeadSpecFor' agrees with
  the recipe table: key length selects the AES width, the IV
  length is the nonce length, the tag width crosses intact).
-}
{-# LANGUAGE OverloadedStrings #-}
module RecipeGcmSpec (spec) where

import qualified Data.ByteString as BS
import qualified Data.Set as Set
import Data.Text (Text)
import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (assertBool, assertEqual, assertFailure, testCase)

import Haskoki.Engine.Backend (AeadSpec (..))
import Haskoki.Engine.Driver (aeadSpecFor)
import Haskoki.Model (emptyModel)
import Haskoki.Operation
  ( CipherSpec (..)
  , InitArgs (..)
  , InitOutcome (..)
  , KeyPolicy (..)
  , OpEnv (..)
  , emptySessionOps
  , initOperation
  )
import Haskoki.Recipe.Gcm
  ( GcmRecipe (..)
  , encodeGcmParams
  , gcmCodec
  , gcmCodecFor
  , gcmParamsValid
  , gcmRecipeFor
  , gcmRecipes
  )
import Haskoki.Recipe.MessageAead
  ( AeadMessage (..)
  , IvGenerator (..)
  , IvRefusal (..)
  , IvSource (..)
  , IvState
  , makeIv
  )
import Haskoki.Registry
  ( MechanismId (..)
  , Operation (..)
  , ParameterCodec (..)
  , curatedRegistry
  , mkCapabilities
  )
import Haskoki.Registry.Generated
  ( mustGeneratedId
  , ckm_AES_CBC
  , ckm_AES_GCM
  , ckm_SHA256
  )
import Haskoki.Types
  ( ExternalHandle (..)
  , ReturnCode (..)
  )
import TestSession (testSession)

spec :: TestTree
spec = testGroup "AES-GCM recipe"
  [ testCase "recipe table covers AES-GCM alone" caseTable
  , testCase "recipe lookup resolves by id" caseLookup
  , testCase "codec is gcm-params/1" caseCodec
  , testCase "params: caller IV, approved tag widths" caseParams
  , testCase "init enforces GCM params" caseInitParams
  , testCase "driver maps every triple to its AeadSpec" caseDriverMap
  , testCase "a message generator never repeats an IV" caseGenerators
  , testCase "counter generators refuse without a reservation" caseCounterNeedsBase
  ]

-- | With 8 bits to count in, each counting generator gives all 256 IVs
-- once and then stops, also when the caller passes the last IV back.
-- The counter generators count the durable values the FFI reserved
-- (one per message); the test feeds 0..255 like the FFI would.
caseGenerators :: IO ()
caseGenerators = mapM_ check [IvAny, IvCounter, IvCounterXor]
  where
    check g = do
      let (ivs, end) = run g Nothing (BS.replicate 12 0xf7) 0
      assertEqual (show g ++ " count") 256 (length ivs)
      assertEqual (show g ++ " distinct") 256 (Set.size (Set.fromList ivs))
      assertEqual (show g ++ " fixed part") [BS.replicate 11 0xf7]
        (Set.toList (Set.fromList (map (BS.take 11) ivs)))
      assertEqual (show g ++ " end") IvUsedUp end
    aux :: IvGenerator -> Int -> BS.ByteString
    aux g n
      | g == IvAny = BS.replicate 12 0x9c
      | otherwise =
          BS.pack [0, 0, 0, 0, 0, 0, fromIntegral (n `div` 256), fromIntegral n]
    run :: IvGenerator -> Maybe IvState -> BS.ByteString -> Int -> ([BS.ByteString], IvRefusal)
    run g st iv n
      -- Real exhaustion hits at 256: never hang the suite on a
      -- generator that forgot to stop.
      | n > 300 = error ("IV generator " ++ show g ++ " did not exhaust")
      | otherwise =
          case makeIv st (AeadMessage iv 16 0 (IvMade g 88 (aux g n))) of
            Left refusal -> ([], refusal)
            Right (next, st') -> let (more, end) = run g st' next (n + 1) in (next : more, end)

-- | A counter message without its 8-byte reserved value refuses
-- instead of counting from a guess.
caseCounterNeedsBase :: IO ()
caseCounterNeedsBase = mapM_ check [IvCounter, IvCounterXor]
  where
    check g = case makeIv Nothing
        (AeadMessage (BS.replicate 12 0xf7) 16 0 (IvMade g 88 BS.empty)) of
      Left (IvBadRequest _) -> pure ()
      other -> assertFailure (show g ++ " must refuse, got: " ++ show other)

caseTable :: IO ()
caseTable = do
  assertEqual "recipe count" 1 (length gcmRecipes)
  case gcmRecipes of
    [r] -> assertEqual "row" ("CKM_AES_GCM" :: Text) (gcmName r)
    rs -> assertFailure ("rows: " ++ show (length rs))

caseLookup :: IO ()
caseLookup = do
  case gcmRecipeFor (MechanismId ckm_AES_GCM) of
    Nothing -> assertFailure "unresolved CKM_AES_GCM"
    Just r -> assertEqual "lookup" ("CKM_AES_GCM" :: Text) (gcmName r)
  assertEqual "unknown id has no recipe" Nothing
    (gcmRecipeFor (MechanismId 0x4712))
  assertEqual "digest mech has no GCM recipe" Nothing
    (gcmRecipeFor (MechanismId ckm_SHA256))
  assertEqual "CBC has no GCM recipe" Nothing
    (gcmRecipeFor (MechanismId ckm_AES_CBC))

caseCodec :: IO ()
caseCodec = do
  assertEqual "group codec" (ParameterCodec "gcm-params" 1) gcmCodec
  case gcmRecipeFor (MechanismId ckm_AES_GCM) of
    Nothing -> assertFailure "unresolved CKM_AES_GCM"
    Just r -> assertEqual "row codec" gcmCodec (gcmCodecFor r)

recipeOf :: Text -> GcmRecipe
recipeOf name =
  case gcmRecipeFor (MechanismId (mustGeneratedId name)) of
    Just r -> r
    Nothing -> error ("test recipe missing: " ++ show name)

iv12 :: BS.ByteString
iv12 = "0123456789ab"

caseParams :: IO ()
caseParams = do
  let gcm = recipeOf "CKM_AES_GCM"
      good tag iv = encodeGcmParams iv "AD" tag
  -- Every approved tag width validates at the standard nonce.
  mapM_ (\t -> assertBool ("tag " ++ show t)
    (gcmParamsValid gcm (good t iv12))) [4, 8, 12, 13, 14, 15, 16]
  -- Unapproved widths refuse.
  mapM_ (\t -> assertBool ("tag refused " ++ show t)
    (not (gcmParamsValid gcm (good t iv12)))) [0, 1, 7, 11, 17, 32]
  -- IV bounds: 1..128 bytes.
  assertBool "iv 1 valid"
    (gcmParamsValid gcm (good 16 "x"))
  assertBool "iv 128 valid"
    (gcmParamsValid gcm (good 16 (BS.replicate 128 0)))
  assertBool "iv empty refused"
    (not (gcmParamsValid gcm (good 16 BS.empty)))
  assertBool "iv 129 refused"
    (not (gcmParamsValid gcm (good 16 (BS.replicate 129 0))))
  -- AAD is free-form (including empty); garbage never validates.
  assertBool "empty aad valid"
    (gcmParamsValid gcm (encodeGcmParams iv12 BS.empty 16))
  assertBool "garbage refused" (not (gcmParamsValid gcm "nope"))
  assertBool "truncated refused"
    (not (gcmParamsValid gcm (BS.take 20 (good 16 iv12))))

gcmMech :: MechanismId
gcmMech = MechanismId ckm_AES_GCM

testEnv :: OpEnv
testEnv = OpEnv
  { oeRegistry = curatedRegistry
  , oeCaps = mkCapabilities [(gcmMech, OpEncrypt)]
  , oeModel = emptyModel
  }

-- | Unknown handle: valid parameters proceed PAST the parameter check
-- to key resolution ('CKR_KEY_HANDLE_INVALID', proving acceptance);
-- bad parameters stop at 'CKR_MECHANISM_PARAM_INVALID' (PKCS#11 v3.1
-- section 5.1.6: invalid parameters supplied to the mechanism).
badKey :: KeyPolicy
badKey = KeyPolicy (ExternalHandle 999) [OpEncrypt] False

runInit :: InitArgs -> ReturnCode
runInit args = ioCode (snd (initOperation testEnv emptySessionOps testSession args))

mkArgs :: MechanismId -> BS.ByteString -> InitArgs
mkArgs mech params = InitArgs OpEncrypt mech params (Just badKey)
  (Just (CipherSpec 1 False)) Nothing

caseInitParams :: IO ()
caseInitParams = do
  let good = encodeGcmParams iv12 "AD" 16
  assertEqual "empty iv refused" CKR_MECHANISM_PARAM_INVALID
    (runInit (mkArgs gcmMech (encodeGcmParams BS.empty "AD" 16)))
  assertEqual "bad tag refused" CKR_MECHANISM_PARAM_INVALID
    (runInit (mkArgs gcmMech (encodeGcmParams iv12 "AD" 7)))
  assertEqual "garbage refused" CKR_MECHANISM_PARAM_INVALID
    (runInit (mkArgs gcmMech "nope"))
  assertEqual "valid params pass to key resolution" CKR_KEY_HANDLE_INVALID
    (runInit (mkArgs gcmMech good))

caseDriverMap :: IO ()
caseDriverMap = do
  let params tag iv = encodeGcmParams iv "AD" tag
      p12 = params 16 iv12
  assertEqual "gcm-128" (Just (AeadSpec "AES-128-GCM" 12 16))
    (aeadSpecFor gcmMech 16 p12)
  assertEqual "gcm-192" (Just (AeadSpec "AES-192-GCM" 12 16))
    (aeadSpecFor gcmMech 24 p12)
  assertEqual "gcm-256" (Just (AeadSpec "AES-256-GCM" 12 16))
    (aeadSpecFor gcmMech 32 p12)
  -- The nonce length follows the IV; the tag width crosses intact.
  assertEqual "gcm-256 short iv/narrow tag"
    (Just (AeadSpec "AES-256-GCM" 8 12))
    (aeadSpecFor gcmMech 32 (params 12 "12345678"))
  assertEqual "gcm rejects bad keylen" Nothing
    (aeadSpecFor gcmMech 15 p12)
  assertEqual "gcm rejects bad tag" Nothing
    (aeadSpecFor gcmMech 32 (params 7 iv12))
  assertEqual "gcm rejects empty iv" Nothing
    (aeadSpecFor gcmMech 32 (params 16 BS.empty))
  assertEqual "non-gcm uncovered" Nothing
    (aeadSpecFor (MechanismId ckm_SHA256) 32 p12)
  -- Whole-table agreement: every (row, key length, tag width)
  -- triple maps with the recipe's own geometry.
  mapM_ (\n -> mapM_ (\t -> case aeadSpecFor gcmMech n (params t iv12) of
      Nothing -> assertFailure ("unmapped " ++ show n ++ "/" ++ show t)
      Just s -> do
        assertEqual ("alg " ++ show n) (algOf n) (aeadAlg s)
        assertEqual "nonce 12" 12 (aeadNonceLen s)
        assertEqual ("tag " ++ show t) t (aeadTagLen s)
      ) [4, 8, 12, 13, 14, 15, 16]
    ) [16, 24, 32]
  where
    algOf :: Int -> String
    algOf 16 = "AES-128-GCM"
    algOf 24 = "AES-192-GCM"
    algOf _ = "AES-256-GCM"
