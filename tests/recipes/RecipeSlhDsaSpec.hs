{- | SLH-DSA recipe tests.

The SLH-DSA group: one header mechanism, @CKM_SLH_DSA@, with the
optional @CK_SIGN_ADDITIONAL_CONTEXT@ parameter shape -
@slhdsa-params\/1@: a hedge word plus a context string (our
engine convention). The struct is OPTIONAL (PKCS #11 v3.2
section SLH-DSA Signature: no parameter means hedge-preferred with an
empty context - the opposite of EdDSA): missing parameters
decode to the default and validate. All three hedge variants
serve (preferred/required ride the provider default, proven
hedged; deterministic sets the provider @deterministic@ param),
context 0..255 serves (the FIPS 205 bound); hedge words past 2
and longer contexts refuse at the recipe. The set label
comes from the key's SPKI OID.

Pre-hash members (PKCS #11 v3.2 HashSLH-DSA Signature +
HashSLH-DSA Signature with hashing): the generic
@CKM_HASH_SLH_DSA@ (caller-hashed input; the REQUIRED
@CK_HASH_SIGN_ADDITIONAL_CONTEXT@ parameter rides
@slhdsa-prehash-params\/1@: hedge word, context, hash id) plus
the 10 hash-specific variants (the token hashes; the OPTIONAL
@CK_SIGN_ADDITIONAL_CONTEXT@ rides @slhdsa-params\/1@ like
pure). Execution forms the external M' and signs/verifies it
with provider encoding disabled (message-encoding 0).
'Haskoki.Recipe.SlhDsa' owns the group's canonical codecs,
parameter validation, and mechanism table; these tests pin the
recipe and its consumers:

* the model init path enforces SLH-DSA parameters
  ('validateInit', 'CKR_MECHANISM_PARAM_INVALID'; empty passes
  on pure and hash-specific rows, the generic row requires its
  struct);
* the sign planners enforce the generic digest-length check
  ('CKR_DATA_LEN_RANGE' on short/long digests; verify takes
  any length; variants hash arbitrary messages) and the
  generic single-part rule (updates refuse
  'CKR_MECHANISM_INVALID'; variants buffer multipart);
* the driver maps the covered (mechanism, params, key) triple
  to its backend 'SigSpec' ('slhdsaSpecFor' agrees with the
  recipe table; the set label comes from the key's SPKI OID,
  defaulting to SLH-DSA-44 - key shape is the backend's call);
* the external M' encoding matches its python-hashlib oracle
  byte for byte, and the digest table pins OIDs plus widths;
* engines execute the pinned specs on all three levels
  (SyntheticSpec roundtrips, OpenSSLSpec interop vectors
  against the pinned libcrypto).
-}
{-# LANGUAGE OverloadedStrings #-}
module RecipeSlhDsaSpec (spec) where

import qualified Data.ByteString as BS
import Data.Char (digitToInt, isHexDigit)
import qualified Data.Map.Strict as Map
import Data.Text (Text)
import qualified Data.Text as T
import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (assertBool, assertEqual, assertFailure, testCase)

import Haskoki.Attribute (AttributeType (..), AttributeValue (..))
import Haskoki.Engine.Backend
  ( KeyMaterial (..)
  , PqcSigAlg (..)
  , SigSpec (..)
  )
import Haskoki.Engine.Driver (slhdsaLevelOfKey, slhdsaSpecFor)
import Haskoki.Model
  ( HandleBinding (..)
  , Model (..)
  , ObjectState (..)
  , emptyModel
  )
import Haskoki.Operation
  ( CryptoResult (..)
  , InitArgs (..)
  , InitOutcome (..)
  , KeyPolicy (..)
  , OpEnv (..)
  , SlotKind (..)
  , StepOutcome (..)
  , activeSlots
  , emptySessionOps
  , initOperation
  , retryStaged
  )
import Haskoki.Operation.Prehash
  ( PrehashDigest (..)
  , encodePrehashOuter
  , prehashCkm
  , prehashOfCkm
  , prehashOid
  , prehashOutLen
  )
import Haskoki.Operation.Signature
  ( finishSign
  , planSignFinal
  , planSignOneShot
  , planSignUpdate
  , planVerifyFinal
  , planVerifyOneShot
  , planVerifyUpdate
  , retrySignFinal
  )
import Haskoki.Recipe.SlhDsa
  ( SlhdsaHedge (..)
  , SlhdsaMode (..)
  , SlhdsaRecipe (..)
  , decodeSlhdsaParams
  , decodeSlhdsaPrehashParams
  , encodeSlhdsaParams
  , encodeSlhdsaPrehashParams
  , slhdsaCodec
  , slhdsaCodecFor
  , slhdsaParamsValid
  , slhdsaPrehashCodec
  , slhdsaRecipeFor
  , slhdsaRecipes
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
  , ckm_DSA
  , ckm_ECDSA
  , ckm_EDDSA
  , ckm_ML_DSA
  , ckm_SLH_DSA
  )
import Haskoki.Request (FunctionId (..), OutputIntent (..))
import Haskoki.Types
  ( ExternalHandle (..)
  , Generation (..)
  , ObjectId (..)
  , ReturnCode (..)
  , Revision (..)
  , SlotId (..)
  )
import TestSession (testSession)

spec :: TestTree
spec = testGroup "SLH-DSA recipe"
  [ testCase "recipe table covers pure plus pre-hash" caseTable
  , testCase "recipe lookup resolves by id" caseLookup
  , testCase "codec is slhdsa-params/1, generic prehash-params/1" caseCodec
  , testCase "params: all hedges plus short contexts" caseParams
  , testCase "generic params: struct required, hash on-table" caseGenericParams
  , testCase "init enforces SLH-DSA params" caseInitParams
  , testCase "driver maps the triple to its SigSpec" caseDriverMap
  , testCase "driver maps pre-hash rows to PH specs" caseDriverPrehash
  , testCase "pre-hash encoding matches its oracle" casePrehashEncoding
  , testCase "generic sign: digest length plus single-part" caseGenericLength
  , testCase "generic finals refuse as multipart" caseGenericFinals
  , testCase "level sniff reads the SPKI OID" caseLevelSniff
  ]

caseTable :: IO ()
caseTable = do
  assertEqual "recipe count" 12 (length slhdsaRecipes)
  assertEqual "row modes"
    [ ("CKM_SLH_DSA", SlhDsaPure)
    , ("CKM_HASH_SLH_DSA", SlhDsaGeneric)
    , ("CKM_HASH_SLH_DSA_SHA224", SlhDsaHash PH_SHA224)
    , ("CKM_HASH_SLH_DSA_SHA256", SlhDsaHash PH_SHA256)
    , ("CKM_HASH_SLH_DSA_SHA384", SlhDsaHash PH_SHA384)
    , ("CKM_HASH_SLH_DSA_SHA512", SlhDsaHash PH_SHA512)
    , ("CKM_HASH_SLH_DSA_SHA3_224", SlhDsaHash PH_SHA3_224)
    , ("CKM_HASH_SLH_DSA_SHA3_256", SlhDsaHash PH_SHA3_256)
    , ("CKM_HASH_SLH_DSA_SHA3_384", SlhDsaHash PH_SHA3_384)
    , ("CKM_HASH_SLH_DSA_SHA3_512", SlhDsaHash PH_SHA3_512)
    , ("CKM_HASH_SLH_DSA_SHAKE128", SlhDsaHash PH_SHAKE128)
    , ("CKM_HASH_SLH_DSA_SHAKE256", SlhDsaHash PH_SHAKE256)
    ]
    [(rslName r, rslMode r) | r <- slhdsaRecipes]

caseLookup :: IO ()
caseLookup = do
  case slhdsaRecipeFor (MechanismId (mustGeneratedId "CKM_SLH_DSA")) of
    Nothing -> assertFailure "CKM_SLH_DSA unresolved"
    Just r -> assertEqual "lookup CKM_SLH_DSA" "CKM_SLH_DSA" (rslName r)
  assertEqual "generic resolves" (Just SlhDsaGeneric)
    (rslMode <$> slhdsaRecipeFor (MechanismId (mustGeneratedId "CKM_HASH_SLH_DSA")))
  assertEqual "variant resolves" (Just (SlhDsaHash PH_SHA256))
    (rslMode <$> slhdsaRecipeFor (MechanismId (mustGeneratedId "CKM_HASH_SLH_DSA_SHA256")))
  assertEqual "shake variant resolves" (Just (SlhDsaHash PH_SHAKE256))
    (rslMode <$> slhdsaRecipeFor (MechanismId (mustGeneratedId "CKM_HASH_SLH_DSA_SHAKE256")))
  assertEqual "unknown id has no recipe" Nothing
    (slhdsaRecipeFor (MechanismId 0x4712))
  assertEqual "ECDSA has no SLH-DSA recipe" Nothing
    (slhdsaRecipeFor (MechanismId ckm_ECDSA))
  assertEqual "DSA has no SLH-DSA recipe" Nothing
    (slhdsaRecipeFor (MechanismId ckm_DSA))
  assertEqual "EdDSA has no SLH-DSA recipe" Nothing
    (slhdsaRecipeFor (MechanismId ckm_EDDSA))
  assertEqual "ML-DSA has no SLH-DSA recipe" Nothing
    (slhdsaRecipeFor (MechanismId ckm_ML_DSA))
  assertEqual "raw id resolves" (Just "CKM_SLH_DSA")
    (rslName <$> slhdsaRecipeFor (MechanismId ckm_SLH_DSA))

-- | Canonical default-params image: two zero words (hedge 0 =
-- preferred, length 0).
defaultImage :: BS.ByteString
defaultImage = BS.replicate 16 0x00

caseCodec :: IO ()
caseCodec = do
  assertEqual "slhdsa codec" (ParameterCodec "slhdsa-params" 1) slhdsaCodec
  assertEqual "slhdsa prehash codec" (ParameterCodec "slhdsa-prehash-params" 1) slhdsaPrehashCodec
  case slhdsaRecipeFor (MechanismId ckm_SLH_DSA) of
    Nothing -> assertFailure "CKM_SLH_DSA unresolved"
    Just r -> assertEqual "codec row" slhdsaCodec (slhdsaCodecFor r)
  case slhdsaRecipeFor (MechanismId (mustGeneratedId "CKM_HASH_SLH_DSA")) of
    Nothing -> assertFailure "CKM_HASH_SLH_DSA unresolved"
    Just r -> assertEqual "generic codec row" slhdsaPrehashCodec (slhdsaCodecFor r)
  case slhdsaRecipeFor (MechanismId (mustGeneratedId "CKM_HASH_SLH_DSA_SHA256")) of
    Nothing -> assertFailure "CKM_HASH_SLH_DSA_SHA256 unresolved"
    Just r -> assertEqual "variant codec row" slhdsaCodec (slhdsaCodecFor r)
  assertEqual "default encodes to two zero words" defaultImage
    (encodeSlhdsaParams SlhPreferred BS.empty)
  assertEqual "empty decodes to the default (struct optional)" (Just (SlhPreferred, BS.empty))
    (decodeSlhdsaParams BS.empty)
  assertEqual "default image decodes" (Just (SlhPreferred, BS.empty))
    (decodeSlhdsaParams defaultImage)
  assertEqual "hedge roundtrips" (Just (SlhRequired, BS.empty))
    (decodeSlhdsaParams (encodeSlhdsaParams SlhRequired BS.empty))
  assertEqual "deterministic roundtrips" (Just (SlhDeterministic, BS.empty))
    (decodeSlhdsaParams (encodeSlhdsaParams SlhDeterministic BS.empty))
  assertEqual "context roundtrips" (Just (SlhPreferred, "CTX"))
    (decodeSlhdsaParams (encodeSlhdsaParams SlhPreferred "CTX"))
  assertEqual "deterministic context roundtrips" (Just (SlhDeterministic, "CTX"))
    (decodeSlhdsaParams (encodeSlhdsaParams SlhDeterministic "CTX"))
  -- Generic struct: hedge + context + hash word; empty never
  -- decodes (the struct is required - no hash default exists).
  let sha256 = prehashCkm PH_SHA256
  assertEqual "generic roundtrips"
    (Just (SlhDeterministic, "CTX", sha256))
    (decodeSlhdsaPrehashParams (encodeSlhdsaPrehashParams SlhDeterministic "CTX" sha256))
  assertEqual "generic empty refused" Nothing
    (decodeSlhdsaPrehashParams BS.empty)
  assertEqual "generic pure image refused" Nothing
    (decodeSlhdsaPrehashParams defaultImage)
  assertEqual "generic truncated refused" Nothing
    (decodeSlhdsaPrehashParams (BS.take 20 (encodeSlhdsaPrehashParams SlhPreferred BS.empty sha256)))
  assertEqual "generic trailing refused" Nothing
    (decodeSlhdsaPrehashParams (encodeSlhdsaPrehashParams SlhPreferred BS.empty sha256 <> "x"))

recipeOf :: Text -> SlhdsaRecipe
recipeOf name =
  case slhdsaRecipeFor (MechanismId (mustGeneratedId name)) of
    Just r -> r
    Nothing -> error ("test recipe missing: " ++ T.unpack name)

-- | Big-endian u64 word (canonical codec byte order).
word64 :: Int -> BS.ByteString
word64 n = BS.pack [fromIntegral ((n `div` (256 ^ s)) `mod` 256) | s <- ([7, 6 .. 0] :: [Int])]

caseParams :: IO ()
caseParams = do
  let r = recipeOf "CKM_SLH_DSA"
  assertBool "empty valid (struct optional)" (slhdsaParamsValid r BS.empty)
  assertBool "default image valid" (slhdsaParamsValid r defaultImage)
  assertBool "preferred valid"
    (slhdsaParamsValid r (encodeSlhdsaParams SlhPreferred BS.empty))
  assertBool "required valid"
    (slhdsaParamsValid r (encodeSlhdsaParams SlhRequired BS.empty))
  assertBool "deterministic valid"
    (slhdsaParamsValid r (encodeSlhdsaParams SlhDeterministic BS.empty))
  assertBool "context valid"
    (slhdsaParamsValid r (encodeSlhdsaParams SlhPreferred "CTX"))
  assertBool "255-byte context valid"
    (slhdsaParamsValid r (encodeSlhdsaParams SlhPreferred (BS.replicate 255 0x41)))
  assertBool "256-byte context refused"
    (not (slhdsaParamsValid r (encodeSlhdsaParams SlhPreferred (BS.replicate 256 0x41))))
  assertBool "hedge word 3 refused"
    (not (slhdsaParamsValid r (word64 3 <> word64 0)))
  -- Malformed sweep: validity agrees with (decoder + FIPS
  -- context bound) on every input (the two entry points cannot
  -- drift apart).
  let bogus =
        [ "RAW", "PEM", BS.singleton 0x00, BS.replicate 8 0x00
        , BS.replicate 15 0x00, BS.replicate 17 0x00
        , word64 3 <> word64 0
        , word64 0 <> word64 5 <> "AB"
        , defaultImage <> BS.singleton 0x00
        , encodeSlhdsaParams SlhPreferred BS.empty <> "trailing"
        , encodeSlhdsaParams SlhPreferred (BS.replicate 256 0x41)
        , BS.replicate 64 0x41
        ]
      expect p = case decodeSlhdsaParams p of
        Just (_, ctx) -> BS.length ctx <= 255
        Nothing -> False
  mapM_ (\p -> do
    assertBool ("bogus refused " ++ show p) (not (slhdsaParamsValid r p))
    assertEqual ("validity agrees " ++ show p) (expect p) (slhdsaParamsValid r p)
    ) bogus
  mapM_ (\p ->
    assertEqual ("validity agrees " ++ show p) (expect p) (slhdsaParamsValid r p)
    ) [BS.empty, defaultImage, encodeSlhdsaParams SlhDeterministic "CTX"]
  -- Hash-specific variants share the pure codec: empty passes,
  -- contexts bound identically.
  let v = recipeOf "CKM_HASH_SLH_DSA_SHA256"
  assertBool "variant empty valid" (slhdsaParamsValid v BS.empty)
  assertBool "variant context valid"
    (slhdsaParamsValid v (encodeSlhdsaParams SlhDeterministic "CTX"))
  assertBool "variant 256-byte context refused"
    (not (slhdsaParamsValid v (encodeSlhdsaParams SlhPreferred (BS.replicate 256 0x41))))

caseGenericParams :: IO ()
caseGenericParams = do
  let g = recipeOf "CKM_HASH_SLH_DSA"
      good h = encodeSlhdsaPrehashParams SlhPreferred "CTX" (prehashCkm h)
  assertBool "generic empty refused" (not (slhdsaParamsValid g BS.empty))
  assertBool "generic pure image refused" (not (slhdsaParamsValid g defaultImage))
  -- All ten table hashes validate (SHAKE names its key-derive
  -- CKMs - no bare SHAKE digest CKM exists).
  mapM_ (\h -> assertBool ("hash valid " ++ show h) (slhdsaParamsValid g (good h)))
    [minBound .. maxBound]
  -- Off-table hash ids refuse (MD5, SHA-1, zero, garbage).
  let badIds =
        [ mustGeneratedId "CKM_MD5"
        , mustGeneratedId "CKM_SHA_1"
        , 0
        , 0x4712
        , mustGeneratedId "CKM_SHA512_256"
        ]
  mapM_ (\w -> assertBool ("hash refused " ++ show w)
    (not (slhdsaParamsValid g (encodeSlhdsaPrehashParams SlhPreferred BS.empty w)))) badIds
  -- Hedge/context rules match pure (words 0..2, ctx to 255).
  assertBool "generic deterministic valid"
    (slhdsaParamsValid g (encodeSlhdsaPrehashParams SlhDeterministic BS.empty (prehashCkm PH_SHA256)))
  assertBool "generic 255-byte context valid"
    (slhdsaParamsValid g (encodeSlhdsaPrehashParams SlhPreferred (BS.replicate 255 0x41) (prehashCkm PH_SHA256)))
  assertBool "generic 256-byte context refused"
    (not (slhdsaParamsValid g (encodeSlhdsaPrehashParams SlhPreferred (BS.replicate 256 0x41) (prehashCkm PH_SHA256))))
  assertBool "generic hedge word 3 refused"
    (not (slhdsaParamsValid g (word64 3 <> word64 0 <> word64 0x250)))

slhdsaMech :: MechanismId
slhdsaMech = MechanismId ckm_SLH_DSA

genericMech :: MechanismId
genericMech = MechanismId (mustGeneratedId "CKM_HASH_SLH_DSA")

variantMech :: MechanismId
variantMech = MechanismId (mustGeneratedId "CKM_HASH_SLH_DSA_SHA256")

testEnv :: OpEnv
testEnv = OpEnv
  { oeRegistry = curatedRegistry
  , oeCaps = mkCapabilities
      [ (slhdsaMech, OpSign)
      , (genericMech, OpSign), (genericMech, OpVerify)
      , (variantMech, OpSign), (variantMech, OpVerify)
      ]
  , oeModel = emptyModel
  }

-- | Unknown handle: valid parameters proceed PAST the parameter check
-- to key resolution ('CKR_KEY_HANDLE_INVALID', proving acceptance);
-- bad parameters stop at 'CKR_MECHANISM_PARAM_INVALID' (PKCS#11 v3.1
-- section 5.1.6: invalid parameters supplied to the mechanism).
badKey :: KeyPolicy
badKey = KeyPolicy (ExternalHandle 999) [OpSign] False

runInit :: InitArgs -> ReturnCode
runInit args = ioCode (snd (initOperation testEnv emptySessionOps testSession args))

caseInitParams :: IO ()
caseInitParams = do
  assertEqual "empty passes params (struct optional)" CKR_KEY_HANDLE_INVALID
    (runInit (InitArgs OpSign slhdsaMech BS.empty (Just badKey) Nothing Nothing))
  assertEqual "default passes params" CKR_KEY_HANDLE_INVALID
    (runInit (InitArgs OpSign slhdsaMech defaultImage (Just badKey) Nothing Nothing))
  assertEqual "context passes params" CKR_KEY_HANDLE_INVALID
    (runInit (InitArgs OpSign slhdsaMech (encodeSlhdsaParams SlhPreferred "CTX") (Just badKey) Nothing Nothing))
  assertEqual "deterministic passes params" CKR_KEY_HANDLE_INVALID
    (runInit (InitArgs OpSign slhdsaMech (encodeSlhdsaParams SlhDeterministic BS.empty) (Just badKey) Nothing Nothing))
  assertEqual "hedge word 3 refused" CKR_MECHANISM_PARAM_INVALID
    (runInit (InitArgs OpSign slhdsaMech (word64 3 <> word64 0) (Just badKey) Nothing Nothing))
  assertEqual "overlong context refused" CKR_MECHANISM_PARAM_INVALID
    (runInit (InitArgs OpSign slhdsaMech (encodeSlhdsaParams SlhPreferred (BS.replicate 256 0x41)) (Just badKey) Nothing Nothing))
  assertEqual "malformed refused" CKR_MECHANISM_PARAM_INVALID
    (runInit (InitArgs OpSign slhdsaMech "PEM" (Just badKey) Nothing Nothing))
  -- Generic init: the struct is required and the hash on-table.
  let sha256 = prehashCkm PH_SHA256
      genCtx = encodeSlhdsaPrehashParams SlhPreferred "CTX" sha256
  assertEqual "generic struct passes params" CKR_KEY_HANDLE_INVALID
    (runInit (InitArgs OpSign genericMech genCtx (Just badKey) Nothing Nothing))
  assertEqual "generic empty refused" CKR_MECHANISM_PARAM_INVALID
    (runInit (InitArgs OpSign genericMech BS.empty (Just badKey) Nothing Nothing))
  assertEqual "generic pure image refused" CKR_MECHANISM_PARAM_INVALID
    (runInit (InitArgs OpSign genericMech defaultImage (Just badKey) Nothing Nothing))
  assertEqual "generic off-table hash refused" CKR_MECHANISM_PARAM_INVALID
    (runInit (InitArgs OpSign genericMech
      (encodeSlhdsaPrehashParams SlhPreferred BS.empty (mustGeneratedId "CKM_SHA_1"))
      (Just badKey) Nothing Nothing))
  assertEqual "generic verify follows the params gate" CKR_MECHANISM_PARAM_INVALID
    (runInit (InitArgs OpVerify genericMech BS.empty (Just badKey) Nothing Nothing))
  -- Variant init: the struct stays optional.
  assertEqual "variant empty passes params" CKR_KEY_HANDLE_INVALID
    (runInit (InitArgs OpSign variantMech BS.empty (Just badKey) Nothing Nothing))
  assertEqual "variant context passes params" CKR_KEY_HANDLE_INVALID
    (runInit (InitArgs OpSign variantMech (encodeSlhdsaParams SlhDeterministic "CTX") (Just badKey) Nothing Nothing))

-- | All twelve parameter sets: backend algorithm plus the
-- fixture tag (pinned-CLI genpkey fixtures under
-- tests/fixtures/).
slhSets :: [(PqcSigAlg, String)]
slhSets =
  [ (SLH_DSA_SHA2_128s, "sha2-128s"), (SLH_DSA_SHA2_128f, "sha2-128f")
  , (SLH_DSA_SHA2_192s, "sha2-192s"), (SLH_DSA_SHA2_192f, "sha2-192f")
  , (SLH_DSA_SHA2_256s, "sha2-256s"), (SLH_DSA_SHA2_256f, "sha2-256f")
  , (SLH_DSA_SHAKE_128s, "shake-128s"), (SLH_DSA_SHAKE_128f, "shake-128f")
  , (SLH_DSA_SHAKE_192s, "shake-192s"), (SLH_DSA_SHAKE_192f, "shake-192f")
  , (SLH_DSA_SHAKE_256s, "shake-256s"), (SLH_DSA_SHAKE_256f, "shake-256f")
  ]

-- | Real key bytes: SLH-DSA SPKI + PKCS#8 per set (pinned-CLI
-- genpkey fixtures under tests/fixtures/).
loadKeys :: IO [(PqcSigAlg, KeyMaterial, KeyMaterial)]
loadKeys = mapM load slhSets
  where
    load (alg, tag) = do
      pub <- BS.readFile ("tests/fixtures/slhdsa-" ++ tag ++ "-pub.der")
      priv <- BS.readFile ("tests/fixtures/slhdsa-" ++ tag ++ "-priv.der")
      pure (alg, KeyDer pub, KeyDer priv)

caseDriverMap :: IO ()
caseDriverMap = do
  keys <- loadKeys
  let slhdsa = MechanismId ckm_SLH_DSA
  mapM_ (\(alg, pub, priv) -> do
    assertEqual ("SPKI maps, set " ++ show alg)
      (Just (SigSLHDSA alg BS.empty True))
      (slhdsaSpecFor slhdsa defaultImage pub)
    assertEqual ("PKCS#8 maps, set " ++ show alg)
      (Just (SigSLHDSA alg BS.empty True))
      (slhdsaSpecFor slhdsa BS.empty priv)
    assertEqual ("context rides, set " ++ show alg)
      (Just (SigSLHDSA alg "CTX" True))
      (slhdsaSpecFor slhdsa (encodeSlhdsaParams SlhPreferred "CTX") pub)
    assertEqual ("required rides hedged, set " ++ show alg)
      (Just (SigSLHDSA alg BS.empty True))
      (slhdsaSpecFor slhdsa (encodeSlhdsaParams SlhRequired BS.empty) pub)
    assertEqual ("deterministic clears hedge, set " ++ show alg)
      (Just (SigSLHDSA alg BS.empty False))
      (slhdsaSpecFor slhdsa (encodeSlhdsaParams SlhDeterministic BS.empty) pub)
    -- Production shape: stored keys resolve as KeyBytes carrying
    -- DER (stdResolver); both constructors must sniff (the
    -- EdDSA lesson).
    case pub of
      KeyDer der -> assertEqual ("KeyBytes sniffs, set " ++ show alg)
        (Just (SigSLHDSA alg BS.empty True))
        (slhdsaSpecFor slhdsa defaultImage (KeyBytes der))
      _ -> assertFailure "fixture not DER"
    ) keys
  (_, pub128s, _) <- headOf keys
  assertEqual "hedge word 3 refused" Nothing
    (slhdsaSpecFor slhdsa (word64 3 <> word64 0) pub128s)
  assertEqual "overlong context refused" Nothing
    (slhdsaSpecFor slhdsa (encodeSlhdsaParams SlhPreferred (BS.replicate 256 0x41)) pub128s)
  assertEqual "malformed refused" Nothing
    (slhdsaSpecFor slhdsa "PEM" pub128s)
  assertEqual "non-SLH-DSA uncovered" Nothing
    (slhdsaSpecFor (MechanismId ckm_EDDSA) BS.empty pub128s)
  assertEqual "ECDSA uncovered" Nothing
    (slhdsaSpecFor (MechanismId ckm_ECDSA) BS.empty pub128s)
  assertEqual "unscannable key defaults SLH-DSA-44"
    (Just (SigSLHDSA SLH_DSA_SHA2_128s BS.empty True))
    (slhdsaSpecFor slhdsa defaultImage (KeyBytes (BS.replicate 32 0)))
  where
    headOf (x : _) = pure x
    headOf [] = assertFailure "no fixtures" >> undefined

caseDriverPrehash :: IO ()
caseDriverPrehash = do
  keys <- loadKeys
  let sha256 = variantMech
      gen = genericMech
      hashId = prehashCkm PH_SHA256
  mapM_ (\(alg, pub, priv) -> do
    -- Variants hash the message first (prehashed False).
    assertEqual ("variant maps, set " ++ show alg)
      (Just (SigSLHDSA_PH alg PH_SHA256 False BS.empty True))
      (slhdsaSpecFor sha256 BS.empty pub)
    assertEqual ("variant context rides, set " ++ show alg)
      (Just (SigSLHDSA_PH alg PH_SHA256 False "CTX" True))
      (slhdsaSpecFor sha256 (encodeSlhdsaParams SlhPreferred "CTX") pub)
    assertEqual ("variant deterministic clears hedge, set " ++ show alg)
      (Just (SigSLHDSA_PH alg PH_SHA256 False BS.empty False))
      (slhdsaSpecFor sha256 (encodeSlhdsaParams SlhDeterministic BS.empty) priv)
    -- The generic row takes caller-hashed input (prehashed True).
    assertEqual ("generic maps, set " ++ show alg)
      (Just (SigSLHDSA_PH alg PH_SHA256 True "CTX" True))
      (slhdsaSpecFor gen (encodeSlhdsaPrehashParams SlhPreferred "CTX" hashId) pub)
    assertEqual ("generic shake maps, set " ++ show alg)
      (Just (SigSLHDSA_PH alg PH_SHAKE256 True BS.empty False))
      (slhdsaSpecFor gen
        (encodeSlhdsaPrehashParams SlhDeterministic BS.empty (prehashCkm PH_SHAKE256)) pub)
    ) keys
  (_, pub128s, _) <- headOf keys
  -- Every variant digest dispatches (mechanism-name coverage).
  mapM_ (\(name, digest) ->
    assertEqual ("variant dispatches " ++ T.unpack name)
      (Just (SigSLHDSA_PH SLH_DSA_SHA2_128s digest False BS.empty True))
      (slhdsaSpecFor (MechanismId (mustGeneratedId name)) BS.empty pub128s))
    [ ("CKM_HASH_SLH_DSA_SHA224", PH_SHA224)
    , ("CKM_HASH_SLH_DSA_SHA256", PH_SHA256)
    , ("CKM_HASH_SLH_DSA_SHA384", PH_SHA384)
    , ("CKM_HASH_SLH_DSA_SHA512", PH_SHA512)
    , ("CKM_HASH_SLH_DSA_SHA3_224", PH_SHA3_224)
    , ("CKM_HASH_SLH_DSA_SHA3_256", PH_SHA3_256)
    , ("CKM_HASH_SLH_DSA_SHA3_384", PH_SHA3_384)
    , ("CKM_HASH_SLH_DSA_SHA3_512", PH_SHA3_512)
    , ("CKM_HASH_SLH_DSA_SHAKE128", PH_SHAKE128)
    , ("CKM_HASH_SLH_DSA_SHAKE256", PH_SHAKE256)
    ]
  -- Generic refusals: empty, pure-shaped, off-table hash.
  assertEqual "generic empty refused" Nothing
    (slhdsaSpecFor gen BS.empty pub128s)
  assertEqual "generic pure image refused" Nothing
    (slhdsaSpecFor gen defaultImage pub128s)
  assertEqual "generic off-table hash refused" Nothing
    (slhdsaSpecFor gen
      (encodeSlhdsaPrehashParams SlhPreferred BS.empty (mustGeneratedId "CKM_MD5")) pub128s)
  assertEqual "generic hedge word 3 refused" Nothing
    (slhdsaSpecFor gen (word64 3 <> word64 0 <> word64 0x250) pub128s)
  assertEqual "variant overlong context refused" Nothing
    (slhdsaSpecFor sha256 (encodeSlhdsaParams SlhPreferred (BS.replicate 256 0x41)) pub128s)
  assertEqual "generic unscannable key defaults SLH-DSA-44"
    (Just (SigSLHDSA_PH SLH_DSA_SHA2_128s PH_SHA256 True BS.empty True))
    (slhdsaSpecFor gen
      (encodeSlhdsaPrehashParams SlhPreferred BS.empty hashId)
      (KeyBytes (BS.replicate 32 0)))
  where
    headOf (x : _) = pure x
    headOf [] = assertFailure "no fixtures" >> undefined

casePrehashEncoding :: IO ()
casePrehashEncoding = do
  -- M' golden: ctx "CTX", SHA2-256, PH("abc") - the expected
  -- bytes come from the python-hashlib oracle (independent of
  -- this tree's encoders).
  assertEqual "M' matches its oracle" (hex oracleM)
    (encodePrehashOuter "CTX" PH_SHA256 (hex phAbc))
  -- The digest table: DER OIDs plus output widths (the R-11
  -- probe table, byte for byte; SHAKE widths calibrated).
  mapM_ (\(digest, oid, width) -> do
    assertEqual ("oid " ++ show digest) (hex oid) (prehashOid digest)
    assertEqual ("width " ++ show digest) width (prehashOutLen digest))
    [ (PH_SHA224, "0609608648016503040204", 28)
    , (PH_SHA256, "0609608648016503040201", 32)
    , (PH_SHA384, "0609608648016503040202", 48)
    , (PH_SHA512, "0609608648016503040203", 64)
    , (PH_SHA3_224, "0609608648016503040207", 28)
    , (PH_SHA3_256, "0609608648016503040208", 32)
    , (PH_SHA3_384, "0609608648016503040209", 48)
    , (PH_SHA3_512, "060960864801650304020a", 64)
    , (PH_SHAKE128, "060960864801650304020b", 32)
    , (PH_SHAKE256, "060960864801650304020c", 64)
    ]
  -- Generic hash ids roundtrip through the table.
  mapM_ (\d -> assertEqual ("hash id roundtrips " ++ show d) (Just d)
    (prehashOfCkm (prehashCkm d))) [minBound .. maxBound]
  assertEqual "hash id zero refused" Nothing (prehashOfCkm 0)
  assertEqual "hash id garbage refused" Nothing (prehashOfCkm 0x4712)
  assertEqual "MD5 refused" Nothing (prehashOfCkm (mustGeneratedId "CKM_MD5"))
  assertEqual "SHA-1 refused" Nothing (prehashOfCkm (mustGeneratedId "CKM_SHA_1"))
  where
    phAbc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    oracleM = "01034354580609608648016503040201" ++ phAbc

-- | Planner environment with a bound signing key (mirrors the
-- OperationSpec DSA floor harness).
signKey :: KeyPolicy
signKey = KeyPolicy (ExternalHandle 7) [OpSign, OpVerify] False

testSlot :: SlotId
testSlot = SlotId 7

-- | Model holding one public key object bound to handle 7.
modelWithKey :: Model
modelWithKey =
  let ost = ObjectState
        { osId = ObjectId 9
        , osRevision = Revision 1
        , osGeneration = Generation 1
        , osAttrs = Map.fromList
            [ (AttrClass, ValULong 4)
            , (AttrPrivate, ValBool False)
            ]
        , osOwner = Nothing
        , osSlot = testSlot
        }
  in emptyModel
    { mObjects = Map.singleton (ObjectId 9) ost
    , mHandles = Map.singleton (ExternalHandle 7)
        (HandleBinding (ObjectId 9) (Generation 1))
    }

planEnv :: OpEnv
planEnv = OpEnv
  { oeRegistry = curatedRegistry
  , oeCaps = mkCapabilities
      [ (genericMech, OpSign), (genericMech, OpVerify)
      , (variantMech, OpSign), (variantMech, OpVerify)
      ]
  , oeModel = modelWithKey
  }

caseGenericLength :: IO ()
caseGenericLength = do
  let sha256 = prehashCkm PH_SHA256
      genArgs op = InitArgs op genericMech
        (encodeSlhdsaPrehashParams SlhPreferred "CTX" sha256)
        (Just signKey) Nothing Nothing
      varArgs op = InitArgs op variantMech BS.empty (Just signKey) Nothing Nothing
  -- Sign one-shot off-width refuses and terminates.
  let (ops0, i0) = initOperation planEnv emptySessionOps testSession (genArgs OpSign)
  assertEqual "generic sign init ok" CKR_OK (ioCode i0)
  let (ops1, _, o1) = planSignOneShot ops0 testSession "signature" (BS.replicate 7 0)
  assertEqual "short digest code" CKR_DATA_LEN_RANGE (soCode o1)
  assertEqual "short digest plans nothing" [] (soEffects o1)
  assertEqual "short digest frees" [] (activeSlots ops1)
  let (ops1b, _) = initOperation planEnv emptySessionOps testSession (genArgs OpSign)
      (_, _, o1b) = planSignOneShot ops1b testSession "signature" (BS.replicate 33 0)
  assertEqual "long digest code" CKR_DATA_LEN_RANGE (soCode o1b)
  -- A 32-byte digest plans one effect.
  let (ops2, _) = initOperation planEnv emptySessionOps testSession (genArgs OpSign)
      (_, _, o2) = planSignOneShot ops2 testSession "signature" (BS.replicate 32 0)
  assertEqual "exact digest plans" 1 (length (soEffects o2))
  -- Generic rows are single-part only (spec Table 293
  -- prose): updates refuse and terminate, and the orphaned
  -- final finds no operation.
  let (ops3, _) = initOperation planEnv emptySessionOps testSession (genArgs OpSign)
      (ops4, _, o3) = planSignUpdate ops3 testSession (BS.replicate 7 0)
  assertEqual "sign update code" CKR_MECHANISM_INVALID (soCode o3)
  assertEqual "sign update plans nothing" [] (soEffects o3)
  assertEqual "sign update frees" [] (activeSlots ops4)
  let (_, _, o3b) = planSignFinal ops4 testSession "signature"
  assertEqual "orphaned final code" CKR_OPERATION_NOT_INITIALIZED (soCode o3b)
  -- Verify takes any length (spec Table 293): short input
  -- plans, and mismatches at the engine, never refuses here;
  -- but verify updates refuse like sign updates.
  let (ops9, i9) = initOperation planEnv emptySessionOps testSession (genArgs OpVerify)
  assertEqual "generic verify init ok" CKR_OK (ioCode i9)
  let (_, _, o5) = planVerifyOneShot ops9 testSession "verify"
        (BS.replicate 7 0) "sig-witness"
  assertEqual "short verify plans" 1 (length (soEffects o5))
  let (ops10, _) = initOperation planEnv emptySessionOps testSession (genArgs OpVerify)
      (ops11, _, o6) = planVerifyUpdate ops10 testSession (BS.replicate 7 0)
  assertEqual "verify update code" CKR_MECHANISM_INVALID (soCode o6)
  assertEqual "verify update frees" [] (activeSlots ops11)
  -- Hash-specific variants hash arbitrary messages: short and
  -- empty inputs plan on both sign and verify, single-part
  -- AND multipart (updates join, then the total signs).
  let (ops12, i12) = initOperation planEnv emptySessionOps testSession (varArgs OpSign)
  assertEqual "variant sign init ok" CKR_OK (ioCode i12)
  let (_, _, o7) = planSignOneShot ops12 testSession "signature" (BS.replicate 7 0)
  assertEqual "variant short plans" 1 (length (soEffects o7))
  let (ops13, _) = initOperation planEnv emptySessionOps testSession (varArgs OpSign)
      (_, _, o8) = planSignOneShot ops13 testSession "signature" BS.empty
  assertEqual "variant empty plans" 1 (length (soEffects o8))
  let (ops14, i14) = initOperation planEnv emptySessionOps testSession (varArgs OpVerify)
  assertEqual "variant verify init ok" CKR_OK (ioCode i14)
  let (_, _, o9) = planVerifyOneShot ops14 testSession "verify" BS.empty "sig-witness"
  assertEqual "variant verify empty plans" 1 (length (soEffects o9))
  let (ops15, _) = initOperation planEnv emptySessionOps testSession (varArgs OpSign)
      (ops16, _, _) = planSignUpdate ops15 testSession (BS.replicate 20 0)
      (ops17, _, _) = planSignUpdate ops16 testSession (BS.replicate 12 0)
      (_, _, o10) = planSignFinal ops17 testSession "signature"
  assertEqual "variant multipart joins" 1 (length (soEffects o10))
  let (ops18, _) = initOperation planEnv emptySessionOps testSession (varArgs OpVerify)
      (ops19, _, _) = planVerifyUpdate ops18 testSession (BS.replicate 7 0)
      (_, _, o11) = planVerifyFinal ops19 testSession "verify" "sig-witness"
  assertEqual "variant verify multipart joins" 1 (length (soEffects o11))

caseGenericFinals :: IO ()
caseGenericFinals = do
  let sha256 = prehashCkm PH_SHA256
      genArgs op = InitArgs op genericMech
        (encodeSlhdsaPrehashParams SlhPreferred "CTX" sha256)
        (Just signKey) Nothing Nothing
      varArgs op = InitArgs op variantMech BS.empty (Just signKey) Nothing Nothing
  -- A final directly after init refuses the mechanism shape
  -- (single-part only, the update code) and terminates the slot.
  let (opsS, _) = initOperation planEnv emptySessionOps testSession (genArgs OpSign)
      (opsS', _, oS) = planSignFinal opsS testSession "signature"
  assertEqual "sign final code" CKR_MECHANISM_INVALID (soCode oS)
  assertEqual "sign final plans nothing" [] (soEffects oS)
  assertEqual "sign final frees" [] (activeSlots opsS')
  let (opsV, _) = initOperation planEnv emptySessionOps testSession (genArgs OpVerify)
      (opsV', _, oV) = planVerifyFinal opsV testSession "verify" "sig-witness"
  assertEqual "verify final code" CKR_MECHANISM_INVALID (soCode oV)
  assertEqual "verify final plans nothing" [] (soEffects oV)
  assertEqual "verify final frees" [] (activeSlots opsV')
  -- A final recall against staged one-shot output refuses the
  -- same code and terminates the operation; the proper one-shot
  -- retry on the staged state (control) still drains it.
  let (ops0, _) = initOperation planEnv emptySessionOps testSession (genArgs OpSign)
      (ops1, _, o1) = planSignOneShot ops0 testSession "signature" (BS.replicate 32 0)
  assertEqual "exact digest plans" 1 (length (soEffects o1))
  let sig = BS.replicate 7856 0xAB
      (ops2, fin) = finishSign F_Sign ops1 SlotSign "signature"
        (GotBytes sig) (IntentBuffer 2)
  assertEqual "short buffer stages" CKR_BUFFER_TOO_SMALL (soCode fin)
  let (ops3, retry) = retrySignFinal ops2 (IntentBuffer 7856)
  assertEqual "staged final code" CKR_MECHANISM_INVALID (soCode retry)
  assertEqual "staged final terminates the slot" [] (activeSlots ops3)
  let (ops4, drain) = retryStaged ops2 SlotSign (IntentBuffer 7856)
  assertEqual "one-shot retry still drains" CKR_OK (soCode drain)
  assertEqual "drain frees" [] (activeSlots ops4)
  -- Non-generic rows keep the classic recall: a staged variant
  -- final drains through the final retry.
  let (ops5, _) = initOperation planEnv emptySessionOps testSession (varArgs OpSign)
      (ops6, _, _) = planSignOneShot ops5 testSession "signature" "hello"
      (ops7, _) = finishSign F_Sign ops6 SlotSign "signature"
        (GotBytes sig) (IntentBuffer 2)
      (ops8, drainV) = retrySignFinal ops7 (IntentBuffer 7856)
  assertEqual "variant staged final drains" CKR_OK (soCode drainV)
  assertEqual "variant drain frees" [] (activeSlots ops8)

caseLevelSniff :: IO ()
caseLevelSniff = do
  keys <- loadKeys
  mapM_ (\(alg, pub, priv) -> do
    assertEqual ("SPKI sniffs " ++ show alg) (Just alg) (slhdsaLevelOfKey pub)
    assertEqual ("PKCS#8 sniffs " ++ show alg) (Just alg) (slhdsaLevelOfKey priv)
    case pub of
      KeyDer der -> assertEqual ("SPKI as KeyBytes " ++ show alg) (Just alg)
        (slhdsaLevelOfKey (KeyBytes der))
      _ -> assertFailure "fixture not DER"
    ) keys
  assertEqual "raw bytes unscannable" Nothing
    (slhdsaLevelOfKey (KeyBytes (BS.replicate 32 0)))
  assertEqual "garbage unscannable" Nothing
    (slhdsaLevelOfKey (KeyDer "bogus"))
  assertEqual "Ed25519 SPKI unscannable" Nothing
    (slhdsaLevelOfKey (KeyDer ed19Pub))
  assertEqual "P-256 SPKI unscannable" Nothing
    (slhdsaLevelOfKey (KeyDer p256Pub))
  assertEqual "ML-DSA-44 SPKI unscannable" Nothing
    (slhdsaLevelOfKey (KeyDer slhdsa44Pub))

-- | Foreign keys the SLH-DSA sniff must never claim (the
-- RecipeEddsaSpec Ed25519 SPKI, the RecipeEcdsaSpec P-256
-- SPKI, and the tests/fixtures ML-DSA-44 SPKI head).
ed19Pub, p256Pub, slhdsa44Pub :: BS.ByteString
ed19Pub = hex "302a300506032b6570032100e3066819aa9f7d91c3c4ebad5584adeef588d8a1cbf2a09a8081d41cc5183402"
p256Pub = hex "3059301306072a8648ce3d020106082a8648ce3d03010703420004a348bab88ded75858acef31e9afa0ef8680ad8ec1196227b10083a630f029ecfc5503e37b76e2538f9ec2ceb6aa766cc7948071e6c39b9a93f0c54d5f7b12086"
slhdsa44Pub = hex "3082020230200d06096086480165030403113000"

hex :: String -> BS.ByteString
hex s = BS.pack (go (filter isHexDigit s))
  where
    go [] = []
    go (a : b : rest) = fromIntegral (digitToInt a * 16 + digitToInt b) : go rest
    go [_] = error "hex: odd digit count"
