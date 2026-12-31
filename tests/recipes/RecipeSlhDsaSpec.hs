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
import Data.Text (Text)
import qualified Data.Text as T
import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (assertBool, assertEqual, assertFailure, testCase)

import Haskoki.Engine.Backend
  ( KeyMaterial (..)
  , PqcSigAlg (..)
  , SigSpec (..)
  )
import Haskoki.Engine.Driver (slhdsaLevelOfKey, slhdsaSpecFor)
import Haskoki.Operation
  ( InitArgs (..)
  , OpEnv
  )
import Haskoki.Operation.Prehash
  ( PrehashDigest (..)
  , prehashCkm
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
  )
import Haskoki.Registry.Generated
  ( mustGeneratedId
  , ckm_DSA
  , ckm_ECDSA
  , ckm_EDDSA
  , ckm_ML_DSA
  , ckm_SLH_DSA
  )
import Haskoki.Types (ReturnCode (..))
import PqcBattery
  ( badKey
  , defaultImage
  , ed19Pub
  , genericFinalsCase
  , genericLengthCase
  , levelSniffCase
  , p256Pub
  , planEnvFor
  , prehashEncodingCase
  , runInitFor
  , signKey
  , slhdsa44Pub
  , testEnvFor
  , word64
  )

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
testEnv = testEnvFor slhdsaMech genericMech variantMech

runInit :: InitArgs -> ReturnCode
runInit = runInitFor testEnv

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
casePrehashEncoding = prehashEncodingCase

planEnv :: OpEnv
planEnv = planEnvFor genericMech variantMech

caseGenericLength :: IO ()
-- Generic rows are single-part only (spec Table 293 prose);
-- verify takes any length.
caseGenericLength = genericLengthCase planEnv genArgs varArgs
  where
    sha256 = prehashCkm PH_SHA256
    genArgs op = InitArgs op genericMech
      (encodeSlhdsaPrehashParams SlhPreferred "CTX" sha256)
      (Just signKey) Nothing Nothing
    varArgs op = InitArgs op variantMech BS.empty (Just signKey) Nothing Nothing

caseGenericFinals :: IO ()
caseGenericFinals = genericFinalsCase planEnv genArgs varArgs 7856
  where
    sha256 = prehashCkm PH_SHA256
    genArgs op = InitArgs op genericMech
      (encodeSlhdsaPrehashParams SlhPreferred "CTX" sha256)
      (Just signKey) Nothing Nothing
    varArgs op = InitArgs op variantMech BS.empty (Just signKey) Nothing Nothing

caseLevelSniff :: IO ()
caseLevelSniff = do
  keys <- loadKeys
  levelSniffCase slhdsaLevelOfKey keys
    [ ("Ed25519 SPKI", KeyDer ed19Pub)
    , ("P-256 SPKI", KeyDer p256Pub)
    , ("ML-DSA-44 SPKI", KeyDer slhdsa44Pub)
    ]

