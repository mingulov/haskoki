{- | ML-DSA recipe tests.

The ML-DSA group: one header mechanism, @CKM_ML_DSA@, with the
optional @CK_SIGN_ADDITIONAL_CONTEXT@ parameter shape -
@mldsa-params\/1@: a hedge word plus a context string (our
engine convention). The struct is OPTIONAL (PKCS #11 v3.2
section ML-DSA Signature: no parameter means hedge-preferred with an
empty context - the opposite of EdDSA): missing parameters
decode to the default and validate. All three hedge variants
serve (preferred/required ride the provider default, proven
hedged; deterministic sets the provider @deterministic@ param),
context 0..255 serves (the FIPS 204 bound); hedge words past 2
and longer contexts refuse at the recipe. The level label
comes from the key's SPKI OID.

Pre-hash members (PKCS #11 v3.2 HashML-DSA Signature +
HashML-DSA Signature with hashing): the generic
@CKM_HASH_ML_DSA@ (caller-hashed input; the REQUIRED
@CK_HASH_SIGN_ADDITIONAL_CONTEXT@ parameter rides
@mldsa-prehash-params\/1@: hedge word, context, hash id) plus
the 10 hash-specific variants (the token hashes; the OPTIONAL
@CK_SIGN_ADDITIONAL_CONTEXT@ rides @mldsa-params\/1@ like
pure). Execution forms the external M' and signs/verifies it
with provider encoding disabled (message-encoding 0).
@CKM_ML_DSA_EXTERNAL_MU[_GEN]@ are out of scope (absent from
the 3.2 header).
'Haskoki.Recipe.MlDsa' owns the group's canonical codecs,
parameter validation, and mechanism table; these tests pin the
recipe and its consumers:

* the model init path enforces ML-DSA parameters
  ('validateInit', 'CKR_MECHANISM_PARAM_INVALID'; empty passes
  on pure and hash-specific rows, the generic row requires its
  struct);
* the sign planners enforce the generic digest-length check
  ('CKR_DATA_LEN_RANGE' on short/long digests; verify takes
  any length; variants hash arbitrary messages) and the
  generic single-part rule (updates refuse
  'CKR_MECHANISM_INVALID'; variants buffer multipart);
* the driver maps the covered (mechanism, params, key) triple
  to its backend 'SigSpec' ('mldsaSpecFor' agrees with the
  recipe table; the level label comes from the key's SPKI OID,
  defaulting to ML-DSA-44 - key shape is the backend's call);
* the external M' encoding matches its python-hashlib oracle
  byte for byte, and the digest table pins OIDs plus widths;
* engines execute the pinned specs on all three levels
  (SyntheticSpec roundtrips, OpenSSLSpec interop vectors
  against the pinned libcrypto).
-}
{-# LANGUAGE OverloadedStrings #-}
module RecipeMlDsaSpec (spec) where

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
import Haskoki.Engine.Driver (mldsaLevelOfKey, mldsaSpecFor)
import Haskoki.Operation
  ( InitArgs (..)
  , OpEnv
  )
import Haskoki.Operation.Prehash
  ( PrehashDigest (..)
  , prehashCkm
  )
import Haskoki.Recipe.MlDsa
  ( MldsaHedge (..)
  , MldsaMode (..)
  , MldsaRecipe (..)
  , decodeMldsaParams
  , decodeMldsaPrehashParams
  , encodeMldsaParams
  , encodeMldsaPrehashParams
  , mldsaCodec
  , mldsaCodecFor
  , mldsaParamsValid
  , mldsaPrehashCodec
  , mldsaRecipeFor
  , mldsaRecipes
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
  , testEnvFor
  , word64
  )

spec :: TestTree
spec = testGroup "ML-DSA recipe"
  [ testCase "recipe table covers pure plus pre-hash" caseTable
  , testCase "recipe lookup resolves by id" caseLookup
  , testCase "codec is mldsa-params/1, generic prehash-params/1" caseCodec
  , testCase "params: all hedges plus short contexts" caseParams
  , testCase "generic params: struct required, hash on-table" caseGenericParams
  , testCase "init enforces ML-DSA params" caseInitParams
  , testCase "driver maps the triple to its SigSpec" caseDriverMap
  , testCase "driver maps pre-hash rows to PH specs" caseDriverPrehash
  , testCase "pre-hash encoding matches its oracle" casePrehashEncoding
  , testCase "generic sign: digest length plus single-part" caseGenericLength
  , testCase "generic finals refuse as multipart" caseGenericFinals
  , testCase "level sniff reads the SPKI OID" caseLevelSniff
  ]

caseTable :: IO ()
caseTable = do
  assertEqual "recipe count" 13 (length mldsaRecipes)
  assertEqual "row modes"
    [ ("CKM_ML_DSA", MlDsaPure)
    , ("CKM_HASH_ML_DSA", MlDsaGeneric)
    , ("CKM_HASH_ML_DSA_SHA224", MlDsaHash PH_SHA224)
    , ("CKM_HASH_ML_DSA_SHA256", MlDsaHash PH_SHA256)
    , ("CKM_HASH_ML_DSA_SHA384", MlDsaHash PH_SHA384)
    , ("CKM_HASH_ML_DSA_SHA512", MlDsaHash PH_SHA512)
    , ("CKM_HASH_ML_DSA_SHA3_224", MlDsaHash PH_SHA3_224)
    , ("CKM_HASH_ML_DSA_SHA3_256", MlDsaHash PH_SHA3_256)
    , ("CKM_HASH_ML_DSA_SHA3_384", MlDsaHash PH_SHA3_384)
    , ("CKM_HASH_ML_DSA_SHA3_512", MlDsaHash PH_SHA3_512)
    , ("CKM_HASH_ML_DSA_SHAKE128", MlDsaHash PH_SHAKE128)
    , ("CKM_HASH_ML_DSA_SHAKE256", MlDsaHash PH_SHAKE256)
    , ("CKM_ML_DSA_EXTERNAL_MU", MlDsaMu)
    ]
    [(rmlName r, rmlMode r) | r <- mldsaRecipes]

caseLookup :: IO ()
caseLookup = do
  case mldsaRecipeFor (MechanismId (mustGeneratedId "CKM_ML_DSA")) of
    Nothing -> assertFailure "CKM_ML_DSA unresolved"
    Just r -> assertEqual "lookup CKM_ML_DSA" "CKM_ML_DSA" (rmlName r)
  assertEqual "generic resolves" (Just MlDsaGeneric)
    (rmlMode <$> mldsaRecipeFor (MechanismId (mustGeneratedId "CKM_HASH_ML_DSA")))
  assertEqual "variant resolves" (Just (MlDsaHash PH_SHA256))
    (rmlMode <$> mldsaRecipeFor (MechanismId (mustGeneratedId "CKM_HASH_ML_DSA_SHA256")))
  assertEqual "shake variant resolves" (Just (MlDsaHash PH_SHAKE256))
    (rmlMode <$> mldsaRecipeFor (MechanismId (mustGeneratedId "CKM_HASH_ML_DSA_SHAKE256")))
  assertEqual "unknown id has no recipe" Nothing
    (mldsaRecipeFor (MechanismId 0x4712))
  assertEqual "ECDSA has no ML-DSA recipe" Nothing
    (mldsaRecipeFor (MechanismId ckm_ECDSA))
  assertEqual "DSA has no ML-DSA recipe" Nothing
    (mldsaRecipeFor (MechanismId ckm_DSA))
  assertEqual "EdDSA has no ML-DSA recipe" Nothing
    (mldsaRecipeFor (MechanismId ckm_EDDSA))
  assertEqual "raw id resolves" (Just "CKM_ML_DSA")
    (rmlName <$> mldsaRecipeFor (MechanismId ckm_ML_DSA))

caseCodec :: IO ()
caseCodec = do
  assertEqual "mldsa codec" (ParameterCodec "mldsa-params" 1) mldsaCodec
  assertEqual "mldsa prehash codec" (ParameterCodec "mldsa-prehash-params" 1) mldsaPrehashCodec
  case mldsaRecipeFor (MechanismId ckm_ML_DSA) of
    Nothing -> assertFailure "CKM_ML_DSA unresolved"
    Just r -> assertEqual "codec row" mldsaCodec (mldsaCodecFor r)
  case mldsaRecipeFor (MechanismId (mustGeneratedId "CKM_HASH_ML_DSA")) of
    Nothing -> assertFailure "CKM_HASH_ML_DSA unresolved"
    Just r -> assertEqual "generic codec row" mldsaPrehashCodec (mldsaCodecFor r)
  case mldsaRecipeFor (MechanismId (mustGeneratedId "CKM_HASH_ML_DSA_SHA256")) of
    Nothing -> assertFailure "CKM_HASH_ML_DSA_SHA256 unresolved"
    Just r -> assertEqual "variant codec row" mldsaCodec (mldsaCodecFor r)
  assertEqual "default encodes to two zero words" defaultImage
    (encodeMldsaParams HedgePreferred BS.empty)
  assertEqual "empty decodes to the default (struct optional)" (Just (HedgePreferred, BS.empty))
    (decodeMldsaParams BS.empty)
  assertEqual "default image decodes" (Just (HedgePreferred, BS.empty))
    (decodeMldsaParams defaultImage)
  assertEqual "hedge roundtrips" (Just (HedgeRequired, BS.empty))
    (decodeMldsaParams (encodeMldsaParams HedgeRequired BS.empty))
  assertEqual "deterministic roundtrips" (Just (HedgeDeterministic, BS.empty))
    (decodeMldsaParams (encodeMldsaParams HedgeDeterministic BS.empty))
  assertEqual "context roundtrips" (Just (HedgePreferred, "CTX"))
    (decodeMldsaParams (encodeMldsaParams HedgePreferred "CTX"))
  assertEqual "deterministic context roundtrips" (Just (HedgeDeterministic, "CTX"))
    (decodeMldsaParams (encodeMldsaParams HedgeDeterministic "CTX"))
  -- Generic struct: hedge + context + hash word; empty never
  -- decodes (the struct is required - no hash default exists).
  let sha256 = prehashCkm PH_SHA256
  assertEqual "generic roundtrips"
    (Just (HedgeDeterministic, "CTX", sha256))
    (decodeMldsaPrehashParams (encodeMldsaPrehashParams HedgeDeterministic "CTX" sha256))
  assertEqual "generic empty refused" Nothing
    (decodeMldsaPrehashParams BS.empty)
  assertEqual "generic pure image refused" Nothing
    (decodeMldsaPrehashParams defaultImage)
  assertEqual "generic truncated refused" Nothing
    (decodeMldsaPrehashParams (BS.take 20 (encodeMldsaPrehashParams HedgePreferred BS.empty sha256)))
  assertEqual "generic trailing refused" Nothing
    (decodeMldsaPrehashParams (encodeMldsaPrehashParams HedgePreferred BS.empty sha256 <> "x"))

recipeOf :: Text -> MldsaRecipe
recipeOf name =
  case mldsaRecipeFor (MechanismId (mustGeneratedId name)) of
    Just r -> r
    Nothing -> error ("test recipe missing: " ++ T.unpack name)

caseParams :: IO ()
caseParams = do
  let r = recipeOf "CKM_ML_DSA"
  assertBool "empty valid (struct optional)" (mldsaParamsValid r BS.empty)
  assertBool "default image valid" (mldsaParamsValid r defaultImage)
  assertBool "preferred valid"
    (mldsaParamsValid r (encodeMldsaParams HedgePreferred BS.empty))
  assertBool "required valid"
    (mldsaParamsValid r (encodeMldsaParams HedgeRequired BS.empty))
  assertBool "deterministic valid"
    (mldsaParamsValid r (encodeMldsaParams HedgeDeterministic BS.empty))
  assertBool "context valid"
    (mldsaParamsValid r (encodeMldsaParams HedgePreferred "CTX"))
  assertBool "255-byte context valid"
    (mldsaParamsValid r (encodeMldsaParams HedgePreferred (BS.replicate 255 0x41)))
  assertBool "256-byte context refused"
    (not (mldsaParamsValid r (encodeMldsaParams HedgePreferred (BS.replicate 256 0x41))))
  assertBool "hedge word 3 refused"
    (not (mldsaParamsValid r (word64 3 <> word64 0)))
  -- Malformed sweep: validity agrees with (decoder + FIPS
  -- context bound) on every input (the two entry points cannot
  -- drift apart).
  let bogus =
        [ "RAW", "PEM", BS.singleton 0x00, BS.replicate 8 0x00
        , BS.replicate 15 0x00, BS.replicate 17 0x00
        , word64 3 <> word64 0
        , word64 0 <> word64 5 <> "AB"
        , defaultImage <> BS.singleton 0x00
        , encodeMldsaParams HedgePreferred BS.empty <> "trailing"
        , encodeMldsaParams HedgePreferred (BS.replicate 256 0x41)
        , BS.replicate 64 0x41
        ]
      expect p = case decodeMldsaParams p of
        Just (_, ctx) -> BS.length ctx <= 255
        Nothing -> False
  mapM_ (\p -> do
    assertBool ("bogus refused " ++ show p) (not (mldsaParamsValid r p))
    assertEqual ("validity agrees " ++ show p) (expect p) (mldsaParamsValid r p)
    ) bogus
  mapM_ (\p ->
    assertEqual ("validity agrees " ++ show p) (expect p) (mldsaParamsValid r p)
    ) [BS.empty, defaultImage, encodeMldsaParams HedgeDeterministic "CTX"]
  -- Hash-specific variants share the pure codec: empty passes,
  -- contexts bound identically.
  let v = recipeOf "CKM_HASH_ML_DSA_SHA256"
  assertBool "variant empty valid" (mldsaParamsValid v BS.empty)
  assertBool "variant context valid"
    (mldsaParamsValid v (encodeMldsaParams HedgeDeterministic "CTX"))
  assertBool "variant 256-byte context refused"
    (not (mldsaParamsValid v (encodeMldsaParams HedgePreferred (BS.replicate 256 0x41))))

caseGenericParams :: IO ()
caseGenericParams = do
  let g = recipeOf "CKM_HASH_ML_DSA"
      good h = encodeMldsaPrehashParams HedgePreferred "CTX" (prehashCkm h)
  assertBool "generic empty refused" (not (mldsaParamsValid g BS.empty))
  assertBool "generic pure image refused" (not (mldsaParamsValid g defaultImage))
  -- All ten table hashes validate (SHAKE names its key-derive
  -- CKMs - no bare SHAKE digest CKM exists).
  mapM_ (\h -> assertBool ("hash valid " ++ show h) (mldsaParamsValid g (good h)))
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
    (not (mldsaParamsValid g (encodeMldsaPrehashParams HedgePreferred BS.empty w)))) badIds
  -- Hedge/context rules match pure (words 0..2, ctx to 255).
  assertBool "generic deterministic valid"
    (mldsaParamsValid g (encodeMldsaPrehashParams HedgeDeterministic BS.empty (prehashCkm PH_SHA256)))
  assertBool "generic 255-byte context valid"
    (mldsaParamsValid g (encodeMldsaPrehashParams HedgePreferred (BS.replicate 255 0x41) (prehashCkm PH_SHA256)))
  assertBool "generic 256-byte context refused"
    (not (mldsaParamsValid g (encodeMldsaPrehashParams HedgePreferred (BS.replicate 256 0x41) (prehashCkm PH_SHA256))))
  assertBool "generic hedge word 3 refused"
    (not (mldsaParamsValid g (word64 3 <> word64 0 <> word64 0x250)))

mldsaMech :: MechanismId
mldsaMech = MechanismId ckm_ML_DSA

genericMech :: MechanismId
genericMech = MechanismId (mustGeneratedId "CKM_HASH_ML_DSA")

variantMech :: MechanismId
variantMech = MechanismId (mustGeneratedId "CKM_HASH_ML_DSA_SHA256")

testEnv :: OpEnv
testEnv = testEnvFor mldsaMech genericMech variantMech

runInit :: InitArgs -> ReturnCode
runInit = runInitFor testEnv

caseInitParams :: IO ()
caseInitParams = do
  assertEqual "empty passes params (struct optional)" CKR_KEY_HANDLE_INVALID
    (runInit (InitArgs OpSign mldsaMech BS.empty (Just badKey) Nothing Nothing))
  assertEqual "default passes params" CKR_KEY_HANDLE_INVALID
    (runInit (InitArgs OpSign mldsaMech defaultImage (Just badKey) Nothing Nothing))
  assertEqual "context passes params" CKR_KEY_HANDLE_INVALID
    (runInit (InitArgs OpSign mldsaMech (encodeMldsaParams HedgePreferred "CTX") (Just badKey) Nothing Nothing))
  assertEqual "deterministic passes params" CKR_KEY_HANDLE_INVALID
    (runInit (InitArgs OpSign mldsaMech (encodeMldsaParams HedgeDeterministic BS.empty) (Just badKey) Nothing Nothing))
  assertEqual "hedge word 3 refused" CKR_MECHANISM_PARAM_INVALID
    (runInit (InitArgs OpSign mldsaMech (word64 3 <> word64 0) (Just badKey) Nothing Nothing))
  assertEqual "overlong context refused" CKR_MECHANISM_PARAM_INVALID
    (runInit (InitArgs OpSign mldsaMech (encodeMldsaParams HedgePreferred (BS.replicate 256 0x41)) (Just badKey) Nothing Nothing))
  assertEqual "malformed refused" CKR_MECHANISM_PARAM_INVALID
    (runInit (InitArgs OpSign mldsaMech "PEM" (Just badKey) Nothing Nothing))
  -- Generic init: the struct is required and the hash on-table.
  let sha256 = prehashCkm PH_SHA256
      genCtx = encodeMldsaPrehashParams HedgePreferred "CTX" sha256
  assertEqual "generic struct passes params" CKR_KEY_HANDLE_INVALID
    (runInit (InitArgs OpSign genericMech genCtx (Just badKey) Nothing Nothing))
  assertEqual "generic empty refused" CKR_MECHANISM_PARAM_INVALID
    (runInit (InitArgs OpSign genericMech BS.empty (Just badKey) Nothing Nothing))
  assertEqual "generic pure image refused" CKR_MECHANISM_PARAM_INVALID
    (runInit (InitArgs OpSign genericMech defaultImage (Just badKey) Nothing Nothing))
  assertEqual "generic off-table hash refused" CKR_MECHANISM_PARAM_INVALID
    (runInit (InitArgs OpSign genericMech
      (encodeMldsaPrehashParams HedgePreferred BS.empty (mustGeneratedId "CKM_SHA_1"))
      (Just badKey) Nothing Nothing))
  assertEqual "generic verify follows the params gate" CKR_MECHANISM_PARAM_INVALID
    (runInit (InitArgs OpVerify genericMech BS.empty (Just badKey) Nothing Nothing))
  -- Variant init: the struct stays optional.
  assertEqual "variant empty passes params" CKR_KEY_HANDLE_INVALID
    (runInit (InitArgs OpSign variantMech BS.empty (Just badKey) Nothing Nothing))
  assertEqual "variant context passes params" CKR_KEY_HANDLE_INVALID
    (runInit (InitArgs OpSign variantMech (encodeMldsaParams HedgeDeterministic "CTX") (Just badKey) Nothing Nothing))

-- | Real key bytes: ML-DSA SPKI + PKCS#8 per level (pinned-CLI
-- genpkey fixtures under tests/fixtures/).
loadKeys :: IO [(PqcSigAlg, KeyMaterial, KeyMaterial)]
loadKeys = mapM load
  [ (ML_DSA_44, "44"), (ML_DSA_65, "65"), (ML_DSA_87, "87") ]
  where
    load (alg, tag) = do
      pub <- BS.readFile ("tests/fixtures/mldsa" ++ tag ++ "-pub.der")
      priv <- BS.readFile ("tests/fixtures/mldsa" ++ tag ++ "-priv.der")
      pure (alg, KeyDer pub, KeyDer priv)

caseDriverMap :: IO ()
caseDriverMap = do
  keys <- loadKeys
  let mldsa = MechanismId ckm_ML_DSA
  mapM_ (\(alg, pub, priv) -> do
    assertEqual ("SPKI maps, level " ++ show alg)
      (Just (SigMLDSA alg False BS.empty True))
      (mldsaSpecFor mldsa defaultImage pub)
    assertEqual ("PKCS#8 maps, level " ++ show alg)
      (Just (SigMLDSA alg False BS.empty True))
      (mldsaSpecFor mldsa BS.empty priv)
    assertEqual ("context rides, level " ++ show alg)
      (Just (SigMLDSA alg False "CTX" True))
      (mldsaSpecFor mldsa (encodeMldsaParams HedgePreferred "CTX") pub)
    assertEqual ("required rides hedged, level " ++ show alg)
      (Just (SigMLDSA alg False BS.empty True))
      (mldsaSpecFor mldsa (encodeMldsaParams HedgeRequired BS.empty) pub)
    assertEqual ("deterministic clears hedge, level " ++ show alg)
      (Just (SigMLDSA alg False BS.empty False))
      (mldsaSpecFor mldsa (encodeMldsaParams HedgeDeterministic BS.empty) pub)
    -- Production shape: stored keys resolve as KeyBytes carrying
    -- DER (stdResolver); both constructors must sniff (the
    -- EdDSA lesson).
    case pub of
      KeyDer der -> assertEqual ("KeyBytes sniffs, level " ++ show alg)
        (Just (SigMLDSA alg False BS.empty True))
        (mldsaSpecFor mldsa defaultImage (KeyBytes der))
      _ -> assertFailure "fixture not DER"
    ) keys
  (_, pub44, _) <- headOf keys
  assertEqual "hedge word 3 refused" Nothing
    (mldsaSpecFor mldsa (word64 3 <> word64 0) pub44)
  assertEqual "overlong context refused" Nothing
    (mldsaSpecFor mldsa (encodeMldsaParams HedgePreferred (BS.replicate 256 0x41)) pub44)
  assertEqual "malformed refused" Nothing
    (mldsaSpecFor mldsa "PEM" pub44)
  assertEqual "non-ML-DSA uncovered" Nothing
    (mldsaSpecFor (MechanismId ckm_EDDSA) BS.empty pub44)
  assertEqual "ECDSA uncovered" Nothing
    (mldsaSpecFor (MechanismId ckm_ECDSA) BS.empty pub44)
  assertEqual "unscannable key defaults ML-DSA-44"
    (Just (SigMLDSA ML_DSA_44 False BS.empty True))
    (mldsaSpecFor mldsa defaultImage (KeyBytes (BS.replicate 32 0)))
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
    assertEqual ("variant maps, level " ++ show alg)
      (Just (SigMLDSA_PH alg PH_SHA256 False BS.empty True))
      (mldsaSpecFor sha256 BS.empty pub)
    assertEqual ("variant context rides, level " ++ show alg)
      (Just (SigMLDSA_PH alg PH_SHA256 False "CTX" True))
      (mldsaSpecFor sha256 (encodeMldsaParams HedgePreferred "CTX") pub)
    assertEqual ("variant deterministic clears hedge, level " ++ show alg)
      (Just (SigMLDSA_PH alg PH_SHA256 False BS.empty False))
      (mldsaSpecFor sha256 (encodeMldsaParams HedgeDeterministic BS.empty) priv)
    -- The generic row takes caller-hashed input (prehashed True).
    assertEqual ("generic maps, level " ++ show alg)
      (Just (SigMLDSA_PH alg PH_SHA256 True "CTX" True))
      (mldsaSpecFor gen (encodeMldsaPrehashParams HedgePreferred "CTX" hashId) pub)
    assertEqual ("generic shake maps, level " ++ show alg)
      (Just (SigMLDSA_PH alg PH_SHAKE256 True BS.empty False))
      (mldsaSpecFor gen
        (encodeMldsaPrehashParams HedgeDeterministic BS.empty (prehashCkm PH_SHAKE256)) pub)
    ) keys
  (_, pub44, _) <- headOf keys
  -- Every variant digest dispatches (mechanism-name coverage).
  mapM_ (\(name, digest) ->
    assertEqual ("variant dispatches " ++ T.unpack name)
      (Just (SigMLDSA_PH ML_DSA_44 digest False BS.empty True))
      (mldsaSpecFor (MechanismId (mustGeneratedId name)) BS.empty pub44))
    [ ("CKM_HASH_ML_DSA_SHA224", PH_SHA224)
    , ("CKM_HASH_ML_DSA_SHA256", PH_SHA256)
    , ("CKM_HASH_ML_DSA_SHA384", PH_SHA384)
    , ("CKM_HASH_ML_DSA_SHA512", PH_SHA512)
    , ("CKM_HASH_ML_DSA_SHA3_224", PH_SHA3_224)
    , ("CKM_HASH_ML_DSA_SHA3_256", PH_SHA3_256)
    , ("CKM_HASH_ML_DSA_SHA3_384", PH_SHA3_384)
    , ("CKM_HASH_ML_DSA_SHA3_512", PH_SHA3_512)
    , ("CKM_HASH_ML_DSA_SHAKE128", PH_SHAKE128)
    , ("CKM_HASH_ML_DSA_SHAKE256", PH_SHAKE256)
    ]
  -- Generic refusals: empty, pure-shaped, off-table hash.
  assertEqual "generic empty refused" Nothing
    (mldsaSpecFor gen BS.empty pub44)
  assertEqual "generic pure image refused" Nothing
    (mldsaSpecFor gen defaultImage pub44)
  assertEqual "generic off-table hash refused" Nothing
    (mldsaSpecFor gen
      (encodeMldsaPrehashParams HedgePreferred BS.empty (mustGeneratedId "CKM_MD5")) pub44)
  assertEqual "generic hedge word 3 refused" Nothing
    (mldsaSpecFor gen (word64 3 <> word64 0 <> word64 0x250) pub44)
  assertEqual "variant overlong context refused" Nothing
    (mldsaSpecFor sha256 (encodeMldsaParams HedgePreferred (BS.replicate 256 0x41)) pub44)
  assertEqual "generic unscannable key defaults ML-DSA-44"
    (Just (SigMLDSA_PH ML_DSA_44 PH_SHA256 True BS.empty True))
    (mldsaSpecFor gen
      (encodeMldsaPrehashParams HedgePreferred BS.empty hashId)
      (KeyBytes (BS.replicate 32 0)))
  where
    headOf (x : _) = pure x
    headOf [] = assertFailure "no fixtures" >> undefined

casePrehashEncoding :: IO ()
casePrehashEncoding = prehashEncodingCase

planEnv :: OpEnv
planEnv = planEnvFor genericMech variantMech

caseGenericLength :: IO ()
-- Generic rows are single-part only (spec Table 283 prose);
-- verify takes any length.
caseGenericLength = genericLengthCase planEnv genArgs varArgs
  where
    sha256 = prehashCkm PH_SHA256
    genArgs op = InitArgs op genericMech
      (encodeMldsaPrehashParams HedgePreferred "CTX" sha256)
      (Just signKey) Nothing Nothing
    varArgs op = InitArgs op variantMech BS.empty (Just signKey) Nothing Nothing

caseGenericFinals :: IO ()
caseGenericFinals = genericFinalsCase planEnv genArgs varArgs 2420
  where
    sha256 = prehashCkm PH_SHA256
    genArgs op = InitArgs op genericMech
      (encodeMldsaPrehashParams HedgePreferred "CTX" sha256)
      (Just signKey) Nothing Nothing
    varArgs op = InitArgs op variantMech BS.empty (Just signKey) Nothing Nothing

caseLevelSniff :: IO ()
caseLevelSniff = do
  keys <- loadKeys
  levelSniffCase mldsaLevelOfKey keys
    [ ("Ed25519 SPKI", KeyDer ed19Pub)
    , ("P-256 SPKI", KeyDer p256Pub)
    ]

