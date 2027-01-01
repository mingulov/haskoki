{- | The ML-DSA and SLH-DSA recipe: the mechanism tables, the parameter
codec and its validation, the init gate, and the dispatch of each row to
its backend spec. Every case runs for both families.
-}
{-# LANGUAGE OverloadedStrings #-}
module RecipePqcSignSpec (spec) where

import Data.ByteString (ByteString)
import qualified Data.ByteString as BS
import Data.Word (Word64)
import Data.Text (Text)
import qualified Data.Text as T
import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (assertBool, assertEqual, assertFailure, testCase)

import Haskoki.Engine.Backend
  ( KeyMaterial (..)
  , PqcSigAlg (..)
  , SigSpec (..)
  )
import Haskoki.Engine.Driver (pqcLevelOfKey, pqcSignSpecFor)
import Haskoki.Operation
  ( InitArgs (..)
  , OpEnv
  )
import Haskoki.Operation.Prehash
  ( PrehashDigest (..)
  , prehashCkm
  )
import Haskoki.Recipe.PqcSign
  ( Hedge (..)
  , PqcFamily (..)
  , PqcSignMode (..)
  , PqcSignRecipe (..)
  , decodeSignContext
  , decodeHashSignContext
  , encodeSignContext
  , encodeHashSignContext
  , pqcSignCodecFor
  , pqcSignParamsValid
  , pqcSignRecipeFor
  , mldsaRecipes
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
  )
import Haskoki.Types (ReturnCode (..))
import PqcBattery
  ( badKey
  , defaultImage
  , ed19Pub
  , genericFinalsCase
  , genericLengthCase
  , levelSniffCase
  , mldsa44Pub
  , p256Pub
  , planEnvFor
  , prehashEncodingCase
  , runInitFor
  , signKey
  , testEnvFor
  , word64
  )

-- | What differs between the families.
data Family = Family
  { fLabel :: String
  , fFamily :: PqcFamily
  , fPureName :: Text
  , fHashName :: Text
  , fCodecStem :: Text
  , fRows :: [PqcSignRecipe]
  , fExtraRows :: [(Text, PqcSignMode)]
  , fOther :: Text -- ^ the pure row of the other family
  , fKeys :: [(PqcSigAlg, String)] -- ^ with the names of their fixtures
  , fSpec :: PqcSigAlg -> ByteString -> Bool -> SigSpec
  , fHashSpec :: PqcSigAlg -> PrehashDigest -> Bool -> ByteString -> Bool -> SigSpec
  , fSmallest :: PqcSigAlg
  , fSignatureLen :: Word64 -- ^ of the smallest set
  , fForeignKeys :: [(String, KeyMaterial)]
  }

mldsa, slhdsa :: Family
mldsa = Family
  { fLabel = "ML-DSA"
  , fFamily = MlDsa
  , fPureName = "CKM_ML_DSA"
  , fHashName = "CKM_HASH_ML_DSA"
  , fCodecStem = "mldsa"
  , fRows = mldsaRecipes
  , fExtraRows = [("CKM_ML_DSA_EXTERNAL_MU", PqcMu)]
  , fOther = "CKM_SLH_DSA"
  , fKeys = [(ML_DSA_44, "mldsa44"), (ML_DSA_65, "mldsa65"), (ML_DSA_87, "mldsa87")]
  , fSpec = \alg -> SigMLDSA alg False
  , fHashSpec = SigMLDSA_PH
  , fSmallest = ML_DSA_44
  , fSignatureLen = 2420
  , fForeignKeys = []
  }
slhdsa = Family
  { fLabel = "SLH-DSA"
  , fFamily = SlhDsa
  , fPureName = "CKM_SLH_DSA"
  , fHashName = "CKM_HASH_SLH_DSA"
  , fCodecStem = "slhdsa"
  , fRows = slhdsaRecipes
  , fExtraRows = []
  , fOther = "CKM_ML_DSA"
  , fKeys =
      [ (SLH_DSA_SHA2_128s, "slhdsa-sha2-128s"), (SLH_DSA_SHA2_128f, "slhdsa-sha2-128f")
      , (SLH_DSA_SHA2_192s, "slhdsa-sha2-192s"), (SLH_DSA_SHA2_192f, "slhdsa-sha2-192f")
      , (SLH_DSA_SHA2_256s, "slhdsa-sha2-256s"), (SLH_DSA_SHA2_256f, "slhdsa-sha2-256f")
      , (SLH_DSA_SHAKE_128s, "slhdsa-shake-128s"), (SLH_DSA_SHAKE_128f, "slhdsa-shake-128f")
      , (SLH_DSA_SHAKE_192s, "slhdsa-shake-192s"), (SLH_DSA_SHAKE_192f, "slhdsa-shake-192f")
      , (SLH_DSA_SHAKE_256s, "slhdsa-shake-256s"), (SLH_DSA_SHAKE_256f, "slhdsa-shake-256f")
      ]
  , fSpec = SigSLHDSA
  , fHashSpec = SigSLHDSA_PH
  , fSmallest = SLH_DSA_SHA2_128s
  , fSignatureLen = 7856
  , fForeignKeys = [("ML-DSA-44 SPKI", KeyDer mldsa44Pub)]
  }

mechNamed :: Text -> MechanismId
mechNamed = MechanismId . mustGeneratedId

pureMech, genericMech, variantMech :: Family -> MechanismId
pureMech = mechNamed . fPureName
genericMech = mechNamed . fHashName
variantMech f = mechNamed (fHashName f <> "_SHA256")

-- | The rows that hash the message.
hashRows :: Family -> [(Text, PrehashDigest)]
hashRows f =
  [ (fHashName f <> "_" <> suffix, digest)
  | (suffix, digest) <-
      [ ("SHA224", PH_SHA224), ("SHA256", PH_SHA256)
      , ("SHA384", PH_SHA384), ("SHA512", PH_SHA512)
      , ("SHA3_224", PH_SHA3_224), ("SHA3_256", PH_SHA3_256)
      , ("SHA3_384", PH_SHA3_384), ("SHA3_512", PH_SHA3_512)
      , ("SHAKE128", PH_SHAKE128), ("SHAKE256", PH_SHAKE256)
      ]
  ]

spec :: TestTree
spec = testGroup "ML-DSA and SLH-DSA recipe"
  (testCase "pre-hash encoding matches its oracle" prehashEncodingCase
    : [testGroup (fLabel f) [testCase name (run f) | (name, run) <- cases] | f <- [mldsa, slhdsa]])
  where
    cases =
      [ ("recipe table covers pure plus pre-hash", caseTable)
      , ("recipe lookup resolves by id", caseLookup)
      , ("codec names and image", caseCodec)
      , ("params: all hedges plus short contexts", caseParams)
      , ("generic params: struct required, hash on-table", caseGenericParams)
      , ("init enforces the params", caseInitParams)
      , ("driver maps the triple to its SigSpec", caseDriverMap)
      , ("driver maps pre-hash rows to PH specs", caseDriverPrehash)
      , ("generic sign: digest length plus single-part", caseGenericLength)
      , ("generic finals refuse as multipart", caseGenericFinals)
      , ("level sniff reads the SPKI OID", caseLevelSniff)
      ]

caseTable :: Family -> IO ()
caseTable f = assertEqual "row modes"
  ((fPureName f, PqcPure) : (fHashName f, PqcGeneric)
    : [(name, PqcHash digest) | (name, digest) <- hashRows f] ++ fExtraRows f)
  [(psName r, psMode r) | r <- fRows f]

caseLookup :: Family -> IO ()
caseLookup f = do
  let found name = (\r -> (psName r, psFamily r, psMode r)) <$> pqcSignRecipeFor (mechNamed name)
  mapM_ (\(name, mode) ->
    assertEqual (T.unpack name) (Just (name, fFamily f, mode)) (found name))
    [ (fPureName f, PqcPure), (fHashName f, PqcGeneric)
    , (fHashName f <> "_SHA256", PqcHash PH_SHA256)
    , (fHashName f <> "_SHAKE256", PqcHash PH_SHAKE256)
    ]
  assertEqual "the other family stays itself" (Just True)
    ((/= fFamily f) . psFamily <$> pqcSignRecipeFor (mechNamed (fOther f)))
  assertEqual "unknown id has no recipe" Nothing
    (pqcSignRecipeFor (MechanismId 0x4712))
  mapM_ (\ckm -> assertEqual "classic signatures have no recipe here" Nothing
    (pqcSignRecipeFor (MechanismId ckm))) [ckm_ECDSA, ckm_DSA, ckm_EDDSA]

caseCodec :: Family -> IO ()
caseCodec f = do
  let codecOf name = pqcSignCodecFor <$> pqcSignRecipeFor (mechNamed name)
      plain = ParameterCodec (fCodecStem f <> "-params") 1
  assertEqual "pure codec" (Just plain) (codecOf (fPureName f))
  assertEqual "variant codec" (Just plain) (codecOf (fHashName f <> "_SHA256"))
  assertEqual "generic codec" (Just (ParameterCodec (fCodecStem f <> "-prehash-params") 1))
    (codecOf (fHashName f))
  assertEqual "default encodes to two zero words" defaultImage
    (encodeSignContext HedgePreferred BS.empty)
  assertEqual "empty decodes to the default (struct optional)" (Just (HedgePreferred, BS.empty))
    (decodeSignContext BS.empty)
  assertEqual "default image decodes" (Just (HedgePreferred, BS.empty))
    (decodeSignContext defaultImage)
  assertEqual "hedge roundtrips" (Just (HedgeRequired, BS.empty))
    (decodeSignContext (encodeSignContext HedgeRequired BS.empty))
  assertEqual "deterministic roundtrips" (Just (HedgeDeterministic, BS.empty))
    (decodeSignContext (encodeSignContext HedgeDeterministic BS.empty))
  assertEqual "context roundtrips" (Just (HedgePreferred, "CTX"))
    (decodeSignContext (encodeSignContext HedgePreferred "CTX"))
  assertEqual "deterministic context roundtrips" (Just (HedgeDeterministic, "CTX"))
    (decodeSignContext (encodeSignContext HedgeDeterministic "CTX"))
  -- Generic struct: hedge + context + hash word; empty never
  -- decodes (the struct is required - no hash default exists).
  let sha256 = prehashCkm PH_SHA256
  assertEqual "generic roundtrips"
    (Just (HedgeDeterministic, "CTX", sha256))
    (decodeHashSignContext (encodeHashSignContext HedgeDeterministic "CTX" sha256))
  assertEqual "generic empty refused" Nothing
    (decodeHashSignContext BS.empty)
  assertEqual "generic pure image refused" Nothing
    (decodeHashSignContext defaultImage)
  assertEqual "generic truncated refused" Nothing
    (decodeHashSignContext (BS.take 20 (encodeHashSignContext HedgePreferred BS.empty sha256)))
  assertEqual "generic trailing refused" Nothing
    (decodeHashSignContext (encodeHashSignContext HedgePreferred BS.empty sha256 <> "x"))

recipeOf :: Text -> PqcSignRecipe
recipeOf name =
  case pqcSignRecipeFor (MechanismId (mustGeneratedId name)) of
    Just r -> r
    Nothing -> error ("test recipe missing: " ++ T.unpack name)

caseParams :: Family -> IO ()
caseParams f = do
  let r = recipeOf (fPureName f)
  assertBool "empty valid (struct optional)" (pqcSignParamsValid r BS.empty)
  assertBool "default image valid" (pqcSignParamsValid r defaultImage)
  assertBool "preferred valid"
    (pqcSignParamsValid r (encodeSignContext HedgePreferred BS.empty))
  assertBool "required valid"
    (pqcSignParamsValid r (encodeSignContext HedgeRequired BS.empty))
  assertBool "deterministic valid"
    (pqcSignParamsValid r (encodeSignContext HedgeDeterministic BS.empty))
  assertBool "context valid"
    (pqcSignParamsValid r (encodeSignContext HedgePreferred "CTX"))
  assertBool "255-byte context valid"
    (pqcSignParamsValid r (encodeSignContext HedgePreferred (BS.replicate 255 0x41)))
  assertBool "256-byte context refused"
    (not (pqcSignParamsValid r (encodeSignContext HedgePreferred (BS.replicate 256 0x41))))
  assertBool "hedge word 3 refused"
    (not (pqcSignParamsValid r (word64 3 <> word64 0)))
  -- Malformed sweep: validity agrees with (decoder + FIPS
  -- context bound) on every input (the two entry points cannot
  -- drift apart).
  let bogus =
        [ "RAW", "PEM", BS.singleton 0x00, BS.replicate 8 0x00
        , BS.replicate 15 0x00, BS.replicate 17 0x00
        , word64 3 <> word64 0
        , word64 0 <> word64 5 <> "AB"
        , defaultImage <> BS.singleton 0x00
        , encodeSignContext HedgePreferred BS.empty <> "trailing"
        , encodeSignContext HedgePreferred (BS.replicate 256 0x41)
        , BS.replicate 64 0x41
        ]
      expect p = case decodeSignContext p of
        Just (_, ctx) -> BS.length ctx <= 255
        Nothing -> False
  mapM_ (\p -> do
    assertBool ("bogus refused " ++ show p) (not (pqcSignParamsValid r p))
    assertEqual ("validity agrees " ++ show p) (expect p) (pqcSignParamsValid r p)
    ) bogus
  mapM_ (\p ->
    assertEqual ("validity agrees " ++ show p) (expect p) (pqcSignParamsValid r p)
    ) [BS.empty, defaultImage, encodeSignContext HedgeDeterministic "CTX"]
  -- Hash-specific variants share the pure codec: empty passes,
  -- contexts bound identically.
  let v = recipeOf (fHashName f <> "_SHA256")
  assertBool "variant empty valid" (pqcSignParamsValid v BS.empty)
  assertBool "variant context valid"
    (pqcSignParamsValid v (encodeSignContext HedgeDeterministic "CTX"))
  assertBool "variant 256-byte context refused"
    (not (pqcSignParamsValid v (encodeSignContext HedgePreferred (BS.replicate 256 0x41))))

caseGenericParams :: Family -> IO ()
caseGenericParams f = do
  let g = recipeOf (fHashName f)
      good h = encodeHashSignContext HedgePreferred "CTX" (prehashCkm h)
  assertBool "generic empty refused" (not (pqcSignParamsValid g BS.empty))
  assertBool "generic pure image refused" (not (pqcSignParamsValid g defaultImage))
  -- All ten table hashes validate (SHAKE names its key-derive
  -- CKMs - no bare SHAKE digest CKM exists).
  mapM_ (\h -> assertBool ("hash valid " ++ show h) (pqcSignParamsValid g (good h)))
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
    (not (pqcSignParamsValid g (encodeHashSignContext HedgePreferred BS.empty w)))) badIds
  -- Hedge/context rules match pure (words 0..2, ctx to 255).
  assertBool "generic deterministic valid"
    (pqcSignParamsValid g (encodeHashSignContext HedgeDeterministic BS.empty (prehashCkm PH_SHA256)))
  assertBool "generic 255-byte context valid"
    (pqcSignParamsValid g (encodeHashSignContext HedgePreferred (BS.replicate 255 0x41) (prehashCkm PH_SHA256)))
  assertBool "generic 256-byte context refused"
    (not (pqcSignParamsValid g (encodeHashSignContext HedgePreferred (BS.replicate 256 0x41) (prehashCkm PH_SHA256))))
  assertBool "generic hedge word 3 refused"
    (not (pqcSignParamsValid g (word64 3 <> word64 0 <> word64 0x250)))

caseInitParams :: Family -> IO ()
caseInitParams f = do
  let runInit = runInitFor (testEnvFor (pureMech f) (genericMech f) (variantMech f))
  assertEqual "empty passes params (struct optional)" CKR_KEY_HANDLE_INVALID
    (runInit (InitArgs OpSign (pureMech f) BS.empty (Just badKey) Nothing Nothing))
  assertEqual "default passes params" CKR_KEY_HANDLE_INVALID
    (runInit (InitArgs OpSign (pureMech f) defaultImage (Just badKey) Nothing Nothing))
  assertEqual "context passes params" CKR_KEY_HANDLE_INVALID
    (runInit (InitArgs OpSign (pureMech f) (encodeSignContext HedgePreferred "CTX") (Just badKey) Nothing Nothing))
  assertEqual "deterministic passes params" CKR_KEY_HANDLE_INVALID
    (runInit (InitArgs OpSign (pureMech f) (encodeSignContext HedgeDeterministic BS.empty) (Just badKey) Nothing Nothing))
  assertEqual "hedge word 3 refused" CKR_MECHANISM_PARAM_INVALID
    (runInit (InitArgs OpSign (pureMech f) (word64 3 <> word64 0) (Just badKey) Nothing Nothing))
  assertEqual "overlong context refused" CKR_MECHANISM_PARAM_INVALID
    (runInit (InitArgs OpSign (pureMech f) (encodeSignContext HedgePreferred (BS.replicate 256 0x41)) (Just badKey) Nothing Nothing))
  assertEqual "malformed refused" CKR_MECHANISM_PARAM_INVALID
    (runInit (InitArgs OpSign (pureMech f) "PEM" (Just badKey) Nothing Nothing))
  -- Generic init: the struct is required and the hash on-table.
  let sha256 = prehashCkm PH_SHA256
      genCtx = encodeHashSignContext HedgePreferred "CTX" sha256
  assertEqual "generic struct passes params" CKR_KEY_HANDLE_INVALID
    (runInit (InitArgs OpSign (genericMech f) genCtx (Just badKey) Nothing Nothing))
  assertEqual "generic empty refused" CKR_MECHANISM_PARAM_INVALID
    (runInit (InitArgs OpSign (genericMech f) BS.empty (Just badKey) Nothing Nothing))
  assertEqual "generic pure image refused" CKR_MECHANISM_PARAM_INVALID
    (runInit (InitArgs OpSign (genericMech f) defaultImage (Just badKey) Nothing Nothing))
  assertEqual "generic off-table hash refused" CKR_MECHANISM_PARAM_INVALID
    (runInit (InitArgs OpSign (genericMech f)
      (encodeHashSignContext HedgePreferred BS.empty (mustGeneratedId "CKM_SHA_1"))
      (Just badKey) Nothing Nothing))
  assertEqual "generic verify follows the params gate" CKR_MECHANISM_PARAM_INVALID
    (runInit (InitArgs OpVerify (genericMech f) BS.empty (Just badKey) Nothing Nothing))
  -- Variant init: the struct stays optional.
  assertEqual "variant empty passes params" CKR_KEY_HANDLE_INVALID
    (runInit (InitArgs OpSign (variantMech f) BS.empty (Just badKey) Nothing Nothing))
  assertEqual "variant context passes params" CKR_KEY_HANDLE_INVALID
    (runInit (InitArgs OpSign (variantMech f) (encodeSignContext HedgeDeterministic "CTX") (Just badKey) Nothing Nothing))

-- | The SPKI and the PKCS#8 of a key of every parameter set.
loadKeys :: Family -> IO [(PqcSigAlg, KeyMaterial, KeyMaterial)]
loadKeys f = mapM load (fKeys f)
  where
    load (alg, name) = do
      pub <- BS.readFile ("tests/fixtures/" ++ name ++ "-pub.der")
      priv <- BS.readFile ("tests/fixtures/" ++ name ++ "-priv.der")
      pure (alg, KeyDer pub, KeyDer priv)

caseDriverMap :: Family -> IO ()
caseDriverMap f = do
  keys <- loadKeys f
  let mech = pureMech f
  mapM_ (\(alg, pub, priv) -> do
    assertEqual ("SPKI maps, level " ++ show alg)
      (Just (fSpec f alg BS.empty True))
      (pqcSignSpecFor mech defaultImage pub)
    assertEqual ("PKCS#8 maps, level " ++ show alg)
      (Just (fSpec f alg BS.empty True))
      (pqcSignSpecFor mech BS.empty priv)
    assertEqual ("context rides, level " ++ show alg)
      (Just (fSpec f alg "CTX" True))
      (pqcSignSpecFor mech (encodeSignContext HedgePreferred "CTX") pub)
    assertEqual ("required rides hedged, level " ++ show alg)
      (Just (fSpec f alg BS.empty True))
      (pqcSignSpecFor mech (encodeSignContext HedgeRequired BS.empty) pub)
    assertEqual ("deterministic clears hedge, level " ++ show alg)
      (Just (fSpec f alg BS.empty False))
      (pqcSignSpecFor mech (encodeSignContext HedgeDeterministic BS.empty) pub)
    -- Production shape: stored keys resolve as KeyBytes carrying
    -- DER (stdResolver); both constructors must sniff (the
    -- EdDSA lesson).
    case pub of
      KeyDer der -> assertEqual ("KeyBytes sniffs, level " ++ show alg)
        (Just (fSpec f alg BS.empty True))
        (pqcSignSpecFor mech defaultImage (KeyBytes der))
      _ -> assertFailure "fixture not DER"
    ) keys
  (_, smallest, _) <- headOf keys
  assertEqual "hedge word 3 refused" Nothing
    (pqcSignSpecFor mech (word64 3 <> word64 0) smallest)
  assertEqual "overlong context refused" Nothing
    (pqcSignSpecFor mech (encodeSignContext HedgePreferred (BS.replicate 256 0x41)) smallest)
  assertEqual "malformed refused" Nothing
    (pqcSignSpecFor mech "PEM" smallest)
  assertEqual "EdDSA uncovered" Nothing
    (pqcSignSpecFor (MechanismId ckm_EDDSA) BS.empty smallest)
  assertEqual "ECDSA uncovered" Nothing
    (pqcSignSpecFor (MechanismId ckm_ECDSA) BS.empty smallest)
  assertEqual "unscannable key gets the smallest set"
    (Just (fSpec f (fSmallest f) BS.empty True))
    (pqcSignSpecFor mech defaultImage (KeyBytes (BS.replicate 32 0)))
  where
    headOf (x : _) = pure x
    headOf [] = assertFailure "no fixtures" >> undefined

caseDriverPrehash :: Family -> IO ()
caseDriverPrehash f = do
  keys <- loadKeys f
  let sha256 = variantMech f
      gen = genericMech f
      hashId = prehashCkm PH_SHA256
  mapM_ (\(alg, pub, priv) -> do
    -- Variants hash the message first (prehashed False).
    assertEqual ("variant maps, level " ++ show alg)
      (Just (fHashSpec f alg PH_SHA256 False BS.empty True))
      (pqcSignSpecFor sha256 BS.empty pub)
    assertEqual ("variant context rides, level " ++ show alg)
      (Just (fHashSpec f alg PH_SHA256 False "CTX" True))
      (pqcSignSpecFor sha256 (encodeSignContext HedgePreferred "CTX") pub)
    assertEqual ("variant deterministic clears hedge, level " ++ show alg)
      (Just (fHashSpec f alg PH_SHA256 False BS.empty False))
      (pqcSignSpecFor sha256 (encodeSignContext HedgeDeterministic BS.empty) priv)
    -- The generic row takes caller-hashed input (prehashed True).
    assertEqual ("generic maps, level " ++ show alg)
      (Just (fHashSpec f alg PH_SHA256 True "CTX" True))
      (pqcSignSpecFor gen (encodeHashSignContext HedgePreferred "CTX" hashId) pub)
    assertEqual ("generic shake maps, level " ++ show alg)
      (Just (fHashSpec f alg PH_SHAKE256 True BS.empty False))
      (pqcSignSpecFor gen
        (encodeHashSignContext HedgeDeterministic BS.empty (prehashCkm PH_SHAKE256)) pub)
    ) keys
  (_, smallest, _) <- headOf keys
  -- Every variant digest dispatches (mechanism-name coverage).
  mapM_ (\(name, digest) ->
    assertEqual ("variant dispatches " ++ T.unpack name)
      (Just (fHashSpec f (fSmallest f) digest False BS.empty True))
      (pqcSignSpecFor (MechanismId (mustGeneratedId name)) BS.empty smallest))
    (hashRows f)
  -- Generic refusals: empty, pure-shaped, off-table hash.
  assertEqual "generic empty refused" Nothing
    (pqcSignSpecFor gen BS.empty smallest)
  assertEqual "generic pure image refused" Nothing
    (pqcSignSpecFor gen defaultImage smallest)
  assertEqual "generic off-table hash refused" Nothing
    (pqcSignSpecFor gen
      (encodeHashSignContext HedgePreferred BS.empty (mustGeneratedId "CKM_MD5")) smallest)
  assertEqual "generic hedge word 3 refused" Nothing
    (pqcSignSpecFor gen (word64 3 <> word64 0 <> word64 0x250) smallest)
  assertEqual "variant overlong context refused" Nothing
    (pqcSignSpecFor sha256 (encodeSignContext HedgePreferred (BS.replicate 256 0x41)) smallest)
  assertEqual "generic unscannable key gets the smallest set"
    (Just (fHashSpec f (fSmallest f) PH_SHA256 True BS.empty True))
    (pqcSignSpecFor gen
      (encodeHashSignContext HedgePreferred BS.empty hashId)
      (KeyBytes (BS.replicate 32 0)))
  where
    headOf (x : _) = pure x
    headOf [] = assertFailure "no fixtures" >> undefined

planEnv :: Family -> OpEnv
planEnv f = planEnvFor (genericMech f) (variantMech f)

caseGenericLength :: Family -> IO ()
-- Generic rows are single-part only (spec tables 283 and 293);
-- verify takes any length.
caseGenericLength f = genericLengthCase (planEnv f) genArgs varArgs
  where
    sha256 = prehashCkm PH_SHA256
    genArgs op = InitArgs op (genericMech f)
      (encodeHashSignContext HedgePreferred "CTX" sha256)
      (Just signKey) Nothing Nothing
    varArgs op = InitArgs op (variantMech f) BS.empty (Just signKey) Nothing Nothing

caseGenericFinals :: Family -> IO ()
caseGenericFinals f = genericFinalsCase (planEnv f) genArgs varArgs (fSignatureLen f)
  where
    sha256 = prehashCkm PH_SHA256
    genArgs op = InitArgs op (genericMech f)
      (encodeHashSignContext HedgePreferred "CTX" sha256)
      (Just signKey) Nothing Nothing
    varArgs op = InitArgs op (variantMech f) BS.empty (Just signKey) Nothing Nothing

caseLevelSniff :: Family -> IO ()
caseLevelSniff f = do
  keys <- loadKeys f
  levelSniffCase (pqcLevelOfKey (fFamily f)) keys
    ([ ("Ed25519 SPKI", KeyDer ed19Pub)
    , ("P-256 SPKI", KeyDer p256Pub)
    ] ++ fForeignKeys f)

