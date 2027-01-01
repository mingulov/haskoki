{- | ImportTests Pq: ML-DSA, ML-KEM and SLH-DSA imports.
-}
{-# LANGUAGE OverloadedStrings #-}
module ImportTests.Pq
  ( caseMldsaDerGoldens
  , caseMldsaDerReaders
  , caseMldsaPrivate
  , caseMldsaPublic
  , casePartialMldsa
  , caseBadMldsaValue
  , caseMldsaExecutes
  , caseMlkemDerGoldens
  , caseMlkemDerReaders
  , caseMlkemPrivate
  , caseMlkemPublic
  , casePartialMlkem
  , caseBadMlkemValue
  , caseMlkemModulus
  , caseMlkemExecutes
  , caseMldsaSeedSeals
  , caseMlkemSeedSeals
  , caseSlhdsaSeedSeals
  ) where

import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import qualified Data.Map.Strict as Map
import Test.Tasty.HUnit
  ( assertBool
  , assertEqual
  , assertFailure
  )

import Haskoki.Attribute
  ( AttributeType (..)
  , AttributeValue (..)
  , encodeValue
  )
import Haskoki.Der
  ( pqcOidOfCkp
  , mldsaTable
  , mldsaPkcs8Fields
  , barePkcs8Der
  , mldsaPrivateExpanded
  , bareSpkiDer
  , mldsaSpkiFields
  , pqcWidthsOfOid
  , mlkemEkWellFormed
  , mlkemTable
  , mlkemPkcs8Fields
  , mlkemPrivateDer
  , mlkemSpkiFields
  )
import Haskoki.Engine.Backend
  ( CryptoBackend (..)
  , EngineResult (..)
  , KemSpec (..)
  , KeyMaterial (..)
  , KemAlg (..)
  , PqcSigAlg (..)
  , SigSpec (..)
  )
import Haskoki.Object
  ( planCreateObject
  , planGetAttributes
  )
import Haskoki.Outcome
  ( NativeOutput (..)
  , PlanResult (..)
  , PreparedCommit (..)
  , Rejection (..)
  )
import Haskoki.Types
  ( ReturnCode (..)
  )
import ImportTests.Common

-- | One sealed-seed leg: import the seeded private template with the
-- given protection flags, then the seed read refuses sensitive with
-- no bytes and a find by the true seed matches nothing.
seedSealedLeg :: String -> [(AttributeType, AttributeValue)] -> ByteString -> IO ()
seedSealedLeg name tmpl seed = do
  m0 <- seedModel
  st <- getSession m0
  (m1, h, _) <- doCreate m0 st tmpl
  case planGetAttributes m1 st h [AttrSeed] of
    Reject rej -> do
      assertEqual ("seed read refused: " ++ name) CKR_ATTRIBUTE_SENSITIVE (rejCode rej)
      assertEqual ("no seed bytes escape: " ++ name) [] (rejOutputs rej)
    Immediate _ -> assertFailure ("seed read must refuse: " ++ name)
    Execute _ _ -> assertFailure ("seed read must not execute: " ++ name)
  hits <- doFind m1 st [(AttrSeed, ValBytes seed)]
  assertEqual ("seed guess matches nothing: " ++ name) [] hits

-- | The open-seed control: on an extractable non-sensitive key the
-- seed reads back and a find by the true seed hits exactly it.
seedOpenLeg :: String -> [(AttributeType, AttributeValue)] -> ByteString -> IO ()
seedOpenLeg name tmpl seed = do
  m0 <- seedModel
  st <- getSession m0
  (m1, h, _) <- doCreate m0 st tmpl
  case planGetAttributes m1 st h [AttrSeed] of
    Immediate pc -> do
      assertEqual ("seed read code: " ++ name) CKR_OK (pcCode pc)
      assertEqual ("seed reads back: " ++ name)
        [encodeValue (ValBytes seed)] (map outBytes (pcOutputs pc))
    Reject rej -> assertFailure ("seed read must commit: " ++ name ++ ", got: " ++ show (rejCode rej))
    Execute _ _ -> assertFailure ("seed read must not execute: " ++ name)
  hits <- doFind m1 st [(AttrSeed, ValBytes seed)]
  assertEqual ("seed find hits: " ++ name) [h] hits

caseMldsaDerGoldens :: IO ()
caseMldsaDerGoldens = do
  -- Every served level: SPKI assembly from the parsed raw key
  -- reproduces the openssl-emitted fixture bytes exactly.
  mapM_ golden ["44", "65", "87"]
  -- The table rows pin names, OIDs, widths, and CKP ids.
  assertEqual "table rows"
    [ ("ML-DSA-44", hex "0609608648016503040311", 1312, 2560, 2420, 1)
    , ("ML-DSA-65", hex "0609608648016503040312", 1952, 4032, 3309, 2)
    , ("ML-DSA-87", hex "0609608648016503040313", 2592, 4896, 4627, 3)
    ]
    mldsaTable
  mapM_ (\(tag, ckp, oid) ->
    assertEqual ("OID " ++ tag) (Just oid) (pqcOidOfCkp mldsaTable ckp)) mldsaOids
  assertEqual "unknown CKP" Nothing (pqcOidOfCkp mldsaTable 7)
  assertEqual "44 widths" (Just (1312, 2560, 2420))
    (pqcWidthsOfOid mldsaTable (hex "0609608648016503040311"))
  assertEqual "P-256 has no ML-DSA widths" Nothing
    (pqcWidthsOfOid mldsaTable (hex "06082a8648ce3d030107"))
  assertEqual "garbage has no ML-DSA widths" Nothing
    (pqcWidthsOfOid mldsaTable "nope")
  where
    golden tag = do
      (oid, raw, _, _, pubDer) <- loadMldsaHalves tag
      assertEqual ("SPKI golden " ++ tag) pubDer (bareSpkiDer oid raw)

caseMldsaDerReaders :: IO ()
caseMldsaDerReaders = do
  (oid44, raw44, seed44, exp44, pub44) <- loadMldsaHalves "44"
  priv44 <- BS.readFile "tests/fixtures/mldsa44-priv.der"
  assertEqual "44 SPKI fields" (Just (oid44, raw44)) (mldsaSpkiFields pub44)
  assertEqual "44 PKCS#8 fields" (Just (oid44, seed44, exp44)) (mldsaPkcs8Fields priv44)
  assertEqual "44 seed width" 32 (BS.length seed44)
  -- Malformed input refuses.
  assertEqual "truncated SPKI" Nothing
    (mldsaSpkiFields (BS.take (BS.length pub44 - 1) pub44))
  assertEqual "truncated PKCS#8" Nothing (mldsaPkcs8Fields (BS.take 10 priv44))
  assertEqual "garbage SPKI" Nothing (mldsaSpkiFields "nope")
  assertEqual "garbage PKCS#8" Nothing (mldsaPkcs8Fields "nope")
  -- Foreign algorithms refuse (OID membership, not shape).
  assertEqual "EC SPKI refuses" Nothing (mldsaSpkiFields ecSpkiGold)
  assertEqual "Ed25519 SPKI refuses" Nothing (mldsaSpkiFields ed19SpkiGold)
  -- The flat import form is deliberately NOT provider-form: the
  -- provider reader refuses it (import and keygen shapes differ
  -- by design).
  assertEqual "provider reader refuses flat" Nothing
    (mldsaPkcs8Fields (barePkcs8Der oid44 exp44))
  -- The expanded-key reader takes both private shapes (the mu
  -- handle leg needs the private half too).
  assertEqual "expanded from nested" (Just exp44)
    (mldsaPrivateExpanded priv44)
  assertEqual "expanded from flat" (Just exp44)
    (mldsaPrivateExpanded (barePkcs8Der oid44 exp44))
  assertEqual "expanded refuses public" Nothing
    (mldsaPrivateExpanded pub44)
  assertEqual "expanded refuses truncated" Nothing
    (mldsaPrivateExpanded (BS.take 10 priv44))
  assertEqual "expanded refuses garbage" Nothing
    (mldsaPrivateExpanded "nope")

caseMldsaPrivate :: IO ()
caseMldsaPrivate = do
  m0 <- seedModel
  st <- getSession m0
  (oid, _, _, expanded, _) <- loadMldsaHalves "44"
  (_, _, attrs) <- doCreate m0 st (mldsaPrivTmpl oid expanded)
  der <- storedValue attrs
  assertEqual "flat PKCS#8 golden" (barePkcs8Der oid expanded) der
  assertBool "flat framing" (BS.isPrefixOf (hex "30820a14020100300b060960864801650304031104820a00") der)
  assertEqual "flat carries expanded" expanded (BS.drop (BS.length der - 2560) der)
  assertEqual "set kept" (Just (ValULong 1)) (Map.lookup AttrParameterSet attrs)

caseMldsaPublic :: IO ()
caseMldsaPublic = do
  m0 <- seedModel
  st <- getSession m0
  (oid, raw, _, _, pubDer) <- loadMldsaHalves "65"
  (_, _, attrs) <- doCreate m0 st (mldsaPubTmpl oid raw)
  der <- storedValue attrs
  assertEqual "SPKI golden" pubDer der
  assertEqual "set kept" (Just (ValULong 2)) (Map.lookup AttrParameterSet attrs)

casePartialMldsa :: IO ()
casePartialMldsa = do
  m0 <- seedModel
  st <- getSession m0
  (oid, raw, _, expanded, _) <- loadMldsaHalves "44"
  let noSet = filter ((/= AttrParameterSet) . fst) (mldsaPrivTmpl oid expanded)
  expectReject CKR_TEMPLATE_INCOMPLETE (planCreateObject m0 st noSet)
  let noValue = filter ((/= AttrValue) . fst) (mldsaPrivTmpl oid expanded)
  expectReject CKR_TEMPLATE_INCOMPLETE (planCreateObject m0 st noValue)
  let noSetPub = filter ((/= AttrParameterSet) . fst) (mldsaPubTmpl oid raw)
  expectReject CKR_TEMPLATE_INCOMPLETE (planCreateObject m0 st noSetPub)
  let noRaw = filter ((/= AttrValue) . fst) (mldsaPubTmpl oid raw)
  expectReject CKR_TEMPLATE_INCOMPLETE (planCreateObject m0 st noRaw)

caseBadMldsaValue :: IO ()
caseBadMldsaValue = do
  m0 <- seedModel
  st <- getSession m0
  (oid, raw, seed, expanded, _) <- loadMldsaHalves "44"
  let setT tmpl t v = (t, v) : filter ((/= t) . fst) tmpl
      priv = mldsaPrivTmpl oid expanded
      pub = mldsaPubTmpl oid raw
  -- Off-width values refuse invalid.
  expectReject CKR_ATTRIBUTE_VALUE_INVALID (planCreateObject m0 st
    (setT priv AttrValue (ValBytes (BS.take 2559 expanded))))
  expectReject CKR_ATTRIBUTE_VALUE_INVALID (planCreateObject m0 st
    (setT priv AttrValue (ValBytes (expanded <> BS.singleton 0))))
  expectReject CKR_ATTRIBUTE_VALUE_INVALID (planCreateObject m0 st
    (setT pub AttrValue (ValBytes (BS.take 1311 raw))))
  -- An unknown set is not supported.
  expectReject CKR_PARAMETER_SET_NOT_SUPPORTED (planCreateObject m0 st
    (setT priv AttrParameterSet (ValULong 7)))
  -- The planner itself needs the expanded value: the engine check
  -- before it supplies the value for a seed-only template. Seed
  -- plus value imports with the seed kept verbatim.
  let seedOnly = setT (filter ((/= AttrValue) . fst) priv) AttrSeed (ValBytes seed)
  expectReject CKR_TEMPLATE_INCOMPLETE (planCreateObject m0 st seedOnly)
  (_, _, bothAttrs) <- doCreate m0 st (priv ++ [(AttrSeed, ValBytes seed)])
  assertEqual "seed kept verbatim" (Just (ValBytes seed)) (Map.lookup AttrSeed bothAttrs)

caseMldsaExecutes :: IO ()
caseMldsaExecutes = withRealEnv $ \env -> do
  m0 <- seedModel
  st <- getSession m0
  (oid, raw, _, expanded, _) <- loadMldsaHalves "44"
  (m1, _, privAttrs) <- doCreate m0 st (mldsaPrivTmpl oid expanded)
  privDer <- storedValue privAttrs
  (_, _, pubAttrs) <- doCreate m1 st (mldsaPubTmpl oid raw)
  pubDer <- storedValue pubAttrs
  let mSpec = SigMLDSA ML_DSA_44 False "" True
  sres <- sign env mSpec (KeyDer privDer) "import-msg"
  sig <- case sres of
    EngineOk s -> pure s
    EngineFail err -> assertFailure ("imported ML-DSA sign failed: " ++ show err) >> undefined
  assertEqual "raw signature length" 2420 (BS.length sig)
  vres <- verify env mSpec (KeyDer pubDer) "import-msg" sig
  case vres of
    EngineOk () -> pure ()
    EngineFail err -> assertFailure ("imported ML-DSA verify failed: " ++ show err)

caseMlkemDerGoldens :: IO ()
caseMlkemDerGoldens = do
  -- Every served set: SPKI assembly from the parsed ek
  -- reproduces the openssl-emitted fixture bytes exactly.
  mapM_ golden ["512", "768", "1024"]
  -- The table rows pin names, OIDs, widths, and CKP ids.
  assertEqual "table rows"
    [ ("ML-KEM-512", hex "0609608648016503040401", 800, 1632, 768, 1)
    , ("ML-KEM-768", hex "0609608648016503040402", 1184, 2400, 1088, 2)
    , ("ML-KEM-1024", hex "0609608648016503040403", 1568, 3168, 1568, 3)
    ]
    mlkemTable
  mapM_ (\(tag, ckp, oid) ->
    assertEqual ("OID " ++ tag) (Just oid) (pqcOidOfCkp mlkemTable ckp)) mlkemOids
  assertEqual "unknown CKP" Nothing (pqcOidOfCkp mlkemTable 7)
  assertEqual "768 widths" (Just (1184, 2400, 1088))
    (pqcWidthsOfOid mlkemTable (hex "0609608648016503040402"))
  assertEqual "ML-DSA OID has no ML-KEM widths" Nothing
    (pqcWidthsOfOid mlkemTable (hex "0609608648016503040311"))
  assertEqual "garbage has no ML-KEM widths" Nothing
    (pqcWidthsOfOid mlkemTable "nope")
  where
    golden tag = do
      (oid, ek, _, _, pubDer) <- loadMlkemHalves tag
      assertEqual ("SPKI golden " ++ tag) pubDer (bareSpkiDer oid ek)

caseMlkemDerReaders :: IO ()
caseMlkemDerReaders = do
  (oid768, ek768, seed768, dk768, pub768) <- loadMlkemHalves "768"
  priv768 <- BS.readFile "tests/fixtures/mlkem768-priv.der"
  assertEqual "768 SPKI fields" (Just (oid768, ek768)) (mlkemSpkiFields pub768)
  assertEqual "768 PKCS#8 fields" (Just (oid768, seed768, dk768)) (mlkemPkcs8Fields priv768)
  assertEqual "768 seed width" 64 (BS.length seed768)
  assertEqual "768 ek width" 1184 (BS.length ek768)
  assertEqual "768 dk width" 2400 (BS.length dk768)
  -- Malformed input refuses.
  assertEqual "truncated SPKI" Nothing
    (mlkemSpkiFields (BS.take (BS.length pub768 - 1) pub768))
  assertEqual "truncated PKCS#8" Nothing (mlkemPkcs8Fields (BS.take 10 priv768))
  assertEqual "garbage SPKI" Nothing (mlkemSpkiFields "nope")
  assertEqual "garbage PKCS#8" Nothing (mlkemPkcs8Fields "nope")
  -- Foreign algorithms refuse (OID membership, not shape).
  assertEqual "EC SPKI refuses" Nothing (mlkemSpkiFields ecSpkiGold)
  assertEqual "ML-DSA SPKI refuses" Nothing
    (mlkemSpkiFields (bareSpkiDer (hex "0609608648016503040311") (BS.replicate 1312 0)))
  -- The provider reader refuses a flat-dk PKCS#8 (import and
  -- keygen shapes differ by design: the provider's own form is
  -- SEQ{seed64, dk}, while dk-only import stores raw bytes).
  assertEqual "provider reader refuses flat" Nothing
    (mlkemPkcs8Fields (mlkemFlatPriv oid768 dk768))
  -- Seed+dk assembly reproduces the provider form exactly.
  assertEqual "seed+dk assembles provider form" priv768
    (mlkemPrivateDer oid768 seed768 dk768)

-- | A flat OCTET(dk) PKCS#8 (the shape the provider decoder
-- refuses): test-local assembly the production reader must
-- reject, proving import/keygen shape separation.
mlkemFlatPriv :: ByteString -> ByteString -> ByteString
mlkemFlatPriv oid dk =
  derSeqLocal [derIntLocal 0, derSeqLocal [oid], derOctetLocal dk]
  where
    derLen n
      | n < 128 = BS.singleton (fromIntegral n)
      | n < 256 = BS.pack [0x81, fromIntegral n]
      | otherwise = BS.pack [0x82, fromIntegral (n `div` 256), fromIntegral (n `mod` 256)]
    derTlv t body = BS.singleton t <> derLen (BS.length body) <> body
    derSeqLocal parts = derTlv 0x30 (mconcat parts)
    derIntLocal :: Int -> BS.ByteString
    derIntLocal 0 = BS.pack [0x02, 0x01, 0x00]
    derIntLocal _ = error "mlkemFlatPriv: version only"
    derOctetLocal = derTlv 0x04

caseMlkemPrivate :: IO ()
caseMlkemPrivate = do
  m0 <- seedModel
  st <- getSession m0
  (oid, _, seed, dk, _) <- loadMlkemHalves "768"
  priv768 <- BS.readFile "tests/fixtures/mlkem768-priv.der"
  -- dk-only import: no decodable DER exists without the seed
  -- (the provider refuses flat-dk PKCS#8), so the raw dk
  -- stores verbatim and the set tags AttrKemAlg for dispatch.
  (_, _, dkAttrs) <- doCreate m0 st (mlkemPrivTmpl oid dk)
  dkStored <- storedValue dkAttrs
  assertEqual "dk stored verbatim" dk dkStored
  assertEqual "set kept" (Just (ValULong 2)) (Map.lookup AttrParameterSet dkAttrs)
  assertEqual "alg tagged" (Just (ValULong 768)) (Map.lookup AttrKemAlg dkAttrs)
  -- Seed+dk import assembles the provider-form PKCS#8 (the
  -- decoder accepts SEQ{seed64, dk}); the seed rides verbatim.
  (m1, _, bothAttrs) <- doCreate m0 st (mlkemPrivTmpl oid dk ++ [(AttrSeed, ValBytes seed)])
  bothStored <- storedValue bothAttrs
  assertEqual "provider-form PKCS#8 golden" priv768 bothStored
  assertEqual "seed kept verbatim" (Just (ValBytes seed)) (Map.lookup AttrSeed bothAttrs)
  assertEqual "alg tagged" (Just (ValULong 768)) (Map.lookup AttrKemAlg bothAttrs)
  -- A wrong-width seed with a good dk is a bad seed value.
  expectReject CKR_ATTRIBUTE_VALUE_INVALID (planCreateObject m1 st
    (mlkemPrivTmpl oid dk ++ [(AttrSeed, ValBytes (BS.take 63 seed))]))

caseMlkemPublic :: IO ()
caseMlkemPublic = do
  m0 <- seedModel
  st <- getSession m0
  (oid, ek, _, _, pubDer) <- loadMlkemHalves "512"
  (_, _, attrs) <- doCreate m0 st (mlkemPubTmpl oid ek)
  der <- storedValue attrs
  assertEqual "SPKI golden" pubDer der
  assertEqual "set kept" (Just (ValULong 1)) (Map.lookup AttrParameterSet attrs)
  assertEqual "alg tagged" (Just (ValULong 512)) (Map.lookup AttrKemAlg attrs)

casePartialMlkem :: IO ()
casePartialMlkem = do
  m0 <- seedModel
  st <- getSession m0
  (oid, ek, _, dk, _) <- loadMlkemHalves "768"
  let noSet = filter ((/= AttrParameterSet) . fst) (mlkemPrivTmpl oid dk)
  expectReject CKR_TEMPLATE_INCOMPLETE (planCreateObject m0 st noSet)
  let noValue = filter ((/= AttrValue) . fst) (mlkemPrivTmpl oid dk)
  expectReject CKR_TEMPLATE_INCOMPLETE (planCreateObject m0 st noValue)
  let noSetPub = filter ((/= AttrParameterSet) . fst) (mlkemPubTmpl oid ek)
  expectReject CKR_TEMPLATE_INCOMPLETE (planCreateObject m0 st noSetPub)
  let noRaw = filter ((/= AttrValue) . fst) (mlkemPubTmpl oid ek)
  expectReject CKR_TEMPLATE_INCOMPLETE (planCreateObject m0 st noRaw)

caseBadMlkemValue :: IO ()
caseBadMlkemValue = do
  m0 <- seedModel
  st <- getSession m0
  (oid, ek, _, dk, _) <- loadMlkemHalves "768"
  let setT tmpl t v = (t, v) : filter ((/= t) . fst) tmpl
      priv = mlkemPrivTmpl oid dk
      pub = mlkemPubTmpl oid ek
  -- Off-width values refuse invalid.
  expectReject CKR_ATTRIBUTE_VALUE_INVALID (planCreateObject m0 st
    (setT priv AttrValue (ValBytes (BS.take 2399 dk))))
  expectReject CKR_ATTRIBUTE_VALUE_INVALID (planCreateObject m0 st
    (setT priv AttrValue (ValBytes (dk <> BS.singleton 0))))
  expectReject CKR_ATTRIBUTE_VALUE_INVALID (planCreateObject m0 st
    (setT pub AttrValue (ValBytes (BS.take 1183 ek))))
  -- An unknown set is not supported.
  expectReject CKR_PARAMETER_SET_NOT_SUPPORTED (planCreateObject m0 st
    (setT priv AttrParameterSet (ValULong 7)))

caseMlkemModulus :: IO ()
caseMlkemModulus = do
  m0 <- seedModel
  st <- getSession m0
  (oid512, ek512, _, _, _) <- loadMlkemHalves "512"
  (oid768, ek768, _, _, _) <- loadMlkemHalves "768"
  (oid1024, ek1024, _, _, _) <- loadMlkemHalves "1024"
  -- Positive controls: honestly generated eks are canonical
  -- (this also pins the 12-bit unpacking against real keys).
  assertBool "512 ek canonical" (mlkemEkWellFormed oid512 ek512)
  assertBool "768 ek canonical" (mlkemEkWellFormed oid768 ek768)
  assertBool "1024 ek canonical" (mlkemEkWellFormed oid1024 ek1024)
  -- Forcing the first coefficient pair to 0xFFF (above
  -- q = 3329) breaks canonicity on every set.
  let bad ek = BS.pack [0xFF, 0xFF, 0xFF] <> BS.drop 3 ek
  assertBool "512 ek non-canonical" (not (mlkemEkWellFormed oid512 (bad ek512)))
  assertBool "768 ek non-canonical" (not (mlkemEkWellFormed oid768 (bad ek768)))
  assertBool "1024 ek non-canonical" (not (mlkemEkWellFormed oid1024 (bad ek1024)))
  -- A corrupted trailing seed (rho) still passes: the modulus
  -- check covers the packed coefficients only (FIPS 203 7.2).
  let badRho ek = BS.take (BS.length ek - 1) ek <> BS.singleton 0xFF
  assertBool "rho corruption passes" (mlkemEkWellFormed oid768 (badRho ek768))
  -- Import refuses a non-canonical ek with the spec-correct
  -- code (the oracle's encaps-modulus pass condition).
  let badTmpl = mlkemPubTmpl oid768 (bad ek768)
  expectReject CKR_ATTRIBUTE_VALUE_INVALID (planCreateObject m0 st badTmpl)

caseMlkemExecutes :: IO ()
caseMlkemExecutes = withRealEnv $ \env -> do
  m0 <- seedModel
  st <- getSession m0
  (oid, ek, _, dk, _) <- loadMlkemHalves "768"
  (m1, _, privAttrs) <- doCreate m0 st (mlkemPrivTmpl oid dk)
  dkStored <- storedValue privAttrs
  (_, _, pubAttrs) <- doCreate m1 st (mlkemPubTmpl oid ek)
  pubStored <- storedValue pubAttrs
  let kemSpec = KemSpec ML_KEM_768
  eres <- kemEncapsulate env kemSpec (KeyBytes pubStored)
  (ct, ss1) <- case eres of
    EngineOk pair -> pure pair
    EngineFail err -> assertFailure ("imported ML-KEM encaps failed: " ++ show err) >> undefined
  assertEqual "ciphertext length" 1088 (BS.length ct)
  assertEqual "shared secret length" 32 (BS.length ss1)
  dres <- kemDecapsulate env kemSpec (KeyBytes dkStored) ct
  ss2 <- case dres of
    EngineOk ss -> pure ss
    EngineFail err -> assertFailure ("imported ML-KEM decaps failed: " ++ show err) >> undefined
  assertEqual "roundtrip secret agrees" ss1 ss2

-- | A sealed ML-DSA private key withholds its seed on read and in
-- find, under stored sensitive, stored unextractable and flag-less
-- protection; an open key reads and matches its seed.
caseMldsaSeedSeals :: IO ()
caseMldsaSeedSeals = do
  (oid, _, seed, expanded, _) <- loadMldsaHalves "44"
  let base = mldsaPrivTmpl oid expanded ++ [(AttrSeed, ValBytes seed)]
  seedSealedLeg "mldsa/sensitive"
    (base ++ [(AttrSensitive, ValBool True), (AttrExtractable, ValBool True)]) seed
  seedSealedLeg "mldsa/unextractable"
    (base ++ [(AttrSensitive, ValBool False), (AttrExtractable, ValBool False)]) seed
  seedSealedLeg "mldsa/legacy" base seed
  seedOpenLeg "mldsa/open"
    (base ++ [(AttrSensitive, ValBool False), (AttrExtractable, ValBool True)]) seed

-- | A sealed ML-KEM private key withholds its seed on read and in
-- find, under stored sensitive, stored unextractable and flag-less
-- protection; an open key reads and matches its seed.
caseMlkemSeedSeals :: IO ()
caseMlkemSeedSeals = do
  (oid, _, seed, dk, _) <- loadMlkemHalves "768"
  let base = mlkemPrivTmpl oid dk ++ [(AttrSeed, ValBytes seed)]
  seedSealedLeg "mlkem/sensitive"
    (base ++ [(AttrSensitive, ValBool True), (AttrExtractable, ValBool True)]) seed
  seedSealedLeg "mlkem/unextractable"
    (base ++ [(AttrSensitive, ValBool False), (AttrExtractable, ValBool False)]) seed
  seedSealedLeg "mlkem/legacy" base seed
  seedOpenLeg "mlkem/open"
    (base ++ [(AttrSensitive, ValBool False), (AttrExtractable, ValBool True)]) seed

-- | A sealed SLH-DSA private key withholds its seed on read and in
-- find, under stored sensitive, stored unextractable and flag-less
-- protection; an open key reads and matches its seed. The seed is
-- the first n bytes of the 4n secret, mirroring generation.
caseSlhdsaSeedSeals :: IO ()
caseSlhdsaSeedSeals = do
  (ckp, _, raw) <- loadSlhdsaHalves "sha2-128f"
  let seed = BS.take (BS.length raw `div` 4) raw
      base = slhdsaPrivTmpl (fromIntegral ckp) raw ++ [(AttrSeed, ValBytes seed)]
  assertEqual "slh seed width" 16 (BS.length seed)
  seedSealedLeg "slhdsa/sensitive"
    (base ++ [(AttrSensitive, ValBool True), (AttrExtractable, ValBool True)]) seed
  seedSealedLeg "slhdsa/unextractable"
    (base ++ [(AttrSensitive, ValBool False), (AttrExtractable, ValBool False)]) seed
  seedSealedLeg "slhdsa/legacy" base seed
  seedOpenLeg "slhdsa/open"
    (base ++ [(AttrSensitive, ValBool False), (AttrExtractable, ValBool True)]) seed
