-- | Shared ML-DSA/SLH-DSA recipe battery.
--
-- The two post-quantum recipe specs pin the same pre-hash
-- machinery (digest table, M' encoding, generic/variant planner
-- rules, level sniff) with pasted copies each. One battery keeps
-- them from drifting apart; family specifics (parameter codecs,
-- mechanism tables, signature widths) stay in the family specs
-- and ride the battery's parameters.
{-# LANGUAGE OverloadedStrings #-}
module PqcBattery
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
  , mldsa44Pub
  , testEnvFor
  , word64
  ) where

import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import qualified Data.Map.Strict as Map
import Data.Word (Word64)
import Test.Tasty.HUnit (assertEqual, assertFailure)
import HexBytes (hex)

import qualified Haskoki.HandleTable as Handles
import Haskoki.Attribute (AttributeType (..), AttributeValue (..))
import Haskoki.Engine.Backend (KeyMaterial (..))
import Haskoki.Model
  ( Model (..)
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
import Haskoki.Registry
  ( MechanismId (..)
  , Operation (..)
  , curatedRegistry
  , mkCapabilities
  )
import Haskoki.Registry.Generated (mustGeneratedId)
import Haskoki.Request (FunctionId (..), OutputIntent (..))
import Haskoki.Types
  ( ExternalHandle (..)
  , ObjectId (..)
  , ReturnCode (..)
  , Revision (..)
  , SlotId (..)
  )
import TestSession (testSession)

-- | Canonical default-params image: two zero words (hedge 0 =
-- preferred, length 0).
defaultImage :: BS.ByteString
defaultImage = BS.replicate 16 0x00

-- | Big-endian u64 word (canonical codec byte order).
word64 :: Int -> BS.ByteString
word64 n = BS.pack [fromIntegral ((n `div` (256 ^ s)) `mod` 256) | s <- ([7, 6 .. 0] :: [Int])]

-- | Unknown handle: valid parameters proceed PAST the parameter check
-- to key resolution ('CKR_KEY_HANDLE_INVALID', proving acceptance);
-- bad parameters stop at 'CKR_MECHANISM_PARAM_INVALID' (PKCS#11 v3.1
-- section 5.1.6: invalid parameters supplied to the mechanism).
badKey :: KeyPolicy
badKey = KeyPolicy (ExternalHandle 999) [OpSign] False

-- | Planner-test environment over the caller's three mechanisms.
testEnvFor :: MechanismId -> MechanismId -> MechanismId -> OpEnv
testEnvFor pureMech genMech varMech = OpEnv
  { oeRegistry = curatedRegistry
  , oeCaps = mkCapabilities
      [ (pureMech, OpSign)
      , (genMech, OpSign), (genMech, OpVerify)
      , (varMech, OpSign), (varMech, OpVerify)
      ]
  , oeModel = emptyModel
  }

-- | Init return code under the caller's environment.
runInitFor :: OpEnv -> InitArgs -> ReturnCode
runInitFor env args = ioCode (snd (initOperation env emptySessionOps testSession args))

prehashEncodingCase :: IO ()
prehashEncodingCase = do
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
        , osAttrs = Map.fromList
            [ (AttrClass, ValULong 4)
            , (AttrPrivate, ValBool False)
            ]
        , osOwner = Nothing
        , osSlot = testSlot
        }
  in emptyModel
    { mObjects = Map.singleton (ObjectId 9) ost
    , mHandles = Handles.singleton (ExternalHandle 7)
        ((ObjectId 9))
    }


-- | Planner environment over the caller's generic/variant mechanisms.
planEnvFor :: MechanismId -> MechanismId -> OpEnv
planEnvFor genMech varMech = OpEnv
  { oeRegistry = curatedRegistry
  , oeCaps = mkCapabilities
      [ (genMech, OpSign), (genMech, OpVerify)
      , (varMech, OpSign), (varMech, OpVerify)
      ]
  , oeModel = modelWithKey
  }

-- | Generic/variant planner rules: digest-length gating,
-- single-part generic rows, multipart variants. The caller
-- supplies the planner environment and the generic/variant
-- init-args builders (family parameter codecs differ).
genericLengthCase :: OpEnv -> (Operation -> InitArgs) -> (Operation -> InitArgs) -> IO ()
genericLengthCase planEnv genArgs varArgs = do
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
  -- Generic rows are single-part only (spec pre-hash table
  -- prose): updates refuse and terminate, and the orphaned
  -- final finds no operation.
  let (ops3, _) = initOperation planEnv emptySessionOps testSession (genArgs OpSign)
      (ops4, _, o3) = planSignUpdate ops3 testSession (BS.replicate 7 0)
  assertEqual "sign update code" CKR_MECHANISM_INVALID (soCode o3)
  assertEqual "sign update plans nothing" [] (soEffects o3)
  assertEqual "sign update frees" [] (activeSlots ops4)
  let (_, _, o3b) = planSignFinal ops4 testSession "signature"
  assertEqual "orphaned final code" CKR_OPERATION_NOT_INITIALIZED (soCode o3b)
  -- Verify takes any length (spec pre-hash table): short input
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

-- | Generic finals refuse as multipart, staged or fresh; variant
-- finals drain. The caller supplies the environment, the
-- init-args builders, and the family signature width.
genericFinalsCase :: OpEnv -> (Operation -> InitArgs) -> (Operation -> InitArgs) -> Word64 -> IO ()
genericFinalsCase planEnv genArgs varArgs sigLen = do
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
  let sig = BS.replicate (fromIntegral sigLen) 0xAB
      (ops2, fin) = finishSign F_Sign ops1 SlotSign "signature"
        (GotBytes sig) (IntentBuffer 2)
  assertEqual "short buffer stages" CKR_BUFFER_TOO_SMALL (soCode fin)
  let (ops3, retry) = retrySignFinal ops2 (IntentBuffer sigLen)
  assertEqual "staged final code" CKR_MECHANISM_INVALID (soCode retry)
  assertEqual "staged final terminates the slot" [] (activeSlots ops3)
  let (ops4, drain) = retryStaged ops2 SlotSign (IntentBuffer sigLen)
  assertEqual "one-shot retry still drains" CKR_OK (soCode drain)
  assertEqual "drain frees" [] (activeSlots ops4)
  -- Non-generic rows keep the classic recall: a staged variant
  -- final drains through the final retry.
  let (ops5, _) = initOperation planEnv emptySessionOps testSession (varArgs OpSign)
      (ops6, _, _) = planSignOneShot ops5 testSession "signature" "hello"
      (ops7, _) = finishSign F_Sign ops6 SlotSign "signature"
        (GotBytes sig) (IntentBuffer 2)
      (ops8, drainV) = retrySignFinal ops7 (IntentBuffer sigLen)
  assertEqual "variant staged final drains" CKR_OK (soCode drainV)
  assertEqual "variant drain frees" [] (activeSlots ops8)

-- | The SPKI/PKCS#8 level sniff over the caller's loaded keys
-- (algorithm, public, private) plus foreign-key extras as
-- (label, key) pairs, each asserted unscannable.
levelSniffCase :: (Eq a, Show a)
  => (KeyMaterial -> Maybe a) -> [(a, KeyMaterial, KeyMaterial)] -> [(String, KeyMaterial)] -> IO ()
levelSniffCase sniff keys extras = do
  mapM_ (\(alg, pub, priv) -> do
    assertEqual ("SPKI sniffs " ++ show alg) (Just alg) (sniff pub)
    assertEqual ("PKCS#8 sniffs " ++ show alg) (Just alg) (sniff priv)
    case pub of
      KeyDer der -> assertEqual ("SPKI as KeyBytes " ++ show alg) (Just alg)
        (sniff (KeyBytes der))
      _ -> assertFailure "fixture not DER"
    ) keys
  assertEqual "raw bytes unscannable" Nothing
    (sniff (KeyBytes (BS.replicate 32 0)))
  assertEqual "garbage unscannable" Nothing
    (sniff (KeyDer "bogus"))
  mapM_ (\(label, km) -> assertEqual (label ++ " unscannable") Nothing (sniff km)) extras

-- | Foreign keys the PQC level sniffs must never claim (the
-- RecipeEddsaSpec Ed25519 SPKI, the RecipeEcdsaSpec P-256 SPKI,
-- and - for SLH-DSA - the tests/fixtures ML-DSA-44 SPKI head).
ed19Pub, p256Pub, mldsa44Pub :: ByteString
ed19Pub = hex "302a300506032b6570032100e3066819aa9f7d91c3c4ebad5584adeef588d8a1cbf2a09a8081d41cc5183402"
p256Pub = hex "3059301306072a8648ce3d020106082a8648ce3d03010703420004a348bab88ded75858acef31e9afa0ef8680ad8ec1196227b10083a630f029ecfc5503e37b76e2538f9ec2ceb6aa766cc7948071e6c39b9a93f0c54d5f7b12086"
mldsa44Pub = hex "3082020230200d06096086480165030403113000"

