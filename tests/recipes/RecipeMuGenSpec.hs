{- | External-mu recipe pins (experimental G01).

'Haskoki.Recipe.MuGen' owns the canonical codec, parameter
validation, and the producer row; 'Haskoki.Operation' owns
admission (the digest params carve-out plus the params-handle
binding onto the slot key); 'Haskoki.Engine.Driver' owns the
params-to-execution mapping. This spec pins all three against
the table: the table shape, id resolution, codec identity, the
parameter matrix (exclusive handle\/TR rule, TR width,
context bound), one init accept\/deny set, and the driver
mapping.
-}
{-# LANGUAGE OverloadedStrings #-}
module RecipeMuGenSpec (spec) where

import qualified Data.ByteString as BS
import qualified Data.Map.Strict as Map
import Data.Word (Word64)
import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (assertBool, assertEqual, assertFailure, testCase)

import Haskoki.Attribute (AttributeType (..), AttributeValue (..))
import Haskoki.Engine.Driver (MuExec (..), muParamsFor)
import Haskoki.FFI.NativeParams (muStructToCanonical)
import Haskoki.Model
  ( HandleBinding (..)
  , Model (..)
  , ObjectState (..)
  , emptyModel
  )
import Haskoki.Operation
  ( CryptoEffect (..)
  , InitArgs (..)
  , InitOutcome (..)
  , OpEnv (..)
  , StepOutcome (..)
  , bufferedLength
  , emptySessionOps
  , initOperation
  )
import Haskoki.Operation.Digest (planDigestFinal, planDigestOneShot, planDigestUpdate)
import Haskoki.Operation.KeyManagement (ckoPrivateKey, ckoPublicKey)
import Haskoki.Operation.State (SlotKind (..), activeDigest, commonKey, commonParams, lookupSingle)
import Haskoki.Recipe.MuGen
import Haskoki.Registry
  ( Operation (..)
  , curatedRegistry
  , mkCapabilities
  )
import Haskoki.Registry.Experimental (experimentalRegistry)
import Haskoki.Registry.Experimental.Generated (xckm_ML_DSA_EXTERNAL_MU_GEN)
import Haskoki.Registry.Types (MechanismId (..))
import Haskoki.Attribute.Generated (mustKeyTypeId)
import Haskoki.Types
  ( ExternalHandle (..)
  , ObjectId (..)
  , ReturnCode (..)
  , Revision (..)
  , SlotId (..)
  )
import TestSession (testSession)

spec :: TestTree
spec = testGroup "External-mu recipe"
  [ testCase "table: one row with kind" caseTable
  , testCase "lookup: the id resolves, others do not" caseLookup
  , testCase "codec identity" caseCodec
  , testCase "params: exclusive-input matrix" caseParams
  , testCase "init: accept and deny" caseInit
  , testCase "multipart buffers, final one-shots" caseBufferedFlow
  , testCase "driver maps the pair to the exec tuple" caseDriverMap
  , testCase "native structs translate" caseNative
  ]

muMech :: MechanismId
muMech = MechanismId xckm_ML_DSA_EXTERNAL_MU_GEN

ckkMlDsa :: Word64
ckkMlDsa = mustKeyTypeId "CKK_ML_DSA"

ckkEc :: Word64
ckkEc = mustKeyTypeId "CKK_EC"

resolveMu :: IO MuRecipe
resolveMu = case muRecipeFor muMech of
  Just r -> pure r
  Nothing -> assertFailure "mu recipe must resolve"

caseTable :: IO ()
caseTable = assertEqual "one row" expected
  [(muName r, muKind r) | r <- muRecipes]
  where
    expected = [("CKM_ML_DSA_EXTERNAL_MU_GEN", MuGen)]

caseLookup :: IO ()
caseLookup = do
  resolveMu >> pure ()
  assertEqual "other id" Nothing (muRecipeFor (MechanismId 0x403d))

tr64 :: BS.ByteString
tr64 = BS.replicate 64 7

caseCodec :: IO ()
caseCodec = do
  assertEqual "handle leg roundtrip"
    (Just (405, Nothing, "ctx"))
    (decodeMuParams (encodeMuParams 405 Nothing "ctx"))
  assertEqual "TR leg roundtrip"
    (Just (0, Just tr64, BS.empty))
    (decodeMuParams (encodeMuParams 0 (Just tr64) BS.empty))
  assertEqual "TR leg with context roundtrip"
    (Just (0, Just tr64, "hello"))
    (decodeMuParams (encodeMuParams 0 (Just tr64) "hello"))

caseParams :: IO ()
caseParams = do
  r <- resolveMu
  -- Valid shapes.
  assertBool "handle leg valid"
    (muParamsValid r (encodeMuParams 405 Nothing "ctx"))
  assertBool "TR leg valid"
    (muParamsValid r (encodeMuParams 0 (Just tr64) BS.empty))
  assertBool "255-byte context valid"
    (muParamsValid r (encodeMuParams 0 (Just tr64) (BS.replicate 255 1)))
  -- Refused shapes.
  assertBool "both refused"
    (not (muParamsValid r (encodeMuParams 405 (Just tr64) BS.empty)))
  assertBool "neither refused"
    (not (muParamsValid r (encodeMuParams 0 Nothing BS.empty)))
  assertBool "short TR refused"
    (not (muParamsValid r (encodeMuParams 0 (Just (BS.replicate 63 7)) BS.empty)))
  assertBool "long TR refused"
    (not (muParamsValid r (encodeMuParams 0 (Just (BS.replicate 65 7)) BS.empty)))
  assertBool "256-byte context refused"
    (not (muParamsValid r (encodeMuParams 0 (Just tr64) (BS.replicate 256 1))))
  assertBool "truncation refused"
    (not (muParamsValid r (BS.take 5 (encodeMuParams 0 (Just tr64) BS.empty))))
  assertBool "trailing refused"
    (not (muParamsValid r (encodeMuParams 0 (Just tr64) BS.empty <> "x")))

-- init pins (light model harness: an ML-DSA public key)
-- ---------------------------------------------------------------------------

pubOid :: ObjectId
pubOid = ObjectId 44

pubHandle :: ExternalHandle
pubHandle = ExternalHandle 405

mkPub :: Word64 -> Word64 -> ObjectState
mkPub cls kty = ObjectState
  { osId = pubOid
  , osRevision = Revision 1
  , osAttrs = Map.fromList
      [ (AttrClass, ValULong cls)
      , (AttrKeyType, ValULong kty)
      , (AttrPrivate, ValBool False)
      , (AttrValue, ValBytes "fake-spki")
      ]
  , osOwner = Nothing
  , osSlot = SlotId 7
  }

mkMuModel :: Word64 -> Word64 -> Model
mkMuModel cls kty = emptyModel
  { mObjects = Map.fromList [(pubOid, mkPub cls kty)]
  , mHandles = Map.fromList [(pubHandle, HandleBinding pubOid)]
  }

muCaps :: [(MechanismId, Operation)]
muCaps = [(muMech, OpDigest)]

testEnv :: Model -> OpEnv
testEnv m = OpEnv experimentalRegistry (mkCapabilities muCaps) m

stableEnv :: OpEnv
stableEnv = OpEnv curatedRegistry (mkCapabilities muCaps) emptyModel

caseInit :: IO ()
caseInit = do
  let m = mkMuModel ckoPublicKey ckkMlDsa
  -- Accepted: the TR leg binds no key.
  case initOperation (testEnv m) emptySessionOps testSession
      (InitArgs OpDigest muMech (encodeMuParams 0 (Just tr64) "ctx") Nothing Nothing Nothing) of
    (ops, out) -> do
      assertEqual "TR leg ok" CKR_OK (ioCode out)
      case lookupSingle ops SlotDigest >>= activeDigest of
        Just sc -> do
          assertEqual "no key" Nothing (commonKey sc)
          assertEqual "params ride" (encodeMuParams 0 (Just tr64) "ctx") (commonParams sc)
        Nothing -> assertFailure "expected digest slot"
  -- Accepted: the handle leg binds the public key.
  case initOperation (testEnv m) emptySessionOps testSession
      (InitArgs OpDigest muMech (encodeMuParams 405 Nothing BS.empty) Nothing Nothing Nothing) of
    (ops, out) -> do
      assertEqual "handle leg ok" CKR_OK (ioCode out)
      case lookupSingle ops SlotDigest >>= activeDigest of
        Just sc ->
          assertEqual "key binds" (Just pubOid) (commonKey sc)
        Nothing -> assertFailure "expected digest slot"
  -- Malformed frames refuse with the params code.
  assertEqual "junk" CKR_MECHANISM_PARAM_INVALID (runInit m
    (InitArgs OpDigest muMech "junk" Nothing Nothing Nothing))
  assertEqual "both" CKR_MECHANISM_PARAM_INVALID (runInit m
    (InitArgs OpDigest muMech (encodeMuParams 405 (Just tr64) BS.empty) Nothing Nothing Nothing))
  assertEqual "neither" CKR_MECHANISM_PARAM_INVALID (runInit m
    (InitArgs OpDigest muMech (encodeMuParams 0 Nothing BS.empty) Nothing Nothing Nothing))
  -- An unknown handle refuses typed.
  assertEqual "unknown handle" CKR_KEY_HANDLE_INVALID (runInit m
    (InitArgs OpDigest muMech (encodeMuParams 999 Nothing BS.empty) Nothing Nothing Nothing))
  -- A wrong-typed key refuses typed.
  assertEqual "ec key" CKR_KEY_TYPE_INCONSISTENT (runInit (mkMuModel ckoPublicKey ckkEc)
    (InitArgs OpDigest muMech (encodeMuParams 405 Nothing BS.empty) Nothing Nothing Nothing))
  -- A private ML-DSA key refuses: the private half carries no
  -- public key to hash.
  assertEqual "private key" CKR_KEY_FUNCTION_NOT_PERMITTED (runInit (mkMuModel ckoPrivateKey ckkMlDsa)
    (InitArgs OpDigest muMech (encodeMuParams 405 Nothing BS.empty) Nothing Nothing Nothing))
  -- The stable registry serves nothing: the opt-in gate.
  assertEqual "stable gate" CKR_MECHANISM_INVALID
    (ioCode (snd (initOperation stableEnv emptySessionOps testSession
      (InitArgs OpDigest muMech (encodeMuParams 0 (Just tr64) BS.empty) Nothing Nothing Nothing))))
  where
    runInit model args = ioCode (snd (initOperation (testEnv model) emptySessionOps testSession args))

caseBufferedFlow :: IO ()
caseBufferedFlow = do
  let m = mkMuModel ckoPublicKey ckkMlDsa
      frame = encodeMuParams 0 (Just tr64) "ctx"
      (ops0, initOut) = initOperation (testEnv m) emptySessionOps testSession
        (InitArgs OpDigest muMech frame Nothing Nothing Nothing)
  assertEqual "init ok" CKR_OK (ioCode initOut)
  let (ops1, _, upd1) = planDigestUpdate ops0 testSession "hello, "
  assertEqual "update 1 ok" CKR_OK (soCode upd1)
  assertEqual "update 1 emits nothing" [] (soEffects upd1)
  assertEqual "update 1 buffers" (Just 7) (bufferedLength ops1 SlotDigest)
  let (ops2, _, upd2) = planDigestUpdate ops1 testSession "world"
  assertEqual "update 2 ok" CKR_OK (soCode upd2)
  assertEqual "update 2 emits nothing" [] (soEffects upd2)
  assertEqual "update 2 buffers" (Just 12) (bufferedLength ops2 SlotDigest)
  let (_, _, fin) = planDigestFinal ops2 testSession "digest"
  assertEqual "final ok" CKR_OK (soCode fin)
  assertEqual "final one-shots over the buffer"
    [FxMuGen muMech Nothing frame "hello, world"] (soEffects fin)
  -- The one-shot computes over its input directly.
  let (_, _, one) = planDigestOneShot ops0 testSession "digest" "hello"
  assertEqual "one-shot ok" CKR_OK (soCode one)
  assertEqual "one-shot effect"
    [FxMuGen muMech Nothing frame "hello"] (soEffects one)

caseDriverMap :: IO ()
caseDriverMap = do
  assertEqual "handle leg decodes"
    (Just (MuExec Nothing "ctx"))
    (muParamsFor muMech (encodeMuParams 405 Nothing "ctx"))
  assertEqual "TR leg decodes"
    (Just (MuExec (Just tr64) BS.empty))
    (muParamsFor muMech (encodeMuParams 0 (Just tr64) BS.empty))
  assertEqual "junk refused" Nothing
    (muParamsFor muMech "junk")
  assertEqual "foreign mech refused" Nothing
    (muParamsFor (MechanismId 0x403d) (encodeMuParams 0 (Just tr64) BS.empty))

caseNative :: IO ()
caseNative = do
  assertEqual "handle leg translates"
    (Just (encodeMuParams 405 Nothing "ctx"))
    (muStructToCanonical 405 Nothing "ctx")
  assertEqual "TR leg translates"
    (Just (encodeMuParams 0 (Just tr64) BS.empty))
    (muStructToCanonical 0 (Just tr64) BS.empty)
  assertEqual "both refuses" Nothing
    (muStructToCanonical 405 (Just tr64) BS.empty)
  assertEqual "neither refuses" Nothing
    (muStructToCanonical 0 Nothing BS.empty)
  assertEqual "short TR refuses" Nothing
    (muStructToCanonical 0 (Just (BS.replicate 63 7)) BS.empty)
