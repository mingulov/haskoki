{- | Experimental mechanism-object pins (D01): the flags table
mirrors the mechanism-info flags, the sets table carries the
actual per-operation sets (ML-DSA\/ML-KEM 1..3, SLH-DSA
1..12, empty elsewhere), find serves the objects only under
the opt-in, reads serve the full attribute set, and every
mutation refuses.
-}
{-# LANGUAGE OverloadedStrings #-}
module MechanismObjectsSpec (spec) where

import qualified Data.ByteString as BS
import qualified Data.Map.Strict as Map
import Data.Word (Word64)
import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (assertBool, assertEqual, assertFailure, testCase)

import Haskoki.Attribute (AttributeType (..), AttributeValue (..))
import Haskoki.Attribute.Experimental.Generated
  ( xcka_FLAGS
  , xcka_SUPPORTED_PARAMETER_SETS
  )
import Haskoki.Attribute.Generated (mustClassId)
import Haskoki.Model (Model (..), ObjectState (..), SessionState, emptyModel)
import Haskoki.Object
  ( decodeHandle
  , planCopyObject
  , planCreateObject
  , planDestroyObject
  , planFindObjects
  , planGetAttributes
  , planSetAttributes
  , readView
  , resolveHandle
  )
import Haskoki.Object.Mechanisms
  ( firstMechanism
  , mechanismSets
  , mechanismTable
  )
import Haskoki.Object.Profiles (profileObjects)
import Haskoki.Outcome (NativeOutput (..), PlanResult (..), PreparedCommit (..), Rejection (..))
import Haskoki.Registry (MechanismId (..))
import Haskoki.Registry.Generated (ckm_AES_CBC, ckm_ML_DSA, ckm_ML_KEM, ckm_SLH_DSA)
import Haskoki.Rules (Rules, defaultRules, experimentalRules)
import Haskoki.Types (ExternalHandle (..), ReturnCode (..), SlotId (..))
import TestSession (testSession, testSessionOn)

spec :: TestTree
spec = testGroup "mechanism objects"
  [ testCase "attribute ids" caseAttrIds
  , testCase "flags mirror the mechanism info" caseFlags
  , testCase "sets ride the PQC rows" caseSets
  , testCase "find gates on the opt-in" caseFindGate
  , testCase "handles are fixed per slot" caseHandles
  , testCase "reads serve the attributes" caseReads
  , testCase "every mutation refuses" caseMutation
  ]

ckoMechanism :: Word64
ckoMechanism = mustClassId "CKO_MECHANISM"

caseAttrIds :: IO ()
caseAttrIds = do
  assertEqual "CKA_FLAGS" 0x638 xcka_FLAGS
  assertEqual "CKA_SUPPORTED_PARAMETER_SETS" 0x639 xcka_SUPPORTED_PARAMETER_SETS

mldsaMech :: MechanismId
mldsaMech = MechanismId ckm_ML_DSA

mlkemMech :: MechanismId
mlkemMech = MechanismId ckm_ML_KEM

slhdsaMech :: MechanismId
slhdsaMech = MechanismId ckm_SLH_DSA

-- | The flags word of the table row of a mechanism.
mechanismFlags :: MechanismId -> Maybe Word64
mechanismFlags mid = lookup mid [(m, f) | (m, f, _) <- mechanismTable]

caseFlags :: IO ()
caseFlags = do
  -- SIGN|VERIFY|MESSAGE_SIGN|MESSAGE_VERIFY|MULTI_MESSAGE.
  assertEqual "ml-dsa flags" (Just 0x2838) (mechanismFlags mldsaMech)
  -- ENCAPSULATE|DECAPSULATE.
  assertEqual "ml-kem flags" (Just 0x30000000) (mechanismFlags mlkemMech)
  assertEqual "slh-dsa flags" (Just 0x2838) (mechanismFlags slhdsaMech)
  assertEqual "ssh flags" (Just 0x80000)
    (mechanismFlags (MechanismId 0x80535348))
  assertBool "aes has flags"
    (mechanismFlags (MechanismId ckm_AES_CBC) /= Nothing)
  assertBool "unknown has none"
    (mechanismFlags (MechanismId 0xdeadbeef) == Nothing)

caseSets :: IO ()
caseSets = do
  assertEqual "ml-dsa sets" [1, 2, 3] (mechanismSets mldsaMech)
  assertEqual "ml-kem sets" [1, 2, 3] (mechanismSets mlkemMech)
  assertEqual "slh-dsa sets" [1 .. 12] (mechanismSets slhdsaMech)
  assertEqual "aes sets empty" [] (mechanismSets (MechanismId ckm_AES_CBC))
  assertEqual "unknown sets empty" [] (mechanismSets (MechanismId 0xdeadbeef))

caseFindGate :: IO ()
caseFindGate = do
  let m = emptyModel
      tmpl = [(AttrClass, ValULong ckoMechanism)]
  on <- doFind experimentalRules m tmpl
  assertBool "objects under the opt-in" (not (null on))
  assertEqual "one object per served mechanism"
    (length mechanismTable) (length on)
  off <- doFind defaultRules m tmpl
  assertEqual "none without the opt-in" [] off
  -- Find by mechanism type narrows to one.
  one <- doFind experimentalRules m
    [(AttrClass, ValULong ckoMechanism), (AttrMechanismType, ValULong ckm_ML_DSA)]
  assertEqual "one ml-dsa object" 1 (length one)
  byType <- doFind experimentalRules m [(AttrMechanismType, ValULong ckm_ML_DSA)]
  assertEqual "found by the type alone" one byType
  -- A search that names neither the class nor a mechanism type does not
  -- list hundreds of them: an application asks for its keys.
  mapM_ (\(rules, tmpl') -> do
      found <- doFind rules m tmpl'
      assertEqual "only the profiles" (length (profileObjects m (SlotId 7))) (length found))
    [(r, t) | r <- [experimentalRules, defaultRules], t <- [[], [(AttrToken, ValBool True)]]]

caseHandles :: IO ()
caseHandles = do
  let m = emptyModel
      tmpl = [(AttrClass, ValULong ckoMechanism)]
  first <- doFind experimentalRules m tmpl
  second <- doFind experimentalRules m tmpl
  assertEqual "find is stable" first second
  mapM_ inRange first
  -- Another slot mints disjoint handles in its own stride.
  other <- doFindOn (testSessionOn (SlotId 8)) experimentalRules m tmpl
  assertEqual "same count" (length first) (length other)
  assertBool "disjoint across slots" (all (`notElem` first) other)
  mapM_ inRange other
  where
    inRange (ExternalHandle h) =
      assertBool ("handle in mechanism range: " ++ show h)
        (h >= firstMechanism && h < firstMechanism + 512 * 2 ^ (32 :: Int))

packLE :: [Word64] -> BS.ByteString
packLE ws = BS.pack (concatMap word ws)
  where
    word w = [fromIntegral ((w `div` (256 ^ s)) `mod` 256) | s <- [0 .. 7 :: Int]]

caseReads :: IO ()
caseReads = do
  let m = emptyModel
  found <- doFind experimentalRules m
    [(AttrClass, ValULong ckoMechanism), (AttrMechanismType, ValULong ckm_ML_DSA)]
  h <- case found of
    [one] -> pure one
    other -> assertFailure ("expected one handle, got " ++ show (length other)) >> undefined
  ost <- case resolveHandle m h of
    Just o -> pure o
    Nothing -> assertFailure "mechanism handle must resolve" >> undefined
  let view = readView (osAttrs ost)
  assertEqual "class" (Just (ValULong ckoMechanism)) (Map.lookup AttrClass view)
  assertEqual "type" (Just (ValULong ckm_ML_DSA)) (Map.lookup AttrMechanismType view)
  assertEqual "flags" (Just (ValULong 0x2838)) (Map.lookup AttrFlags view)
  assertEqual "sets" (Just (ValBytes (packLE [1, 2, 3]))) (Map.lookup AttrSupportedParameterSets view)
  assertEqual "token" (Just (ValBool True)) (Map.lookup AttrToken view)
  assertEqual "private" (Just (ValBool False)) (Map.lookup AttrPrivate view)
  assertEqual "modifiable" (Just (ValBool False)) (Map.lookup AttrModifiable view)
  assertEqual "copyable" (Just (ValBool False)) (Map.lookup AttrCopyable view)
  assertEqual "destroyable" (Just (ValBool False)) (Map.lookup AttrDestroyable view)
  -- The get-attributes path serves them too.
  case planGetAttributes m testSession h [AttrFlags, AttrSupportedParameterSets] of
    Immediate c -> assertEqual "get ok" CKR_OK (pcCode c)
    other -> assertFailure ("get must commit, got: " ++ show other)

caseMutation :: IO ()
caseMutation = do
  let m = emptyModel
  found <- doFind experimentalRules m
    [(AttrClass, ValULong ckoMechanism), (AttrMechanismType, ValULong ckm_ML_DSA)]
  h <- case found of
    [one] -> pure one
    other -> assertFailure ("expected one handle, got " ++ show (length other)) >> undefined
  expectReject "copy" CKR_ACTION_PROHIBITED
    (planCopyObject m testSession h [(AttrLabel, ValBytes "x")])
  expectReject "set" CKR_ACTION_PROHIBITED
    (planSetAttributes m testSession h [(AttrLabel, ValBytes "x")])
  expectReject "destroy" CKR_ACTION_PROHIBITED
    (planDestroyObject m testSession h)
  expectReject "create" CKR_ATTRIBUTE_VALUE_INVALID
    (planCreateObject m testSession [(AttrClass, ValULong ckoMechanism)])

expectReject :: String -> ReturnCode -> PlanResult -> IO ()
expectReject label code r = case r of
  Reject rej -> assertEqual ("reject " ++ label) code (rejCode rej)
  other -> assertFailure ("expected rejection, got " ++ show other)

doFind :: Rules -> Model -> [(AttributeType, AttributeValue)] -> IO [ExternalHandle]
doFind = doFindOn testSession

doFindOn :: SessionState -> Rules -> Model -> [(AttributeType, AttributeValue)] -> IO [ExternalHandle]
doFindOn st rules m tmpl = case planFindObjects rules m st tmpl of
  Immediate c -> mapM handleOf (pcOutputs c)
  Reject rej -> assertFailure ("find must commit, got: " ++ show (rejCode rej)) >> undefined
  Execute _ _ -> assertFailure "find must not execute" >> undefined

handleOf :: NativeOutput -> IO ExternalHandle
handleOf o = case decodeHandle (outBytes o) of
  Just h -> pure h
  Nothing -> assertFailure "find output is not a handle" >> undefined
