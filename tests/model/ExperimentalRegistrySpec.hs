{- | Experimental registry tests.

'experimentalRegistry' is the curated registry plus the enabled
experimental behavior descriptors (KMAC sign/verify), with the
catalog extended by the enabled ids. The stable 'curatedRegistry'
never serves experimental ids (separation); the key matrix
permits @CKK_GENERIC_SECRET@ and @CKK_KMAC@ for the KMAC
sign/verify pairs.
-}
{-# LANGUAGE OverloadedStrings #-}
module ExperimentalRegistrySpec (spec) where

import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (assertBool, assertEqual, testCase)

import Haskoki.Registry
  ( Descriptor (..)
  , KeySizeUnit (..)
  , MechanismId (..)
  , Operation (..)
  , ParameterCodec (..)
  , RoutePolicy (..)
  , behaviorIds
  , behaviorRoutes
  , curatedRegistry
  , inventoryIds
  , lookupBehavior
  , mechanismList
  , mkCapabilities
  )
import Haskoki.Registry.Experimental
  ( experimentalEnabled
  , experimentalRegistry
  , ike2Descs
  , kmacDescs
  , muDescs
  , sshDescs
  )
import Haskoki.Registry.Experimental.Generated
  ( xckm_HASKOKI_SSH_KDF
  , xckm_IKE2_PRF_MULTI_KEY_DERIVE
  , xckm_IKE2_PRF_RESUME_DERIVE
  , xckm_KMAC128
  , xckm_KMAC256
  , xckm_ML_DSA_EXTERNAL_MU_GEN
  , xckk_KMAC
  )
import Haskoki.Attribute.Generated (mustKeyTypeId)
import Haskoki.Registry.KeyMatrix (matrixKeyTypes)
import RegistryStatus (isExecutable)

spec :: TestTree
spec = testGroup "ExperimentalRegistry"
  [ testCase "descriptors pin both rows" caseDescs
  , testCase "registry extends the curated one" caseRegistry
  , testCase "stable registry stays clean" caseStableClean
  , testCase "serving predicate follows behavior" caseServing
  , testCase "key matrix permits both key types" caseMatrix
  , testCase "executability follows the registry" caseExecutable
  ]

caseDescs :: IO ()
caseDescs = do
  assertEqual "two descriptors" 2 (length kmacDescs)
  let ids = map (unMechanismId . descId) kmacDescs
  assertEqual "descriptor ids" [xckm_KMAC128, xckm_KMAC256] ids
  mapM_ pinDesc kmacDescs
  assertEqual "two ike2 descriptors" 2 (length ike2Descs)
  let iids = map (unMechanismId . descId) ike2Descs
  assertEqual "ike2 descriptor ids"
    [xckm_IKE2_PRF_MULTI_KEY_DERIVE, xckm_IKE2_PRF_RESUME_DERIVE] iids
  mapM_ pinIke2 ike2Descs
  assertEqual "one mu descriptor" 1 (length muDescs)
  let mids = map (unMechanismId . descId) muDescs
  assertEqual "mu descriptor ids" [xckm_ML_DSA_EXTERNAL_MU_GEN] mids
  mapM_ pinMu muDescs
  assertEqual "one ssh descriptor" 1 (length sshDescs)
  let sids = map (unMechanismId . descId) sshDescs
  assertEqual "ssh descriptor ids" [xckm_HASKOKI_SSH_KDF] sids
  mapM_ pinSsh sshDescs
  where
    pinDesc d = do
      assertEqual ("codec " ++ show (descCanonical d))
        (Just (ParameterCodec "kmac-params" 1)) (descCodec d)
      assertEqual ("routes " ++ show (descCanonical d))
        [OpSign, OpVerify] (map routeOperation (descRoutes d))
      assertEqual ("key bounds " ++ show (descCanonical d))
        (4, 512) (descMinKey d, descMaxKey d)
    pinSsh d = do
      assertEqual ("codec " ++ show (descCanonical d))
        (Just (ParameterCodec "ssh-kdf-params" 1)) (descCodec d)
      assertEqual ("routes " ++ show (descCanonical d))
        [OpDerive] (map routeOperation (descRoutes d))
      assertEqual ("key bounds " ++ show (descCanonical d))
        (MechanismSpecific, 0, 0)
        (descKeyUnit d, descMinKey d, descMaxKey d)
    pinMu d = do
      assertEqual ("codec " ++ show (descCanonical d))
        (Just (ParameterCodec "mu-params" 1)) (descCodec d)
      assertEqual ("routes " ++ show (descCanonical d))
        [OpDigest] (map routeOperation (descRoutes d))
      assertEqual ("key bounds " ++ show (descCanonical d))
        (KeyBytes, 1312, 2592)
        (descKeyUnit d, descMinKey d, descMaxKey d)
    pinIke2 d = do
      assertEqual ("codec " ++ show (descCanonical d))
        (Just (if unMechanismId (descId d) == xckm_IKE2_PRF_RESUME_DERIVE
          then ParameterCodec "ike2-resume-params" 1
          else ParameterCodec "ike2-multi-params" 1)) (descCodec d)
      assertEqual ("routes " ++ show (descCanonical d))
        [OpDerive] (map routeOperation (descRoutes d))
      assertEqual ("key bounds " ++ show (descCanonical d))
        (MechanismSpecific, 0, 0)
        (descKeyUnit d, descMinKey d, descMaxKey d)
    unMechanismId (MechanismId w) = w

caseRegistry :: IO ()
caseRegistry = do
  let reg = experimentalRegistry
  assertEqual "inventory extends by six" 471 (length (inventoryIds reg))
  assertEqual "catalog extends by six" 471 (length (mechanismList reg))
  mapM_ (inCatalog reg)
    [ xckm_KMAC128, xckm_KMAC256
    , xckm_IKE2_PRF_MULTI_KEY_DERIVE, xckm_IKE2_PRF_RESUME_DERIVE
    , xckm_ML_DSA_EXTERNAL_MU_GEN, xckm_HASKOKI_SSH_KDF
    ]
  assertBool "128 has behavior"
    (MechanismId xckm_KMAC128 `elem` behaviorIds reg)
  assertBool "256 has behavior"
    (MechanismId xckm_KMAC256 `elem` behaviorIds reg)
  assertBool "multi has behavior"
    (MechanismId xckm_IKE2_PRF_MULTI_KEY_DERIVE `elem` behaviorIds reg)
  assertBool "resume has behavior"
    (MechanismId xckm_IKE2_PRF_RESUME_DERIVE `elem` behaviorIds reg)
  assertBool "mu has behavior"
    (MechanismId xckm_ML_DSA_EXTERNAL_MU_GEN `elem` behaviorIds reg)
  assertBool "ssh has behavior"
    (MechanismId xckm_HASKOKI_SSH_KDF `elem` behaviorIds reg)
  -- Every curated behavior route survives the extension.
  let stable = behaviorRoutes curatedRegistry
      ext = behaviorRoutes reg
  mapM_ (\p -> assertBool ("route survives " ++ show p) (p `elem` ext)) stable
  assertEqual "eight routes added" (length stable + 8) (length ext)
  where
    inCatalog reg w = assertBool ("in catalog " ++ show w)
      (MechanismId w `elem` mechanismList reg)

caseStableClean :: IO ()
caseStableClean = do
  assertEqual "stable inventory stays 465" 465
    (length (inventoryIds curatedRegistry))
  assertEqual "stable catalog stays 465" 465
    (length (mechanismList curatedRegistry))
  assertEqual "stable has no 128 behavior" Nothing
    (lookupBehavior curatedRegistry (MechanismId xckm_KMAC128))
  assertEqual "stable has no 256 behavior" Nothing
    (lookupBehavior curatedRegistry (MechanismId xckm_KMAC256))

caseServing :: IO ()
caseServing = do
  assertBool "experimental serves" (experimentalEnabled experimentalRegistry)
  assertBool "stable does not" (not (experimentalEnabled curatedRegistry))

caseMatrix :: IO ()
caseMatrix = do
  let want = Just [mustKeyTypeId "CKK_GENERIC_SECRET", xckk_KMAC]
  assertEqual "128 sign" want
    (matrixKeyTypes (MechanismId xckm_KMAC128) OpSign)
  assertEqual "128 verify" want
    (matrixKeyTypes (MechanismId xckm_KMAC128) OpVerify)
  assertEqual "256 sign" want
    (matrixKeyTypes (MechanismId xckm_KMAC256) OpSign)
  assertEqual "256 verify" want
    (matrixKeyTypes (MechanismId xckm_KMAC256) OpVerify)
  assertEqual "no digest row" Nothing
    (matrixKeyTypes (MechanismId xckm_KMAC128) OpDigest)

caseExecutable :: IO ()
caseExecutable = do
  let reg = experimentalRegistry
      caps = mkCapabilities (behaviorRoutes reg)
  assertBool "128 sign executable"
    (isExecutable reg caps (MechanismId xckm_KMAC128) OpSign)
  assertBool "256 verify executable"
    (isExecutable reg caps (MechanismId xckm_KMAC256) OpVerify)
  assertBool "message-sign stays down"
    (not (isExecutable reg caps (MechanismId xckm_KMAC128) OpMessageSign))
  let stableCaps = mkCapabilities (behaviorRoutes curatedRegistry)
  assertBool "stable registry refuses 128"
    (not (isExecutable curatedRegistry stableCaps
      (MechanismId xckm_KMAC128) OpSign))
