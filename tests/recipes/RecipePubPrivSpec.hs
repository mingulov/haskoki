{- | Pub-from-priv recipe tests.

The single header mechanism @CKM_PUB_KEY_FROM_PRIV_KEY@ (0x403A):
C_DeriveKey with no parameters derives a public key object from
a private base key, ignoring CKA_DERIVE (the only derive row
allowed to). Served base types: RSA, EC Weierstrass (only when
the private half embeds its public point - scalar-only imports
refuse, since y-recovery is Fp math), EC Montgomery (agreement
against the base point), EC Edwards. DSA\/DH refuse (no provider
path); ML-DSA\/SLH-DSA\/ML-KEM refuse (no provider priv-import
path at all).

The recipe owns the row table, the no-params codec, the base
type gate, and the attribute map (modeled attrs only: CKA_TRUSTED,
dates and CKA_WRAP_TEMPLATE have no 'AttributeType' here, so the
map covers the rest - reflections ENCRYPT<-DECRYPT, VERIFY<-SIGN,
VERIFY_RECOVER<-SIGN_RECOVER, WRAP<-UNWRAP,
ENCAPSULATE<-DECAPSULATE; copies DERIVE\/ID\/SUBJECT\/
PUBLIC_KEY_INFO\/ALLOWED_MECHANISMS; forces TOKEN\/PRIVATE false
and MODIFIABLE\/COPYABLE\/DESTROYABLE true; forces LABEL empty;
forces SENSITIVE false, EXTRACTABLE true, LOCAL false and
CKA_KEY_GEN_MECHANISM unavailable). Missing base booleans stay
missing (reads default false); the caller template wins over map
defaults at the planner.
-}
{-# LANGUAGE OverloadedStrings #-}
module RecipePubPrivSpec (spec) where

import qualified Data.Map.Strict as Map
import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (assertBool, assertEqual, testCase)

import Haskoki.Attribute (AttributeType (..), AttributeValue (..))
import Haskoki.Operation.KeyManagement
  ( ckkDh
  , ckkDsa
  , ckkEc
  , ckkEcEdwards
  , ckkEcMontgomery
  , ckkMlDsa
  , ckkMlKem
  , ckkRsa
  , ckkSlhDsa
  )
import Haskoki.Recipe.PubPriv
  ( PubPrivRecipe (..)
  , pubPrivBaseKeyOk
  , pubPrivCodecFor
  , pubPrivMapAttrs
  , pubPrivParamsValid
  , pubPrivRecipeFor
  , pubPrivRecipes
  )
import Haskoki.Registry.Types (MechanismId (..), ParameterCodec (..))

spec :: TestTree
spec = testGroup "pub-from-priv recipe"
  [ testCase "row lookup resolves 0x403A only" caseRowLookup
  , testCase "empty params valid, nonempty refused" caseParams
  , testCase "codec is no-params/1" caseCodec
  , testCase "base scope serves four families, refuses the rest" caseScope
  , testCase "attribute map reflects, copies, forces" caseMap
  , testCase "map output key set is exactly the modeled table" caseMapShape
  ]

caseRowLookup :: IO ()
caseRowLookup = do
  assertEqual "one row" 1 (length pubPrivRecipes)
  case pubPrivRecipes of
    (r : _) -> do
      assertEqual "row name" "CKM_PUB_KEY_FROM_PRIV_KEY" (pprName r)
      assertEqual "lookup by id" (Just r)
        (pubPrivRecipeFor (MechanismId 0x403A))
    [] -> assertBool "table nonempty" False
  assertEqual "unknown id refused" Nothing
    (pubPrivRecipeFor (MechanismId 0x403B))

caseParams :: IO ()
caseParams = case pubPrivRecipeFor (MechanismId 0x403A) of
  Nothing -> assertBool "row resolves" False
  Just r -> do
    assertBool "empty valid" (pubPrivParamsValid r "")
    assertBool "nonempty refused" (not (pubPrivParamsValid r "x"))

caseCodec :: IO ()
caseCodec = case pubPrivRecipeFor (MechanismId 0x403A) of
  Nothing -> assertBool "row resolves" False
  Just r ->
    assertEqual "codec" (ParameterCodec "no-params" 1) (pubPrivCodecFor r)

caseScope :: IO ()
caseScope = do
  mapM_ (\k -> assertBool ("served: " ++ show k) (pubPrivBaseKeyOk k))
    [ckkRsa, ckkEc, ckkEcMontgomery, ckkEcEdwards]
  mapM_ (\k -> assertBool ("refused: " ++ show k) (not (pubPrivBaseKeyOk k)))
    [ckkDsa, ckkDh, ckkMlDsa, ckkSlhDsa, ckkMlKem, 0xDEAD]

caseMap :: IO ()
caseMap = do
  let base = Map.fromList
        [ (AttrDecrypt, ValBool True)
        , (AttrSign, ValBool False)
        , (AttrSignRecover, ValBool True)
        , (AttrUnwrap, ValBool True)
        , (AttrDecapsulate, ValBool False)
        , (AttrDerive, ValBool True)
        , (AttrId, ValBytes "key-id")
        , (AttrSubject, ValBytes "subject")
        , (AttrPublicKeyInfo, ValBytes "spki")
        , (AttrAllowedMechanisms, ValBytes "mechs")
        , (AttrToken, ValBool True)
        , (AttrPrivate, ValBool True)
        , (AttrLabel, ValBytes "base-label")
        ]
      got = pubPrivMapAttrs base
  -- Reflections follow the base halves.
  assertEqual "encrypt" (Just (ValBool True)) (Map.lookup AttrEncrypt got)
  assertEqual "verify" (Just (ValBool False)) (Map.lookup AttrVerify got)
  assertEqual "verify-recover" (Just (ValBool True))
    (Map.lookup AttrVerifyRecover got)
  assertEqual "wrap" (Just (ValBool True)) (Map.lookup AttrWrap got)
  assertEqual "encapsulate" (Just (ValBool False))
    (Map.lookup AttrEncapsulate got)
  -- Copies ride through.
  assertEqual "derive" (Just (ValBool True)) (Map.lookup AttrDerive got)
  assertEqual "id" (Just (ValBytes "key-id")) (Map.lookup AttrId got)
  assertEqual "subject" (Just (ValBytes "subject"))
    (Map.lookup AttrSubject got)
  assertEqual "spki" (Just (ValBytes "spki"))
    (Map.lookup AttrPublicKeyInfo got)
  assertEqual "allowed" (Just (ValBytes "mechs"))
    (Map.lookup AttrAllowedMechanisms got)
  -- Forced values ignore the base.
  assertEqual "token" (Just (ValBool False)) (Map.lookup AttrToken got)
  assertEqual "private" (Just (ValBool False)) (Map.lookup AttrPrivate got)
  assertEqual "modifiable" (Just (ValBool True))
    (Map.lookup AttrModifiable got)
  assertEqual "copyable" (Just (ValBool True)) (Map.lookup AttrCopyable got)
  assertEqual "destroyable" (Just (ValBool True))
    (Map.lookup AttrDestroyable got)
  assertEqual "label" (Just (ValBytes "")) (Map.lookup AttrLabel got)
  assertEqual "sensitive" (Just (ValBool False)) (Map.lookup AttrSensitive got)
  assertEqual "extractable" (Just (ValBool True)) (Map.lookup AttrExtractable got)
  assertEqual "local" (Just (ValBool False)) (Map.lookup AttrLocal got)
  assertEqual "key-gen mechanism" (Just (ValULong maxBound))
    (Map.lookup AttrKeyGenMechanism got)

caseMapShape :: IO ()
caseMapShape = do
  -- A bare base still yields exactly the forced set (reflections
  -- and copies stay missing; reads default booleans false).
  let got = pubPrivMapAttrs Map.empty
  assertEqual "forced key set"
    [ AttrToken
    , AttrPrivate
    , AttrLabel
    , AttrSensitive
    , AttrExtractable
    , AttrCopyable
    , AttrDestroyable
    , AttrModifiable
    , AttrLocal
    , AttrKeyGenMechanism
    ]
    (Map.keys got)
