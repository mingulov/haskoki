{-# LANGUAGE OverloadedStrings #-}
module KeyImportSpec (spec) where

import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (testCase)

import ImportTests.Pq
import ImportTests.DhDsa
import ImportTests.Classical

spec :: TestTree
spec = testGroup "key import"
  [ testCase "RSA private import assembles PKCS#8" caseRsaPrivate
  , testCase "RSA public import assembles SPKI" caseRsaPublic
  , testCase "RSA public import derives modulus bits" caseRsaImportModulusBits
  , testCase "EC private import assembles PKCS#8" caseEcPrivate
  , testCase "EC public import assembles SPKI" caseEcPublic
  , testCase "EC scalar bound is the order width" caseEcScalarOrderWidths
  , testCase "EC scalar bound measures integer value" caseEcScalarValueBound
  , testCase "DSA private import assembles PKCS#8" caseDsaPrivate
  , testCase "DSA public import assembles SPKI" caseDsaPublic
  , testCase "DSA DER readers parse openssl goldens" caseDsaDerReaders
  , testCase "DH private import assembles PKCS#8" caseDhPrivate
  , testCase "DH public import assembles SPKI" caseDhPublic
  , testCase "X9.42 DH import assembles both halves" caseDhX942
  , testCase "DH DER readers parse openssl goldens" caseDhDerReaders
  , testCase "partial DH import is incomplete" casePartialDh
  , testCase "PKCS#3 subprime refuses inconsistent" caseBadDhSubprime
  , testCase "public DH/DSA reads project the value" casePublicValueReads
  , testCase "public DH/DSA find matches the read-back value" casePublicValueFind
  , testCase "public DH/DSA copy accepts the read-back value" casePublicValueCopy
  , testCase "imported keys read back the raw key value" caseRawValueReads
  , testCase "stored provider DER reads back the raw key value" caseRawValueOfStoredDer
  , testCase "keys without a CKA_VALUE report none" caseNoValueAttribute
  , testCase "a private key seed must match its value" caseSeedMatchesValue
  , testCase "a key that the engine cannot check is not stored" caseUncheckedKeyIsNotStored
  , testCase "a seed alone imports the expanded private key" caseSeedOnlyImport
  , testCase "off-curve public points refuse on every curve" caseOffCurvePoints
  , testCase "asymmetric classes refuse symmetric key types" caseClassTypePairs
  , testCase "read and find agree over the fixture objects" caseReadFindAgreement
  , testCase "read view names every served curve OID" caseViewNamesAllCurves
  , testCase "find view agrees with read view on named attributes" caseViewForFindAgreement
  , testCase "imported DH key agrees through the real backend" caseDhExecutes
  , testCase "EdDSA assembly matches openssl goldens" caseEddsaDerGoldens
  , testCase "EdDSA DER readers parse openssl goldens" caseEddsaDerReaders
  , testCase "EdDSA private import assembles PKCS#8" caseEddsaPrivate
  , testCase "EdDSA public import assembles SPKI" caseEddsaPublic
  , testCase "partial EdDSA import is incomplete" casePartialEddsa
  , testCase "bad EdDSA value refuses invalid" caseBadEddsaValue
  , testCase "Edwards OID table agrees with the FFI" caseEdwardsTableAgreement
  , testCase "XDH private import assembles PKCS#8" caseXdhPrivate
  , testCase "XDH public import assembles SPKI" caseXdhPublic
  , testCase "partial XDH import is incomplete" casePartialXdh
  , testCase "bad XDH value refuses invalid" caseBadXdhValue
  , testCase "XDH assembly matches openssl goldens" caseMontgomeryDerGoldens
  , testCase "XDH DER readers parse openssl goldens" caseMontgomeryDerReaders
  , testCase "Montgomery OID table agrees with the FFI" caseMontgomeryTableAgreement
  , testCase "Edwards and Montgomery curveName parameters" caseCurveNameParams
  , testCase "partial RSA import is incomplete" casePartialRsa
  , testCase "partial DSA import is incomplete" casePartialDsa
  , testCase "empty DSA component refuses invalid" caseBadDsaValue
  , testCase "foreign curve refuses CURVE_NOT_SUPPORTED" caseForeignCurve
  , testCase "malformed point refuses invalid" caseBadPoint
  , testCase "explicit value with components contradicts" caseValueConflict
  , testCase "private components seal with the payload" caseSealedComponents
  , testCase "curve OID table agrees with the FFI" caseCurveTableAgreement
  , testCase "imported EC key signs through the real backend" caseEcExecutes
  , testCase "imported RSA key signs through the real backend" caseRsaExecutes
  , testCase "imported DSA key signs through the real backend" caseDsaExecutes
  , testCase "ML-DSA assembly matches openssl-emitted SPKIs" caseMldsaDerGoldens
  , testCase "ML-DSA DER readers parse openssl halves" caseMldsaDerReaders
  , testCase "ML-DSA private import assembles flat PKCS#8" caseMldsaPrivate
  , testCase "ML-DSA public import assembles SPKI" caseMldsaPublic
  , testCase "partial ML-DSA import is incomplete" casePartialMldsa
  , testCase "bad ML-DSA value refuses invalid" caseBadMldsaValue
  , testCase "imported ML-DSA key signs through the real backend" caseMldsaExecutes
  , testCase "ML-KEM assembly matches openssl-emitted SPKIs" caseMlkemDerGoldens
  , testCase "ML-KEM DER readers parse openssl halves" caseMlkemDerReaders
  , testCase "ML-KEM private import stores raw dk, seed+dk assembles" caseMlkemPrivate
  , testCase "ML-KEM public import assembles SPKI" caseMlkemPublic
  , testCase "partial ML-KEM import is incomplete" casePartialMlkem
  , testCase "bad ML-KEM value refuses invalid" caseBadMlkemValue
  , testCase "non-canonical ML-KEM ek refuses value-invalid" caseMlkemModulus
  , testCase "imported ML-KEM keys encapsulate through the real backend" caseMlkemExecutes
  , testCase "ML-DSA seed seals with the payload" caseMldsaSeedSeals
  , testCase "ML-KEM seed seals with the payload" caseMlkemSeedSeals
  , testCase "SLH-DSA seed seals with the payload" caseSlhdsaSeedSeals
  , testCase "Secret import refuses asymmetric key types" caseSecretRefusesAsymmetric
  , testCase "typeless secret import is incomplete" caseSecretRequiresKeyType
  ]
