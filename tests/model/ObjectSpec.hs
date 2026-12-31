{-# LANGUAGE OverloadedStrings #-}
module ObjectSpec (spec) where

import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (testCase)


import ObjectTests.Attributes
import ObjectTests.Mutation
import ObjectTests.Visibility
import ObjectTests.Handles

spec :: TestTree
spec = testGroup "objects and attributes"
  [ testCase "mixed read: value plus failures in one outcome" caseMixedRead
  , testCase "codec roundtrip per value shape" caseCodecRoundtrip
  , testCase "codec rejects wrong shapes and overlong input" caseCodecBounds
  , testCase "codec pins unsigned ULong totality" caseCodecNegativeULong
  , testCase "create: success stores template" caseCreateSuccess
  , testCase "create: contradictory duplicates fail without an object" caseCreateContradiction
  , testCase "create: missing class fails without an object" caseCreateIncomplete
  , testCase "create: typeless public key fails without an object" caseCreateTypelessPublic
  , testCase "create: typeless private key fails without an object" caseCreateTypelessPrivate
  , testCase "create: repeated identical value is not contradictory" caseCreateDuplicateSame
  , testCase "destroy: handle dies once, reuse faults" caseDestroyFlow
  , testCase "destroy, close, logout: the handle table does not grow" caseHandleTableStays
  , testCase "copy: inherits source, overrides template" caseCopyFlow
  , testCase "copy: unsealing overrides rejected, sealed copies stay sealed" caseCopySealRatchet
  , testCase "copy: absent EXTRACTABLE cannot be copied to true" caseCopyExtractableAbsent
  , testCase "create/copy: history attributes in templates refused" caseCreateRefusesHistory
  , testCase "copy: history upgrades forged onto imports refused" caseCopyHistoryForgeUpRefused
  , testCase "create: key imports stamp the history rows" caseCreateStampsKeyAttrs
  , testCase "create: stamping covers every key class" caseCreateStampsEveryClass
  , testCase "copy: legacy copies materialize the absent flags" caseCopyMaterializesAbsent
  , testCase "copy: tightening keeps never-extractable false" caseCopyTightenKeepsNeverFalse
  , testCase "copy: sensitizing keeps always-sensitive false" caseCopySensitizeKeepsAlwaysFalse
  , testCase "copy: refused copies change nothing" caseRefusedCopyChangesNothing
  , testCase "copy: class/type overrides refused (rsa-private, sensitive)" caseCopyImmutableRsaSensitive
  , testCase "copy: class/type overrides refused (rsa-private, unextractable)" caseCopyImmutableRsaUnextractable
  , testCase "copy: class/type overrides refused (rsa-private, legacy)" caseCopyImmutableRsaLegacy
  , testCase "copy: class/type overrides refused (aes-secret, sensitive)" caseCopyImmutableAesSensitive
  , testCase "copy: class/type overrides refused (aes-secret, unextractable)" caseCopyImmutableAesUnextractable
  , testCase "copy: class/type overrides refused (aes-secret, legacy)" caseCopyImmutableAesLegacy
  , testCase "copy: same-value class/type override still copies" caseCopyNoopClassAndType
  , testCase "copy: value override on sensitive secret refused" caseCopyValueOverrideRefused
  , testCase "copy: RSA component overrides refused" caseCopyRsaComponentRefused
  , testCase "copy: EC component override refused" caseCopyEcComponentRefused
  , testCase "copy: PQC component override refused" caseCopyPqcComponentRefused
  , testCase "copy: EC params relabel refused" caseCopyEcParamsRelabelRefused
  , testCase "copy: TRUSTED forged override refused read-only" caseCopyTrustedForgedRefused
  , testCase "copy: TRUSTED inherited copy refused for non-SO" caseCopyTrustedInheritedRefused
  , testCase "copy: ALWAYS_AUTHENTICATE drop refused" caseCopyAlwaysAuthenticateDropRefused
  , testCase "copy: ALLOWED_MECHANISMS widening refused" caseCopyAllowedMechanismsWidenRefused
  , testCase "copy: DECRYPT added on non-modifiable refused" caseCopyDecryptAddedRefused
  , testCase "copy: non-exempt change on non-modifiable refused" caseCopyNonModifiableRefused
  , testCase "copy: widening ALLOWED_MECHANISMS refused" caseCopyAllowedWidenRefused
  , testCase "copy: exemptions still work on non-modifiable" caseCopyExemptionsStillWork
  , testCase "copy: MODIFIABLE loosen refused, DECRYPT never set" caseCopyModifiableLoosenTwoStepBlocked
  , testCase "copy: token to session succeeds" caseCopyTokenTrueToFalseWorks
  , testCase "copy: DESTROYABLE false to true succeeds" caseCopyDestroyableFalseToTrueWorks
  , testCase "copy: data VALUE on non-modifiable refused" caseCopyDataValueNonModRefused
  , testCase "copy: sealed PRIVATE true to false refused" caseCopySealedPrivateToPublicRefused
  , testCase "copy: MODIFIABLE tighten still works" caseCopyModifiableTightenStillWorks
  , testCase "copy: MODIFIABLE true over absent flag copies" caseCopyModifiableAbsentTrueWorks
  , testCase "copy: tightening still works" caseCopyTighteningStillWorks
  , testCase "copy: same-value overrides still work" caseCopySameValueStillWorks
  , testCase "copy: same-value sealed components refused" caseCopySealedSameValueRefused
  , testCase "copy: sealed guesses answer identically" caseCopySealedGuessIdentical
  , testCase "copy: inconsistent NEVER forced false on tighten" caseCopyInconsistentNeverForcedFalse
  , testCase "key defaults: legacy key value seals" caseKeyEffectiveSeal
  , testCase "key defaults: find matches the effective protection" caseKeyEffectiveFind
  , testCase "key defaults: protection ratchets on legacy keys" caseKeyEffectiveRatchets
  , testCase "key defaults: data objects unchanged" caseDataUnchanged
  , testCase "key defaults: data objects refuse key-usage attributes" caseDataRefusesKeyUsage
  , testCase "key defaults: public keys stay readable" casePublicKeysStayReadable
  , testCase "key defaults: CKA_DERIVE reads false where absent" caseDeriveDefaultReadFalse
  , testCase "key defaults: standard attributes read on every key" caseStandardAttributeDefaults
  , testCase "key defaults: every key type answers its class attributes" caseEveryKeyTypeDefaults
  , testCase "key defaults: sealed private components never match" caseRsaPrivateFindWithholds
  , testCase "key defaults: public enforcement follows reported" casePublicEnforcementFollowsReported
  , testCase "key defaults: sealed value find stands alone" caseSealedValueFindStandsAlone
  , testCase "find: template match returns handles" caseFindFlow
  , testCase "find: sealed payloads never match a value guess" caseFindSealedNoOracle
  , testCase "find: contradictory template rejected, nothing bound" caseFindContradiction
  , testCase "routes: malformed object calls are CKR_ARGUMENTS_BAD" caseBadArgs
  , testCase "logout: token-owned private handles die too" caseLogoutTokenPrivate
  , testCase "generated: destroyed handles never resolve or reappear" caseHandleGuard
  , testCase "redaction: adversarial flag mixes never leak" caseRedactionMixes
  , testCase "get-attributes: partial outcome is error plus effects" casePartialOutcome
  , testCase "get-attributes: all readable commits" caseReadAllOk
  , testCase "get-object-size: stored-only sum on a bare-created object" caseObjectSizeStoredSum
  , testCase "get-object-size: reported defaults excluded" caseObjectSizeDefaultsExcluded
  , testCase "get-object-size: invisible object refuses" caseObjectSizeInvisibleRefused
  , testCase "set-attributes: label change and token promotion" caseSetAttrFlow
  , testCase "set: a key's subject may change" caseSetKeySubject
  , testCase "read: SEED, GOST 28147 and IDEA keys have no length" caseNoValueLen
  , testCase "set-attributes: ratchets and atomicity" caseSetAttrRatchets
  , testCase "copy: COPYABLE=false prohibits" caseCopyableGate
  , testCase "destroy: DESTROYABLE=false prohibits" caseDestroyableGate
  , testCase "set-attributes: COPYABLE/DESTROYABLE ratchet true->false only" caseCopyDestroyRatchets
  , testCase "create: secret VALUE/VALUE_LEN coherence" caseSecretImportCoherence
  , testCase "create: certificate stores verbatim" caseCertCreate
  , testCase "visibility: private objects follow login state" caseVisibilityLogin
  , testCase "visibility: SO sessions cannot see user private objects" caseVisibilitySOIsolation
  , testCase "logout: private-key operations retire across login transitions" caseLogoutRetiresPrivateOps
  , testCase "logout: destroyed-key staged output retires across logout" caseLogoutRetiresDestroyedKeyStagedOps
  , testCase "isolation: sessions only touch their own slot objects" caseSlotIsolation
  , testCase "logout: private handles die without resurrection" caseLogoutNoResurrection
  , testCase "logout: destruction is scoped to the token" caseLogoutDestructionMatrix
  , testCase "create/copy: SO cannot mint private objects" caseSOCreationAdmission
  , testCase "context grant binds to one key and session" caseContextGrantBinding
  , testCase "context grant survives short buffers and size queries" caseContextGrantSurvivesShortBuffer
  , testCase "cancel of unrelated selection keeps the grant" caseContextCancelKeepsUnrelatedGrant
  , testCase "context lockout performs logout" caseContextLockoutLogsOut
  , testCase "close: creator-close destroys session objects" caseCreatorClose
  , testCase "codec: 65-entry template refused" caseTemplateEntryBound
  , testCase "create: 65-entry template refused loudly" caseCreateEntryBound
  , testCase "storage defaults: absent attributes read the enforced value" caseStorageDefaultsRead
  , testCase "storage defaults: find matches the reported value" caseStorageDefaultsFind
  , testCase "storage defaults: reported values are the enforced ones" caseStorageDefaultsEnforced
  , testCase "storage defaults: never written into the stored map" caseStorageDefaultsNotStored
  , testCase "storage defaults: explicit values win" caseStorageDefaultsExplicitWins
  , testCase "storage defaults: non-storage classes stay unavailable" caseStorageDefaultsNonStorage
  , testCase "storage defaults: failure precedence unchanged" caseStorageDefaultsPrecedence
  , testGroup "role matrix"
    [ testCase "create/copy/set/destroy across role, mode, visibility, lifetime" caseRoleMatrix
    , testCase "public read/write sessions mutate ordinary public token objects" casePublicRwPositive
    , testCase "trusted objects admit only the security officer" caseTrustedSoOnly
    , testCase "find visibility follows login state" caseVisibilityFindCounts
    ]
  ]
