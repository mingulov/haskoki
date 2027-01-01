{- | ObjectTests Mutation: create, copy, set and destroy.
-}
{-# LANGUAGE OverloadedStrings #-}
module ObjectTests.Mutation
  ( caseCreateEntryBound
  , caseCreateSuccess
  , caseCreateContradiction
  , caseCreateIncomplete
  , caseCreateTypelessPublic
  , caseCreateTypelessPrivate
  , caseCreateDuplicateSame
  , caseDestroyFlow
  , caseCopyFlow
  , caseCopySealRatchet
  , caseCopyExtractableAbsent
  , caseCreateRefusesHistory
  , caseCopyHistoryForgeUpRefused
  , caseCopyMaterializesAbsent
  , caseCopyTightenKeepsNeverFalse
  , caseCopySensitizeKeepsAlwaysFalse
  , caseRefusedCopyChangesNothing
  , caseCopyImmutableRsaSensitive
  , caseCopyImmutableRsaUnextractable
  , caseCopyImmutableRsaLegacy
  , caseCopyImmutableAesSensitive
  , caseCopyImmutableAesUnextractable
  , caseCopyImmutableAesLegacy
  , caseCopyNoopClassAndType
  , caseCopyValueOverrideRefused
  , caseCopyRsaComponentRefused
  , caseCopyEcComponentRefused
  , caseCopyPqcComponentRefused
  , caseCopyEcParamsRelabelRefused
  , caseCopyTrustedForgedRefused
  , caseCopyTrustedInheritedRefused
  , caseCopyAlwaysAuthenticateDropRefused
  , caseCopyAllowedMechanismsWidenRefused
  , caseCopyDecryptAddedRefused
  , caseCopyNonModifiableRefused
  , caseCopyAllowedWidenRefused
  , caseCopyExemptionsStillWork
  , caseCopyModifiableLoosenTwoStepBlocked
  , caseCopyTokenTrueToFalseWorks
  , caseCopyDestroyableFalseToTrueWorks
  , caseCopyDataValueNonModRefused
  , caseCopySealedPrivateToPublicRefused
  , caseCopyModifiableTightenStillWorks
  , caseCopyModifiableAbsentTrueWorks
  , caseCopyTighteningStillWorks
  , caseCopySameValueStillWorks
  , caseCopySealedSameValueRefused
  , caseCopySealedGuessIdentical
  , caseCopyInconsistentNeverForcedFalse
  , caseSetAttrFlow
  , caseSetKeySubject
  , caseSetAttrRatchets
  , caseCopyableGate
  , caseDestroyableGate
  , caseCopyDestroyRatchets
  , caseSecretImportCoherence
  , caseCertCreate
  , caseCreateStampsKeyAttrs
  , caseCreateStampsEveryClass
  ) where

import qualified Data.Map.Strict as Map
import Data.Foldable (for_)
import Data.Word (Word64)
import Test.Tasty.HUnit
  ( assertEqual
  , assertFailure
  )

import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import qualified Data.ByteString.Char8 as BC8
import Test.Tasty.HUnit (assertBool)

import qualified Haskoki.HandleTable as Handles
import Haskoki.Attribute
  ( AttributeType (..)
  , AttributeValue (..)
  )
import Haskoki.Attribute.Generated
  ( mustClassId
  , mustKeyTypeId
  )
import Haskoki.Model
  ( Model (..)
  , ObjectState (..)
  , SessionState (..)
  , lookupHandle
  )
import Haskoki.Object (resolveHandle)
import Haskoki.Outcome
  ( DeltaOp (..)
  , PlanResult (..)
  , PreparedCommit (..)
  , Rejection (..)
  , StateDelta (..)
  )
import Haskoki.Rules (defaultRules)
import Haskoki.Session (SessionLogin (..))
import Haskoki.Transition
  ( planCall
  , publishDelta
  )
import Haskoki.Types
  ( ExternalHandle (..)
  , ObjectId (..)
  , ReturnCode (..)
  , SessionId (..)
  )
import ObjectTests.Fixtures

-- | A 65-entry create template - otherwise valid (class present,
-- padding repeats one identical value, which is not contradictory)
-- - is refused loudly in-process (previously admitted).
caseCreateEntryBound :: IO ()
caseCreateEntryBound = do
  (sid, m) <- openSession seeded
  let big = (AttrClass, ValULong 0)
        : replicate 64 (AttrLabel, ValBytes "pad")
  assertEqual "65 entries built" 65 (length big)
  case planCall defaultRules m (createReq sid big) of
    Reject rej -> assertEqual "refusal code" CKR_ARGUMENTS_BAD (rejCode rej)
    Immediate pc -> assertFailure
      ("65-entry create committed: " ++ show (pcCode pc))
    Execute _ _ -> assertFailure "65-entry create executed"

caseCreateSuccess :: IO ()
caseCreateSuccess = do
  (sid, m1) <- openSession seeded
  let tmpl = [classData, label "a"]
  (pc, m2) <- runCommit m1 (createReq sid tmpl)
  assertEqual "code" CKR_OK (pcCode pc)
  h <- commitHandle pc
  case resolveHandle m2 h of
    Nothing -> assertFailure "created handle does not resolve"
    Just ost -> do
      assertEqual "stored attrs" (Map.fromList tmpl) (osAttrs ost)
      assertEqual "session-owned" (Just sid) (osOwner ost)
      assertEqual "slot" slot0 (osSlot ost)

caseCreateContradiction :: IO ()
caseCreateContradiction = do
  (sid, m1) <- openSession seeded
  let tmpl = [classData, label "a", label "b"]
  (code, m2) <- runReject m1 (createReq sid tmpl)
  assertEqual "code" CKR_TEMPLATE_INCONSISTENT code
  assertEqual "no partial object" 0 (Map.size (mObjects m2))
  assertEqual "no binding" 0 (Handles.size (mHandles m2))

caseCreateIncomplete :: IO ()
caseCreateIncomplete = do
  (sid, m1) <- openSession seeded
  (code, m2) <- runReject m1 (createReq sid [label "a"])
  assertEqual "code" CKR_TEMPLATE_INCOMPLETE code
  assertEqual "no partial object" 0 (Map.size (mObjects m2))

caseCreateTypelessPublic :: IO ()
caseCreateTypelessPublic = do
  (sid, m1) <- openSession seeded
  let tmpl = [(AttrClass, ValULong (mustClassId "CKO_PUBLIC_KEY")), label "a"]
  (code, m2) <- runReject m1 (createReq sid tmpl)
  assertEqual "code" CKR_TEMPLATE_INCOMPLETE code
  assertEqual "no partial object" 0 (Map.size (mObjects m2))

caseCreateTypelessPrivate :: IO ()
caseCreateTypelessPrivate = do
  (sid, m1) <- openSession seeded
  let tmpl = [(AttrClass, ValULong (mustClassId "CKO_PRIVATE_KEY")), label "a"]
  (code, m2) <- runReject m1 (createReq sid tmpl)
  assertEqual "code" CKR_TEMPLATE_INCOMPLETE code
  assertEqual "no partial object" 0 (Map.size (mObjects m2))

caseCreateDuplicateSame :: IO ()
caseCreateDuplicateSame = do
  (sid, m1) <- openSession seeded
  let tmpl = [classData, label "a", label "a"]
  (pc, m2) <- runCommit m1 (createReq sid tmpl)
  assertEqual "code" CKR_OK (pcCode pc)
  h <- commitHandle pc
  case resolveHandle m2 h of
    Nothing -> assertFailure "created handle does not resolve"
    Just ost ->
      assertEqual "deduped attrs"
        (Map.fromList [classData, label "a"]) (osAttrs ost)

caseDestroyFlow :: IO ()
caseDestroyFlow = do
  (sid, m1) <- openSession seeded
  (pc, m2) <- runCommit m1 (createReq sid [classData, label "gone"])
  h <- commitHandle pc
  (pcD, m3) <- runCommit m2 (destroyReq sid h)
  assertEqual "destroy code" CKR_OK (pcCode pcD)
  assertEqual "object gone" Nothing (resolveHandle m3 h)
  assertEqual "binding deleted" Nothing (lookupHandle m3 h)
  (code, m4) <- runReject m3 (destroyReq sid h)
  assertEqual "reuse faults" CKR_OBJECT_HANDLE_INVALID code
  assertEqual "still no object" Nothing (resolveHandle m4 h)

caseCopyFlow :: IO ()
caseCopyFlow = do
  (sid, m1) <- openSession seeded
  (pc, m2) <- runCommit m1 (createReq sid [classData, label "orig"])
  h <- commitHandle pc
  (pcC, m3) <- runCommit m2 (copyReq sid h [label "copy"])
  assertEqual "copy code" CKR_OK (pcCode pcC)
  h2 <- commitHandle pcC
  assertBool "fresh handle" (h2 /= h)
  case (resolveHandle m3 h, resolveHandle m3 h2) of
    (Just src, Just dst) -> do
      assertEqual "source kept" (Just (ValBytes "orig"))
        (Map.lookup AttrLabel (osAttrs src))
      assertEqual "class inherited" (Just (ValULong 0))
        (Map.lookup AttrClass (osAttrs dst))
      assertEqual "label overridden" (Just (ValBytes "copy"))
        (Map.lookup AttrLabel (osAttrs dst))
    _ -> assertFailure "source and copy must both resolve"
  let nBefore = Map.size (mObjects m3)
  (code, m4) <- runReject m3 (copyReq sid h [label "x", label "y"])
  assertEqual "contradictory copy" CKR_TEMPLATE_INCONSISTENT code
  assertEqual "no copy created" nBefore (Map.size (mObjects m4))

-- | Seal ratchet on copy: overrides that flip sensitive true->false
-- or extractable false->true are rejected (no copy created), and a
-- plain copy of a sealed object stays sealed (its payload still
-- redacts on read).
caseCopySealRatchet :: IO ()
caseCopySealRatchet = do
  (sid, m1) <- openSession seeded
  (pc, m2) <- runCommit m1
    (createReq sid
      [ classData
      , (AttrSensitive, ValBool True)
      , (AttrExtractable, ValBool False)
      , (AttrValue, ValBytes "s3cret")
      ])
  h <- commitHandle pc
  let nBefore = Map.size (mObjects m2)
  (code, m3) <- runReject m2
    (copyReq sid h [(AttrSensitive, ValBool False), (AttrExtractable, ValBool True)])
  assertEqual "unsealing copy rejected" CKR_ATTRIBUTE_READ_ONLY code
  assertEqual "no unsealed copy created" nBefore (Map.size (mObjects m3))
  (codeS, m4) <- runReject m3
    (copyReq sid h [(AttrSensitive, ValBool False)])
  assertEqual "sensitive-only unseal rejected" CKR_ATTRIBUTE_READ_ONLY codeS
  (codeE, m5) <- runReject m4
    (copyReq sid h [(AttrExtractable, ValBool True)])
  assertEqual "extractable-only unseal rejected" CKR_ATTRIBUTE_READ_ONLY codeE
  assertEqual "still no copy created" nBefore (Map.size (mObjects m5))
  (pcC, m6) <- runCommit m5 (copyReq sid h [])
  h2 <- commitHandle pcC
  assertBool "sealed copy is a fresh handle" (h2 /= h)
  (rej, _) <- runRejectFull m6 (getReq sid h2 [AttrValue])
  assertEqual "copy of sealed still redacts" CKR_ATTRIBUTE_SENSITIVE (rejCode rej)
  assertEqual "no payload bytes escape" [] (rejOutputs rej)

-- | A key without CKA_EXTRACTABLE is not wrappable, and a copy may
-- not make it so: a copy template that sets EXTRACTABLE=true is
-- refused unless the source is explicitly extractable. Tightening
-- (EXTRACTABLE=false) and plain copies still pass.
caseCopyExtractableAbsent :: IO ()
caseCopyExtractableAbsent = do
  (sid, m0) <- openSession seeded
  let sealedKey = secretAes (BS.replicate 16 9) ++ [(AttrSensitive, ValBool True)]
  (pc, m1) <- runCommit m0 (createReq sid sealedKey)
  h <- commitHandle pc
  let nBefore = Map.size (mObjects m1)
  (code, m2) <- runReject m1 (copyReq sid h [(AttrExtractable, ValBool True)])
  assertEqual "absent EXTRACTABLE cannot be copied to true"
    CKR_ATTRIBUTE_READ_ONLY code
  assertEqual "no extractable copy created" nBefore (Map.size (mObjects m2))
  (pcF, m3) <- runCommit m2 (copyReq sid h [(AttrExtractable, ValBool False)])
  assertEqual "copy may tighten to EXTRACTABLE=false" CKR_OK (pcCode pcF)
  (pcP, m4) <- runCommit m3 (copyReq sid h [])
  assertEqual "plain copy still allowed" CKR_OK (pcCode pcP)
  (pcE, m5) <- runCommit m4
    (createReq sid (secretAes (BS.replicate 16 3) ++ [(AttrExtractable, ValBool True)]))
  he <- commitHandle pcE
  (pcT, _) <- runCommit m5 (copyReq sid he [(AttrExtractable, ValBool True)])
  assertEqual "explicitly extractable source copies as extractable" CKR_OK (pcCode pcT)

-- | Caller templates may not carry history attributes: creation
-- and a copy override naming one refuse read-only, as the set path
-- does. Both leave the count unchanged.
caseCreateRefusesHistory :: IO ()
caseCreateRefusesHistory = do
  (sid, m0) <- openSession seeded
  let nBefore = Map.size (mObjects m0)
  (code, m1) <- runReject m0
    (createReq sid (secretAes (BS.replicate 16 7) ++ [(AttrLocal, ValBool True)]))
  assertEqual "history create refused" CKR_ATTRIBUTE_READ_ONLY code
  assertEqual "no history object created" nBefore (Map.size (mObjects m1))
  (pc, m2) <- runCommit m1 (createReq sid (secretAes (BS.replicate 16 3)))
  h <- commitHandle pc
  let nBeforeCopy = Map.size (mObjects m2)
  (codeC, m3) <- runReject m2 (copyReq sid h [(AttrNeverExtractable, ValBool False)])
  assertEqual "history copy override refused" CKR_ATTRIBUTE_READ_ONLY codeC
  assertEqual "no history copy created" nBeforeCopy (Map.size (mObjects m3))

-- | A copy may not upgrade history toward stronger protection:
-- LOCAL, NEVER_EXTRACTABLE or KEY_GEN_MECHANISM forged onto an
-- imported key (false history, unavailable mechanism) refuses with
-- the set path's code and leaves no handle, no delta and no new
-- object behind. Each attribute is attempted on its own.
caseCopyHistoryForgeUpRefused :: IO ()
caseCopyHistoryForgeUpRefused = do
  (sid, m0) <- openSession seeded
  (pc, m1) <- runCommit m0 (createReq sid (secretAes (BS.replicate 16 7)))
  h <- commitHandle pc
  let nObjs = Map.size (mObjects m1)
      nHandles = Handles.size (mHandles m1)
      forges =
        [ ("local", (AttrLocal, ValBool True))
        , ("never-extractable", (AttrNeverExtractable, ValBool True))
        , ("key-gen-mechanism", (AttrKeyGenMechanism, ValULong 0x1080))
        ]
  mapM_ (\(tag, attr) -> do
    (rej, m2) <- runRejectFull m1 (copyReq sid h [attr])
    assertEqual ("refused: " ++ tag) CKR_ATTRIBUTE_READ_ONLY (rejCode rej)
    assertEqual ("no handle emitted: " ++ tag) [] (rejOutputs rej)
    assertEqual ("empty delta: " ++ tag) (StateDelta []) (rejDelta rej)
    assertEqual ("object count unchanged: " ++ tag) nObjs (Map.size (mObjects m2))
    assertEqual ("handle count unchanged: " ++ tag) nHandles (Handles.size (mHandles m2))
    ) forges

-- | Copying a legacy key materializes the absent protection flags:
-- the copy stores the source-effective values for all six key
-- attributes, so the absent population only shrinks.
caseCopyMaterializesAbsent :: IO ()
caseCopyMaterializesAbsent = do
  (sid, m0) <- openSession seeded
  (pc, m1) <- runCommit m0 (createReq sid (secretAes (BS.replicate 16 7)))
  h <- commitHandle pc
  (pcC, m2) <- runCommit m1 (copyReq sid h [])
  h2 <- commitHandle pcC
  dst <- case resolveHandle m2 h2 of
    Nothing -> assertFailure "materialized copy resolves"
    Just ost -> pure (osAttrs ost)
  mapM_ (\(t, v) -> assertEqual ("materialized " ++ show t)
    (Just v) (Map.lookup t dst))
    [ (AttrSensitive, ValBool False)
    , (AttrExtractable, ValBool False)
    , (AttrAlwaysSensitive, ValBool False)
    , (AttrNeverExtractable, ValBool False)
    , (AttrLocal, ValBool False)
    , (AttrKeyGenMechanism, ValULong maxBound)
    ]

-- | A copy that tightens EXTRACTABLE true->false stores the flip
-- with NEVER_EXTRACTABLE false: the key was extractable once, so
-- no false never-extracted assurance survives the tightening.
caseCopyTightenKeepsNeverFalse :: IO ()
caseCopyTightenKeepsNeverFalse = do
  (sid, m0) <- openSession seeded
  (pc, m1) <- runCommit m0
    (createReq sid (secretAes (BS.replicate 16 7) ++ [(AttrExtractable, ValBool True)]))
  h <- commitHandle pc
  (pc1, m2) <- runCommit m1 (copyReq sid h [])
  h1 <- commitHandle pc1
  mid <- case resolveHandle m2 h1 of
    Nothing -> assertFailure "intermediate copy resolves"
    Just ost -> pure (osAttrs ost)
  assertEqual "intermediate keeps true" (Just (ValBool True))
    (Map.lookup AttrExtractable mid)
  assertEqual "intermediate never-extractable" (Just (ValBool False))
    (Map.lookup AttrNeverExtractable mid)
  (pc2, m3) <- runCommit m2 (copyReq sid h1 [(AttrExtractable, ValBool False)])
  h2 <- commitHandle pc2
  dst <- case resolveHandle m3 h2 of
    Nothing -> assertFailure "tightened copy resolves"
    Just ost -> pure (osAttrs ost)
  assertEqual "tightened extractable" (Just (ValBool False))
    (Map.lookup AttrExtractable dst)
  assertEqual "tightened never-extractable" (Just (ValBool False))
    (Map.lookup AttrNeverExtractable dst)

-- | A copy that sensitizes keeps ALWAYS_SENSITIVE false: the copy
-- inherits the source history, and the materialized source was
-- born open.
caseCopySensitizeKeepsAlwaysFalse :: IO ()
caseCopySensitizeKeepsAlwaysFalse = do
  (sid, m0) <- openSession seeded
  (pc, m1) <- runCommit m0 (createReq sid (secretAes (BS.replicate 16 7)))
  h <- commitHandle pc
  (pc1, m2) <- runCommit m1 (copyReq sid h [])
  h1 <- commitHandle pc1
  mid <- case resolveHandle m2 h1 of
    Nothing -> assertFailure "intermediate copy resolves"
    Just ost -> pure (osAttrs ost)
  assertEqual "intermediate always-sensitive" (Just (ValBool False))
    (Map.lookup AttrAlwaysSensitive mid)
  (pc2, m3) <- runCommit m2 (copyReq sid h1 [(AttrSensitive, ValBool True)])
  h2 <- commitHandle pc2
  dst <- case resolveHandle m3 h2 of
    Nothing -> assertFailure "sensitized copy resolves"
    Just ost -> pure (osAttrs ost)
  assertEqual "sensitized sensitive" (Just (ValBool True))
    (Map.lookup AttrSensitive dst)
  assertEqual "sensitized always-sensitive" (Just (ValBool False))
    (Map.lookup AttrAlwaysSensitive dst)

-- | A refused copy changes nothing: the rejection carries an empty
-- delta, the source map is identical afterwards, and the object
-- count is unchanged.
caseRefusedCopyChangesNothing :: IO ()
caseRefusedCopyChangesNothing = do
  (sid, m0) <- openSession seeded
  let tmpl = secretAes (BS.replicate 16 9) ++ [(AttrSensitive, ValBool True)]
  (pc, m1) <- runCommit m0 (createReq sid tmpl)
  h <- commitHandle pc
  srcBefore <- case resolveHandle m1 h of
    Nothing -> assertFailure "source resolves before the refused copy"
    Just ost -> pure (osAttrs ost)
  let nBefore = Map.size (mObjects m1)
  (rej, m2) <- runRejectFull m1 (copyReq sid h [(AttrExtractable, ValBool True)])
  assertEqual "unsealing copy refused" CKR_ATTRIBUTE_READ_ONLY (rejCode rej)
  assertEqual "empty delta" (StateDelta []) (rejDelta rej)
  assertEqual "no copy created" nBefore (Map.size (mObjects m2))
  srcAfter <- case resolveHandle m2 h of
    Nothing -> assertFailure "source resolves after the refused copy"
    Just ost -> pure (osAttrs ost)
  assertEqual "source map unchanged" srcBefore srcAfter

-- | One immutable-override refusal leg: copying the source with the
-- given class or key-type override is refused read-only (the set
-- path's code for these immutable attributes), with no handle
-- emitted, an empty delta, and the store unchanged.
copyImmutableRefused
  :: String -> [(AttributeType, AttributeValue)]
  -> (AttributeType, AttributeValue) -> IO ()
copyImmutableRefused name src over = do
  (sid, m0) <- openSession seeded
  (pc, m1) <- runCommit m0 (createReq sid src)
  h <- commitHandle pc
  let nObjs = Map.size (mObjects m1)
      nHandles = Handles.size (mHandles m1)
  (rej, m2) <- runRejectFull m1 (copyReq sid h [over])
  assertEqual ("refused: " ++ name) CKR_ATTRIBUTE_READ_ONLY (rejCode rej)
  assertEqual ("no handle emitted: " ++ name) [] (rejOutputs rej)
  assertEqual ("empty delta: " ++ name) (StateDelta []) (rejDelta rej)
  assertEqual ("object count unchanged: " ++ name) nObjs (Map.size (mObjects m2))
  assertEqual ("handle count unchanged: " ++ name) nHandles (Handles.size (mHandles m2))

-- | The three immutable overrides for one source: a public-key
-- class, a data class, and a changed key type.
copyImmutableMatrix :: String -> [(AttributeType, AttributeValue)] -> Word64 -> IO ()
copyImmutableMatrix name src changedType = mapM_
  (\(ovName, over) -> copyImmutableRefused (name ++ "+" ++ ovName) src over)
  [ ("class-public", (AttrClass, ValULong (mustClassId "CKO_PUBLIC_KEY")))
  , ("class-data", (AttrClass, ValULong (mustClassId "CKO_DATA")))
  , ("changed-type", (AttrKeyType, ValULong changedType))
  ]

-- | A sealed RSA private key (stored sensitive) copied with a
-- changed class or key type is refused read-only.
caseCopyImmutableRsaSensitive :: IO ()
caseCopyImmutableRsaSensitive =
  copyImmutableMatrix "rsa-private/sensitive"
    (privateRsaLegacy ++ [(AttrSensitive, ValBool True), (AttrExtractable, ValBool True)])
    (mustKeyTypeId "CKK_EC")

-- | A sealed RSA private key (stored unextractable) copied with a
-- changed class or key type is refused read-only.
caseCopyImmutableRsaUnextractable :: IO ()
caseCopyImmutableRsaUnextractable =
  copyImmutableMatrix "rsa-private/unextractable"
    (privateRsaLegacy ++ [(AttrSensitive, ValBool False), (AttrExtractable, ValBool False)])
    (mustKeyTypeId "CKK_EC")

-- | A flag-less RSA private key (sealed by the defaults) copied
-- with a changed class or key type is refused read-only.
caseCopyImmutableRsaLegacy :: IO ()
caseCopyImmutableRsaLegacy =
  copyImmutableMatrix "rsa-private/legacy"
    privateRsaLegacy
    (mustKeyTypeId "CKK_EC")

-- | A sealed AES key (stored sensitive) copied with a changed class
-- or key type is refused read-only.
caseCopyImmutableAesSensitive :: IO ()
caseCopyImmutableAesSensitive =
  copyImmutableMatrix "aes-secret/sensitive"
    (secretAes (BS.replicate 16 7) ++ [(AttrSensitive, ValBool True), (AttrExtractable, ValBool True)])
    (mustKeyTypeId "CKK_GENERIC_SECRET")

-- | A sealed AES key (stored unextractable) copied with a changed
-- class or key type is refused read-only.
caseCopyImmutableAesUnextractable :: IO ()
caseCopyImmutableAesUnextractable =
  copyImmutableMatrix "aes-secret/unextractable"
    (secretAes (BS.replicate 16 7) ++ [(AttrSensitive, ValBool False), (AttrExtractable, ValBool False)])
    (mustKeyTypeId "CKK_GENERIC_SECRET")

-- | A flag-less AES key (sealed by the defaults) copied with a
-- changed class or key type is refused read-only.
caseCopyImmutableAesLegacy :: IO ()
caseCopyImmutableAesLegacy =
  copyImmutableMatrix "aes-secret/legacy"
    (secretAes (BS.replicate 16 7))
    (mustKeyTypeId "CKK_GENERIC_SECRET")

-- | A no-op same-value class and key-type override still copies:
-- only a changed value is refused. Both sources keep their class
-- on the copy.
caseCopyNoopClassAndType :: IO ()
caseCopyNoopClassAndType = mapM_ noopLeg
  [ ("rsa-private", privateRsaLegacy, "CKO_PRIVATE_KEY", "CKK_RSA")
  , ("aes-secret", secretAes (BS.replicate 16 7), "CKO_SECRET_KEY", "CKK_AES")
  ]
  where
    noopLeg (name, src, cls, kty) = do
      (sid, m0) <- openSession seeded
      (pc, m1) <- runCommit m0 (createReq sid src)
      h <- commitHandle pc
      (pcC, m2) <- runCommit m1 (copyReq sid h
        [ (AttrClass, ValULong (mustClassId cls))
        , (AttrKeyType, ValULong (mustKeyTypeId kty))
        ])
      assertEqual ("no-op override copies: " ++ name) CKR_OK (pcCode pcC)
      h2 <- commitHandle pcC
      assertBool ("no-op copy is a fresh handle: " ++ name) (h2 /= h)
      case (resolveHandle m2 h, resolveHandle m2 h2) of
        (Just srcOst, Just dstOst) ->
          assertEqual ("no-op copy keeps the class: " ++ name)
            (Map.lookup AttrClass (osAttrs srcOst))
            (Map.lookup AttrClass (osAttrs dstOst))
        _ -> assertFailure ("no-op copy handles lost: " ++ name)

-- | One copy-policy refusal leg: the copy is refused read-only (the
-- set path's code), with no handle emitted, an empty delta, and the
-- store unchanged.
copyPolicyRefused
  :: String -> [(AttributeType, AttributeValue)]
  -> [(AttributeType, AttributeValue)] -> IO ()
copyPolicyRefused name src over = do
  (sid, opened) <- openSession seeded
  m0 <- loginAs opened sid
  (pc, m1) <- runCommit m0 (createReq sid src)
  h <- commitHandle pc
  let nObjs = Map.size (mObjects m1)
      nHandles = Handles.size (mHandles m1)
  (rej, m2) <- runRejectFull m1 (copyReq sid h over)
  assertEqual ("refused: " ++ name) CKR_ATTRIBUTE_READ_ONLY (rejCode rej)
  assertEqual ("no handle emitted: " ++ name) [] (rejOutputs rej)
  assertEqual ("empty delta: " ++ name) (StateDelta []) (rejDelta rej)
  assertEqual ("object count unchanged: " ++ name) nObjs (Map.size (mObjects m2))
  assertEqual ("handle count unchanged: " ++ name) nHandles (Handles.size (mHandles m2))

-- | P-256 and P-384 EC_PARAMS DER blobs (the wire OIDs).
ecParamsP256b, ecParamsP384b :: ByteString
ecParamsP256b = BS.pack [0x06,0x08,0x2A,0x86,0x48,0xCE,0x3D,0x03,0x01,0x07]
ecParamsP384b = BS.pack [0x06,0x05,0x2B,0x81,0x04,0x00,0x22]

-- | A minimal EC private-key template: class, key type, P-256 params,
-- a 32-byte scalar, and the session mark.
ecPrivLegacy :: [(AttributeType, AttributeValue)]
ecPrivLegacy =
  [ (AttrClass, ValULong (mustClassId "CKO_PRIVATE_KEY"))
  , (AttrKeyType, ValULong (mustKeyTypeId "CKK_EC"))
  , (AttrToken, ValBool False)
  , (AttrEcParams, ValBytes ecParamsP256b)
  , (AttrValue, ValBytes (BS.replicate 32 0x07))
  ]

-- | Publish a bare storage row plus its handle, bypassing creation
-- validation (for sources the public API cannot build: PQC fixtures
-- without driver vectors, inconsistent history rows).
publishBare
  :: Model -> SessionId -> [(AttributeType, AttributeValue)]
  -> IO (ExternalHandle, Model)
publishBare m sid attrs = do
  let oid = ObjectId (mNextObject m)
      h = ExternalHandle (mNextHandle m)
      delta = StateDelta
        [ DeltaCreateObjectFull oid (Map.fromList attrs) (Just sid) slot0
        , DeltaBindHandle h oid
        ]
  case publishDelta m delta of
    Left fault -> assertFailure ("bare publish fault: " ++ show fault)
    Right m' -> pure (h, m')

-- | A bare ML-DSA private row: class, key type, value, seed,
-- parameter set, and the session mark. No import validation runs.
mldsaBare :: [(AttributeType, AttributeValue)]
mldsaBare =
  [ (AttrClass, ValULong (mustClassId "CKO_PRIVATE_KEY"))
  , (AttrKeyType, ValULong (mustKeyTypeId "CKK_ML_DSA"))
  , (AttrToken, ValBool False)
  , (AttrValue, ValBytes (BS.replicate 64 0x11))
  , (AttrSeed, ValBytes (BS.replicate 32 0x22))
  , (AttrParameterSet, ValULong 44)
  , (AttrSensitive, ValBool True)
  , (AttrExtractable, ValBool False)
  ]

-- | A sensitive AES key copied with a changed CKA_VALUE (same length,
-- so no length conflict) is refused read-only.
caseCopyValueOverrideRefused :: IO ()
caseCopyValueOverrideRefused =
  copyPolicyRefused "aes-sensitive/value"
    (secretAes (BS.replicate 16 7)
      ++ [(AttrSensitive, ValBool True), (AttrExtractable, ValBool True)])
    [(AttrValue, ValBytes (BS.replicate 16 9))]

-- | An RSA private key copied with a changed private exponent or a
-- changed modulus is refused read-only.
caseCopyRsaComponentRefused :: IO ()
caseCopyRsaComponentRefused = do
  copyPolicyRefused "rsa-private/privexp"
    (privateRsaLegacy ++ [(AttrSensitive, ValBool True)])
    [(AttrPrivateExponent, ValBytes "forged-privexp")]
  copyPolicyRefused "rsa-private/modulus"
    (privateRsaLegacy ++ [(AttrSensitive, ValBool True)])
    [(AttrModulus, ValBytes "forged-modulus")]

-- | An EC private key copied with a changed CKA_VALUE is refused
-- read-only.
caseCopyEcComponentRefused :: IO ()
caseCopyEcComponentRefused =
  copyPolicyRefused "ec-private/value"
    (ecPrivLegacy ++ [(AttrSensitive, ValBool True)])
    [(AttrValue, ValBytes (BS.replicate 32 0x09))]

-- | A PQC private key copied with a changed CKA_SEED is refused
-- read-only.
caseCopyPqcComponentRefused :: IO ()
caseCopyPqcComponentRefused = do
  (sid, m0) <- openSession seeded
  (h, m1) <- publishBare m0 sid mldsaBare
  let nObjs = Map.size (mObjects m1)
      nHandles = Handles.size (mHandles m1)
  (rej, m2) <- runRejectFull m1
    (copyReq sid h [(AttrSeed, ValBytes (BS.replicate 32 0x33))])
  assertEqual "refused: mldsa/seed" CKR_ATTRIBUTE_READ_ONLY (rejCode rej)
  assertEqual "no handle emitted: mldsa/seed" [] (rejOutputs rej)
  assertEqual "empty delta: mldsa/seed" (StateDelta []) (rejDelta rej)
  assertEqual "object count unchanged: mldsa/seed" nObjs (Map.size (mObjects m2))
  assertEqual "handle count unchanged: mldsa/seed" nHandles (Handles.size (mHandles m2))

-- | An EC private key copied with relabelled EC_PARAMS (P-256 to
-- P-384) is refused read-only.
caseCopyEcParamsRelabelRefused :: IO ()
caseCopyEcParamsRelabelRefused =
  copyPolicyRefused "ec-private/params"
    (ecPrivLegacy ++ [(AttrSensitive, ValBool True)])
    [(AttrEcParams, ValBytes ecParamsP384b)]

-- | A key copied with a forged TRUSTED=true by a non-SO user is
-- refused with the set path's read-only code.
caseCopyTrustedForgedRefused :: IO ()
caseCopyTrustedForgedRefused = do
  (sid, m0) <- openSession seeded
  m1 <- loginAs m0 sid
  (pc, m2) <- runCommit m1 (createReq sid (secretAes (BS.replicate 16 7)))
  h <- commitHandle pc
  let nObjs = Map.size (mObjects m2)
      nHandles = Handles.size (mHandles m2)
  (rej, m3) <- runRejectFull m2
    (copyReq sid h [(AttrTrusted, ValBool True)])
  assertEqual "refused: trusted-forged" CKR_ATTRIBUTE_READ_ONLY (rejCode rej)
  assertEqual "no handle emitted: trusted-forged" [] (rejOutputs rej)
  assertEqual "empty delta: trusted-forged" (StateDelta []) (rejDelta rej)
  assertEqual "object count unchanged: trusted-forged" nObjs (Map.size (mObjects m3))
  assertEqual "handle count unchanged: trusted-forged" nHandles (Handles.size (mHandles m3))

-- | A TRUSTED source copied with an empty template by a non-SO user
-- is refused read-only: the copy would otherwise inherit TRUSTED.
caseCopyTrustedInheritedRefused :: IO ()
caseCopyTrustedInheritedRefused = do
  (sid, m0) <- openSession seeded
  mSO <- snd <$> runCommit m0 (soLoginReq sid)
  (pc, m1) <- runCommit mSO
    (createReq sid [classData, label "trusted-src", (AttrTrusted, ValBool True)])
  h <- commitHandle pc
  let mU = m1
        { mSessions = Map.adjust (\st -> st { ssLogin = LoginUser }) sid (mSessions m1) }
      nObjs = Map.size (mObjects mU)
      nHandles = Handles.size (mHandles mU)
  (rej, m2) <- runRejectFull mU (copyReq sid h [])
  assertEqual "refused: trusted-inherited" CKR_ATTRIBUTE_READ_ONLY (rejCode rej)
  assertEqual "no handle emitted: trusted-inherited" [] (rejOutputs rej)
  assertEqual "empty delta: trusted-inherited" (StateDelta []) (rejDelta rej)
  assertEqual "object count unchanged: trusted-inherited" nObjs (Map.size (mObjects m2))
  assertEqual "handle count unchanged: trusted-inherited" nHandles (Handles.size (mHandles m2))

-- | A signing key with ALWAYS_AUTHENTICATE=TRUE copied with FALSE is
-- refused read-only.
caseCopyAlwaysAuthenticateDropRefused :: IO ()
caseCopyAlwaysAuthenticateDropRefused =
  copyPolicyRefused "rsa-private/always-auth"
    (privateRsaLegacy
      ++ [ (AttrAlwaysAuthenticate, ValBool True), (AttrPrivate, ValBool True)
         , (AttrSign, ValBool True) ])
    [(AttrAlwaysAuthenticate, ValBool False)]

-- | A key whose ALLOWED_MECHANISMS lists one mechanism, copied with a
-- widened two-mechanism list, is refused read-only.
caseCopyAllowedMechanismsWidenRefused :: IO ()
caseCopyAllowedMechanismsWidenRefused =
  copyPolicyRefused "aes/allowed-widen"
    (secretAes (BS.replicate 16 7)
      ++ [(AttrAllowedMechanisms, ValBytes (BS.pack [1,2,3,4,5,6,7,8]))])
    [(AttrAllowedMechanisms, ValBytes (BS.pack [1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16]))]

-- | On a MODIFIABLE=false source, adding DECRYPT=TRUE by copy is
-- refused read-only, and the set path refuses it too.
caseCopyDecryptAddedRefused :: IO ()
caseCopyDecryptAddedRefused = do
  let src = secretAes (BS.replicate 16 7)
        ++ [(AttrModifiable, ValBool False), (AttrDecrypt, ValBool False)]
  copyPolicyRefused "aes-nonmod/decrypt" src [(AttrDecrypt, ValBool True)]
  (sid, m0) <- openSession seeded
  (pc, m1) <- runCommit m0 (createReq sid src)
  h <- commitHandle pc
  (code, _) <- runReject m1 (setReq sid h [(AttrDecrypt, ValBool True)])
  assertEqual "set decrypt on non-modifiable" CKR_ACTION_PROHIBITED code

-- | On a MODIFIABLE=false source, a non-exempt label change by copy
-- is refused read-only, and the set path refuses it too.
caseCopyNonModifiableRefused :: IO ()
caseCopyNonModifiableRefused = do
  let src = secretAes (BS.replicate 16 7)
        ++ [(AttrModifiable, ValBool False), label "a"]
  copyPolicyRefused "aes-nonmod/label" src [label "b"]
  (sid, m0) <- openSession seeded
  (pc, m1) <- runCommit m0 (createReq sid src)
  h <- commitHandle pc
  (code, _) <- runReject m1 (setReq sid h [label "b"])
  assertEqual "set label on non-modifiable" CKR_ACTION_PROHIBITED code

-- | Widening ALLOWED_MECHANISMS by copy is refused read-only: a
-- wrapping key (WRAP-only, DECRYPT denied, mechanisms pinned to
-- wrap) copied with a widened mechanism list plus DECRYPT is
-- refused, so no widened copy exists. This pins the widening
-- refusal only; other DECRYPT paths follow the shared policy.
caseCopyAllowedWidenRefused :: IO ()
caseCopyAllowedWidenRefused = do
  (sid, m0) <- openSession seeded
  let wrapKey = secretAes (BS.replicate 16 0xA1)
        ++ [ (AttrWrap, ValBool True)
           , (AttrDecrypt, ValBool False)
           , (AttrAllowedMechanisms, ValBytes (BS.pack [1,2,3,4,5,6,7,8]))
           , label "wrap-key"
           ]
      target = secretAes (BS.replicate 16 0xC3)
        ++ [ (AttrSensitive, ValBool True)
           , (AttrExtractable, ValBool True)
           , label "wrap-target"
           ]
  (pcW, m1) <- runCommit m0 (createReq sid wrapKey)
  hw <- commitHandle pcW
  (pcT, m2) <- runCommit m1 (createReq sid target)
  _ <- commitHandle pcT
  let nObjs = Map.size (mObjects m2)
      nHandles = Handles.size (mHandles m2)
  (rej, m3) <- runRejectFull m2 (copyReq sid hw
    [ (AttrAllowedMechanisms, ValBytes (BS.pack [9,10,11,12,13,14,15,16]))
    , (AttrDecrypt, ValBool True)
    , label "evil-copy"
    ])
  assertEqual "chain copy refused" CKR_ATTRIBUTE_READ_ONLY (rejCode rej)
  assertEqual "chain no handle" [] (rejOutputs rej)
  assertEqual "chain empty delta" (StateDelta []) (rejDelta rej)
  assertEqual "chain object count" nObjs (Map.size (mObjects m3))
  assertEqual "chain handle count" nHandles (Handles.size (mHandles m3))
  (pcF, _) <- runCommit m3 (findReq sid [label "evil-copy"])
  evil <- findHandles pcF
  assertEqual "no evil copy exists" [] evil

-- | Copy exemptions on a non-modifiable source: TOKEN, PRIVATE,
-- DESTROYABLE and COPYABLE-to-false still copy. MODIFIABLE may
-- only tighten on copy: false to true is refused read-only.
caseCopyExemptionsStillWork :: IO ()
caseCopyExemptionsStillWork = do
  (sid, m0) <- openSession seeded
  m1 <- loginAs m0 sid
  let src = [classData, label "nonmod-src", (AttrModifiable, ValBool False)]
  (pc, m2) <- runCommit m1 (createReq sid src)
  h <- commitHandle pc
  let okLeg name over check = do
        (pcC, m3) <- runCommit m2 (copyReq sid h over)
        assertEqual ("exemption copies: " ++ name) CKR_OK (pcCode pcC)
        h2 <- commitHandle pcC
        assertBool ("exemption fresh handle: " ++ name) (h2 /= h)
        ost <- mustResolve m3 h2
        check ost
  okLeg "token" [(AttrToken, ValBool True)] $ \ost ->
    assertEqual "token stored" (Just (ValBool True)) (Map.lookup AttrToken (osAttrs ost))
  okLeg "private" [(AttrPrivate, ValBool True)] $ \ost ->
    assertEqual "private stored" (Just (ValBool True)) (Map.lookup AttrPrivate (osAttrs ost))
  okLeg "destroyable" [(AttrDestroyable, ValBool False)] $ \ost ->
    assertEqual "destroyable stored" (Just (ValBool False)) (Map.lookup AttrDestroyable (osAttrs ost))
  okLeg "copyable" [(AttrCopyable, ValBool False)] $ \ost ->
    assertEqual "copyable stored" (Just (ValBool False)) (Map.lookup AttrCopyable (osAttrs ost))
  let nObjs = Map.size (mObjects m2)
      nHandles = Handles.size (mHandles m2)
  (rej, m3) <- runRejectFull m2 (copyReq sid h [(AttrModifiable, ValBool True)])
  assertEqual "modifiable loosen refused" CKR_ATTRIBUTE_READ_ONLY (rejCode rej)
  assertEqual "modifiable loosen no handle" [] (rejOutputs rej)
  assertEqual "modifiable loosen empty delta" (StateDelta []) (rejDelta rej)
  assertEqual "modifiable loosen objects" nObjs (Map.size (mObjects m3))
  assertEqual "modifiable loosen handles" nHandles (Handles.size (mHandles m3))

-- | Two-step MODIFIABLE bypass blocked: a non-modifiable wrapping
-- key copied with MODIFIABLE=TRUE is refused read-only, so no
-- loosened copy exists on which DECRYPT could then be set. Before
-- the fix the copy succeeded and DECRYPT set on the copy.
caseCopyModifiableLoosenTwoStepBlocked :: IO ()
caseCopyModifiableLoosenTwoStepBlocked = do
  (sid, m0) <- openSession seeded
  let src = secretAes (BS.replicate 16 0xA1)
        ++ [ (AttrModifiable, ValBool False)
           , (AttrWrap, ValBool True)
           , (AttrDecrypt, ValBool False)
           , label "wrap-nonmod"
           ]
  (pc, m1) <- runCommit m0 (createReq sid src)
  h <- commitHandle pc
  let nObjs = Map.size (mObjects m1)
      nHandles = Handles.size (mHandles m1)
  case planCall defaultRules m1
    (copyReq sid h [(AttrModifiable, ValBool True)]) of
    Reject rej -> do
      m2 <- case publishDelta m1 (rejDelta rej) of
        Left fault -> assertFailure ("rejection delta fault: " ++ show fault)
        Right m' -> pure m'
      assertEqual "loosen copy refused" CKR_ATTRIBUTE_READ_ONLY (rejCode rej)
      assertEqual "loosen no handle" [] (rejOutputs rej)
      assertEqual "loosen empty delta" (StateDelta []) (rejDelta rej)
      assertEqual "loosen objects" nObjs (Map.size (mObjects m2))
      assertEqual "loosen handles" nHandles (Handles.size (mHandles m2))
      (pcF, _) <- runCommit m2 (findReq sid [(AttrModifiable, ValBool True)])
      evil <- findHandles pcF
      assertEqual "no loosened copy exists" [] evil
      (pcL, _) <- runCommit m2 (findReq sid [label "wrap-nonmod"])
      only <- findHandles pcL
      assertEqual "only the source remains" [h] only
      (code, _) <- runReject m2 (setReq sid h [(AttrDecrypt, ValBool True)])
      assertEqual "source DECRYPT still refused" CKR_ACTION_PROHIBITED code
    Immediate pcC -> do
      mC <- case publishDelta m1 (pcDelta pcC) of
        Left fault -> assertFailure ("copy delta fault: " ++ show fault)
        Right m' -> pure m'
      h2 <- commitHandle pcC
      (pcS, _) <- runCommit mC (setReq sid h2 [(AttrDecrypt, ValBool True)])
      assertEqual "exploit: DECRYPT sets on loosened copy" CKR_OK (pcCode pcS)
      assertFailure "bypass: MODIFIABLE false->true copy allowed DECRYPT to be set"
    Execute _ _ -> assertFailure "expected immediate or reject for copy"

-- | A token key copied with TOKEN=FALSE succeeds as a session
-- object; the source stays a token object.
caseCopyTokenTrueToFalseWorks :: IO ()
caseCopyTokenTrueToFalseWorks = do
  (sid, m0) <- openSession seeded
  m1 <- loginAs m0 sid
  let src = filter ((/= AttrToken) . fst) (secretAes (BS.replicate 16 7))
        ++ [(AttrToken, ValBool True), label "tok-src"]
  (pc, m2) <- runCommit m1 (createReq sid src)
  h <- commitHandle pc
  (pcC, m3) <- runCommit m2
    (copyReq sid h [(AttrToken, ValBool False), label "sess-copy"])
  assertEqual "token to session copies" CKR_OK (pcCode pcC)
  h2 <- commitHandle pcC
  assertBool "fresh handle" (h2 /= h)
  dst <- mustResolve m3 h2
  assertEqual "copy is session"
    (Just (ValBool False)) (Map.lookup AttrToken (osAttrs dst))
  assertEqual "copy session-owned" (Just sid) (osOwner dst)
  srcOst <- mustResolve m3 h
  assertEqual "source still token"
    (Just (ValBool True)) (Map.lookup AttrToken (osAttrs srcOst))
  assertEqual "source token-owned" Nothing (osOwner srcOst)

-- | DESTROYABLE false to true on copy succeeds; the source is
-- unaffected.
caseCopyDestroyableFalseToTrueWorks :: IO ()
caseCopyDestroyableFalseToTrueWorks = do
  (sid, m0) <- openSession seeded
  let src = [classData, label "nodes-src", (AttrDestroyable, ValBool False)]
  (pc, m1) <- runCommit m0 (createReq sid src)
  h <- commitHandle pc
  (pcC, m2) <- runCommit m1 (copyReq sid h [(AttrDestroyable, ValBool True)])
  assertEqual "destroyable loosen copies" CKR_OK (pcCode pcC)
  h2 <- commitHandle pcC
  dst <- mustResolve m2 h2
  assertEqual "copy destroyable"
    (Just (ValBool True)) (Map.lookup AttrDestroyable (osAttrs dst))
  srcOst <- mustResolve m2 h
  assertEqual "source still not destroyable"
    (Just (ValBool False)) (Map.lookup AttrDestroyable (osAttrs srcOst))

-- | A MODIFIABLE=false data object copied with a new CKA_VALUE is
-- refused read-only: the data VALUE merge does not bypass the gate.
caseCopyDataValueNonModRefused :: IO ()
caseCopyDataValueNonModRefused =
  copyPolicyRefused "data-nonmod/value"
    [classData, label "d", (AttrModifiable, ValBool False), (AttrValue, ValBytes "old")]
    [(AttrValue, ValBytes "new")]

-- | A sealed private key copied with PRIVATE=FALSE is refused
-- read-only: a sealed object cannot be made public by copy.
caseCopySealedPrivateToPublicRefused :: IO ()
caseCopySealedPrivateToPublicRefused = do
  (sid, m0) <- openSession seeded
  m1 <- loginAs m0 sid
  let src = secretAes (BS.replicate 16 7)
        ++ [ (AttrSensitive, ValBool True)
           , (AttrExtractable, ValBool True)
           , (AttrPrivate, ValBool True)
           , label "sealed-priv"
           ]
  (pc, m2) <- runCommit m1 (createReq sid src)
  h <- commitHandle pc
  let nObjs = Map.size (mObjects m2)
      nHandles = Handles.size (mHandles m2)
  (rej, m3) <- runRejectFull m2 (copyReq sid h [(AttrPrivate, ValBool False)])
  assertEqual "sealed private refused" CKR_ATTRIBUTE_READ_ONLY (rejCode rej)
  assertEqual "sealed private no handle" [] (rejOutputs rej)
  assertEqual "sealed private empty delta" (StateDelta []) (rejDelta rej)
  assertEqual "sealed private objects" nObjs (Map.size (mObjects m3))
  assertEqual "sealed private handles" nHandles (Handles.size (mHandles m3))

-- | MODIFIABLE tightening on copy still works: true to false, and
-- same-value false, both copy.
caseCopyModifiableTightenStillWorks :: IO ()
caseCopyModifiableTightenStillWorks = do
  (sid, m0) <- openSession seeded
  let src = [classData, label "mod-src", (AttrModifiable, ValBool True)]
  (pc, m1) <- runCommit m0 (createReq sid src)
  h <- commitHandle pc
  (pcC, m2) <- runCommit m1 (copyReq sid h [(AttrModifiable, ValBool False)])
  assertEqual "modifiable tighten copies" CKR_OK (pcCode pcC)
  h2 <- commitHandle pcC
  dst <- mustResolve m2 h2
  assertEqual "tightened stored"
    (Just (ValBool False)) (Map.lookup AttrModifiable (osAttrs dst))
  (sidB, mB0) <- openSession seeded
  let srcB = [classData, label "nonmod-same", (AttrModifiable, ValBool False)]
  (pcB, mB1) <- runCommit mB0 (createReq sidB srcB)
  hB <- commitHandle pcB
  (pcBC, _) <- runCommit mB1 (copyReq sidB hB [(AttrModifiable, ValBool False)])
  assertEqual "modifiable same-value copies" CKR_OK (pcCode pcBC)

-- | A source with no stored MODIFIABLE flag copied with
-- MODIFIABLE=TRUE succeeds: the effective value already equals the
-- override, so the copy is a no-op on that flag.
caseCopyModifiableAbsentTrueWorks :: IO ()
caseCopyModifiableAbsentTrueWorks = do
  (sid, m0) <- openSession seeded
  let src = [classData, label "noflag-src"]
  (pc, m1) <- runCommit m0 (createReq sid src)
  h <- commitHandle pc
  srcOst <- mustResolve m1 h
  assertEqual "source stores no flag"
    Nothing (Map.lookup AttrModifiable (osAttrs srcOst))
  (pcC, m2) <- runCommit m1 (copyReq sid h [(AttrModifiable, ValBool True)])
  assertEqual "absent-flag true copies" CKR_OK (pcCode pcC)
  h2 <- commitHandle pcC
  dst <- mustResolve m2 h2
  assertEqual "copy stores true"
    (Just (ValBool True)) (Map.lookup AttrModifiable (osAttrs dst))

-- | One-way tightening by copy still works: SENSITIVE false-to-true
-- and EXTRACTABLE true-to-false.
caseCopyTighteningStillWorks :: IO ()
caseCopyTighteningStillWorks = do
  (sid, m0) <- openSession seeded
  (pcS, m1) <- runCommit m0
    (createReq sid (secretAes (BS.replicate 16 7) ++ [(AttrSensitive, ValBool False)]))
  hs <- commitHandle pcS
  (pcC1, m2) <- runCommit m1 (copyReq sid hs [(AttrSensitive, ValBool True)])
  assertEqual "sensitive tightens" CKR_OK (pcCode pcC1)
  (pcE, m3) <- runCommit m2
    (createReq sid (secretAes (BS.replicate 16 3) ++ [(AttrExtractable, ValBool True)]))
  he <- commitHandle pcE
  (pcC2, _) <- runCommit m3 (copyReq sid he [(AttrExtractable, ValBool False)])
  assertEqual "extractable tightens" CKR_OK (pcCode pcC2)

-- | Same-value overrides still copy where nothing is sealed:
-- MODULUS and EC_PARAMS echoing the stored bytes are no-ops, and so
-- is CKA_VALUE on an unsealed (non-sensitive, extractable) key.
-- Sealed components never take this path
-- ('caseCopySealedSameValueRefused').
caseCopySameValueStillWorks :: IO ()
caseCopySameValueStillWorks = do
  (sid, m0) <- openSession seeded
  let v = BS.replicate 16 7
  (pcO, m1) <- runCommit m0
    (createReq sid (secretAes v
      ++ [(AttrSensitive, ValBool False), (AttrExtractable, ValBool True)]))
  ho <- commitHandle pcO
  (pcC0, _) <- runCommit m1 (copyReq sid ho [(AttrValue, ValBytes v)])
  assertEqual "same value copies on an open key" CKR_OK (pcCode pcC0)
  (pcR, m2) <- runCommit m1 (createReq sid privateRsaLegacy)
  hr <- commitHandle pcR
  (pcC2, _) <- runCommit m2
    (copyReq sid hr [(AttrModulus, ValBytes "legacy-modulus")])
  assertEqual "same modulus copies" CKR_OK (pcCode pcC2)
  (pcE, m3) <- runCommit m2 (createReq sid ecPrivLegacy)
  he <- commitHandle pcE
  ostE <- mustResolve m3 he
  case Map.lookup AttrEcParams (osAttrs ostE) of
    Nothing -> assertFailure "ec params stored"
    Just pv -> do
      (pcC3, _) <- runCommit m3 (copyReq sid he [(AttrEcParams, pv)])
      assertEqual "same params copy" CKR_OK (pcCode pcC3)

-- | A sealed source copied with a same-value sealed component is
-- refused read-only: naming the value or seed of a sealed key must
-- not reveal whether the guess was right, so the same-value no-op
-- never applies to sealed components. No handle, no delta, and the
-- store is unchanged, under every seal state.
caseCopySealedSameValueRefused :: IO ()
caseCopySealedSameValueRefused = do
  let v = BS.replicate 16 7
  copyPolicyRefused "aes-sensitive/same-value"
    (secretAes v ++ [(AttrSensitive, ValBool True), (AttrExtractable, ValBool True)])
    [(AttrValue, ValBytes v)]
  copyPolicyRefused "aes-unextractable/same-value"
    (secretAes v ++ [(AttrSensitive, ValBool False), (AttrExtractable, ValBool False)])
    [(AttrValue, ValBytes v)]
  copyPolicyRefused "aes-legacy/same-value"
    (secretAes v)
    [(AttrValue, ValBytes v)]
  (sid, m0) <- openSession seeded
  (h, m1) <- publishBare m0 sid mldsaBare
  let nObjs = Map.size (mObjects m1)
      nHandles = Handles.size (mHandles m1)
  (rej, m2) <- runRejectFull m1
    (copyReq sid h [(AttrSeed, ValBytes (BS.replicate 32 0x22))])
  assertEqual "refused: mldsa/same-seed" CKR_ATTRIBUTE_READ_ONLY (rejCode rej)
  assertEqual "no handle emitted: mldsa/same-seed" [] (rejOutputs rej)
  assertEqual "empty delta: mldsa/same-seed" (StateDelta []) (rejDelta rej)
  assertEqual "object count unchanged: mldsa/same-seed"
    nObjs (Map.size (mObjects m2))
  assertEqual "handle count unchanged: mldsa/same-seed"
    nHandles (Handles.size (mHandles m2))

-- | Correct and wrong guesses about sealed material get provably
-- identical answers: the two rejections compare equal as whole
-- values (code, outputs, delta and reasons), so the copy path
-- cannot confirm a candidate value or seed.
caseCopySealedGuessIdentical :: IO ()
caseCopySealedGuessIdentical = do
  (sid, m0) <- openSession seeded
  let v = BS.replicate 16 7
      wrong = BS.replicate 16 9
  (pc, m1) <- runCommit m0
    (createReq sid (secretAes v ++ [(AttrSensitive, ValBool True)]))
  h <- commitHandle pc
  (rejHit, _) <- runRejectFull m1 (copyReq sid h [(AttrValue, ValBytes v)])
  (rejMiss, _) <- runRejectFull m1 (copyReq sid h [(AttrValue, ValBytes wrong)])
  assertEqual "correct and wrong value guesses answer identically" rejHit rejMiss
  (hP, m2) <- publishBare m1 sid mldsaBare
  let seed = BS.replicate 32 0x22
      seedWrong = BS.replicate 32 0x33
  (rejSeedHit, _) <- runRejectFull m2
    (copyReq sid hP [(AttrSeed, ValBytes seed)])
  (rejSeedMiss, _) <- runRejectFull m2
    (copyReq sid hP [(AttrSeed, ValBytes seedWrong)])
  assertEqual "correct and wrong seed guesses answer identically"
    rejSeedHit rejSeedMiss

-- | The flip-forcing arm fires on an inconsistent stored row: a
-- source claiming EXTRACTABLE=TRUE with NEVER_EXTRACTABLE=TRUE,
-- copied with EXTRACTABLE=FALSE, stores NEVER=FALSE on the copy.
caseCopyInconsistentNeverForcedFalse :: IO ()
caseCopyInconsistentNeverForcedFalse = do
  (sid, m0) <- openSession seeded
  let badRow = secretAes (BS.replicate 16 7)
        ++ [ (AttrExtractable, ValBool True)
           , (AttrNeverExtractable, ValBool True)
           ]
  (h, m1) <- publishBare m0 sid badRow
  (pcC, m2) <- runCommit m1 (copyReq sid h [(AttrExtractable, ValBool False)])
  assertEqual "inconsistent tighten copies" CKR_OK (pcCode pcC)
  h2 <- commitHandle pcC
  dst <- mustResolve m2 h2
  assertEqual "forced never-extractable"
    (Just (ValBool False)) (Map.lookup AttrNeverExtractable (osAttrs dst))
  assertEqual "tightened extractable"
    (Just (ValBool False)) (Map.lookup AttrExtractable (osAttrs dst))

caseSetAttrFlow :: IO ()
caseSetAttrFlow = do
  (sid, m0) <- openSession seeded
  (pc, m1) <- runCommit m0 (createReq sid [classData, label "old"])
  h <- commitHandle pc
  -- Label change commits and stores.
  (_, m2) <- runCommit m1 (setReq sid h [label "new"])
  case resolveHandle m2 h of
    Nothing -> assertFailure "handle lost after setattr"
    Just ost -> assertEqual "label changed"
      (Just (ValBytes "new")) (Map.lookup AttrLabel (osAttrs ost))
  -- CKA_TOKEN is fixed at creation; the current value is a no-op.
  (code, m3) <- runReject m2 (setReq sid h [(AttrToken, ValBool True)])
  assertEqual "promotion code" CKR_ATTRIBUTE_READ_ONLY code
  _ <- runCommit m3 (setReq sid h [(AttrToken, ValBool False)])
  case resolveHandle m3 h of
    Nothing -> assertFailure "handle lost after refused promotion"
    Just ost -> assertEqual "still a session object" (Just sid) (osOwner ost)

-- | CKA_SUBJECT of a public or private key may change after creation
-- (PKCS#11 v3.2 Tables 27 and 29, footnote 8). NSS sets it on the
-- private key it unwraps from a PKCS#12 file.
caseSetKeySubject :: IO ()
caseSetKeySubject = do
  (sid, m0) <- openSession seeded
  for_ (map mustClassId ["CKO_PUBLIC_KEY", "CKO_PRIVATE_KEY"]) $ \cls -> do
    (pc, m1) <- runCommit m0 (createReq sid $
      [ (AttrClass, ValULong cls), (AttrKeyType, ValULong (mustKeyTypeId "CKK_DH"))
      , (AttrPrivate, ValBool False), (AttrPrime, ValBytes (BS.replicate 256 0xc1))
      , (AttrBase, ValBytes (BS.singleton 2)), (AttrValue, ValBytes (BS.replicate 32 0x11)) ])
    h <- commitHandle pc
    (_, m2) <- runCommit m1 (setReq sid h [(AttrSubject, ValBytes "CN=x")])
    case resolveHandle m2 h of
      Nothing -> assertFailure "handle lost after setattr"
      Just ost -> assertEqual "subject changed"
        (Just (ValBytes "CN=x")) (Map.lookup AttrSubject (osAttrs ost))
  (pc, m1) <- runCommit m0 (createReq sid [classData, label "d"])
  h <- commitHandle pc
  (code, _) <- runReject m1 (setReq sid h [(AttrSubject, ValBytes "CN=x")])
  assertEqual "not a key" CKR_ATTRIBUTE_READ_ONLY code

caseSetAttrRatchets :: IO ()
caseSetAttrRatchets = do
  (sid, m0) <- openSession seeded
  (pc, m1) <- runCommit m0
    (createReq sid [classData, label "k", (AttrExtractable, ValBool True)])
  h <- commitHandle pc
  -- Extractable true->false ok, false->true refused.
  (_, m2) <- runCommit m1
    (setReq sid h [(AttrExtractable, ValBool False)])
  (codeE, _) <- runReject m2
    (setReq sid h [(AttrExtractable, ValBool True)])
  assertEqual "extractable escalation" CKR_ATTRIBUTE_READ_ONLY codeE
  -- Sensitive false->true ok, true->false refused.
  (_, m4) <- runCommit m2
    (setReq sid h [(AttrSensitive, ValBool True)])
  (codeS, _) <- runReject m4
    (setReq sid h [(AttrSensitive, ValBool False)])
  assertEqual "sensitive downgrade" CKR_ATTRIBUTE_READ_ONLY codeS
  -- The class is never mutable; the value of a data object is
  -- (PKCS#11 v3.2 table 20 has no limit there).
  (codeC, _) <- runReject m4 (setReq sid h [classData])
  assertEqual "class immutable" CKR_ATTRIBUTE_READ_ONLY codeC
  (pcV, _) <- runCommit m4 (setReq sid h [(AttrValue, ValBytes "x")])
  assertEqual "data value" CKR_OK (pcCode pcV)
  -- Mixed valid+invalid is atomic: nothing changes.
  (codeM, m5) <- runReject m4
    (setReq sid h [label "changed", classData])
  assertEqual "mixed code" CKR_ATTRIBUTE_READ_ONLY codeM
  case resolveHandle m5 h of
    Nothing -> assertFailure "handle lost after mixed refuse"
    Just ost -> assertEqual "label kept" (Just (ValBytes "k"))
      (Map.lookup AttrLabel (osAttrs ost))

caseCopyableGate :: IO ()
caseCopyableGate = do
  (sid, m0) <- openSession seeded
  (pc, m1) <- runCommit m0
    (createReq sid [classData, label "nc", (AttrCopyable, ValBool False)])
  h <- commitHandle pc
  (code, _) <- runReject m1 (copyReq sid h [label "copy"])
  assertEqual "non-copyable copy" CKR_ACTION_PROHIBITED code
  (pc2, m2) <- runCommit m1
    (createReq sid [classData, label "c", (AttrCopyable, ValBool True)])
  h2 <- commitHandle pc2
  (pcC, _) <- runCommit m2 (copyReq sid h2 [])
  assertEqual "copyable copy" CKR_OK (pcCode pcC)

caseDestroyableGate :: IO ()
caseDestroyableGate = do
  (sid, m0) <- openSession seeded
  (pc, m1) <- runCommit m0
    (createReq sid [classData, label "nd", (AttrDestroyable, ValBool False)])
  h <- commitHandle pc
  (code, m2) <- runReject m1 (destroyReq sid h)
  assertEqual "non-destroyable destroy" CKR_ACTION_PROHIBITED code
  case resolveHandle m2 h of
    Nothing -> assertFailure "refused destroy killed the object"
    Just _ -> pure ()
  (pc2, m3) <- runCommit m2
    (createReq sid [classData, label "d", (AttrDestroyable, ValBool True)])
  h2 <- commitHandle pc2
  (pcD, _) <- runCommit m3 (destroyReq sid h2)
  assertEqual "destroyable destroy" CKR_OK (pcCode pcD)

-- | COPYABLE and DESTROYABLE only ratchet true->false. From an
-- absent flag (read as true): setting false commits, setting true
-- again is refused, and the gated action is then prohibited. From an
-- explicit false: setting true is refused.
caseCopyDestroyRatchets :: IO ()
caseCopyDestroyRatchets = mapM_ one
  [ (AttrCopyable, \sid h -> copyReq sid h [])
  , (AttrDestroyable, destroyReq)
  ]
  where
    one (flag, act) = do
      (sid, m0) <- openSession seeded
      (pc, m1) <- runCommit m0 (createReq sid [classData, label "ratchet"])
      h <- commitHandle pc
      (pcOff, m2) <- runCommit m1 (setReq sid h [(flag, ValBool False)])
      assertEqual (show flag ++ " absent -> false") CKR_OK (pcCode pcOff)
      (codeOn, m3) <- runReject m2 (setReq sid h [(flag, ValBool True)])
      assertEqual (show flag ++ " false -> true refused")
        CKR_ATTRIBUTE_READ_ONLY codeOn
      (codeAct, _) <- runReject m3 (act sid h)
      assertEqual (show flag ++ " action prohibited") CKR_ACTION_PROHIBITED codeAct
      (pcX, m4) <- runCommit m0
        (createReq sid [classData, label "explicit", (flag, ValBool False)])
      hx <- commitHandle pcX
      (codeX, _) <- runReject m4 (setReq sid hx [(flag, ValBool True)])
      assertEqual (show flag ++ " explicit false -> true refused")
        CKR_ATTRIBUTE_READ_ONLY codeX

caseSecretImportCoherence :: IO ()
caseSecretImportCoherence = do
  (sid, m0) <- openSession seeded
  let key16 = BC8.pack (replicate 16 'k')
  -- Matching VALUE_LEN imports.
  (pcOk, m1) <- runCommit m0
    (createReq sid (secretAes key16 ++ [(AttrValueLen, ValULong 16)]))
  assertEqual "matching import" CKR_OK (pcCode pcOk)
  -- Mismatched VALUE_LEN refuses.
  (codeM, _) <- runReject m1
    (createReq sid (secretAes key16 ++ [(AttrValueLen, ValULong 17)]))
  assertEqual "mismatch code" CKR_TEMPLATE_INCONSISTENT codeM
  -- Absurd VALUE_LEN refuses.
  (codeA, _) <- runReject m1
    (createReq sid (secretAes key16 ++ [(AttrValueLen, ValULong maxBound)]))
  assertEqual "absurd code" CKR_TEMPLATE_INCONSISTENT codeA
  -- Short AES value refuses.
  (codeS, _) <- runReject m1
    (createReq sid (secretAes (BC8.pack (replicate 15 'k'))))
  assertEqual "short AES code" CKR_ATTRIBUTE_VALUE_INVALID codeS
  -- Omitted VALUE_LEN stamps the derived length.
  (pcS, m2) <- runCommit m1 (createReq sid (secretAes key16))
  h <- commitHandle pcS
  case resolveHandle m2 h of
    Nothing -> assertFailure "imported handle lost"
    Just ost -> assertEqual "stamped length" (Just (ValULong 16))
      (Map.lookup AttrValueLen (osAttrs ost))

caseCertCreate :: IO ()
caseCertCreate = do
  (sid, m0) <- openSession seeded
  let tmpl =
        [ (AttrClass, ValULong (mustClassId "CKO_CERTIFICATE"))
        , (AttrCertificateType, ValULong 0)
        , (AttrValue, ValBytes "der")
        , (AttrSubject, ValBytes "cn")
        , (AttrId, ValBytes "id")
        , (AttrToken, ValBool False)
        , (AttrPublicKeyInfo, ValBytes "spki")
        ]
  (pc, m1) <- runCommit m0 (createReq sid tmpl)
  assertEqual "cert import" CKR_OK (pcCode pc)
  h <- commitHandle pc
  case resolveHandle m1 h of
    Nothing -> assertFailure "cert handle lost"
    Just ost -> assertEqual "cert stored verbatim"
      (Map.fromList tmpl) (osAttrs ost)

-- ---------------------------------------------------------------------------
-- Common storage-object attributes: absent means the enforced default
-- ---------------------------------------------------------------------------

-- | A sensitive import mints explicit import history: the omitted
-- extractable defaults false and every origin row reads false.
caseCreateStampsKeyAttrs :: IO ()
caseCreateStampsKeyAttrs = do
  (sid, m0) <- openSession seeded
  (pc, m1) <- runCommit m0
    (createReq sid (secretAes (BS.replicate 16 5) ++ [(AttrSensitive, ValBool True)]))
  h <- commitHandle pc
  Just ost <- pure (resolveHandle m1 h)
  assertEqual "sensitive" (Just (ValBool True)) (Map.lookup AttrSensitive (osAttrs ost))
  assertEqual "extractable" (Just (ValBool False)) (Map.lookup AttrExtractable (osAttrs ost))
  assertEqual "always-sensitive" (Just (ValBool False)) (Map.lookup AttrAlwaysSensitive (osAttrs ost))
  assertEqual "never-extractable" (Just (ValBool False)) (Map.lookup AttrNeverExtractable (osAttrs ost))
  assertEqual "local" (Just (ValBool False)) (Map.lookup AttrLocal (osAttrs ost))
  assertEqual "key-gen mechanism"
    (Just (ValULong maxBound)) (Map.lookup AttrKeyGenMechanism (osAttrs ost))

-- | Creation stamping covers every key class: public imports take
-- the public rows plus origin with no history, private and secret
-- imports take defaulted protection plus false history, explicit
-- flags never forge history, and data objects own no key rows.
caseCreateStampsEveryClass :: IO ()
caseCreateStampsEveryClass = do
  (sid, m0) <- openSession seeded
  (pcPub, m1) <- runCommit m0 (createReq sid publicRsa)
  hPub <- commitHandle pcPub
  Just pubOst <- pure (resolveHandle m1 hPub)
  assertEqual "public sensitive" (Just (ValBool False)) (Map.lookup AttrSensitive (osAttrs pubOst))
  assertEqual "public extractable" (Just (ValBool True)) (Map.lookup AttrExtractable (osAttrs pubOst))
  assertEqual "public local" (Just (ValBool False)) (Map.lookup AttrLocal (osAttrs pubOst))
  assertEqual "public key-gen mechanism"
    (Just (ValULong maxBound)) (Map.lookup AttrKeyGenMechanism (osAttrs pubOst))
  assertEqual "public always-sensitive absent" Nothing
    (Map.lookup AttrAlwaysSensitive (osAttrs pubOst))
  assertEqual "public never-extractable absent" Nothing
    (Map.lookup AttrNeverExtractable (osAttrs pubOst))
  (pcPriv, m2) <- runCommit m1 (createReq sid privateRsaLegacy)
  hPriv <- commitHandle pcPriv
  Just privOst <- pure (resolveHandle m2 hPriv)
  assertImportHistory "private" (osAttrs privOst) False False
  (pcSec, m3) <- runCommit m2 (createReq sid (secretAes (BS.replicate 16 7)))
  hSec <- commitHandle pcSec
  Just secOst <- pure (resolveHandle m3 hSec)
  assertImportHistory "secret" (osAttrs secOst) False False
  (pcExp, m4) <- runCommit m3
    (createReq sid (secretAes (BS.replicate 16 9) ++ [(AttrSensitive, ValBool True), (AttrExtractable, ValBool True)]))
  hExp <- commitHandle pcExp
  Just expOst <- pure (resolveHandle m4 hExp)
  assertImportHistory "explicit" (osAttrs expOst) True True
  (pcData, m5) <- runCommit m4 (createReq sid [classData, label "plain"])
  hData <- commitHandle pcData
  Just dataOst <- pure (resolveHandle m5 hData)
  mapM_ (\t -> assertEqual ("data absent " ++ show t) Nothing (Map.lookup t (osAttrs dataOst)))
    [AttrSensitive, AttrExtractable, AttrAlwaysSensitive, AttrNeverExtractable, AttrLocal, AttrKeyGenMechanism]
  where
    assertImportHistory tag attrs sens ext = do
      assertEqual (tag ++ " sensitive") (Just (ValBool sens)) (Map.lookup AttrSensitive attrs)
      assertEqual (tag ++ " extractable") (Just (ValBool ext)) (Map.lookup AttrExtractable attrs)
      assertEqual (tag ++ " always-sensitive") (Just (ValBool False))
        (Map.lookup AttrAlwaysSensitive attrs)
      assertEqual (tag ++ " never-extractable") (Just (ValBool False))
        (Map.lookup AttrNeverExtractable attrs)
      assertEqual (tag ++ " local") (Just (ValBool False)) (Map.lookup AttrLocal attrs)
      assertEqual (tag ++ " key-gen mechanism")
        (Just (ValULong maxBound)) (Map.lookup AttrKeyGenMechanism attrs)
