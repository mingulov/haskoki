{- | OperationTests Admission: init legality, gates and grants.
-}
{-# LANGUAGE OverloadedStrings #-}
module OperationTests.Admission
  ( caseGcmInit
  , caseCcmInit
  , casePairVsConflict
  , caseInitLegality
  , caseInitKeyPolicy
  , caseMechParamCode
  , caseKeyHandleCode
  , caseGate
  , caseHasAuthPendingOp
  , caseSecondPendingInitRefused
  , caseCancelDropsPendingAuth
  , caseGrantTwoKey
  ) where

import qualified Data.ByteString as BS
import qualified Data.Map.Strict as Map
import Test.Tasty.HUnit
  ( assertBool
  , assertEqual
  , assertFailure
  )

import Haskoki.Attribute (AttributeType (..), AttributeValue (..))
import Haskoki.Bytes (u64be)
import Haskoki.Model
  ( Model (..)
  , ObjectState (..)
  , SessionState (..)
  )
import Haskoki.Operation
  ( CipherSpec (..)
  , DataGate (..)
  , InitArgs (..)
  , InitOutcome (..)
  , KeyPolicy (..)
  , OpAuth (..)
  , OpEnv (..)
  , RecoverSpec (..)
  , SlotCommon
  , SlotKind (..)
  , StepDeny (..)
  , StepOutcome (..)
  , activeSlots
  , cancelDropsPendingAuth
  , cancelOps
  , commonAuth
  , emptySessionOps
  , gateDataCall
  , hasAuthPendingOp
  , hasSingleAuthPendingOp
  , initDualOperation
  , initOperation
  , mkSlotCommon
  , setCommonAuth
  , slotAuth
  )
import Haskoki.Operation.Cipher (planCipherUpdate)
import Haskoki.Recipe.Ccm (encodeCcmParams)
import Haskoki.Registry
  ( MechanismId (..)
  , Operation (..)
  , mkCapabilities
  )
import Haskoki.Session (SessionLogin (..))
import Haskoki.Types
  ( ExternalHandle (..)
  , ObjectId (..)
  , ReturnCode (..)
  , SessionId (..)
  )
import TestSession (testSession)
import OperationTests.Fixtures

aesCcmMech :: MechanismId
aesCcmMech = MechanismId 0x1088

rsaGenMech :: MechanismId
rsaGenMech = MechanismId 0x0

unknownMech :: MechanismId
unknownMech = MechanismId 0x9999

gcmArgs :: InitArgs
gcmArgs = InitArgs
  { iaOp = OpEncrypt
  , iaMech = aesGcmMech
  , iaParams = u64be 16 <> u64be 12 <> "0123456789ab" <> "AD"
  , iaKey = Just aesKey
  , iaCipher = Just (CipherSpec 1 False)
  , iaRecover = Nothing
  }

caseGcmInit :: IO ()
caseGcmInit = do
  let env = testEnv { oeCaps = mkCapabilities [(aesGcmMech, OpEncrypt)] }
      (ops1, out1) = initOperation env emptySessionOps testSession gcmArgs
  assertEqual "gcm init code" CKR_OK (ioCode out1)
  assertEqual "one active slot" [SlotEncrypt] (activeSlots ops1)
  let badArgs = gcmArgs { iaParams = "nope" }
      (_, outBad) = initOperation env emptySessionOps testSession badArgs
  -- PKCS#11 v3.1 section 5.1.6: a malformed mechanism parameter is
  -- CKR_MECHANISM_PARAM_INVALID, not the generic CKR_ARGUMENTS_BAD.
  assertEqual "gcm bad params code" CKR_MECHANISM_PARAM_INVALID (ioCode outBad)

ccmArgs :: InitArgs
ccmArgs = InitArgs
  { iaOp = OpEncrypt
  , iaMech = aesCcmMech
  , iaParams = encodeCcmParams "0123456789ab" "AD" 8 16
  , iaKey = Just aesKey
  , iaCipher = Just (CipherSpec 1 False)
  , iaRecover = Nothing
  }

caseCcmInit :: IO ()
caseCcmInit = do
  let env = testEnv { oeCaps = mkCapabilities [(aesCcmMech, OpEncrypt)] }
      (ops1, out1) = initOperation env emptySessionOps testSession ccmArgs
  assertEqual "ccm init code" CKR_OK (ioCode out1)
  assertEqual "one active slot" [SlotEncrypt] (activeSlots ops1)
  let badNonce = ccmArgs
        { iaParams = encodeCcmParams "0123456789abcdef" "AD" 8 16 }
      (_, outNonce) = initOperation env emptySessionOps testSession badNonce
  assertEqual "ccm bad nonce code"
    CKR_MECHANISM_PARAM_INVALID (ioCode outNonce)
  let badTag = ccmArgs { iaParams = encodeCcmParams "0123456789ab" "AD" 2 16 }
      (_, outTag) = initOperation env emptySessionOps testSession badTag
  assertEqual "ccm bad tag code"
    CKR_MECHANISM_PARAM_INVALID (ioCode outTag)

-- ---------------------------------------------------------------------------
-- Acceptance 1: pair permitted, same-kind conflict rejected
-- ---------------------------------------------------------------------------

casePairVsConflict :: IO ()
casePairVsConflict = do
  let (ops1, out1) = initOperation testEnv emptySessionOps testSession digestArgs
  assertEqual "digest init code" CKR_OK (ioCode out1)
  assertEqual "one active slot" [SlotDigest] (activeSlots ops1)
  -- A conflicting same-kind init is rejected; the first slot survives.
  let (ops2, out2) = initOperation testEnv ops1 testSession digestArgs
  assertEqual "second digest init conflicts" CKR_OPERATION_ACTIVE (ioCode out2)
  assertEqual "conflict keeps the first slot" [SlotDigest] (activeSlots ops2)
  -- A source-legal digest/encrypt pair coexists in one session.
  let (ops3, out3) = initOperation testEnv ops2 testSession encryptArgs
  assertEqual "encrypt init code" CKR_OK (ioCode out3)
  assertEqual "pair coexists" [SlotDigest, SlotEncrypt] (activeSlots ops3)
  -- And the encrypt side conflicts with itself too.
  let (ops4, out4) = initOperation testEnv ops3 testSession encryptArgs
  assertEqual "second encrypt conflicts" CKR_OPERATION_ACTIVE (ioCode out4)
  assertEqual "pair survives" [SlotDigest, SlotEncrypt] (activeSlots ops4)

-- ---------------------------------------------------------------------------
-- Init legality: source routes, engine capabilities, operation set
-- ---------------------------------------------------------------------------

caseInitLegality :: IO ()
caseInitLegality = do
  let badMech = digestArgs { iaMech = unknownMech }
      (_, o1) = initOperation testEnv emptySessionOps testSession badMech
  assertEqual "unknown mechanism" CKR_MECHANISM_INVALID (ioCode o1)
  let catalogOnly = digestArgs { iaMech = rsaGenMech, iaOp = OpGenerateKeyPair }
      (_, o2) = initOperation testEnv emptySessionOps testSession catalogOnly
  assertEqual "catalog-only row never executes" CKR_MECHANISM_INVALID (ioCode o2)
  -- HMAC/Sign is source-backed in the curated registry, but this
  -- engine reports no HMAC capability: no silent fallback.
  let noCaps = InitArgs OpSign hmacMech BS.empty
        (Just aesKey { kpPermits = [OpSign] }) Nothing Nothing
      (_, o3) = initOperation testEnv emptySessionOps testSession noCaps
  assertEqual "engine capability miss" CKR_MECHANISM_INVALID (ioCode o3)
  -- Wrap is outside the classic set entirely.
  let nonClassic = encryptArgs { iaOp = OpWrap }
      (_, o4) = initOperation testEnv emptySessionOps testSession nonClassic
  assertEqual "non-classic op rejected" CKR_MECHANISM_INVALID (ioCode o4)
  assertEqual "nothing activated" [] (activeSlots emptySessionOps)

-- ---------------------------------------------------------------------------
-- Init key policy: shape, handles, visibility, permission, auth marking
-- ---------------------------------------------------------------------------

caseInitKeyPolicy :: IO ()
caseInitKeyPolicy = do
  -- Keyed op without a key.
  let (_, k1) = initOperation testEnv emptySessionOps testSession
        (encryptArgs { iaKey = Nothing })
  assertEqual "key required" CKR_ARGUMENTS_BAD (ioCode k1)
  -- Unkeyed op with a key.
  let (_, k2) = initOperation testEnv emptySessionOps testSession
        (digestArgs { iaKey = Just aesKey })
  assertEqual "digest takes no key" CKR_ARGUMENTS_BAD (ioCode k2)
  -- Cipher op without a cipher spec.
  let (_, k3) = initOperation testEnv emptySessionOps testSession
        (encryptArgs { iaCipher = Nothing })
  assertEqual "cipher spec required" CKR_ARGUMENTS_BAD (ioCode k3)
  -- HMAC carries no SignRecover route: route miss, not a shape error.
  let noRoute = InitArgs OpSignRecover hmacMech BS.empty
        (Just aesKey { kpPermits = [OpSignRecover] }) Nothing Nothing
      (_, k4) = initOperation testEnv emptySessionOps testSession noRoute
  assertEqual "recover route miss" CKR_MECHANISM_INVALID (ioCode k4)
  -- A recover-capable (test-local) mechanism without a recover spec.
  let recNoSpec = InitArgs OpSignRecover recMech BS.empty
        (Just aesKey { kpPermits = [OpSignRecover] }) Nothing Nothing
      (_, k4b) = initOperation recEnv emptySessionOps testSession recNoSpec
  assertEqual "recover spec required" CKR_ARGUMENTS_BAD (ioCode k4b)
  -- ... and the recover init with a spec.
  let recOk = recNoSpec { iaRecover = Just (RecoverSpec 64 32) }
      (ops4c, k4c) = initOperation recEnv emptySessionOps testSession recOk
  assertEqual "recover init ok" CKR_OK (ioCode k4c)
  assertEqual "recover takes the sign slot" [SlotSign] (activeSlots ops4c)
  -- Unknown handle.
  let badHandle = encryptArgs
        { iaKey = Just aesKey { kpHandle = ExternalHandle 99 } }
      (_, k5) = initOperation testEnv emptySessionOps testSession badHandle
  -- PKCS#11 v3.1 section 5.1.6 (CKR_KEY_HANDLE_INVALID: "The specified
  -- key handle is not valid"); C_EncryptInit (5.8.1) lists
  -- CKR_KEY_HANDLE_INVALID, never CKR_OBJECT_HANDLE_INVALID.
  assertEqual "bad handle" CKR_KEY_HANDLE_INVALID (ioCode k5)
  -- Key does not permit the requested op.
  let wrongPermits = encryptArgs
        { iaKey = Just aesKey { kpPermits = [OpDecrypt] } }
      (_, k6) = initOperation testEnv emptySessionOps testSession wrongPermits
  assertEqual "usage refused" CKR_KEY_FUNCTION_NOT_PERMITTED (ioCode k6)
  -- Private key invisible to a public session reads as an invalid handle.
  let privModel = modelWithKey
        { mObjects = Map.adjust
            (\ost -> ost { osAttrs = Map.insert AttrPrivate (ValBool True) (osAttrs ost) })
            (ObjectId 9) (mObjects modelWithKey)
        }
      privEnv = testEnv { oeModel = privModel }
      (_, k7) = initOperation privEnv emptySessionOps testSession encryptArgs
  -- Same code as an unknown handle (section 5.1.6), so the refusal is
  -- no existence oracle for private keys.
  assertEqual "private key hidden from public" CKR_KEY_HANDLE_INVALID (ioCode k7)
  -- Always-authenticate key: public session cannot even init.
  let authKey = encryptArgs
        { iaKey = Just aesKey { kpAlwaysAuth = True } }
      (_, k8) = initOperation testEnv emptySessionOps testSession authKey
  assertEqual "always-auth needs a login" CKR_USER_NOT_LOGGED_IN (ioCode k8)
  -- ... while a user login marks the slot auth-pending.
  let logged = testSession { ssLogin = LoginUser }
      (ops9, k9) = initOperation testEnv emptySessionOps logged authKey
  assertEqual "user login inits" CKR_OK (ioCode k9)
  assertEqual "slot marked pending" (Just AuthPending) (slotAuth ops9 SlotEncrypt)

-- ---------------------------------------------------------------------------
-- Refusal codes at init: mechanism parameter and key handle
-- ---------------------------------------------------------------------------

-- | Mechanisms whose init requires a parameter (the cipher, OAEP,
-- ChaCha20, GMAC and HOTP guards, plus the GCM AEAD guard).
oaepMech, chachaMech, chachaPolyMech, gmacMech, hotpMech :: MechanismId
oaepMech = MechanismId 0x9
chachaMech = MechanismId 0x1226
chachaPolyMech = MechanismId 0x4021
gmacMech = MechanismId 0x108E
hotpMech = MechanismId 0x291

refusalEnv :: OpEnv
refusalEnv = testEnv
  { oeCaps = mkCapabilities
      [ (aesCbcMech, OpEncrypt), (aesCbcMech, OpDecrypt)
      , (aesGcmMech, OpEncrypt)
      , (oaepMech, OpEncrypt), (oaepMech, OpDecrypt)
      , (chachaMech, OpEncrypt), (chachaPolyMech, OpEncrypt)
      , (gmacMech, OpSign), (gmacMech, OpVerify)
      , (hotpMech, OpSign), (hotpMech, OpVerify)
      , (hmacMech, OpSign), (hmacMech, OpVerify)
      ]
  }

refusalInit :: OpEnv -> SessionState -> InitArgs -> ReturnCode
refusalInit env st args = ioCode (snd (initOperation env emptySessionOps st args))

-- | PKCS#11 v3.1 section 5.1.6: CKR_MECHANISM_PARAM_INVALID is "Invalid
-- parameters were supplied to the mechanism specified to the
-- cryptographic operation"; CKR_ARGUMENTS_BAD is the generic code for
-- inappropriate function arguments. A NULL (empty) or wrong-length
-- pParameter for a mechanism that requires one is the former. The
-- handle is unknown, so a parameter the guard accepts reaches key
-- resolution instead (the acceptance control).
caseMechParamCode :: IO ()
caseMechParamCode = do
  let ghost op = Just (KeyPolicy (ExternalHandle 999) [op] False)
      run op mech params shape =
        refusalInit refusalEnv testSession (InitArgs op mech params (ghost op) shape Nothing)
      blk = Just (CipherSpec 16 False)
      rsa = Just (CipherSpec 256 False)
      strm = Just (CipherSpec 1 False)
      mpi = CKR_MECHANISM_PARAM_INVALID
  assertEqual "AES-CBC encrypt NULL iv" mpi (run OpEncrypt aesCbcMech BS.empty blk)
  assertEqual "AES-CBC decrypt NULL iv" mpi (run OpDecrypt aesCbcMech BS.empty blk)
  assertEqual "AES-CBC wrong-length iv" mpi
    (run OpEncrypt aesCbcMech (BS.replicate 8 0) blk)
  assertEqual "AES-GCM NULL params" mpi (run OpEncrypt aesGcmMech BS.empty strm)
  assertEqual "RSA-OAEP encrypt NULL params" mpi (run OpEncrypt oaepMech BS.empty rsa)
  assertEqual "RSA-OAEP decrypt NULL params" mpi (run OpDecrypt oaepMech BS.empty rsa)
  assertEqual "RSA-OAEP wrong-length params" mpi
    (run OpEncrypt oaepMech (BS.replicate 15 0) rsa)
  assertEqual "ChaCha20 NULL params" mpi (run OpEncrypt chachaMech BS.empty strm)
  assertEqual "ChaCha20 wrong-length params" mpi
    (run OpEncrypt chachaMech (BS.replicate 7 0) strm)
  assertEqual "ChaCha20-Poly1305 NULL params" mpi
    (run OpEncrypt chachaPolyMech BS.empty strm)
  assertEqual "GMAC sign NULL params" mpi (run OpSign gmacMech BS.empty Nothing)
  assertEqual "GMAC verify NULL params" mpi (run OpVerify gmacMech BS.empty Nothing)
  assertEqual "GMAC wrong-length params" mpi
    (run OpSign gmacMech (BS.replicate 7 0) Nothing)
  assertEqual "HOTP sign NULL params" mpi (run OpSign hotpMech BS.empty Nothing)
  assertEqual "HOTP verify NULL params" mpi (run OpVerify hotpMech BS.empty Nothing)
  assertEqual "HOTP wrong-length params" mpi (run OpSign hotpMech "x" Nothing)
  -- Acceptance control: a well-formed IV passes the parameter guard.
  assertEqual "AES-CBC valid iv reaches key resolution" CKR_KEY_HANDLE_INVALID
    (run OpEncrypt aesCbcMech (BS.replicate 16 0) blk)
  -- Function-argument faults are not mechanism parameters: they stay
  -- CKR_ARGUMENTS_BAD (a NULL pMechanism is pinned natively in
  -- tests/c/consumer_errors.c).
  assertEqual "missing key stays ARGUMENTS_BAD" CKR_ARGUMENTS_BAD
    (refusalInit refusalEnv testSession
      (InitArgs OpEncrypt aesCbcMech (BS.replicate 16 0) Nothing blk Nothing))
  assertEqual "missing cipher spec stays ARGUMENTS_BAD" CKR_ARGUMENTS_BAD
    (run OpEncrypt aesCbcMech (BS.replicate 16 0) Nothing)

-- | PKCS#11 v3.1 section 5.1.6: CKR_KEY_HANDLE_INVALID is "The
-- specified key handle is not valid"; the return lists of
-- C_EncryptInit (5.8.1), C_DecryptInit (5.10.1), C_SignInit (5.13.1)
-- and C_VerifyInit (5.15.1) carry it and not CKR_OBJECT_HANDLE_INVALID.
-- Unknown, stale (destroyed or regenerated) and invisible handles all
-- refuse with it, matching the derive path's base-key refusal.
caseKeyHandleCode :: IO ()
caseKeyHandleCode = do
  let khi = CKR_KEY_HANDLE_INVALID
      ghost op = Just (KeyPolicy (ExternalHandle 99) [op] False)
      cbc op = InitArgs op aesCbcMech (BS.replicate 16 0) (ghost op)
        (Just (CipherSpec 16 False)) Nothing
      mac op = InitArgs op hmacMech BS.empty (ghost op) Nothing Nothing
      run = refusalInit refusalEnv testSession
  assertEqual "encrypt unknown handle" khi (run (cbc OpEncrypt))
  assertEqual "decrypt unknown handle" khi (run (cbc OpDecrypt))
  assertEqual "sign unknown handle" khi (run (mac OpSign))
  assertEqual "verify unknown handle" khi (run (mac OpVerify))
  -- Destroyed: the binding outlives the object.
  let destroyed = refusalEnv { oeModel = modelWithKey { mObjects = Map.empty } }
  assertEqual "encrypt destroyed key" khi
    (refusalInit destroyed testSession encryptArgs)
  -- Invisible: indistinguishable from unknown.
  let hidden = refusalEnv
        { oeModel = modelWithKey
            { mObjects = Map.adjust
                (\o -> o { osAttrs = Map.insert AttrPrivate (ValBool True) (osAttrs o) })
                (ObjectId 9) (mObjects modelWithKey) } }
  assertEqual "encrypt invisible key" khi
    (refusalInit hidden testSession encryptArgs)
  -- Control: the live key still initializes.
  assertEqual "encrypt live key" CKR_OK
    (refusalInit refusalEnv testSession encryptArgs)

-- ---------------------------------------------------------------------------
-- Context gate: consumed only at the first data call
-- ---------------------------------------------------------------------------

plainCommon :: SlotCommon
plainCommon = mkSlotCommon sha256Mech OpDigest Nothing BS.empty AuthNone

caseGate :: IO ()
caseGate = do
  -- Pending + grant: consumed, session returns to plain user login.
  let pending = setCommonAuth AuthPending plainCommon
      granted = testSession { ssLogin = LoginContextUser }
  case gateDataCall granted pending of
    GateOk st' sc' -> do
      assertEqual "grant consumed" LoginUser (ssLogin st')
      assertEqual "slot satisfied" AuthSatisfied (commonAuth sc')
    GateDeny d -> assertFailure ("expected consume, got " ++ show d)
  -- Pending without a grant: denied AND the slot must terminate, so a
  -- late grant finds nothing to spend on.
  case gateDataCall testSession pending of
    GateDeny d ->
      assertEqual "late/missing grant code" CKR_USER_NOT_LOGGED_IN (sdCode d)
    GateOk _ _ -> assertFailure "expected deny without a grant"
  -- A held grant passes unmarked slots by, unconsumed.
  case gateDataCall granted plainCommon of
    GateOk st' _ -> assertEqual "grant held" LoginContextUser (ssLogin st')
    GateDeny d -> assertFailure ("expected pass, got " ++ show d)
  -- Satisfied slots proceed under a plain user login.
  let satisfied = setCommonAuth AuthSatisfied plainCommon
      logged = testSession { ssLogin = LoginUser }
  case gateDataCall logged satisfied of
    GateOk _ sc' -> assertEqual "stays satisfied" AuthSatisfied (commonAuth sc')
    GateDeny d -> assertFailure ("expected proceed, got " ++ show d)

-- | Context-grant eligibility over live slots: only an
-- always-authenticate slot still awaiting its first data call
-- qualifies - idle sessions, plain digests, satisfied slots, and
-- unrelated active slots do not. Dual cipher sides count (the
-- digest side is unkeyed and never gated). Admission needs exactly
-- one: the grant binds by uniqueness, so two simultaneously
-- pending slots take no grant until all but one end.
caseHasAuthPendingOp :: IO ()
caseHasAuthPendingOp = do
  let logged = testSession { ssLogin = LoginUser }
      granted = testSession { ssLogin = LoginContextUser }
      authArgs = encryptArgs { iaKey = Just aesKey { kpAlwaysAuth = True } }
      authDecArgs = decryptArgs { iaKey = Just aesKey { kpAlwaysAuth = True } }
  assertBool "idle has nothing pending" (not (hasAuthPendingOp emptySessionOps))
  assertBool "idle has no single pending" (not (hasSingleAuthPendingOp emptySessionOps))
  let (opsDigest, _) = initOperation testEnv emptySessionOps testSession digestArgs
  assertBool "plain digest is not eligible" (not (hasAuthPendingOp opsDigest))
  let (ops0, i0) = initOperation testEnv emptySessionOps logged authArgs
  assertEqual "pending init ok" CKR_OK (ioCode i0)
  assertBool "pending slot is eligible" (hasAuthPendingOp ops0)
  assertBool "one pending slot binds" (hasSingleAuthPendingOp ops0)
  -- A second pending slot breaks uniqueness: something is pending,
  -- but no single operation binds.
  let (opsPair, iP) = initOperation testEnv ops0 logged authDecArgs
  assertEqual "pair init ok" CKR_OK (ioCode iP)
  assertBool "pair has pending work" (hasAuthPendingOp opsPair)
  assertBool "pair binds nothing" (not (hasSingleAuthPendingOp opsPair))
  -- A consumed grant leaves a satisfied slot: no longer eligible.
  let (ops1, _, u1) = planCipherUpdate ops0 granted SlotEncrypt "part-1" Nothing
  assertEqual "first update ok" CKR_OK (soCode u1)
  assertEqual "slot satisfied" (Just AuthSatisfied) (slotAuth ops1 SlotEncrypt)
  assertBool "consumed slot is not eligible" (not (hasAuthPendingOp ops1))
  -- The dual's pending cipher side qualifies; a plain dual does not.
  let (opsDual, iD) = initDualOperation testEnv emptySessionOps logged
        digestArgs authArgs
  assertEqual "dual init ok" CKR_OK (ioCode iD)
  assertBool "pending dual cipher side is eligible" (hasAuthPendingOp opsDual)
  assertBool "dual binds singly" (hasSingleAuthPendingOp opsDual)
  let (opsPlain, _) = initDualOperation testEnv emptySessionOps testSession
        digestArgs encryptArgs
  assertBool "plain dual is not eligible" (not (hasAuthPendingOp opsPlain))

-- | A second always-authenticate init while a context grant is
-- outstanding refuses: the grant binds by uniqueness to the
-- already-pending operation, so no later operation can steal it. A
-- plain init still admits, and pairing two pending operations
-- without a grant still admits (admission, not init, refuses the
-- ambiguous pair).
caseSecondPendingInitRefused :: IO ()
caseSecondPendingInitRefused = do
  let logged = testSession { ssLogin = LoginUser }
      authArgs = encryptArgs { iaKey = Just aesKey { kpAlwaysAuth = True } }
      authDecArgs = decryptArgs { iaKey = Just aesKey { kpAlwaysAuth = True } }
      (ops0, i0) = initOperation testEnv emptySessionOps logged authArgs
  assertEqual "first pending init ok" CKR_OK (ioCode i0)
  let granted = testSession { ssLogin = LoginContextUser, ssOps = ops0 }
      (opsR, oRefused) = initOperation testEnv ops0 granted authDecArgs
  assertEqual "second pending init refused" CKR_OPERATION_ACTIVE (ioCode oRefused)
  assertEqual "refused init changes nothing" ops0 opsR
  let (opsP, oPlain) = initOperation testEnv ops0 granted digestArgs
  assertEqual "plain init admits under grant" CKR_OK (ioCode oPlain)
  assertEqual "digest joins the pending slot" [SlotDigest, SlotEncrypt] (activeSlots opsP)
  let (_, oPair) = initOperation testEnv ops0 logged authDecArgs
  assertEqual "ungranted pair admits" CKR_OK (ioCode oPair)

-- | Cancel drops the grant exactly when it drops a pending
-- always-authenticate slot: cancelling everything, or the pending
-- slot's class, kills the grant; cancelling an idle selection, an
-- unrelated live slot, or either side of a pending dual (one
-- operation) behaves accordingly.
caseCancelDropsPendingAuth :: IO ()
caseCancelDropsPendingAuth = do
  let logged = testSession { ssLogin = LoginUser }
      authArgs = encryptArgs { iaKey = Just aesKey { kpAlwaysAuth = True } }
      (ops0, _) = initOperation testEnv emptySessionOps logged authArgs
      (opsBoth, _) = initOperation testEnv ops0 testSession digestArgs
  assertBool "no flags keep the pending grant"
    (not (cancelDropsPendingAuth 0 ops0))
  assertBool "cancel-all drops the pending grant"
    (cancelDropsPendingAuth 0x7f00 ops0)
  assertBool "cancel-encrypt drops the pending grant"
    (cancelDropsPendingAuth 0x100 ops0)
  assertBool "cancel-digest keeps the pending grant"
    (not (cancelDropsPendingAuth 0x400 opsBoth))
  assertBool "cancel-idle keeps the pending grant"
    (not (cancelDropsPendingAuth 0x800 ops0))
  assertBool "idle cancel drops nothing"
    (not (cancelDropsPendingAuth 0 emptySessionOps))
  let (opsDigest, _) = initOperation testEnv emptySessionOps testSession digestArgs
  assertBool "plain cancel drops nothing"
    (not (cancelDropsPendingAuth 0 opsDigest))
  -- Either cancelled dual side ends the one dual operation.
  let (opsDual, _) = initDualOperation testEnv emptySessionOps logged
        digestArgs authArgs
  assertBool "dual digest-side cancel drops the pending grant"
    (cancelDropsPendingAuth 0x400 opsDual)
  assertBool "dual cipher-side cancel drops the pending grant"
    (cancelDropsPendingAuth 0x100 opsDual)
  assertBool "dual unrelated cancel keeps the pending grant"
    (not (cancelDropsPendingAuth 0x800 opsDual))
  -- The verdict agrees with the resulting slots.
  assertBool "verdict matches surviving pending slot"
    (hasAuthPendingOp (cancelOps 0x400 opsBoth))
  assertBool "verdict matches dropped pending slot"
    (not (hasAuthPendingOp (cancelOps 0x100 opsBoth)))

-- | A grant spent on one key/operation never authorizes the next:
-- the first data call consumes it, and the following pending slot
-- - a second key, or another session - denies grantless and
-- terminates. Simultaneously pending slots take no grant at all
-- (binding by uniqueness, pinned at admission level); sequential
-- reuse is the defect this gate shape closes.
caseGrantTwoKey :: IO ()
caseGrantTwoKey = do
  let granted = testSession { ssLogin = LoginContextUser }
      otherSession = testSession { ssId = SessionId 2, ssLogin = LoginUser }
      pendingFor oid = mkSlotCommon hmacMech OpSign (Just oid) mempty AuthPending
  -- The grant spends on the first pending slot's first data call.
  (st1, sc1) <- case gateDataCall granted (pendingFor (ObjectId 9)) of
    GateOk st' sc' -> do
      assertEqual "grant consumed" LoginUser (ssLogin st')
      assertEqual "slot satisfied" AuthSatisfied (commonAuth sc')
      pure (st', sc')
    GateDeny d -> assertFailure ("expected consume, got " ++ show d)
  assertEqual "consumed common stays satisfied" AuthSatisfied (commonAuth sc1)
  -- The next pending key on the same session denies grantless and
  -- must terminate, so no later grant can revive it.
  case gateDataCall st1 (pendingFor (ObjectId 10)) of
    GateDeny d ->
      assertEqual "next key code" CKR_USER_NOT_LOGGED_IN (sdCode d)
    GateOk _ _ -> assertFailure "spent grant authorized the next key"
  -- Another session never observes this session's grant.
  case gateDataCall otherSession (pendingFor (ObjectId 9)) of
    GateDeny d ->
      assertEqual "other session code" CKR_USER_NOT_LOGGED_IN (sdCode d)
    GateOk _ _ -> assertFailure "grant crossed sessions"

-- ---------------------------------------------------------------------------
-- Digest sequencing and dispositions
-- ---------------------------------------------------------------------------
