{- | Checked call-work construction (pure).

A 'CallWork' is one executable call unit - the submitting session,
the guarding reservation, and the effect the runner executes -
validated as a triple before anything runs it. 'checkedCallWork'
is the only checked constructor: it validates step presence,
step/session identity, the function/slot family, and effect
compatibility, in that order, reporting the first failure as a
typed 'WorkMismatch'.
Hand-built fixtures predate pinned steps: they construct through
the unchecked test-only 'mkFixtureCallWork' and submit through
the fixture entrypoint ('Haskoki.Runtime.Async.startFixtureJob'),
never through normal submission. Normal submission never
content-fallbacks: a missing
step is a hard 'WorkUnstepped', never a guessed coherence.

This is a pure leaf over the domain types ('Haskoki.Outcome',
'Haskoki.Request', 'Haskoki.Operation.State',
'Haskoki.Operation.Effect', 'Haskoki.Model', 'Haskoki.Types').
It never imports the async runtime or any effect interpreter; the
boundaries that enforce it ('Haskoki.Runtime.Async',
'Haskoki.Runtime.Detached', the FFI submit legs) depend on it,
never the reverse.
-}
module Haskoki.CallWork
  ( CallWork
  , WorkMismatch (..)
  , checkedCallWork
  , callFunctionSlot
  , callFunctionEffect
  , callWorkSession
  , callWorkReservation
  , callWorkEffect
  , mkFixtureCallWork
  , CallFamily (..)
  , callFunctionFamily
  , callWorkFamily
  ) where

import Haskoki.Model (SessionState (..))
import Haskoki.Operation.Effect (CryptoEffect (..))
import Haskoki.Operation.State (CipherDir (..), SlotKind (..))
import Haskoki.Outcome (CryptoStep (..), EffectRequest (..), Reservation (..))
import Haskoki.Request (FunctionId (..))
import Haskoki.Types (SessionId)

-- | Why a (session, reservation, effect) triple is not executable
-- call work. Check order (first failure reports): step presence,
-- then step/session identity, then the function/slot family, then
-- effect compatibility.
data WorkMismatch
  = -- | The reservation pins no step: nothing to validate the
    -- triple against. Normal submission refuses; hand-built
    -- fixtures construct through 'mkFixtureCallWork' and submit
    -- through the fixture entrypoint.
    WorkUnstepped
  | -- | The step's session disagrees with the submitting session:
    -- @(want, got)@, the submitting session first.
    WorkSessionMismatch !SessionId !SessionId
  | -- | The pinned function/slot pair disagrees: either the
    -- function has no finishing leg or the slot is not the leg it
    -- runs over.
    WorkFunctionSlotMismatch !FunctionId !SlotKind
  | -- | The pinned function cannot consume the planned effect.
    WorkEffectMismatch !FunctionId !CryptoEffect
  deriving (Eq, Show)

-- | Checked call work: the constructor is private, so checked
-- values only ever come from 'checkedCallWork', while
-- 'mkFixtureCallWork' builds unchecked test-only values. Read
-- through the accessors below; the record fields stay internal.
data CallWork = CallWork
  { cwSession :: !SessionId
  , cwReservation :: !Reservation
  , cwEffect :: !EffectRequest
  } deriving (Eq, Show)

-- | The submitting session behind checked call work.
callWorkSession :: CallWork -> SessionId
callWorkSession = cwSession

-- | The guarding reservation behind checked call work.
callWorkReservation :: CallWork -> Reservation
callWorkReservation = cwReservation

-- | The executable effect behind checked call work.
callWorkEffect :: CallWork -> EffectRequest
callWorkEffect = cwEffect

-- | The call-effect shape behind one planned effect: the classifier
-- 'callFunctionEffect' matches on. Key-management shapes share one
-- bucket: none ever pairs with a call step (key work finishes
-- through 'Haskoki.Operation.KeyManagement.finishWork', never a
-- call finisher).
data CallEffectShape
  = ShapeDigest
  | ShapeDigestInit
  | ShapeDigestFeed
  | ShapeDigestConsume
  | ShapeHmacStart
  | ShapeHmacFeed
  | ShapeHmacSign
  | ShapeHmacVerify
  | ShapeCipher !CipherDir
  | ShapeSign
  | ShapeVerify
  | ShapeSignRecover
  | ShapeVerifyRecover
  | ShapeMsgCipher !CipherDir
  | ShapeMsgSign
  | ShapeMsgVerify
  | ShapeKeyMgmt
  deriving (Eq, Show)

-- | Classify one planned effect. Exhaustive over 'CryptoEffect' (no
-- wildcard): a new constructor breaks the build here, forcing an
-- explicit call-coherence verdict.
effectShape :: CryptoEffect -> CallEffectShape
effectShape fx = case fx of
  FxDigest _ _ -> ShapeDigest
  FxMuGen {} -> ShapeDigest
  FxDigestInit _ -> ShapeDigestInit
  FxDigestFeed _ _ -> ShapeDigestFeed
  FxDigestConsume _ -> ShapeDigestConsume
  FxHmacStart {} -> ShapeHmacStart
  FxHmacFeed _ _ -> ShapeHmacFeed
  FxHmacSign _ -> ShapeHmacSign
  FxHmacVerify {} -> ShapeHmacVerify
  FxCipher dir _ _ _ _ -> ShapeCipher dir
  FxSign {} -> ShapeSign
  FxVerify {} -> ShapeVerify
  FxSignRecover {} -> ShapeSignRecover
  FxVerifyRecover {} -> ShapeVerifyRecover
  FxMessageCipher dir _ _ _ _ _ -> ShapeMsgCipher dir
  FxMessageSign {} -> ShapeMsgSign
  FxMessageVerify {} -> ShapeMsgVerify
  FxGenerateKey {} -> ShapeKeyMgmt
  FxWrap {} -> ShapeKeyMgmt
  FxUnwrap {} -> ShapeKeyMgmt
  FxAuthWrap {} -> ShapeKeyMgmt
  FxAuthUnwrap {} -> ShapeKeyMgmt
  FxDerive {} -> ShapeKeyMgmt
  FxDeriveMulti {} -> ShapeKeyMgmt
  FxKemEncaps {} -> ShapeKeyMgmt
  FxKemDecaps {} -> ShapeKeyMgmt

-- | The slot a finishing function runs over, if it has a finishing
-- leg. Mirrors 'Haskoki.Transition.runFinisher' arm for arm: the
-- Just-set pin in @TransitionSpec@ fails if either table drifts.
-- Exhaustive over 'FunctionId' (no wildcard): a new function
-- breaks the build here, forcing an explicit slot verdict.
callFunctionSlot :: FunctionId -> Maybe SlotKind
callFunctionSlot fid = case fid of
  F_Digest -> Just SlotDigest
  F_DigestInit -> Just SlotDigest
  F_DigestUpdate -> Just SlotDigest
  F_DigestFinal -> Just SlotDigest
  F_Sign -> Just SlotSign
  F_SignUpdate -> Just SlotSign
  F_SignFinal -> Just SlotSign
  F_SignRecover -> Just SlotSign
  F_Verify -> Just SlotVerify
  F_VerifyUpdate -> Just SlotVerify
  F_VerifyFinal -> Just SlotVerify
  F_VerifySignature -> Just SlotVerify
  F_VerifySignatureUpdate -> Just SlotVerify
  F_VerifySignatureFinal -> Just SlotVerify
  F_VerifyRecover -> Just SlotVerify
  F_Encrypt -> Just SlotEncrypt
  F_EncryptUpdate -> Just SlotEncrypt
  F_EncryptFinal -> Just SlotEncrypt
  F_Decrypt -> Just SlotDecrypt
  F_DecryptUpdate -> Just SlotDecrypt
  F_DecryptFinal -> Just SlotDecrypt
  F_EncryptMessage -> Just SlotEncrypt
  F_DecryptMessage -> Just SlotDecrypt
  F_SignMessage -> Just SlotSign
  F_VerifyMessage -> Just SlotVerify
  F_EncryptMessageNext -> Just SlotEncrypt
  F_DecryptMessageNext -> Just SlotDecrypt
  F_SignMessageNext -> Just SlotSign
  F_VerifyMessageNext -> Just SlotVerify
  -- Functions without a finishing leg map to 'Nothing' (no
  -- wildcard): a new constructor breaks the build here, forcing
  -- an explicit arm choice, exactly as in 'runFinisher'.
  F_GetInfo -> Nothing
  F_GetSlotList -> Nothing
  F_GetSessionInfo -> Nothing
  F_OpenSession -> Nothing
  F_CloseSession -> Nothing
  F_Login -> Nothing
  F_Logout -> Nothing
  F_SignInit -> Nothing
  F_SignRecoverInit -> Nothing
  F_CreateObject -> Nothing
  F_DestroyObject -> Nothing
  F_CopyObject -> Nothing
  F_FindObjects -> Nothing
  F_GetAttributeValue -> Nothing
  F_GetObjectSize -> Nothing
  F_SetAttributeValue -> Nothing
  F_VerifyInit -> Nothing
  F_VerifyRecoverInit -> Nothing
  F_VerifySignatureInit -> Nothing
  F_EncryptInit -> Nothing
  F_DecryptInit -> Nothing
  F_MessageEncryptInit -> Nothing
  F_MessageDecryptInit -> Nothing
  F_MessageSignInit -> Nothing
  F_MessageVerifyInit -> Nothing
  F_EncryptMessageBegin -> Nothing
  F_DecryptMessageBegin -> Nothing
  F_SignMessageBegin -> Nothing
  F_VerifyMessageBegin -> Nothing
  F_MessageEncryptFinal -> Nothing
  F_MessageDecryptFinal -> Nothing
  F_MessageSignFinal -> Nothing
  F_MessageVerifyFinal -> Nothing
  F_SessionCancel -> Nothing
  F_InitToken -> Nothing
  F_InitPIN -> Nothing
  F_SetPIN -> Nothing
  F_GenerateKey -> Nothing
  F_GenerateKeyPair -> Nothing
  F_DeriveKey -> Nothing
  F_WrapKey -> Nothing
  F_UnwrapKey -> Nothing
  F_WrapKeyAuthenticated -> Nothing
  F_UnwrapKeyAuthenticated -> Nothing
  F_EncapsulateKey -> Nothing
  F_DecapsulateKey -> Nothing
  F_DigestEncryptUpdate -> Nothing
  F_DecryptDigestUpdate -> Nothing
  F_SignEncryptUpdate -> Nothing
  F_DecryptVerifyUpdate -> Nothing

-- | Whether a finishing function accepts one planned effect: the
-- exact per-function shape sets the planners emit (the producing
-- planner per arm: 'Haskoki.Operation.Digest',
-- 'Haskoki.Operation.Signature', 'Haskoki.Operation.Cipher',
-- 'Haskoki.Operation.Message', and the decoded-init arm for
-- digest allocation). Cipher directions pin exactly (encrypt
-- legs take 'DirEncrypt' only, decrypt legs 'DirDecrypt'
-- only - 'withCipherSlot' guarantees the planner side);
-- key-management shapes pair with nothing. Exhaustive over
-- 'FunctionId' (no wildcard); effect coverage is forced
-- through 'effectShape'.
callFunctionEffect :: FunctionId -> CryptoEffect -> Bool
callFunctionEffect fid fx =
  let shape = effectShape fx
  in case fid of
    F_Digest -> shape == ShapeDigest
    F_DigestInit -> shape == ShapeDigestInit
    F_DigestUpdate -> shape == ShapeDigestFeed
    F_DigestFinal -> shape == ShapeDigest || shape == ShapeDigestConsume
    F_Sign -> shape == ShapeSign
    F_SignUpdate -> shape == ShapeHmacStart || shape == ShapeHmacFeed
    F_SignFinal -> shape == ShapeSign || shape == ShapeHmacSign
    F_SignRecover -> shape == ShapeSignRecover
    F_Verify -> shape == ShapeVerify
    F_VerifyUpdate -> shape == ShapeHmacStart || shape == ShapeHmacFeed
    F_VerifyFinal -> shape == ShapeVerify || shape == ShapeHmacVerify
    F_VerifySignature -> shape == ShapeVerify
    F_VerifySignatureUpdate -> shape == ShapeHmacStart || shape == ShapeHmacFeed
    F_VerifySignatureFinal -> shape == ShapeVerify || shape == ShapeHmacVerify
    F_VerifyRecover -> shape == ShapeVerifyRecover
    F_Encrypt -> shape == ShapeCipher DirEncrypt
    F_EncryptUpdate -> shape == ShapeCipher DirEncrypt
    F_EncryptFinal -> shape == ShapeCipher DirEncrypt
    F_Decrypt -> shape == ShapeCipher DirDecrypt
    F_DecryptUpdate -> shape == ShapeCipher DirDecrypt
    F_DecryptFinal -> shape == ShapeCipher DirDecrypt
    F_EncryptMessage -> shape == ShapeMsgCipher DirEncrypt
    F_DecryptMessage -> shape == ShapeMsgCipher DirDecrypt
    F_SignMessage -> shape == ShapeMsgSign
    F_VerifyMessage -> shape == ShapeMsgVerify
    F_EncryptMessageNext -> shape == ShapeMsgCipher DirEncrypt
    F_DecryptMessageNext -> shape == ShapeMsgCipher DirDecrypt
    F_SignMessageNext -> shape == ShapeMsgSign
    F_VerifyMessageNext -> shape == ShapeMsgVerify
    -- Functions without a finishing leg accept nothing (no
    -- wildcard): a new constructor breaks the build here,
    -- forcing an explicit arm choice.
    F_GetInfo -> False
    F_GetSlotList -> False
    F_GetSessionInfo -> False
    F_OpenSession -> False
    F_CloseSession -> False
    F_Login -> False
    F_Logout -> False
    F_SignInit -> False
    F_SignRecoverInit -> False
    F_CreateObject -> False
    F_DestroyObject -> False
    F_CopyObject -> False
    F_FindObjects -> False
    F_GetAttributeValue -> False
    F_GetObjectSize -> False
    F_SetAttributeValue -> False
    F_VerifyInit -> False
    F_VerifyRecoverInit -> False
    F_VerifySignatureInit -> False
    F_EncryptInit -> False
    F_DecryptInit -> False
    F_MessageEncryptInit -> False
    F_MessageDecryptInit -> False
    F_MessageSignInit -> False
    F_MessageVerifyInit -> False
    F_EncryptMessageBegin -> False
    F_DecryptMessageBegin -> False
    F_SignMessageBegin -> False
    F_VerifyMessageBegin -> False
    F_MessageEncryptFinal -> False
    F_MessageDecryptFinal -> False
    F_MessageSignFinal -> False
    F_MessageVerifyFinal -> False
    F_SessionCancel -> False
    F_InitToken -> False
    F_InitPIN -> False
    F_SetPIN -> False
    F_GenerateKey -> False
    F_GenerateKeyPair -> False
    F_DeriveKey -> False
    F_WrapKey -> False
    F_UnwrapKey -> False
    F_WrapKeyAuthenticated -> False
    F_UnwrapKeyAuthenticated -> False
    F_EncapsulateKey -> False
    F_DecapsulateKey -> False
    F_DigestEncryptUpdate -> False
    F_DecryptDigestUpdate -> False
    F_SignEncryptUpdate -> False
    F_DecryptVerifyUpdate -> False

-- | Check one (submitting session, reservation, effect) triple into
-- executable call work: the step must exist, its session must be
-- the submitting session, its function/slot pair must agree, and
-- the pinned function must accept the planned effect. The first
-- failure reports; see 'WorkMismatch' for the order.
checkedCallWork :: SessionId -> Reservation -> EffectRequest -> Either WorkMismatch CallWork
checkedCallWork sid res eff = case resStep res of
  Nothing -> Left WorkUnstepped
  Just step -> case eff of
    EffectCrypto fx
      | ssId (csSession step) /= sid ->
          Left (WorkSessionMismatch sid (ssId (csSession step)))
      | callFunctionSlot (csFunction step) /= Just (csKind step) ->
          Left (WorkFunctionSlotMismatch (csFunction step) (csKind step))
      | not (callFunctionEffect (csFunction step) fx) ->
          Left (WorkEffectMismatch (csFunction step) fx)
      | otherwise -> Right (CallWork sid res eff)

-- | INTERNAL TEST-ONLY: build call work without checking. Hand-built
-- fixtures predate pinned steps; they construct here and submit
-- through the fixture submit entrypoint. Normal submission
-- never calls this: production triples come from 'checkedCallWork'.
mkFixtureCallWork :: SessionId -> Reservation -> EffectRequest -> CallWork
mkFixtureCallWork sid res eff = CallWork sid res eff

-- | The serving family of a finishing function: the outer
-- 'Haskoki.Runtime.Async.JobFunction' coherence relation groups by
-- this. Sign and digest families serve async jobs; every other
-- function (cipher, verify, message-cipher, legless) pairs with no
-- outer function.
data CallFamily = FamilySign | FamilyDigest | FamilyOther
  deriving (Eq, Show)

-- | The serving family of one function. Exhaustive over
-- 'FunctionId' (no wildcard): a new constructor breaks the build
-- here, forcing an explicit family verdict, exactly as in
-- 'callFunctionSlot'. The table is deliberately asymmetric:
-- 'F_DigestInit' and 'F_DigestUpdate' share the digest family while
-- 'F_SignInit' and 'F_SignUpdate' stay 'FamilyOther'. Only 'F_Sign'
-- and 'F_Digest' submit jobs, so the Init\/Update rows never pair
-- either way and the asymmetry is unobservable.
callFunctionFamily :: FunctionId -> CallFamily
callFunctionFamily fid = case fid of
  F_Sign -> FamilySign
  F_SignFinal -> FamilySign
  F_SignRecover -> FamilySign
  F_SignMessage -> FamilySign
  F_SignMessageNext -> FamilySign
  F_Digest -> FamilyDigest
  F_DigestInit -> FamilyDigest
  F_DigestUpdate -> FamilyDigest
  F_DigestFinal -> FamilyDigest
  F_Verify -> FamilyOther
  F_VerifyFinal -> FamilyOther
  F_VerifySignature -> FamilyOther
  F_VerifySignatureFinal -> FamilyOther
  F_VerifyRecover -> FamilyOther
  F_Encrypt -> FamilyOther
  F_EncryptUpdate -> FamilyOther
  F_EncryptFinal -> FamilyOther
  F_Decrypt -> FamilyOther
  F_DecryptUpdate -> FamilyOther
  F_DecryptFinal -> FamilyOther
  F_EncryptMessage -> FamilyOther
  F_DecryptMessage -> FamilyOther
  F_VerifyMessage -> FamilyOther
  F_EncryptMessageNext -> FamilyOther
  F_DecryptMessageNext -> FamilyOther
  F_VerifyMessageNext -> FamilyOther
  F_GetInfo -> FamilyOther
  F_GetSlotList -> FamilyOther
  F_GetSessionInfo -> FamilyOther
  F_OpenSession -> FamilyOther
  F_CloseSession -> FamilyOther
  F_Login -> FamilyOther
  F_Logout -> FamilyOther
  F_SignInit -> FamilyOther
  F_SignRecoverInit -> FamilyOther
  F_CreateObject -> FamilyOther
  F_DestroyObject -> FamilyOther
  F_CopyObject -> FamilyOther
  F_FindObjects -> FamilyOther
  F_GetAttributeValue -> FamilyOther
  F_GetObjectSize -> FamilyOther
  F_SetAttributeValue -> FamilyOther
  F_SignUpdate -> FamilyOther
  F_VerifyInit -> FamilyOther
  F_VerifyRecoverInit -> FamilyOther
  F_VerifyUpdate -> FamilyOther
  F_VerifySignatureInit -> FamilyOther
  F_VerifySignatureUpdate -> FamilyOther
  F_EncryptInit -> FamilyOther
  F_DecryptInit -> FamilyOther
  F_MessageEncryptInit -> FamilyOther
  F_MessageDecryptInit -> FamilyOther
  F_MessageSignInit -> FamilyOther
  F_MessageVerifyInit -> FamilyOther
  F_EncryptMessageBegin -> FamilyOther
  F_DecryptMessageBegin -> FamilyOther
  F_SignMessageBegin -> FamilyOther
  F_VerifyMessageBegin -> FamilyOther
  F_MessageEncryptFinal -> FamilyOther
  F_MessageDecryptFinal -> FamilyOther
  F_MessageSignFinal -> FamilyOther
  F_MessageVerifyFinal -> FamilyOther
  F_SessionCancel -> FamilyOther
  F_InitToken -> FamilyOther
  F_InitPIN -> FamilyOther
  F_SetPIN -> FamilyOther
  F_GenerateKey -> FamilyOther
  F_GenerateKeyPair -> FamilyOther
  F_DeriveKey -> FamilyOther
  F_WrapKey -> FamilyOther
  F_UnwrapKey -> FamilyOther
  F_WrapKeyAuthenticated -> FamilyOther
  F_UnwrapKeyAuthenticated -> FamilyOther
  F_EncapsulateKey -> FamilyOther
  F_DecapsulateKey -> FamilyOther
  F_DigestEncryptUpdate -> FamilyOther
  F_DecryptDigestUpdate -> FamilyOther
  F_SignEncryptUpdate -> FamilyOther
  F_DecryptVerifyUpdate -> FamilyOther

-- | The serving family of checked call work: the pinned step's
-- function family, or 'FamilyOther' for unstepped fixture work
-- (which normal submission refuses before this is ever consulted).
callWorkFamily :: CallWork -> CallFamily
callWorkFamily w = case resStep (callWorkReservation w) of
  Nothing -> FamilyOther
  Just step -> callFunctionFamily (csFunction step)
