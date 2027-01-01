{-# LANGUAGE OrPatterns #-}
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

This is pure and it never imports the async runtime or any effect interpreter; the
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
  , callWorkReservation
  , callWorkEffect
  , mkFixtureCallWork
  , callWorkSlot
  , runFinisher
  ) where

import Haskoki.Model (SessionState (..))
import Haskoki.Operation
  ( CipherDir (..)
  , CryptoEffect (..)
  , CryptoResult
  , MsgFamily (..)
  , SessionOps
  , SlotKind (..)
  , StepOutcome
  )
import Haskoki.Operation.Cipher (finishCipher, finishCipherUpdate)
import Haskoki.Operation.Digest (finishDigest, finishDigestFeed, finishDigestInit)
import Haskoki.Operation.Message (finishMessage)
import Haskoki.Operation.Signature
  (finishHmacUpdate, finishSign, finishSignRecover, finishVerify, finishVerifyRecover)
import Haskoki.Outcome (CryptoStep (..), EffectRequest (..), Reservation (..))
import Haskoki.Request (FunctionId (..), OutputIntent)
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
  { cwReservation :: !Reservation
  , cwEffect :: !EffectRequest
  } deriving (Eq, Show)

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

-- | What a function does when its effect has run.
data CallLeg = CallLeg
  { legSlot :: !SlotKind
  , legEffects :: ![CallEffectShape] -- ^ what its planner can ask for
  , legFinish :: !Finisher
  }

type Finisher = FunctionId -> SessionOps -> SlotKind -> String -> CryptoResult -> OutputIntent
  -> (SessionOps, StepOutcome)

-- | The one table of the functions that run an effect and then finish on
-- an operation slot. A new function does not build until it is here.
callLeg :: FunctionId -> Maybe CallLeg
callLeg fid = case fid of
  F_Digest -> leg SlotDigest [ShapeDigest] finishDigest
  F_DigestInit -> leg SlotDigest [ShapeDigestInit] finishDigestInit
  F_DigestUpdate -> leg SlotDigest [ShapeDigestFeed] finishDigestFeed
  F_DigestFinal -> leg SlotDigest [ShapeDigest, ShapeDigestConsume] finishDigest
  F_Sign -> leg SlotSign [ShapeSign] finishSign
  F_SignUpdate -> leg SlotSign [ShapeHmacStart, ShapeHmacFeed] finishHmacUpdate
  F_SignFinal -> leg SlotSign [ShapeSign, ShapeHmacSign] finishSign
  F_SignRecover -> leg SlotSign [ShapeSignRecover] finishSignRecover
  F_Verify -> leg SlotVerify [ShapeVerify] finishVerify
  F_VerifyUpdate -> leg SlotVerify [ShapeHmacStart, ShapeHmacFeed] finishHmacUpdate
  F_VerifyFinal -> leg SlotVerify [ShapeVerify, ShapeHmacVerify] finishVerify
  F_VerifySignature -> leg SlotVerify [ShapeVerify] finishVerify
  F_VerifySignatureUpdate -> leg SlotVerify [ShapeHmacStart, ShapeHmacFeed] finishHmacUpdate
  F_VerifySignatureFinal -> leg SlotVerify [ShapeVerify, ShapeHmacVerify] finishVerify
  F_VerifyRecover -> leg SlotVerify [ShapeVerifyRecover] finishVerifyRecover
  F_Encrypt -> leg SlotEncrypt [ShapeCipher DirEncrypt] finishCipher
  F_EncryptUpdate -> leg SlotEncrypt [ShapeCipher DirEncrypt] finishCipherUpdate
  F_EncryptFinal -> leg SlotEncrypt [ShapeCipher DirEncrypt] finishCipher
  F_Decrypt -> leg SlotDecrypt [ShapeCipher DirDecrypt] finishCipher
  F_DecryptUpdate -> leg SlotDecrypt [ShapeCipher DirDecrypt] finishCipherUpdate
  F_DecryptFinal -> leg SlotDecrypt [ShapeCipher DirDecrypt] finishCipher
  F_EncryptMessage -> leg SlotEncrypt [ShapeMsgCipher DirEncrypt] (message MsgEncrypt)
  F_DecryptMessage -> leg SlotDecrypt [ShapeMsgCipher DirDecrypt] (message MsgDecrypt)
  F_SignMessage -> leg SlotSign [ShapeMsgSign] (message MsgSign)
  F_VerifyMessage -> leg SlotVerify [ShapeMsgVerify] (message MsgVerify)
  F_EncryptMessageNext -> leg SlotEncrypt [ShapeMsgCipher DirEncrypt] (message MsgEncrypt)
  F_DecryptMessageNext -> leg SlotDecrypt [ShapeMsgCipher DirDecrypt] (message MsgDecrypt)
  F_SignMessageNext -> leg SlotSign [ShapeMsgSign] (message MsgSign)
  F_VerifyMessageNext -> leg SlotVerify [ShapeMsgVerify] (message MsgVerify)
  -- Key work finishes over pending work, and the combined functions are
  -- made of their parts.
  (F_GetInfo; F_GetSlotList; F_GetSessionInfo; F_OpenSession; F_CloseSession; F_Login;
    F_Logout; F_SignInit; F_SignRecoverInit; F_CreateObject; F_DestroyObject;
    F_CopyObject; F_FindObjects; F_GetAttributeValue; F_GetObjectSize;
    F_SetAttributeValue; F_VerifyInit; F_VerifyRecoverInit; F_VerifySignatureInit;
    F_EncryptInit; F_DecryptInit; F_MessageEncryptInit; F_MessageDecryptInit;
    F_MessageSignInit; F_MessageVerifyInit; F_EncryptMessageBegin;
    F_DecryptMessageBegin; F_SignMessageBegin; F_VerifyMessageBegin;
    F_MessageEncryptFinal; F_MessageDecryptFinal; F_MessageSignFinal;
    F_MessageVerifyFinal; F_SessionCancel; F_InitToken; F_InitPIN; F_SetPIN;
    F_GenerateKey; F_GenerateKeyPair; F_DeriveKey; F_WrapKey; F_UnwrapKey;
    F_WrapKeyAuthenticated; F_UnwrapKeyAuthenticated; F_EncapsulateKey;
    F_DecapsulateKey; F_DigestEncryptUpdate; F_DecryptDigestUpdate;
    F_SignEncryptUpdate; F_DecryptVerifyUpdate) -> Nothing
  where
    leg slot effects finish = Just (CallLeg slot effects finish)
    message family function = finishMessage function family

-- | The slot a function finishes on.
callFunctionSlot :: FunctionId -> Maybe SlotKind
callFunctionSlot = fmap legSlot . callLeg

-- | Whether a function can finish this effect.
callFunctionEffect :: FunctionId -> CryptoEffect -> Bool
callFunctionEffect fid fx = maybe False ((effectShape fx `elem`) . legEffects) (callLeg fid)

-- | Run the finisher of the function that the step names.
runFinisher :: CryptoStep -> CryptoResult -> Maybe (SessionOps, StepOutcome)
runFinisher step result = do
  leg <- callLeg fid
  pure (legFinish leg fid (csOps step) (csKind step) (csName step) result (csIntent step))
  where fid = csFunction step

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
      | otherwise -> Right (CallWork res eff)

-- | INTERNAL TEST-ONLY: build call work without checking. Hand-built
-- fixtures predate pinned steps; they construct here and submit
-- through the fixture submit entrypoint. Normal submission
-- never calls this: production triples come from 'checkedCallWork'.
mkFixtureCallWork :: Reservation -> EffectRequest -> CallWork
mkFixtureCallWork = CallWork

-- | The slot that the work finishes on, if it has a step.
callWorkSlot :: CallWork -> Maybe SlotKind
callWorkSlot w = resStep (callWorkReservation w) >>= callFunctionSlot . csFunction
