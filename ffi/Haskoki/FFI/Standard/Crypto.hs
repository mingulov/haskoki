{- | Standard surface: crypto pipeline, USDT accounting, digest, keygen.

Split from 'Haskoki.FFI.Standard'; behaviour unchanged.
-}
{-# LANGUAGE ForeignFunctionInterface #-}
{-# LANGUAGE OverloadedStrings #-}

module Haskoki.FFI.Standard.Crypto
  ( haskokiStdDigest
  , haskokiStdDigestFinal
  , haskokiStdDigestInit
  , haskokiStdDigestKey
  , haskokiStdDigestUpdate
  , haskokiStdGenerateKey
  , haskokiStdGenerateKeyPair
  , runCryptoBuffered
  , runCryptoPlan
  , runCryptoQuery
  , runCryptoSilent
  , runCryptoSilentDecoded
  , runKeyPlan
  , withDigestSurrender
  , encodeSilent
  , runStdSignBuffered
  , usdtNonTerminalRV
  , usdtPolicyOnly
  , withStdAsyncIdle
  , UsdtEncodeMode (..)
  , publishKeyMat
  , runKeyPlanFull
  , stdResolver
  , usdtTerminalKey
  , withSessionState
  , withWriteFor
  , refuseArgsTerminate
  , terminateSlot
  , withStdSession
  , decodeFailureRv
  , refuseDecodeTerminate
  , terminateSlotDelta
  , surrenderDigest
  , haskokiStdTerminateSlot
  , encodeCryptoCommit
  , reportCryptoQuery
  , reportShortLength
  , runCryptoPlanOn
  , runCryptoSilentVerifyNext
  , usdtRetainFor
  , usdtTerminalRV
  , UsdtTerminalPath (..)
  ) where

import Control.Exception
  ( mask
  , mask_
  , onException
  )
import Control.Monad ( forM_, void, when, zipWithM_)
import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import qualified Data.ByteString.Unsafe as BSU
import Data.IORef ( atomicModifyIORef', readIORef)
import qualified Data.Map.Strict as Map
import Control.Applicative ((<|>))
import Data.Maybe ( fromMaybe, isJust)
import qualified Data.Set as Set
import Data.Int (Int64)
import Data.Word (Word32, Word64, Word8)
import Foreign.C.Types ( CULong (..))
import Foreign.Ptr ( Ptr, castPtr, nullPtr, plusPtr, ptrToWordPtr)
import Foreign.StablePtr
  ( StablePtr
  , castPtrToStablePtr
  , castStablePtrToPtr
  , deRefStablePtr
  )
import Foreign.Marshal.Alloc (alloca)
import Foreign.Marshal.Utils (copyBytes)
import Foreign.Storable ( peek, poke)

import Haskoki.Attribute
  ( AttributeType (..)
  , AttributeValue (..)
  )
import Haskoki.Der
  ( RsaCrt (..)
  , parseRsaPrivate
  , parseRsaPublic
  )
import Haskoki.Engine.Backend
  ( KeyMaterial (..)
  )
import Haskoki.Engine.Driver (KeyResolver, drainReleases, encodeResult, runEffect)
import Haskoki.FFI.Async
  ( AsyncCtx (..)
  , haskokiAsyncCancel
  , haskokiAsyncStart
  , jobFunctionCode
  )
import Haskoki.FFI.Decode (DecodeError (..), decodeInputBytes)
import Haskoki.FFI.Encode
  ( BoundBuffer (..)
  , EncodeReport (..)
  , encodeLength
  , encodeWrites
  , nativeToWrite
  )
import Haskoki.FFI.Exports (returnCodeToRV)
import Haskoki.FFI.Notify
import Haskoki.FFI.NativeParams ( KeyMatSlots (..), normalizeMechParams, normalizePbkd2Params2, normalizePbeParamsMaybeIv)
import Haskoki.Model
  ( Model (..)
  , ObjectState (..)
  , SessionState (..)
  , lookupSession
  )
import Haskoki.Object ( objectVisible, resolveHandle)
import Haskoki.Operation
  ( CryptoEffect (..)
  , commonKey
  , commonMech
  , SlotKind (..)
  , StagedOutput (..)
  , commonOf
  , hasAuthPendingOp
  , insertOp
  , liveResourceOf
  , lookupSingle
  , removeSingle
  , setCommon
  , setHoldsKey
  , stagedOf
  )
import Haskoki.Operation.Codec (decodeInitInput, encodeCancelInput)
import Haskoki.Recipe.Digest (DigestRecipe (drOutLen), digestRecipeFor)
import Haskoki.Recipe.Kdf (KdfRecipe (..), kdfRecipeFor)
import Haskoki.Recipe.Pbe (PbeRecipe (pbeKind), pbeIvLen, pbeRecipeFor)
import Haskoki.Recipe.Otp (hotpRecipeFor)
import Haskoki.Operation.KeyManagement
  ( KeyDeny (..)
  , KeyPlan (..)
  , PendingWork
  , admitPending
  , ckoSecretKey
  , finishWork
  , keyBytesOf
  , keyPairCompatible
  , pendingWantsToken
  , planGenerateKey
  , planGenerateKeyPair
  )
import Haskoki.Outcome
  ( DeltaOp (..)
  , EffectRequest (..)
  , NativeOutput (..)
  , PlanResult (..)
  , PreparedCommit (..)
  , Rejection (..)
  , ResourceRelease (..)
  , StateDelta (..)
  )
import Haskoki.Output (TypedWrite (..), maxOutputBytes)
import Haskoki.Registry
  ( MechanismId (..)
  )
import Haskoki.Registry.Generated (ckm_SHA256_HMAC, ckm_SHA256_RSA_PKCS)
import Haskoki.Request
  ( DecodedRequest (..)
  , FunctionId (..)
  , InitFunction (..)
  , OutputIntent (..)
  , OutputRegion (..)
  , Request (..)
  , initFunctionId
  )
import Haskoki.Runtime.Async
  ( JobFunction (..)
  , isAsyncSession
  )
import Haskoki.Runtime.Live
  ( LiveSettings (..)
  , mechanismRefusalRow
  , mechanismRefused
  )
import Haskoki.Runtime.Lifecycle
  ( envRules
  , snapshotModel
  )
import Haskoki.Runtime.Usdt (Disposition (..), OpMode (..), UsdtOpId, UsdtStagedMeta (..), dropRetainedMeta, emitOperationEnd, emitPkRecord, emitPolicyReject, functionCode, isVerdictRv, keyFactsOf, newUsdtOpId, noPkFacts, policyReasonOfRv, resolvePk, retainStagedMeta, routeOfFunc, slotKindOfFunc, takeRetainedMeta, usdtLiveMeta, usdtSlotStaged)
import Haskoki.Session
  ( SessionLogin (..)
  )
import Haskoki.Transition ( finishEffect, planCall, planDecoded)
import Haskoki.Types
  ( ExternalHandle (..)
  , Pkcs11Version (..)
  , ReturnCode (..)
  , SessionId (..)
  , SlotId (..)
  )


import Haskoki.FFI.Standard.Instance
import Haskoki.FFI.Standard.Pure
import Haskoki.FFI.Standard.Publish

-- ---------------------------------------------------------------------------
-- shared crypto pipeline (the crypto dialogue, generalized over slots)
-- ---------------------------------------------------------------------------

-- | Resolve object key material from a snapshot (keys as raw
-- bytes; the driver interprets per recipe).
stdResolver :: Model -> KeyResolver
stdResolver m oid = KeyBytes <$> (keyBytesOf =<< Map.lookup oid (mObjects m))

-- | The staged output length for a classic slot, from live model
-- state (the recall length when a short buffer keeps the slot).
stagedLenFor :: SlotKind -> Model -> SessionId -> Maybe Word64
stagedLenFor kind m sid = do
  st <- lookupSession m sid
  active <- lookupSingle (ssOps st) kind
  staged <- stagedOf (commonOf active)
  pure (fromIntegral (BS.length (stBytes staged)))

-- ---------------------------------------------------------------------------
-- USDT delivery accounting (see Haskoki.Runtime.Usdt for the contract)
-- ---------------------------------------------------------------------------
--
-- Every helper returns its input code unchanged: USDT emission never
-- alters a PKCS#11 result. Emission is the last step of each path.

rvWord :: CULong -> Word32
rvWord (CULong w) = fromIntegral w

-- | Peek retained-or-live delivery metadata (recall prefers
-- retained facts, resolved while the key was alive; same-call
-- delivery and in-window recalls resolve live).
usdtPeekMeta :: StdInstance -> Model -> SessionId -> SlotKind -> FunctionId
  -> IO (Maybe UsdtStagedMeta)
usdtPeekMeta inst m sid kind func = do
  mp <- readIORef (siUsdtRetain inst)
  case Map.lookup (sid, kind) mp of
    Just meta -> pure (Just meta)
    Nothing -> pure (usdtLiveMeta m sid kind func)

-- | Retain delivery metadata after staging (the key is alive: it
-- just executed). Overwrites any older entry for the slot.
usdtRetainFor :: StdInstance -> Model -> SessionId -> SlotKind -> FunctionId
  -> IO ()
usdtRetainFor inst m sid kind func =
  case usdtLiveMeta m sid kind func of
    Nothing -> pure ()
    Just meta -> atomicModifyIORef' (siUsdtRetain inst) $ \mp ->
      (retainStagedMeta sid kind meta mp, ())

-- | Drop retained metadata after it was consumed by a delivery.
usdtDropRetained :: StdInstance -> SessionId -> SlotKind -> IO ()
usdtDropRetained inst sid kind =
  atomicModifyIORef' (siUsdtRetain inst) $ \mp ->
    (dropRetainedMeta sid kind mp, ())

-- | Uniform terminal-call accounting: exactly one end per
-- terminal call, plus the pk record on deliveries (including
-- committed negative verdicts) and policy_reject on denials.
-- Left-plan outcomes never deliver verdicts (finishers commit
-- verdicts through Right commits; rejections carry no verdict),
-- so the path decides verdict eligibility.
data UsdtTerminalPath = PathReject | PathCommit | PathWriteback
  deriving (Eq)

usdtTerminalRV :: StdInstance -> Model -> SessionId -> SlotKind -> FunctionId
  -> OpMode -> UsdtTerminalPath -> Maybe MechanismId -> CULong -> IO CULong
usdtTerminalRV inst mPre sid kind func mode path mArgMech rv = do
  mPost <- snapshotModel (siEnv inst)
  let w = rvWord rv
      ok = rv == ckrOk
      verdict = path == PathCommit && isVerdictRv w
  if ok || verdict
    then do
      mMeta <- usdtDeliveryMeta inst mPre sid kind func mArgMech
      usdtDropRetained inst sid kind
      usdtEmit mMeta func mode DispDelivered rv
    else do
      let abandoned = usdtSlotStaged mPre sid kind
            && not (usdtSlotStaged mPost sid kind)
      mMeta <- if abandoned
        then do
          mret <- atomicModifyIORef' (siUsdtRetain inst) $ \mp ->
            let (hit, mp') = takeRetainedMeta sid kind mp in (mp', hit)
          case mret of
            Just meta -> pure (Just meta)
            Nothing -> pure (usdtLiveMeta mPre sid kind func)
        else pure (usdtLiveMeta mPre sid kind func)
      let disp
            | abandoned = DispAbandoned
            | path == PathWriteback = DispFailedWriteback
            | otherwise = DispFailedPublish
      usdtEmit mMeta func mode disp rv

-- | Delivery metadata: retained facts first (recall), else the live
-- slot from the PRE-call model (delivery frees it), else the
-- caller-provided args mechanism (slotless one-shots).
usdtDeliveryMeta :: StdInstance -> Model -> SessionId -> SlotKind -> FunctionId
  -> Maybe MechanismId -> IO (Maybe UsdtStagedMeta)
usdtDeliveryMeta inst mPre sid kind func mArgMech = do
  mMeta <- usdtPeekMeta inst mPre sid kind func
  case mMeta of
    Just meta -> pure (Just meta)
    Nothing -> pure $ case mArgMech of
      Just (MechanismId w) ->
        Just (UsdtStagedMeta (functionCode func) w Nothing)
      Nothing -> Nothing

-- | Slotless terminal accounting for key management
-- (generate/derive/wrap/unwrap/encapsulate/decapsulate): mechanism
-- from the caller, key facts from the given handle in the post
-- model. The pk record fires on delivered outcomes with eligible
-- route+key only.
usdtTerminalKey :: StdInstance -> FunctionId -> MechanismId -> ByteString
  -> Maybe ExternalHandle -> CULong -> IO CULong
usdtTerminalKey inst func mech params mHandle rv = do
  mOp <- newUsdtOpId
  case mOp of
    Nothing -> pure rv
    Just op -> do
      mPost <- snapshotModel (siEnv inst)
      let w = rvWord rv
          ok = rv == ckrOk
          facts = case mHandle of
            Nothing -> noPkFacts
            Just h -> case resolveHandle mPost h of
              Nothing -> noPkFacts
              Just os -> keyFactsOf os
          mrec = if ok
            then routeOfFunc func >>= \r -> resolvePk r mech facts params
            else Nothing
      case mrec of
        Just rec -> emitPkRecord op rec
        Nothing -> pure ()
      case policyReasonOfRv w of
        Just reason -> emitPolicyReject op True (functionCode func)
          (unMechanismId mech) True reason w
        Nothing -> pure ()
      emitOperationEnd op (functionCode func) (unMechanismId mech) True
        w (if ok then DispDelivered else DispFailedPublish) ModeSync
      pure rv


-- | Emission core: exactly one end, the pk record on delivered
-- outcomes with eligible metadata, policy_reject on denials.
usdtEmit :: Maybe UsdtStagedMeta -> FunctionId -> OpMode -> Disposition
  -> CULong -> IO CULong
usdtEmit mMeta func mode disp ckr = do
  mOp <- newUsdtOpId
  case mOp of
    Nothing -> pure ckr
    Just op -> do
      case (disp == DispDelivered, mMeta) of
        (True, Just meta) -> case usmPk meta of
          Just rec -> emitPkRecord op rec
          Nothing -> pure ()
        _ -> pure ()
      usdtEmitPolicy op True mMeta func (rvWord ckr)
      let (funcCode, mech, mechPresent) = usdtMetaFields mMeta func
          -- Abandoned ends always carry OPERATION_NOT_INITIALIZED
          -- (the slot is gone), matching teardown flushes; the
          -- policy half above still sees the call's own code.
          endCkr = if disp == DispAbandoned
            then returnCodeToRV CKR_OPERATION_NOT_INITIALIZED
            else rvWord ckr
      emitOperationEnd op funcCode mech mechPresent endCkr
        disp mode
      pure ckr

-- | Shared metadata projection: op metadata when present, bare
-- function identity otherwise.
usdtMetaFields :: Maybe UsdtStagedMeta -> FunctionId
  -> (Word32, Word64, Bool)
usdtMetaFields mMeta func = case mMeta of
  Just mt -> (usmFunc mt, usmMech mt, True)
  Nothing -> (functionCode func, 0, False)

-- | Policy half of 'usdtEmit', shared with non-terminal paths.
-- 'opValid' answers "is an 'operation_end' with this op id emitted
-- for this call": true on terminal paths (the end always follows),
-- 'abandoned && isJust mMeta' on non-terminal ones (the end fires
-- exactly then).
usdtEmitPolicy :: UsdtOpId -> Bool -> Maybe UsdtStagedMeta -> FunctionId
  -> Word32 -> IO ()
usdtEmitPolicy op opValid mMeta func w =
  case policyReasonOfRv w of
    Just reason ->
      let (funcCode, mech, mechPresent) = usdtMetaFields mMeta func
      in emitPolicyReject op opValid funcCode mech mechPresent
        reason w
    Nothing -> pure ()

-- | Management calls (login, PIN changes, object CRUD): slotless,
-- with no staged bytes and no pk record. The policy half fires on
-- denials; the end claim carries the bare function identity. Callers
-- wrap the whole handler body and pass its return code through.
usdtPolicyOnly :: FunctionId -> CULong -> IO CULong
usdtPolicyOnly func rv = usdtEmit Nothing func ModeSync disp rv
  where
    disp
      | rv == ckrOk = DispDelivered
      | otherwise = DispFailedPublish

-- | Non-terminal calls (inits, updates, begins): silent on success;
-- on failure, policy_reject when policy plus an abandoned end only
-- when staged bytes die here (silent-phase work otherwise leaves no
-- claim; the terminal will report).
usdtNonTerminalRV :: StdInstance -> Model -> SessionId -> SlotKind
  -> FunctionId -> Maybe MechanismId -> CULong -> IO CULong
usdtNonTerminalRV inst mPre sid kind func mReqMech rv
  | rv == ckrOk = pure rv
  | otherwise = do
      mOp <- newUsdtOpId
      case mOp of
        Nothing -> pure rv
        Just op -> do
          mPost <- snapshotModel (siEnv inst)
          let w = rvWord rv
              abandoned = usdtSlotStaged mPre sid kind
                && not (usdtSlotStaged mPost sid kind)
          -- Meta prefers the call's entry state: refusal paths
          -- terminate the slot BEFORE this hook runs, so the post
          -- snapshot shows a dead slot (zeros) while the op the
          -- failed call found is the truthful context. Abandoned
          -- ends likewise prefer retained, then pre-state: staged
          -- bytes that die without retention still wear the slot
          -- identity they died in, never zeros.
          let preMeta = usdtLiveMeta mPre sid kind func
              postMeta = usdtLiveMeta mPost sid kind func
          mMeta <- if abandoned
            then do
              mret <- atomicModifyIORef' (siUsdtRetain inst) $ \mp ->
                let (hit, mp') = takeRetainedMeta sid kind mp in (mp', hit)
              pure (mret <|> preMeta <|> postMeta)
            else pure (preMeta <|> postMeta)
          -- Inits report the REQUESTED mechanism (the live slot, if
          -- any, holds the incumbent op's): a refused SignInit(ECDSA)
          -- must not wear the active RSA slot's identity.
          let pMeta = case mReqMech of
                Just rm -> Just (UsdtStagedMeta (functionCode func)
                  (unMechanismId rm) Nothing)
                Nothing -> mMeta
          usdtEmitPolicy op (abandoned && isJust mMeta) pMeta func w
          case (abandoned, mMeta) of
            (True, Just meta) ->
              -- Abandoned ends always carry OPERATION_NOT_INITIALIZED
              -- (the slot is gone), matching the teardown flush.
              emitOperationEnd op (usmFunc meta) (usmMech meta) True
                (returnCodeToRV CKR_OPERATION_NOT_INITIALIZED)
                DispAbandoned ModeSync
            _ -> pure ()
          pure rv

-- | Plan-then-publish pipeline shared by every crypto call:
-- rejections publish their termination and report; Immediate
-- commits publish; Execute commits run the effect through the
-- instance backend with snapshot keys, finish against a fresh
-- snapshot, and publish. Returns the commit for output encoding,
-- or the CK_RV when there is nothing to encode.
runCryptoPlan :: StdInstance -> Model -> Request -> IO (Either CULong PreparedCommit)
runCryptoPlan inst m req = runCryptoPlanOn inst m (planCall (envRules (siEnv inst)) m req)

-- | The shared pipeline over an already-computed plan:
-- byte-carrying callers plan via 'planCall', decoded callers via
-- 'planDecoded'; everything downstream is identical.
runCryptoPlanOn :: StdInstance -> Model -> PlanResult -> IO (Either CULong PreparedCommit)
runCryptoPlanOn inst m planned = case planned of
  Reject rej -> do
    publishRejection inst rej
    pure (Left (stdRvOf (rejCode rej)))
  Immediate pc -> do
    pr <- publishCommit inst pc
    case pr of
      Left fault -> pure (Left (faultRv fault))
      Right () -> pure (Right pc)
  Execute res (EffectCrypto fx) -> do
    crypto <- runEffect (siBackend inst) (stdResolver m) fx
    m2 <- snapshotModel (siEnv inst)
    case finishEffect (envRules (siEnv inst)) m2 res (encodeResult crypto) of
      Left rej -> do
        publishRejection inst rej
        pure (Left (stdRvOf (rejCode rej)))
      Right pc -> do
        pr <- publishCommit inst pc
        case pr of
          Left fault -> pure (Left (faultRv fault))
          Right () -> pure (Right pc)

-- | Silent crypto dialogue (inits, updates): plan, publish, code.
-- Successful commits must be output-free (anything else fails
-- closed: these calls never produce bytes).
runCryptoSilent :: StdInstance -> Request -> IO CULong
runCryptoSilent inst req = do
  m <- snapshotModel (siEnv inst)
  epc <- runCryptoPlan inst m req
  rv <- encodeSilent epc
  -- Silent verdict legs (one-shot/final verify) are terminal and
  -- report through the code; other silent legs are inits/updates.
  case (reqSession req, slotKindOfFunc (reqFunction req)) of
    (Just sid, Just kind)
      | reqFunction req == F_Verify
        || reqFunction req == F_VerifyFinal
        || reqFunction req == F_VerifySignature
        || reqFunction req == F_VerifySignatureFinal
        || reqFunction req == F_VerifyMessage ->
          usdtTerminalRV inst m sid kind (reqFunction req) ModeSync
            PathCommit Nothing rv
      | otherwise -> do
          -- Successful message inits supersede the slot (classic
          -- inits drop via hookInit): clear any stale retention.
          when (rv == ckrOk && reqFunction req `elem`
                  [F_MessageEncryptInit, F_MessageDecryptInit,
                   F_MessageSignInit, F_MessageVerifyInit]) $
            usdtDropRetained inst sid kind
          -- Message-init denials report the requested mechanism
          -- (decoded like planMessageInit does), not the incumbent
          -- slot's: a refused MessageSignInit(ECDSA) must not wear
          -- an active RSA slot's identity.
          let mReqMech = case reqFunction req of
                f | f `elem` [F_MessageEncryptInit, F_MessageDecryptInit,
                              F_MessageSignInit, F_MessageVerifyInit] ->
                  case decodeInitInput (reqInput req) of
                    Just (mech, _, _, _) -> Just mech
                    Nothing -> Nothing
                _ -> Nothing
          usdtNonTerminalRV inst m sid kind (reqFunction req)
            mReqMech rv
    _ -> pure rv

-- | Silent verify-next dialogue: non-final parts are updates,
-- while a final part (candidate signature present) reports its
-- verdict terminally, exactly like a classic verify final.
runCryptoSilentVerifyNext :: StdInstance -> Request -> Bool -> IO CULong
runCryptoSilentVerifyNext inst req isFinal = do
  m <- snapshotModel (siEnv inst)
  epc <- runCryptoPlan inst m req
  rv <- encodeSilent epc
  case (reqSession req, slotKindOfFunc (reqFunction req)) of
    (Just sid, Just kind)
      | isFinal -> usdtTerminalRV inst m sid kind (reqFunction req)
          ModeSync PathCommit Nothing rv
      | otherwise -> usdtNonTerminalRV inst m sid kind (reqFunction req)
          Nothing rv
    _ -> pure rv

-- | Silent crypto dialogue over a decoded request:
-- identical to 'runCryptoSilent' past the plan step.
runCryptoSilentDecoded :: StdInstance -> DecodedRequest -> IO CULong
runCryptoSilentDecoded inst dreq = do
  m <- snapshotModel (siEnv inst)
  epc <- runCryptoPlanOn inst m (planDecoded (envRules (siEnv inst)) m dreq)
  rv <- encodeSilent epc
  -- Decoded inits are non-terminal; other decoded legs have no slot.
  case dreq of
    DRInit sid ifunc _ mech _ _ _ -> hookInit m rv sid ifunc mech
    DRInitRecover sid ifunc _ mech _ _ _ _ -> hookInit m rv sid ifunc mech
    DRInitVerifySignature sid _ mech _ _ _ _ -> hookFunc m rv sid F_VerifySignatureInit mech
    _ -> pure rv
  where
    hookInit m0 rv0 sid ifunc mech =
      hookFunc m0 rv0 sid (initFunctionId ifunc) mech
    hookFunc m0 rv0 sid func mech =
      case slotKindOfFunc func of
        Just kind -> do
          -- A successful init supersedes the slot: drop any
          -- retention (normally empty - inits are refused on staged
          -- slots - so this only ever clears stale entries).
          when (rv0 == ckrOk) $ usdtDropRetained inst sid kind
          usdtNonTerminalRV inst m0 sid kind func
            (Just mech) rv0
        Nothing -> pure rv0

-- | Encode one silent dialogue outcome: byte-carrying and decoded
-- callers share this tail, so their codes agree by construction.
encodeSilent :: Either CULong PreparedCommit -> IO CULong
encodeSilent epc = case epc of
  Left rv -> pure rv
  Right pc
    | pcCode pc == CKR_OK && null (pcOutputs pc) -> pure ckrOk
    | pcCode pc == CKR_OK -> pure ckrGeneralError
    | otherwise -> pure (stdRvOf (pcCode pc))

-- | Encode a buffered one-shot/final commit: BUFFER_TOO_SMALL
-- with no outputs reports the staged length from live model
-- state (the slot stays for the recall); OK encodes the value
-- bytes into the caller buffer with their length; anything else
-- reports the code with caller buffers untouched.
-- | Encode accounting mode: terminal calls (one-shot, final,
-- recall) emit ends; framed updates stay silent on success (the
-- Final reports the op once) and report failures without ends
-- unless the slot dies.
data UsdtEncodeMode = EncodeTerminal | EncodeUpdate
  deriving (Eq)

encodeCryptoCommit
  :: StdInstance -> SessionId -> SlotKind -> FunctionId -> Model
  -> UsdtEncodeMode -> Maybe MechanismId -> Ptr Word8 -> Ptr CULong
  -> Word64 -> PreparedCommit -> IO CULong
encodeCryptoCommit inst sid kind func mPre mode mArgMech pOut pLen cap pc
  | pcCode pc == CKR_BUFFER_TOO_SMALL = case pcOutputs pc of
      [] -> do
        m <- snapshotModel (siEnv inst)
        case stagedLenFor kind m sid of
          Nothing -> pure ckrGeneralError
          Just n -> do
            _ <- encodeLength pLen n
            case mode of
              EncodeTerminal -> usdtRetainFor inst m sid kind func
              EncodeUpdate -> pure ()
            pure ckrBufferTooSmall
      _ -> pure ckrGeneralError
  | pcCode pc /= CKR_OK = case mode of
      EncodeTerminal ->
        usdtTerminalRV inst mPre sid kind func ModeSync PathCommit
          mArgMech (stdRvOf (pcCode pc))
      EncodeUpdate ->
        usdtNonTerminalRV inst mPre sid kind func Nothing (stdRvOf (pcCode pc))
  | otherwise = case traverse nativeToWrite (pcOutputs pc) of
      Nothing -> emitWritebackFailure
      Just [] -> emitWritebackFailure
      Just writes -> do
        let bufs = [BoundBuffer (twPath w) pOut cap | w <- writes]
        reps <- encodeWrites bufs writes
        if all ((== CKR_OK) . erCode) reps
          then do
            _ <- encodeLength pLen (sum (map erWritten reps))
            case mode of
              EncodeTerminal ->
                usdtTerminalRV inst mPre sid kind func ModeSync
                  PathCommit mArgMech ckrOk
              EncodeUpdate -> pure ckrOk
          else emitWritebackFailure
  where
    emitWritebackFailure = case mode of
      EncodeTerminal ->
        usdtTerminalRV inst mPre sid kind func ModeSync PathWriteback
          mArgMech ckrGeneralError
      EncodeUpdate ->
        usdtNonTerminalRV inst mPre sid kind func Nothing ckrGeneralError

-- | Report a size query: return the staged length with the slot
-- kept for the recall (a successful query does not terminate the
-- one-shot/final).
reportCryptoQuery :: StdInstance -> SessionId -> SlotKind -> Ptr CULong -> IO CULong
reportCryptoQuery inst sid kind pLen = do
  m <- snapshotModel (siEnv inst)
  case stagedLenFor kind m sid of
    Nothing -> pure ckrGeneralError
    Just n -> do
      _ <- encodeLength pLen n
      pure ckrOk

-- | Report a plan-level short buffer: re-read the staged length
-- from live model state (a short retry keeps the slot). No staging
-- means no retry was possible: fail closed.
reportShortLength :: StdInstance -> SessionId -> SlotKind -> Ptr CULong -> IO CULong
reportShortLength inst sid kind pLen = do
  m <- snapshotModel (siEnv inst)
  case stagedLenFor kind m sid of
    Nothing -> pure ckrGeneralError
    Just n -> do
      _ <- encodeLength pLen n
      pure ckrBufferTooSmall

-- | Whether the session's sign slot holds an OTP operation: its
-- staged bytes are an 'encodeOtpSignatureInfo' struct with relative
-- offsets, rebased onto the caller's buffer after the copy (#94).
isOtpSignOp :: Model -> SessionId -> Bool
isOtpSignOp m sid = case lookupSession m sid of
  Nothing -> False
  Just st -> case lookupSingle (ssOps st) SlotSign of
    Nothing -> False
    Just active -> case hotpRecipeFor (commonMech (commonOf active)) of
      Just _ -> True
      Nothing -> False

-- | Rebase an OTP info struct's relative offsets onto the buffer it
-- was just copied to: pParams points 16 in, pValue 40 in (#94).
-- Layout of 'encodeOtpSignatureInfo': 16-byte struct, 24-byte entry,
-- then the digits.
rebaseOtpPointers :: Ptr Word8 -> IO ()
rebaseOtpPointers pOut = do
  let base = fromIntegral (ptrToWordPtr pOut) :: Word64
  poke (castPtr pOut :: Ptr Word64) (base + 16)
  poke (castPtr (pOut `plusPtr` 24) :: Ptr Word64) (base + 40)

-- | Buffered one-shot/final dialogue for a classic slot.
runCryptoBuffered
  :: StdInstance -> SessionId -> SlotKind -> FunctionId -> ByteString -> String
  -> Ptr Word8 -> Ptr CULong -> Word64 -> IO CULong
runCryptoBuffered inst sid kind func input regionName pOut pLen cap = do
  m <- snapshotModel (siEnv inst)
  let req = Request Pkcs11_3_2 func (Just sid) Nothing input
        [RegionBytes regionName (IntentBuffer cap)]
  epc <- runCryptoPlan inst m req
  case epc of
    Left rv
      | rv == ckrBufferTooSmall -> do
          mPost <- snapshotModel (siEnv inst)
          when (usdtSlotStaged mPost sid kind) $
            usdtRetainFor inst mPost sid kind func
          reportShortLength inst sid kind pLen
      | otherwise -> usdtTerminalRV inst m sid kind func ModeSync
          PathReject Nothing rv
    Right pc -> do
      rv <- encodeCryptoCommit inst sid kind func m EncodeTerminal Nothing
        pOut pLen cap pc
      when (rv == ckrOk && kind == SlotSign && isOtpSignOp m sid) $
        rebaseOtpPointers pOut
      pure rv

-- | Size-query dialogue: run with the null intent so the
-- finisher stages (even an empty output), then report the staged
-- length with the slot kept for the recall.
runCryptoQuery
  :: StdInstance -> SessionId -> SlotKind -> FunctionId -> ByteString -> String
  -> Ptr CULong -> IO CULong
runCryptoQuery inst sid kind func input regionName pLen = do
  m <- snapshotModel (siEnv inst)
  let req = Request Pkcs11_3_2 func (Just sid) Nothing input
        [RegionBytes regionName IntentNull]
  epc <- runCryptoPlan inst m req
  case epc of
    Left rv
      | rv == ckrBufferTooSmall -> do
          mPost <- snapshotModel (siEnv inst)
          when (usdtSlotStaged mPost sid kind) $
            usdtRetainFor inst mPost sid kind func
          reportCryptoQuery inst sid kind pLen
      | otherwise -> usdtTerminalRV inst m sid kind func ModeSync
          PathReject Nothing rv
    Right pc
      | pcCode pc == CKR_BUFFER_TOO_SMALL -> do
          mPost <- snapshotModel (siEnv inst)
          when (usdtSlotStaged mPost sid kind) $
            usdtRetainFor inst mPost sid kind func
          reportCryptoQuery inst sid kind pLen
      | otherwise ->
          usdtTerminalRV inst m sid kind func ModeSync PathCommit Nothing
            (stdRvOf (pcCode pc))

-- ---------------------------------------------------------------------------
-- digest
-- ---------------------------------------------------------------------------

-- Look at the borrowed view's live set before running a classic
-- Digest or Sign plan: any live job on the session blocks the whole
-- family with OPERATION_ACTIVE.
-- This also permits a Haskell proof caller to finish its private worker before
-- the next classic operation, without consulting a possibly freed token.
withStdAsyncIdle :: StdInstance -> SessionId -> IO CULong -> IO CULong
withStdAsyncIdle inst sid action = do
  views <- readIORef (siAsyncViews inst)
  busy <- case Map.lookup sid views of
    Nothing -> pure False
    Just view -> do
      c <- deRefStablePtr view
      not . Set.null <$> readIORef (acLive c)
  if busy then pure (stdRvOf CKR_OPERATION_ACTIVE) else action

foreign export ccall "haskoki_std_digest_init" haskokiStdDigestInit
  :: StablePtr StdInstance -> CULong -> CULong -> Ptr Word8 -> CULong
  -> IO CULong
foreign export ccall "haskoki_std_digest" haskokiStdDigest
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8
  -> Ptr CULong -> IO CULong
foreign export ccall "haskoki_std_digest_update" haskokiStdDigestUpdate
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> IO CULong
foreign export ccall "haskoki_std_digest_final" haskokiStdDigestFinal
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> Ptr CULong -> IO CULong

-- | Initialize a digest operation (no key, no permits, no auth).
haskokiStdDigestInit
  :: StablePtr StdInstance -> CULong -> CULong -> Ptr Word8 -> CULong
  -> IO CULong
haskokiStdDigestInit ctx h (CULong mech) pParams (CULong paramsLen) =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid -> do
    eParams <- decodeInputBytes pParams paramsLen
    case eParams of
      Left _ -> pure ckrArgsBad
      Right raw -> withStdAsyncIdle inst sid $ do
        let mid = MechanismId (fromIntegral mech)
        -- Caller-native structs (the external-mu row) onto the
        -- canonical codecs; plain digests pass through.
        params <- normalizeMechParams mid pParams paramsLen raw
        let -- Decoded init arguments straight to the
            -- planner (no init frame to re-parse).
            dreq = DRInit sid InitDigest Nothing mid [] False params
        runCryptoSilentDecoded inst dreq

-- | Digest one-shot (init must precede it; size-query and
-- short-buffer recall per the shared dialogue).
haskokiStdDigest
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8
  -> Ptr CULong -> IO CULong
haskokiStdDigest ctx h pData (CULong dataLen) pOut pLen =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid ->
    if pLen == nullPtr
      then refuseArgsTerminate inst sid SlotDigest
      else do
        eInput <- decodeInputBytes pData dataLen
        case eInput of
          Left _ -> refuseArgsTerminate inst sid SlotDigest
          Right input -> withStdAsyncIdle inst sid $
            if pOut == nullPtr then runCryptoQuery inst sid SlotDigest F_Digest
                input "digest" pLen
            else do
                CULong cap <- peek pLen
                runStdDigestBuffered inst sid input pOut pLen cap

-- | Only a fresh fixed-width FxDigest execution with adequate caller storage
-- can become pending. Planner refusals, staged recalls, and short buffers all
-- use the existing synchronous publication/encoding dialogue.
runStdDigestBuffered
  :: StdInstance -> SessionId -> ByteString -> Ptr Word8 -> Ptr CULong
  -> Word64 -> IO CULong
runStdDigestBuffered inst sid input pOut pLen cap = do
  m <- snapshotModel (siEnv inst)
  let req = Request Pkcs11_3_2 F_Digest (Just sid) Nothing input
        [RegionBytes "digest" (IntentBuffer cap)]
      planned = planCall (envRules (siEnv inst)) m req
      mArgMech = case planned of
        Execute _ (EffectCrypto (FxDigest mech _)) -> Just mech
        _ -> Nothing
      synchronous = do
        epc <- runCryptoPlanOn inst m planned
        case epc of
          Left rv
            | rv == ckrBufferTooSmall -> do
                mPost <- snapshotModel (siEnv inst)
                when (usdtSlotStaged mPost sid SlotDigest) $
                  usdtRetainFor inst mPost sid SlotDigest F_Digest
                reportShortLength inst sid SlotDigest pLen
            | otherwise -> usdtTerminalRV inst m sid SlotDigest F_Digest
                ModeSync PathReject mArgMech rv
          Right pc -> encodeCryptoCommit inst sid SlotDigest F_Digest m
            EncodeTerminal mArgMech pOut pLen cap pc
  case planned of
    Execute _ (EffectCrypto (FxDigest mech _))
      | Just recipe <- digestRecipeFor mech
      , cap >= fromIntegral (drOutLen recipe) -> do
          enabled <- isAsyncSession (siAsyncTable inst) sid
          if not enabled then withDigestSurrender inst sid synchronous else do
            views <- readIORef (siAsyncViews inst)
            case Map.lookup sid views of
              Nothing -> pure ckrGeneralError
              Just view -> do
                c <- deRefStablePtr view
                live <- readIORef (acLive c)
                if not (Set.null live)
                  then pure (stdRvOf CKR_OPERATION_ACTIVE)
                  else startStdJob inst sid view JobDigest input pOut (min cap maxOutputBytes)
    _ -> synchronous

-- | The caller has admitted a fresh synchronous Digest and retains the C
-- state lock as its lifetime lease. Planning holds no model gate here. Only
-- this branch surrenders; the continuation owns execution and publication.
withDigestSurrender :: StdInstance -> SessionId -> IO CULong -> IO CULong
withDigestSurrender inst sid synchronous = mask $ \restore -> do
  -- DigestInit owns a native stream even before its first update. Reuse the
  -- cancellation plan and Standard publication/drain path, not a bare slot
  -- deletion, so refusal also releases that stream. CKF_DIGEST selects only
  -- this session's Digest; it does not retire the notification association.
  let terminate = do
        cancelStdAsyncBinding inst sid JobDigest
        runCryptoSilent inst (Request Pkcs11_3_2 F_SessionCancel (Just sid)
          Nothing (encodeCancelInput 0x400) [])
      cleanup = terminate >> pure ()
      refuse rv = do
        retired <- terminate
        pure (if retired == ckrOk then rv else retired)
  decision <- restore (surrenderDigest inst sid) `onException` cleanup
  case decision of
    NotifyContinue -> restore synchronous `onException` cleanup
    NotifyCancel -> refuse (stdRvOf CKR_FUNCTION_CANCELED)
    NotifyFailed -> refuse (stdRvOf CKR_FUNCTION_FAILED)

-- | Pending polls for a fresh attached digest: the live
-- @async_pending_polls@ for the session's slot, default 1 (#122).
-- Read once at submission, so a later edit affects only later
-- jobs; detached and joined jobs keep the budget they were
-- admitted with.
stdPendingPolls :: StdInstance -> SessionId -> IO Int
stdPendingPolls inst sid = do
  m <- snapshotModel (siEnv inst)
  settings <- liveSettings inst (ssSlot <$> lookupSession m sid)
  pure (fromMaybe 1 (lsAsyncPendingPolls settings))

-- | The worker copies the decoded input. Mask the handle-to-binding handoff;
-- if publication cannot finish, cancel through that same worker before unwind.
startStdJob
  :: StdInstance -> SessionId -> StablePtr AsyncCtx -> JobFunction -> ByteString
  -> Ptr Word8 -> Word64 -> IO CULong
startStdJob inst sid view func input pOut cap = mask_ $
  BS.useAsCStringLen input $ \(pInput, inputLen) -> alloca $ \pHandle -> do
    poke pHandle (castPtrToStablePtr nullPtr)
    polls <- stdPendingPolls inst sid
    rv <- haskokiAsyncStart view (CULong (fromIntegral (unSessionId sid)))
      (CULong (jobFunctionCode func))
      (castPtr pInput) (fromIntegral inputLen) (CULong cap) (fromIntegral polls + 1) pHandle
    handle <- peek pHandle
    c <- deRefStablePtr view
    live <- readIORef (acLive c)
    let isLive = Set.member (castStablePtrToPtr handle) live
        cancel = when isLive $ do
          _ <- haskokiAsyncCancel view handle
          pure ()
    if rv /= stdRvOf CKR_PENDING
      then cancel >> pure rv
      else if not isLive
        then pure ckrGeneralError
        else (do
          -- Atomic with the sibling installs and the GetID effect
          -- adjust: a stale write-back drops a binding or a flip.
          atomicModifyIORef' (siAsyncBindings inst) $ \bindings ->
            (Map.insert (sid, func)
              (StdAsyncBinding func handle pOut cap Nothing False Nothing) bindings, ())
          pure rv) `onException` cancel

-- | Digest multipart update.
haskokiStdDigestUpdate
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> IO CULong
haskokiStdDigestUpdate ctx h pData (CULong dataLen) =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid -> do
    eInput <- decodeInputBytes pData dataLen
    case eInput of
      Left _ -> refuseArgsTerminate inst sid SlotDigest
      Right input -> withStdAsyncIdle inst sid $ do
        let req = Request Pkcs11_3_2 F_DigestUpdate (Just sid) Nothing input []
        runCryptoSilent inst req

foreign export ccall "haskoki_std_digest_key" haskokiStdDigestKey
  :: StablePtr StdInstance -> CULong -> CULong -> IO CULong

-- | Digest the value of a secret key into the active digest
-- operation (spec 5.13.4: exactly as if the value had been passed
-- to C_DigestUpdate, so op-presence and termination match the
-- update path by construction). Unknown or invisible handles
-- refuse KEY_HANDLE_INVALID (PKCS#11 v3.1 section 5.1.6; the 5.12.4
-- return list carries it, not OBJECT_HANDLE_INVALID), non-secret keys
-- KEY_INDIGESTIBLE; key-resolution refusals terminate the
-- active digest like every other error. Digesting never exposes
-- the value, so sensitivity/extractability do not gate it.
haskokiStdDigestKey
  :: StablePtr StdInstance -> CULong -> CULong -> IO CULong
haskokiStdDigestKey ctx h (CULong keyH) =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid -> do
    m <- snapshotModel (siEnv inst)
    -- Key-resolution refusals terminate the digest like every other
    -- error, then report through the single-op hook (reject plus
    -- the abandoned end iff staged bytes die). Mirrors
    -- 'terminateSlot' minus its flush, which would consume the
    -- retention out from under the hook and split the op.
    let refuse code = do
          cancelStdAsyncBinding inst sid JobDigest
          -- Re-snapshot after the cancel (N2): the termination
          -- delta overwrites the session ops, so it must postdate
          -- the cancel exactly like terminateSlot's does.
          mFresh <- snapshotModel (siEnv inst)
          forM_ (lookupSession mFresh sid) $ \st ->
            forM_ (lookupSingle (ssOps st) SlotDigest) $ \_ ->
              publishTermination inst st SlotDigest
          usdtNonTerminalRV inst mFresh sid SlotDigest F_DigestUpdate
            Nothing code
    case resolveHandle m (ExternalHandle (fromIntegral keyH)) of
      Nothing -> refuse (stdRvOf CKR_KEY_HANDLE_INVALID)
      Just ost -> case lookupSession m sid of
        Nothing -> pure (stdRvOf CKR_SESSION_HANDLE_INVALID)
        Just st
          | not (objectVisible st ost) ->
              refuse (stdRvOf CKR_KEY_HANDLE_INVALID)
          | Map.lookup AttrClass (osAttrs ost)
              /= Just (ValULong ckoSecretKey) ->
              refuse (stdRvOf CKR_KEY_INDIGESTIBLE)
          | otherwise -> case keyBytesOf ost of
              Nothing -> refuse ckrGeneralError
              Just mat -> do
                rv <- runCryptoSilent inst
                  (Request Pkcs11_3_2 F_DigestUpdate (Just sid) Nothing mat [])
                when (rv == ckrOk) $ markKeyDigested inst sid
                pure rv

-- | Note that the digest now holds key bytes, which keeps it out of
-- saved operation state.
markKeyDigested :: StdInstance -> SessionId -> IO ()
markKeyDigested inst sid = do
  m <- snapshotModel (siEnv inst)
  forM_ (lookupSession m sid) $ \st ->
    forM_ (lookupSingle (ssOps st) SlotDigest) $ \active -> do
      let marked = setCommon active (setHoldsKey (commonOf active))
      _ <- publishStd inst (StateDelta
        [DeltaSetSessionOps sid (insertOp marked (ssOps st))])
      pure ()

-- | Digest final (size-query and short-buffer recall per the
-- shared dialogue; a query completes the final).
haskokiStdDigestFinal
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> Ptr CULong -> IO CULong
haskokiStdDigestFinal ctx h pOut pLen =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid ->
    if pLen == nullPtr
      then refuseArgsTerminate inst sid SlotDigest
      else withStdAsyncIdle inst sid $
        if pOut == nullPtr
          then runCryptoQuery inst sid SlotDigest F_DigestFinal BS.empty
            "digest" pLen
          else do
            CULong cap <- peek pLen
            runCryptoBuffered inst sid SlotDigest F_DigestFinal BS.empty
              "digest" pOut pLen cap

-- ---------------------------------------------------------------------------
-- key generation
-- ---------------------------------------------------------------------------

foreign export ccall "haskoki_std_generate_key" haskokiStdGenerateKey
  :: StablePtr StdInstance -> CULong -> CULong -> Ptr Word8 -> CULong
  -> Ptr Word8 -> CULong -> Ptr CULong -> Int64 -> Int64 -> IO CULong
foreign export ccall "haskoki_std_generate_key_pair" haskokiStdGenerateKeyPair
  :: StablePtr StdInstance -> CULong -> CULong -> Ptr Word8 -> CULong
  -> Ptr Word8 -> CULong -> Ptr CULong -> Ptr CULong -> Int64 -> Int64 -> IO CULong

-- | Publish one key-management 'PlanResult': rejections publish
-- their termination and report; Immediate commits publish and
-- their handle outputs decode; anything off-shape fails closed.
publishKeyResult :: StdInstance -> PlanResult -> IO (Either CULong [Word64])
publishKeyResult inst pr = case pr of
  Reject rej -> do
    publishRejection inst rej
    pure (Left (stdRvOf (rejCode rej)))
  Immediate pc -> do
    ePub <- publishCommit inst pc
    case ePub of
      Left fault -> pure (Left (faultRv fault))
      Right () -> case decodeHandles (pcOutputs pc) of
        Nothing -> pure (Left ckrGeneralError)
        Just hs
          | pcCode pc == CKR_OK -> pure (Right hs)
          | otherwise -> pure (Left (stdRvOf (pcCode pc)))
  Execute _ _ -> pure (Left ckrGeneralError)

-- | Publish one key-plan result with full outputs (the
-- key-material path: handles plus IV bytes, which
-- 'decodeHandles' cannot carry).
publishKeyResultFull :: StdInstance -> PlanResult -> IO (Either CULong [NativeOutput])
publishKeyResultFull inst pr = case pr of
  Reject rej -> do
    publishRejection inst rej
    pure (Left (stdRvOf (rejCode rej)))
  Immediate pc -> do
    ePub <- publishCommit inst pc
    case ePub of
      Left fault -> pure (Left (faultRv fault))
      Right ()
        | pcCode pc == CKR_OK -> pure (Right (pcOutputs pc))
        | otherwise -> pure (Left (stdRvOf (pcCode pc)))
  Execute _ _ -> pure (Left ckrGeneralError)

-- | Finish key work under the write lock when it makes token objects.
-- The engine work is done by then: a slow key generation does not keep
-- other processes waiting.
withWriteFor :: PendingWork -> StdInstance -> (CULong -> a) -> IO a -> IO a
withWriteFor pw inst refuse
  | pendingWantsToken pw = withWriteLock inst refuse
  | otherwise = id

-- | Execute one key-management plan: denials report their code;
-- effects run through the instance backend with snapshot keys and
-- finish against a fresh snapshot; immediate commits publish.
-- Owner-aware read-only enforcement ('admitPending') refuses
-- token-object creation before any effect runs. Returns the
-- decoded handle outputs, or the CK_RV.
runKeyPlan
  :: StdInstance -> Model -> SessionState -> KeyPlan -> IO (Either CULong [Word64])
runKeyPlan inst m st kp = case kp of
  KeyDenied deny -> pure (Left (stdRvOf (kdCode deny)))
  KeyImmediate pr -> publishKeyResult inst pr
  -- Finisher-incoherent pairs refuse BEFORE any effect
  -- runs (same GENERAL_ERROR class as 'finishWork' internals).
  KeyEffect pw fx
    | not (keyPairCompatible pw fx) -> pure (Left (stdRvOf CKR_GENERAL_ERROR))
    | Left deny <- admitPending m st pw -> pure (Left (stdRvOf (kdCode deny)))
    | otherwise -> do
    res <- runEffect (siBackend inst) (stdResolver m) fx
    withWriteFor pw inst Left $ do
     m2 <- snapshotModel (siEnv inst)
     case finishWork (envRules (siEnv inst)) m2 st pw res of
      Immediate pc -> publishKeyResult inst (Immediate pc)
      Reject rej -> publishKeyResult inst (Reject rej)
      Execute res' (EffectCrypto fx') -> do
        res2 <- runEffect (siBackend inst) (stdResolver m2) fx'
        m3 <- snapshotModel (siEnv inst)
        case finishEffect (envRules (siEnv inst)) m3 res' (encodeResult res2) of
          Left rej -> publishKeyResult inst (Reject rej)
          Right pc -> publishKeyResult inst (Immediate pc)

-- | Execute one key-management plan with full outputs (the
-- key-material path): the 'runKeyPlan' flow, returning the
-- native outputs instead of decoded handles.
runKeyPlanFull
  :: StdInstance -> Model -> SessionState -> KeyPlan -> IO (Either CULong [NativeOutput])
runKeyPlanFull inst m st kp = case kp of
  KeyDenied deny -> pure (Left (stdRvOf (kdCode deny)))
  KeyImmediate pr -> publishKeyResultFull inst pr
  KeyEffect pw fx
    | not (keyPairCompatible pw fx) -> pure (Left (stdRvOf CKR_GENERAL_ERROR))
    | Left deny <- admitPending m st pw -> pure (Left (stdRvOf (kdCode deny)))
    | otherwise -> do
    res <- runEffect (siBackend inst) (stdResolver m) fx
    withWriteFor pw inst Left $ do
     m2 <- snapshotModel (siEnv inst)
     case finishWork (envRules (siEnv inst)) m2 st pw res of
      Immediate pc -> publishKeyResultFull inst (Immediate pc)
      Reject rej -> publishKeyResultFull inst (Reject rej)
      Execute res' (EffectCrypto fx') -> do
        res2 <- runEffect (siBackend inst) (stdResolver m2) fx'
        m3 <- snapshotModel (siEnv inst)
        case finishEffect (envRules (siEnv inst)) m3 res' (encodeResult res2) of
          Left rej -> publishKeyResultFull inst (Reject rej)
          Right pc -> publishKeyResultFull inst (Immediate pc)

-- | Publish one key-material result: handles into the ordered
-- slots, IV bytes into the sized buffers (zero-length IVs
-- write nothing), and an invalid primary when the caller
-- passed a handle slot (the trio returns no primary key).
-- Anything off-shape fails closed with zero partial writes
-- past the failing point (slots poke in order; a shape
-- mismatch refuses before any poke).
publishKeyMat :: KeyMatSlots -> [NativeOutput] -> Ptr CULong -> IO CULong
publishKeyMat slots outs phKey =
  case (mapM handleOf handleOuts, ivOf "iv-client", ivOf "iv-server") of
    (Just hs, Just ivC, Just ivS)
      | length hs == length (kmsHandles slots)
      , BS.length ivC == kmsIvCLen slots
      , BS.length ivS == kmsIvSLen slots -> do
          zipWithM_ poke (kmsHandles slots) (map CULong hs)
          pokeIv (kmsIvC slots) ivC
          pokeIv (kmsIvS slots) ivS
          when (phKey /= nullPtr) (poke phKey (CULong 0))
          pure ckrOk
    _ -> pure ckrGeneralError
  where
    handleOuts = [bs | NativeOutput (RegionHandle "key") bs <- outs]
    ivOf name = case [bs | NativeOutput (RegionBytes n _) bs <- outs, n == name] of
      [bs] -> Just bs
      [] -> Just BS.empty
      _ -> Nothing
    handleOf = beWord64
    pokeIv _ iv | BS.null iv = pure ()
    pokeIv ptr iv =
      BSU.unsafeUseAsCString iv $ \src ->
        copyBytes (castPtr ptr) src (BS.length iv)

-- | Resolve a session and run a key-path continuation with its
-- state (unknown handles refuse exactly as planning would).
-- Writability is owner-aware and enforced at the key-plan runner
-- ('admitPending'), which sees the pending objects; wrap creates
-- nothing and is ungated. Transport only, like 'requireSession'.
withSessionState
  :: StdInstance -> CULong -> (SessionState -> IO CULong) -> IO CULong
withSessionState inst (CULong h) k =
  withStdSession inst (CULong h) $ \sid -> do
    m <- snapshotModel (siEnv inst)
    case lookupSession m sid of
      Nothing -> pure (stdRvOf CKR_SESSION_HANDLE_INVALID)
      Just st -> k st

-- | Generate one secret key from a template frame. The
-- pre-master keygens take raw version bytes, PBKD2 takes the
-- native @CK_PKCS5_PBKD2_PARAMS2@ struct (normalized onto
-- @pbkd2-params\/2@ here; unmappable images pass through raw so
-- the recipe refusal is unchanged), and PBE takes the native
-- @CK_PBE_PARAMS@ struct (normalized onto @pbe-params\/1@
-- plus the caller IV slot, written on success only); the
-- planner refuses params on every other keygen.
haskokiStdGenerateKey
  :: StablePtr StdInstance -> CULong -> CULong -> Ptr Word8 -> CULong
  -> Ptr Word8 -> CULong -> Ptr CULong -> Int64 -> Int64 -> IO CULong
haskokiStdGenerateKey ctx h (CULong mech) pFrame (CULong frameLen)
    pParams (CULong paramsLen) phKey cEntryMech cEntryRev =
  withStdCtx ctx $ \inst ->
    if phKey == nullPtr
      then pure ckrArgsBad
      else withSessionState inst h $ \st -> do
        eTmpl <- readCreationFrame pFrame (CULong frameLen)
        eParams <- decodeInputBytes pParams paramsLen
        case (eTmpl, eParams) of
          (Left ferr, _) -> pure (frameErrorRV ferr)
          (_, Left _) -> pure ckrArgsBad
          (Right entries, Right raw) -> do
            let mid = MechanismId (fromIntegral mech)
            (params, mIvSlot) <- case kdfRecipeFor mid of
              Just r | rkPbkd2 r ->
                (, Nothing) . fromMaybe raw <$> normalizePbkd2Params2 pParams paramsLen
              _ | Just r <- pbeRecipeFor mid -> do
                mPbe <- normalizePbeParamsMaybeIv pParams paramsLen
                pure $ case mPbe of
                  -- RC4 makes no IV: pInitVector is ignored.
                  Just (b, slot)
                    | pbeIvLen (pbeKind r) == 0 -> (b, Nothing)
                    | isJust slot -> (b, slot)
                  _ -> (raw, Nothing)
              _ -> pure (raw, Nothing)
            m <- snapshotModel (siEnv inst)
            settings <- liveSettings inst (Just (ssSlot st))
            -- One revision per call, as for pairs: a set that lands
            -- mid-delay cannot smuggle a removed mechanism through.
            if mechanismRefused settings (fromIntegral mech)
              then do
                forM_ (siLive inst) $ \(LiveControl watch _) -> do
                  fr <- mechanismRefusalRow watch (Just (unSlotId (ssSlot st)))
                    (fromIntegral mech) (fromIntegral cEntryMech) (fromIntegral cEntryRev)
                  liveRuleRow inst "C_GenerateKey" (Just (unSlotId (ssSlot st))) 0x70 fr
                usdtTerminalKey inst F_GenerateKey mid BS.empty Nothing
                  (stdRvOf CKR_MECHANISM_INVALID)
              else case mIvSlot of
              Just slot -> do
                eOut <- runKeyPlanFull inst m st
                  (planGenerateKey (envRules (siEnv inst)) m st mid params entries)
                case eOut of
                  Left rv -> usdtTerminalKey inst F_GenerateKey mid BS.empty Nothing rv
                  Right outs -> do
                    rv <- publishPbeKey slot outs phKey
                    usdtTerminalKey inst F_GenerateKey mid BS.empty Nothing rv
              Nothing -> do
                eHs <- runKeyPlan inst m st
                  (planGenerateKey (envRules (siEnv inst)) m st mid params entries)
                case eHs of
                  Left rv -> usdtTerminalKey inst F_GenerateKey mid BS.empty Nothing rv
                  Right [oh] -> do
                    poke phKey (CULong oh)
                    usdtTerminalKey inst F_GenerateKey mid BS.empty Nothing ckrOk
                  Right _ -> usdtTerminalKey inst F_GenerateKey mid BS.empty Nothing
                    ckrGeneralError

-- | Publish one PBE keygen result: the handle into the caller
-- slot and the 8 IV bytes into the params-embedded buffer.
-- Anything off-shape fails closed with zero partial writes.
publishPbeKey :: Ptr Word8 -> [NativeOutput] -> Ptr CULong -> IO CULong
publishPbeKey slot outs phKey =
  case (handles, ivs) of
    ([h], [iv]) | BS.length iv == 8 -> do
      poke phKey (CULong h)
      BSU.unsafeUseAsCString iv $ \src ->
        copyBytes (castPtr slot) src 8
      pure ckrOk
    _ -> pure ckrGeneralError
  where
    handles = [w | NativeOutput (RegionHandle "key") bs <- outs, Just w <- [beWord64 bs]]
    ivs = [bs | NativeOutput (RegionBytes n _) bs <- outs, n == "iv"]

-- | Generate a key pair from public/private template frames.
haskokiStdGenerateKeyPair
  :: StablePtr StdInstance -> CULong -> CULong -> Ptr Word8 -> CULong
  -> Ptr Word8 -> CULong -> Ptr CULong -> Ptr CULong -> Int64 -> Int64 -> IO CULong
haskokiStdGenerateKeyPair ctx h (CULong mech)
    pPubFrame (CULong pubLen) pPrivFrame (CULong privLen) phPub phPriv cEntryMech cEntryRev =
  withStdCtx ctx $ \inst ->
    if phPub == nullPtr || phPriv == nullPtr
      then pure ckrArgsBad
      else withSessionState inst h $ \st -> do
        ePub <- readCreationFrame pPubFrame (CULong pubLen)
        case ePub of
          Left ferr -> pure (frameErrorRV ferr)
          Right pubT -> do
            ePriv <- readCreationFrame pPrivFrame (CULong privLen)
            case ePriv of
              Left ferr -> pure (frameErrorRV ferr)
              Right privT -> do
                m <- snapshotModel (siEnv inst)
                let mid = MechanismId (fromIntegral mech)
                    plan = planGenerateKeyPair (envRules (siEnv inst)) m st mid pubT privT
                settings <- liveSettings inst (Just (ssSlot st))
                eHs <- case (plan, genAllowance settings mid pubT) of
                  -- One revision per call: the mechanism is re-checked
                  -- against the same settings the allowlist reads, so
                  -- a set that lands mid-delay cannot mix the entry
                  -- mechanisms with the later allowlist.
                  (KeyEffect _ _, _)
                    | mechanismRefused settings (fromIntegral mech) -> do
                        forM_ (siLive inst) $ \(LiveControl watch _) -> do
                          fr <- mechanismRefusalRow watch (Just (unSlotId (ssSlot st)))
                            (fromIntegral mech) (fromIntegral cEntryMech) (fromIntegral cEntryRev)
                          liveRuleRow inst "C_GenerateKeyPair" (Just (unSlotId (ssSlot st))) 0x70 fr
                        pure (Left (stdRvOf CKR_MECHANISM_INVALID))
                  -- The planner's denial wins: a malformed template
                  -- keeps its error, and only a clean plan meets the
                  -- allowlist, before either object is made.
                  (KeyEffect _ _, Just code) -> pure (Left (stdRvOf code))
                  _ -> runKeyPlan inst m st plan
                case eHs of
                  Left rv ->
                    usdtTerminalKey inst F_GenerateKeyPair mid BS.empty Nothing rv
                  Right [ohPub, ohPriv] -> do
                    poke phPub (CULong ohPub)
                    poke phPriv (CULong ohPriv)
                    usdtTerminalKey inst F_GenerateKeyPair mid BS.empty
                      (Just (ExternalHandle (fromIntegral ohPriv))) ckrOk
                  Right _ ->
                    usdtTerminalKey inst F_GenerateKeyPair mid BS.empty Nothing
                      ckrGeneralError

-- | Fixed output width for the async-eligible sign rows (#123):
-- plain CKM_SHA256_HMAC signs 32 bytes; CKM_SHA256_RSA_PKCS signs
-- the modulus width off the slot's key. Anything else (GENERAL
-- tags, other mechanisms, non-empty parameters, unresolvable keys)
-- stays synchronous.
signAsyncOutLen :: Model -> SessionId -> MechanismId -> ByteString -> Maybe Word64
signAsyncOutLen m sid mech params
  | mech == MechanismId ckm_SHA256_HMAC, BS.null params = Just 32
  | mech == MechanismId ckm_SHA256_RSA_PKCS, BS.null params = rsaWidth
  | otherwise = Nothing
  where
    rsaWidth = do
      st <- lookupSession m sid
      active <- lookupSingle (ssOps st) SlotSign
      oid <- commonKey (commonOf active)
      ost <- Map.lookup oid (mObjects m)
      width <- rsaSignWidth ost
      case width of
        n | n > 0 -> Just (fromIntegral n)
        _ -> Nothing

-- | The RSA signature width behind a key object: the DER modulus
-- first, else the raw stamped modulus attribute WITHOUT zero
-- stripping. An overstated gate only keeps the call synchronous;
-- an understated one would submit a job the delivery sizing could
-- never satisfy, so this errs long where 'recoverModulusWidth'
-- errs short.
rsaSignWidth :: ObjectState -> Maybe Int
rsaSignWidth ost = case keyBytesOf ost of
  Just der -> case parseRsaPublic der of
    Just (n, _) -> Just (BS.length n)
    Nothing -> case parseRsaPrivate der of
      Just crt -> Just (BS.length (crtN crt))
      Nothing -> fromAttr
  Nothing -> fromAttr
  where
    fromAttr = case Map.lookup AttrModulus (osAttrs ost) of
      Just (ValBytes n) ->
        if BS.null n then Nothing else Just (BS.length n)
      _ -> Nothing

-- | Only a fresh fixed-width FxSign execution with adequate caller storage
-- can become pending. Planner refusals, staged recalls, queries, finals,
-- other mechanisms, short buffers and ordinary sessions all use the
-- existing synchronous publication/encoding dialogue.
runStdSignBuffered
  :: StdInstance -> SessionId -> ByteString -> Ptr Word8 -> Ptr CULong
  -> Word64 -> IO CULong
runStdSignBuffered inst sid input pSig pLen cap = do
  m <- snapshotModel (siEnv inst)
  let req = Request Pkcs11_3_2 F_Sign (Just sid) Nothing input
        [RegionBytes "sign" (IntentBuffer cap)]
      planned = planCall (envRules (siEnv inst)) m req
      mArgMech = case planned of
        Execute _ (EffectCrypto (FxSign mech _ _ _)) -> Just mech
        _ -> Nothing
      synchronous = do
        epc <- runCryptoPlanOn inst m planned
        case epc of
          Left rv
            | rv == ckrBufferTooSmall -> do
                mPost <- snapshotModel (siEnv inst)
                when (usdtSlotStaged mPost sid SlotSign) $
                  usdtRetainFor inst mPost sid SlotSign F_Sign
                reportShortLength inst sid SlotSign pLen
            | otherwise -> usdtTerminalRV inst m sid SlotSign F_Sign
                ModeSync PathReject mArgMech rv
          Right pc -> do
            rv <- encodeCryptoCommit inst sid SlotSign F_Sign m
              EncodeTerminal mArgMech pSig pLen cap pc
            when (rv == ckrOk && isOtpSignOp m sid) $
              rebaseOtpPointers pSig
            pure rv
  case planned of
    Execute _ (EffectCrypto (FxSign mech _ params _))
      | Just need <- signAsyncOutLen m sid mech params
      , cap >= need -> do
          enabled <- isAsyncSession (siAsyncTable inst) sid
          if not enabled then synchronous else do
            views <- readIORef (siAsyncViews inst)
            case Map.lookup sid views of
              Nothing -> pure ckrGeneralError
              Just view -> do
                c <- deRefStablePtr view
                live <- readIORef (acLive c)
                if not (Set.null live)
                  then pure (stdRvOf CKR_OPERATION_ACTIVE)
                  else startStdJob inst sid view JobSign input pSig (min cap maxOutputBytes)
    _ -> synchronous


-- | Publish 'terminateSlotDelta' and free the live backend
-- context a dying slot still holds, digest or HMAC.
publishTermination :: StdInstance -> SessionState -> SlotKind -> IO ()
publishTermination inst st kind = do
  _ <- publishStd inst (terminateSlotDelta st kind)
  drainReleases (siBackend inst)
    [ ReleaseEngineResource rid
    | Just rid <- [lookupSingle (ssOps st) kind >>= liveResourceOf . commonOf]
    ]

-- | Refuse a crypto data call with ARGS_BAD after terminating the
-- session's active operation of this slot kind. With no active op
-- this is a plain refusal. Staged bytes dying here get their
-- abandoned end from 'terminateSlot' itself, which flushes.


refuseArgsTerminate :: StdInstance -> SessionId -> SlotKind -> IO CULong
refuseArgsTerminate inst sid kind =
  terminateSlot inst sid kind >> pure ckrArgsBad

-- | The code for a decoded-input failure: an overlong input takes
-- the caller-supplied length code (which names the input kind),
-- while a null pointer with a nonzero length stays ARGS_BAD (a
-- shape error, not a length error).


-- | Terminate one session op slot, if active. Shared by the
-- Haskell-side early refusals and the C NULL-argument guards (via
-- 'haskokiStdTerminateSlot'): input-decode failures never reach the
-- planner, but the spec terminates on every error other than
-- BUFFER_TOO_SMALL (only the successful length query keeps the
-- slot), so the FFI publishes the termination itself.
terminateSlot :: StdInstance -> SessionId -> SlotKind -> IO ()
terminateSlot inst sid kind = do
  when (kind == SlotDigest) (void (cancelStdAsyncBinding inst sid JobDigest))
  when (kind == SlotSign) (void (cancelStdAsyncBinding inst sid JobSign))
  m <- snapshotModel (siEnv inst)
  case lookupSession m sid of
    Nothing -> pure ()
    Just st -> case lookupSingle (ssOps st) kind of
      Nothing -> pure ()
      Just _ -> do
        publishTermination inst st kind
        mPost <- snapshotModel (siEnv inst)
        usdtFlushAbandoned inst m mPost sid
        pure ()


-- | Resolve a session for the crypto dialogues (unknown handles
-- refuse exactly as planning would).
withStdSession :: StdInstance -> CULong -> (SessionId -> IO CULong) -> IO CULong
withStdSession inst (CULong h) k = do
  m <- snapshotModel (siEnv inst)
  case lookupSession m (SessionId (fromIntegral h)) of
    Nothing -> pure (stdRvOf CKR_SESSION_HANDLE_INVALID)
    Just st -> k (ssId st)

-- | The delta that terminates one session op slot: the slot leaves
-- the session ops, and a context grant left with no pending
-- operation to spend on drops back to a plain user login - the same
-- invalidation the step path applies ('invalidateStaleGrant'), so a
-- grant for one operation never authorizes the next. Early FFI
-- refusals publish this without reaching the planner, which is why
-- the grant check lives here rather than only on the step path.


decodeFailureRv :: ReturnCode -> DecodeError -> ReturnCode
decodeFailureRv tooLarge err = case err of
  DecodeTooLarge _ -> tooLarge
  DecodeNullInput _ -> CKR_ARGUMENTS_BAD

-- | 'refuseArgsTerminate' with the decoded-input code: the slot
-- still terminates, but an overlong input reports the length code
-- that names it.


refuseDecodeTerminate
  :: StdInstance -> SessionId -> SlotKind -> ReturnCode -> DecodeError -> IO CULong
refuseDecodeTerminate inst sid kind tooLarge err =
  terminateSlot inst sid kind >> pure (stdRvOf (decodeFailureRv tooLarge err))

-- | Slot codes mirrored from @HSK_SLOT_*@ (cbits/stdsurf_internal.h,
-- the single authority for the values).
hskSlotDigest, hskSlotSign, hskSlotVerify, hskSlotEncrypt, hskSlotDecrypt :: Word64
hskSlotDigest = 0
hskSlotSign = 1
hskSlotVerify = 2
hskSlotEncrypt = 3
hskSlotDecrypt = 4


terminateSlotDelta :: SessionState -> SlotKind -> StateDelta
terminateSlotDelta st kind = StateDelta (opsDelta ++ loginDelta)
  where
    ops' = removeSingle kind (ssOps st)
    opsDelta = [DeltaSetSessionOps (ssId st) ops']
    loginDelta =
      [ DeltaSetSessionLogin (ssId st) LoginUser
      | ssLogin st == LoginContextUser
      , not (hasAuthPendingOp ops')
      ]


-- | Dispatcher only: T-N06 has no production caller. Reading the IORef takes
-- no registry lock; no model gate, store lock or async lease is held here.
surrenderDigest :: StdInstance -> SessionId -> IO NotifyDecision
surrenderDigest inst sid = do
  notification <- Map.lookup sid <$> readIORef (siNotify inst)
  maybe (pure NotifyContinue) (dispatchSessionNotifyWith (siNotifyInvoker inst) sid) notification

-- | Internal, typed failure-observation seam. Production supplies no-op IO;
-- observers run outside model gates/STM, before output ownership transfers.


foreign export ccall "haskoki_std_terminate_slot" haskokiStdTerminateSlot
  :: StablePtr StdInstance -> CULong -> CULong -> IO CULong

-- | Terminate one session op slot for the C NULL-argument guards
-- (unknown sessions and slot codes are silent no-ops). Always
-- reports OK: the caller already decided the refusal code.
haskokiStdTerminateSlot
  :: StablePtr StdInstance -> CULong -> CULong -> IO CULong
haskokiStdTerminateSlot ctx (CULong h) (CULong slot) =
  withStdCtx ctx $ \inst -> do
    case decodeSlotKind (fromIntegral slot) of
      Nothing -> pure ()
      Just kind -> terminateSlot inst (SessionId (fromIntegral h)) kind
    pure ckrOk


-- ---------------------------------------------------------------------------
-- message operations
-- ---------------------------------------------------------------------------


decodeSlotKind :: Word64 -> Maybe SlotKind
decodeSlotKind w
  | w == hskSlotDigest = Just SlotDigest
  | w == hskSlotSign = Just SlotSign
  | w == hskSlotVerify = Just SlotVerify
  | w == hskSlotEncrypt = Just SlotEncrypt
  | w == hskSlotDecrypt = Just SlotDecrypt
  | otherwise = Nothing
