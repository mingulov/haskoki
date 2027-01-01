{- | Pure transitions: plan, finish, publish.

Binding signatures (architecture section 5):

@
planCall
  :: Rules -> Model -> Request -> PlanResult
finishEffect
  :: Rules -> Model -> Reservation -> EngineResult
  -> Either Rejection PreparedCommit
publishDelta
  :: Model -> StateDelta -> Either ModelFault Model
@
-}
module Haskoki.Transition
  ( planCall
  , planDecoded
  , planTerminate
  , finishEffect
  , publishDelta
  , reservationStale
  , toCryptoError
  -- | Exposed for the white-box scope pin (the silent-step
  -- arm is unreachable for foreign functions through 'planCall',
  -- by construction).
  , packStep
  -- | Exposed for the finisher-coverage pin: the regression
  -- test asserts the exact Just-set over all 'FunctionId's.
  , runFinisher
  -- | Exposed for the FFI: aborts an open message after an
  -- over-bound part the FFI could not decode.
  , planMessageAbort
  , AbortInput (..)
  ) where

import qualified Data.ByteString as BS
import qualified Data.ByteString.Char8 as BC8
import qualified Data.Map.Strict as Map
import Data.Maybe (fromMaybe, isJust, isNothing)

import Haskoki.Model
  ( HandleBinding (..)
  , Model (..)
  , ObjectState (..)
  , SessionState (..)
  , lookupObject
  , lookupSession
  , lookupTokenAuth
  , liveRules
  , pinExpired
  , sessionsOnSlot
  , slotRevision
  , tokenProtected
  )
import Haskoki.Outcome
  ( BackendFailure (..)
  , CryptoStep (..)
  , DeltaOp (..)
  , EffectRequest (EffectCrypto)
  , EngineResult (..)
  , NativeOutput (..)
  , PlanResult (..)
  , PreparedCommit (..)
  , Rejection (..)
  , Reservation (..)
  , ResourceRelease (..)
  , RevisionDep (..)
  , StateDelta (..)
  )
import Haskoki.Object
  ( objectPrivate
  , parseTemplate
  , parseWanted
  , planCopyObject
  , planCreateObject
  , planDestroyObject
  , planFindObjects
  , planGetAttributes
  , planGetObjectSize
  , planSetAttributes
  )
import Haskoki.Operation
  ( ActiveOp
  , CipherDir (..)
  , CipherSpec
  , CryptoEffect (..)
  , CryptoError (..)
  , CryptoResult (..)
  , DualState (..)
  , InitArgs (..)
  , InitOutcome (..)
  , KeyPolicy (..)
  , MsgFamily (..)
  , OpEnv (..)
  , RecoverRole (..)
  , RecoverSpec
  , SessionOps
  , SlotKind (..)
  , StepOutcome (..)
  , activeCipher
  , activeDigest
  , activeRecover
  , activeSign
  , activeVerify
  , cancelDropsPendingAuth
  , cancelOperation
  , cancelOps
  , commonKey
  , denyOutcome
  , commonOf
  , dualOf
  , hasAuthPendingOp
  , hasSingleAuthPendingOp
  , initMessageOperation
  , initOperation
  , insertOp
  , keptCause
  , liveResourceOf
  , lookupSingle
  , mergeFinishedOps
  , msgFamilyKind
  , msgFamilyOp
  , noteStagedCall
  , removeSingle
  , reopenStaged
  , retryStaged
  , setCommon
  , setDual
  , setSignature
  , stagedOf
  , stagedFromOneShot
  )
import Haskoki.Operation.Cipher
  ( finishCipher
  , finishCipherUpdate
  , planCipherFinal
  , planCipherOneShot
  , planCipherUpdate
  , retryCipherFinal
  )
import Haskoki.Operation.Codec
  ( cipherShapeFor
  , decodeCancelInput
  , decodeInitInput
  , decodeMsgBegin
  , decodeMsgNext
  , decodeMsgOneShot
  , decodeVerifyInput
  )
import Haskoki.Operation.Digest
  ( finishDigest
  , finishDigestFeed
  , finishDigestInit
  , planDigestFinal
  , planDigestOneShot
  , planDigestUpdate
  , retryDigestFinal
  )
import Haskoki.Operation.Effect
  ( mkDeny
  )
import Haskoki.Operation.Message
  ( AbortInput (..)
  , abortMessageFor
  , finalizeMessage
  , finishMessage
  , planMessageBegin
  , planMessageNext
  , planMessageOneShot
  , retryMsgNextFor
  , retryMsgOneShotFor
  )
import Haskoki.Operation.Signature
  ( finishHmacUpdate
  , finishSign
  , finishSignRecover
  , finishVerify
  , finishVerifyRecover
  , planSignFinal
  , planSignOneShot
  , planSignRecoverOneShot
  , planSignUpdate
  , planVerifyFinal
  , planVerifyOneShot
  , planVerifyRecoverOneShot
  , planVerifySignature
  , planVerifySignatureFinal
  , planVerifySignatureUpdate
  , planVerifyUpdate
  , retrySignFinal
  )
import Haskoki.Output (OutputPlan (..), TypedWrite (..), typedWriteBytes)
import Haskoki.Recipe.MuGen (muRecipeFor)
import Haskoki.Registry (MechanismId, Operation (..))
import Haskoki.Request
  ( DecodedRequest (..)
  , FunctionId (..)
  , InitFunction (..)
  , OutputIntent (..)
  , OutputRegion (..)
  , Request (..)
  , initFunctionId
  )
import qualified Haskoki.Request as Req (initOperation)
import Haskoki.Rules (Rules (..))
import Haskoki.Transition.InitPin
import Haskoki.Transition.OpName
import Haskoki.Transition.Publish
import Haskoki.Session
  ( ActiveLogin (..)
  , AdmitDeny (..)
  , EffectivePolicy (epMaxPinAttempts)
  , LoginKind (..)
  , LoginOutcome (..)
  , PinCheck (..)
  , SessionLogin (..)
  , TokenAuth (taLogin, taPinChanged, taSoAttempts, taSoLocked, taUserAttempts, taUserLocked)
  , admitCode
  , admitObjects
  , admitSession
  , admitWritable
  , closeSessionAuth
  , denyCode
  , effectivePolicy
  , locksAt
  , loginAttempt
  , logoutToken
  , parseLoginArgs
  , parseOpenArgs
  , tokenAuthNew
  )
import Haskoki.Types
  ( ExternalHandle
  , ReturnCode (..)
  , SessionId (..)
  , SlotId (..)
  )

-- | Plan one call against the model. Session-scoped functions with an
-- unknown session reject with no fabricated output and no mutation.
-- Lifecycle calls (open/close/login/logout) commit immediately: they
-- are pure state transitions with no engine effect.
planCall :: Rules -> Model -> Request -> PlanResult
planCall configured model req = case reqFunction req of
  F_GetInfo -> Immediate okEmpty
  F_GetSlotList -> Immediate okEmpty
  F_GetSessionInfo -> withSession $ \_st -> Immediate okEmpty
  F_OpenSession -> planOpenSession rules model req
  F_CloseSession -> withSession $ \st -> planCloseSession model st
  F_Login -> withSession $ \st -> planLogin rules model req st
  F_Logout -> withSession $ \st -> planLogout model st
  -- Provisioning lifecycle (pure auth/object half only): the new
  -- PIN bytes NEVER ride 'reqInput' (they would render through
  -- 'Show') - the FFI commits them as a durable credential
  -- fragment alongside the published delta. InitToken is
  -- slot-scoped (no session); InitPIN/SetPIN are session-scoped.
  F_InitToken -> planInitToken rules model req
  F_InitPIN -> withSession $ planInitPin model
  F_SetPIN -> withSession $ \st -> planSetPin rules model req st
  F_SessionCancel -> withSession $ planSessionCancel req
  -- Legacy-bytes compat decode (see F_CreateObject).
  F_DigestInit -> withSession $ planInitCompat rules model req InitDigest
  F_Digest -> withSession $ planRetryable req SlotDigest
    (\ops st -> planDigestOneShot ops st "" (reqInput req))
    (retryFor SlotDigest)
  F_SignInit -> withSession $ planInitCompat rules model req InitSign
  F_Sign -> withSession $ planRetryable req SlotSign
    (\ops st -> planSignOneShot ops st "" (reqInput req))
    (retryFor SlotSign)
  -- Recovery inits arrive decoded only (the caller fixes the
  -- modulus-width shape 'DRInitRecover' carries): no legacy-bytes
  -- arm exists, so byte-carrying callers refuse.
  F_SignRecoverInit -> withSession $ \_st ->
    badArgs "sign-recover init arrives decoded"
  F_SignRecover -> withSession $ planRetryable req SlotSign
    (\ops st -> planSignRecoverOneShot ops st "" (reqInput req))
    (retryFor SlotSign)
  F_DigestUpdate -> withSession $ planData req SlotDigest $ \ops st ->
    planDigestUpdate ops st (reqInput req)
  F_DigestFinal -> withSession $ planRetryable req SlotDigest
    (\ops st -> planDigestFinal ops st "")
    retryDigestFinal
  F_SignUpdate -> withSession $ planData req SlotSign $ \ops st ->
    planSignUpdate ops st (reqInput req)
  F_SignFinal -> withSession $ planRetryable req SlotSign
    (\ops st -> planSignFinal ops st "") retrySignFinal
  F_VerifyInit -> withSession $ planInitCompat rules model req InitVerify
  F_Verify -> withSession $ \st -> case decodeVerifyInput (reqInput req) of
    Nothing -> badArgs "malformed verify input"
    Just (dat, sig) -> planOutput req SlotVerify
      (\ops s -> planVerifyOneShot ops s "" dat sig) st
  -- Recovery inits arrive decoded only (see
  -- 'F_SignRecoverInit'): no legacy-bytes arm exists.
  F_VerifyRecoverInit -> withSession $ \_st ->
    badArgs "verify-recover init arrives decoded"
  F_VerifyRecover -> withSession $ planRetryable req SlotVerify
    (\ops st -> planVerifyRecoverOneShot ops st "" (reqInput req))
    (retryFor SlotVerify)
  F_VerifyUpdate -> withSession $ planData req SlotVerify $ \ops st ->
    planVerifyUpdate ops st (reqInput req)
  F_VerifyFinal -> withSession $ planOutput req SlotVerify $ \ops st ->
    planVerifyFinal ops st "" (reqInput req)
  -- The signature form arrives decoded only: no legacy-bytes arm.
  F_VerifySignatureInit -> withSession $ \_st ->
    badArgs "verify-signature init arrives decoded"
  F_VerifySignature -> withSession $ planOutput req SlotVerify $ \ops st ->
    planVerifySignature ops st (reqInput req)
  F_VerifySignatureUpdate -> withSession $ planData req SlotVerify $ \ops st ->
    planVerifySignatureUpdate ops st (reqInput req)
  F_VerifySignatureFinal -> withSession $
    planOutput req SlotVerify planVerifySignatureFinal
  F_EncryptInit -> withSession $ planInitCompat rules model req InitEncrypt
  F_Encrypt -> withSession $ planRetryable req SlotEncrypt
    (\ops st -> planCipherOneShot ops st SlotEncrypt "" (reqInput req))
    (retryFor SlotEncrypt)
  F_EncryptUpdate -> withSession $ planData req SlotEncrypt $ \ops st ->
    planCipherUpdate ops st SlotEncrypt (reqInput req) (updateIntent req)
  F_EncryptFinal -> withSession $ planRetryable req SlotEncrypt
    (\ops st -> planCipherFinal ops st SlotEncrypt "")
    (retryCipherFinal SlotEncrypt)
  F_DecryptInit -> withSession $ planInitCompat rules model req InitDecrypt
  F_Decrypt -> withSession $ planRetryable req SlotDecrypt
    (\ops st -> planCipherOneShot ops st SlotDecrypt "" (reqInput req))
    (retryFor SlotDecrypt)
  F_DecryptUpdate -> withSession $ planData req SlotDecrypt $ \ops st ->
    planCipherUpdate ops st SlotDecrypt (reqInput req) (updateIntent req)
  F_DecryptFinal -> withSession $ planRetryable req SlotDecrypt
    (\ops st -> planCipherFinal ops st SlotDecrypt "")
    (retryCipherFinal SlotDecrypt)
  F_MessageEncryptInit -> withSession $ messageInit MsgEncrypt
  F_MessageDecryptInit -> withSession $ messageInit MsgDecrypt
  F_MessageSignInit -> withSession $ messageInit MsgSign
  F_MessageVerifyInit -> withSession $ messageInit MsgVerify
  F_EncryptMessage -> withSession $ planMsgOneShot req MsgEncrypt
  F_DecryptMessage -> withSession $ planMsgOneShot req MsgDecrypt
  F_SignMessage -> withSession $ planMsgOneShot req MsgSign
  F_VerifyMessage -> withSession $ planMsgOneShot req MsgVerify
  F_EncryptMessageBegin -> withSession $ planMsgBegin req MsgEncrypt
  F_DecryptMessageBegin -> withSession $ planMsgBegin req MsgDecrypt
  F_SignMessageBegin -> withSession $ planMsgBegin req MsgSign
  F_VerifyMessageBegin -> withSession $ planMsgBegin req MsgVerify
  F_EncryptMessageNext -> withSession $ planMsgNext req MsgEncrypt
  F_DecryptMessageNext -> withSession $ planMsgNext req MsgDecrypt
  F_SignMessageNext -> withSession $ planMsgNext req MsgSign
  F_VerifyMessageNext -> withSession $ planMsgNext req MsgVerify
  F_MessageEncryptFinal -> withSession $ planMsgFinal req MsgEncrypt
  F_MessageDecryptFinal -> withSession $ planMsgFinal req MsgDecrypt
  F_MessageSignFinal -> withSession $ planMsgFinal req MsgSign
  F_MessageVerifyFinal -> withSession $ planMsgFinal req MsgVerify
  -- Legacy-bytes compat decode - the ONE decode of
  -- 'reqInput' for byte-carrying callers (a genuine representation
  -- boundary); admission now runs after decode (parse-first:
  -- full store + malformed bytes refuses ARGUMENTS_BAD, fail-safe
  -- either way).
  F_CreateObject -> withSession $ \st ->
    case parseTemplate (reqInput req) of
      Nothing -> badArgs "malformed create-object template"
      Just tmpl -> planDecoded rules model (DRCreateObject (ssId st) tmpl)
  F_DestroyObject -> withSession $ \st -> case reqHandle req of
    Nothing -> badArgs "destroy requires an object handle"
    Just h -> planDestroyObject model st h
  -- Legacy-bytes compat decode (see F_CreateObject);
  -- decode precedes admission (parse-first).
  F_CopyObject -> withSession $ \st ->
    case (reqHandle req, parseTemplate (reqInput req)) of
      (Just h, Just tmpl) -> planDecoded rules model (DRCopyObject (ssId st) h tmpl)
      (Nothing, _) -> badArgs "copy requires an object handle"
      (_, Nothing) -> badArgs "malformed copy-object template"
  -- Legacy-bytes compat decode (see F_CreateObject).
  F_FindObjects -> withSession $ \st -> case parseTemplate (reqInput req) of
    Nothing -> badArgs "malformed find template"
    Just tmpl -> planDecoded rules model (DRFindObjects (ssId st) tmpl)
  -- Legacy-bytes compat decode (see F_CreateObject).
  F_GetAttributeValue -> withSession $ \st ->
    case (reqHandle req, parseWanted (reqInput req)) of
      (Just h, Just wanted) -> planDecoded rules model (DRGetAttributeValue (ssId st) h wanted)
      (Nothing, _) -> badArgs "get-attributes requires an object handle"
      (_, Nothing) -> badArgs "malformed wanted-attribute list"
  F_GetObjectSize -> withSession $ \st -> case reqHandle req of
    Nothing -> badArgs "get-object-size requires an object handle"
    Just h -> planDecoded rules model (DRGetObjectSize (ssId st) h)
  -- Legacy-bytes compat decode (see F_CreateObject);
  -- decode precedes admission (parse-first).
  F_SetAttributeValue -> withSession $ \st ->
    case (reqHandle req, parseTemplate (reqInput req)) of
      (Just h, Just tmpl) -> planDecoded rules model (DRSetAttributeValue (ssId st) h tmpl)
      (Nothing, _) -> badArgs "set-attributes requires an object handle"
      (_, Nothing) -> badArgs "malformed set-attributes template"
  -- Key-management and dual identities never arrive through a
  -- legacy-bytes 'Request' (dedicated decoded-args entries; dual
  -- currently test-only - see 'notPlannedHere'): defensive
  -- totality arms; they reject loudly and change no observable
  -- behavior.
  F_GenerateKey -> withSession $ \_st -> notPlannedHere F_GenerateKey
  F_GenerateKeyPair -> withSession $ \_st -> notPlannedHere F_GenerateKeyPair
  F_DeriveKey -> withSession $ \_st -> notPlannedHere F_DeriveKey
  F_WrapKey -> withSession $ \_st -> notPlannedHere F_WrapKey
  F_UnwrapKey -> withSession $ \_st -> notPlannedHere F_UnwrapKey
  F_WrapKeyAuthenticated -> withSession $ \_st -> notPlannedHere F_WrapKeyAuthenticated
  F_UnwrapKeyAuthenticated -> withSession $ \_st -> notPlannedHere F_UnwrapKeyAuthenticated
  F_EncapsulateKey -> withSession $ \_st -> notPlannedHere F_EncapsulateKey
  F_DecapsulateKey -> withSession $ \_st -> notPlannedHere F_DecapsulateKey
  F_DigestEncryptUpdate -> withSession $ \_st -> notPlannedHere F_DigestEncryptUpdate
  F_DecryptDigestUpdate -> withSession $ \_st -> notPlannedHere F_DecryptDigestUpdate
  F_SignEncryptUpdate -> withSession $ \_st -> notPlannedHere F_SignEncryptUpdate
  F_DecryptVerifyUpdate -> withSession $ \_st -> notPlannedHere F_DecryptVerifyUpdate
  where
    rules = liveRules model configured
    messageInit fam st
      | pinExpired model st = expired
      | otherwise = planMessageInit rules model req fam st
    withSession :: (SessionState -> PlanResult) -> PlanResult
    withSession k = case reqSession req of
      Nothing -> missingSession
      Just sid -> case lookupSession model sid of
        Nothing -> missingSession
        Just st -> k st
    okEmpty :: PreparedCommit
    okEmpty = PreparedCommit
      { pcCode = CKR_OK
      , pcDelta = StateDelta []
      , pcPersist = []
      , pcOutputs = []
      , pcReleases = []
      , pcReasons = []
      }

-- | Reject for an unknown session (shared by 'planCall' and
-- 'planDecoded'): no fabricated output, no mutation.
missingSession :: PlanResult
missingSession = Reject Rejection
  { rejCode = CKR_SESSION_HANDLE_INVALID
  , rejOutputs = []
  , rejDelta = StateDelta []
  , rejReleases = []
  , rejReasons = ["unknown session"]
  , rejCause = Nothing
  }

-- | Reject malformed arguments (shared by 'planCall' and
-- 'planDecoded'): malformed requests never touch state.
badArgs :: String -> PlanResult
badArgs why = Reject Rejection
  { rejCode = CKR_ARGUMENTS_BAD
  , rejOutputs = []
  , rejDelta = StateDelta []
  , rejReleases = []
  , rejReasons = [why]
  , rejCause = Nothing
  }

-- | Reject an admission denial (shared by 'planCall' and
-- 'planDecoded').
admissionDenied :: AdmitDeny -> PlanResult
admissionDenied deny = Reject Rejection
  { rejCode = admitCode deny
  , rejOutputs = []
  , rejDelta = StateDelta []
  , rejReleases = []
  , rejReasons = ["admission denied: " ++ show deny]
  , rejCause = Nothing
  }

-- | Reject a function 'planCall' never plans: key-management
-- functions are planned through dedicated decoded-args entries
-- (the 'Haskoki.Operation.KeyManagement' planners, called
-- directly by the FFI and Detached layers); dual functions are
-- planned through the 'Haskoki.Operation.Dual' planners
-- (currently test-only, unwired from production entries).
-- Neither arrives through a legacy-bytes 'Request' - no
-- producer builds one - so this is defensive totality only:
-- reject loudly instead of crashing, changing no observable
-- behavior.
notPlannedHere :: FunctionId -> PlanResult
notPlannedHere fid = Reject Rejection
  { rejCode = CKR_FUNCTION_FAILED
  , rejOutputs = []
  , rejDelta = StateDelta []
  , rejReleases = []
  , rejReasons = ["not planned through planCall: " ++ show fid]
  , rejCause = Nothing
  }

-- | Run a decoded step against a known session id: unknown
-- sessions reject exactly as 'planCall' would.
withSessionSid :: Model -> SessionId -> (SessionState -> PlanResult) -> PlanResult
withSessionSid model sid k = case lookupSession model sid of
  Nothing -> missingSession
  Just st -> k st

-- | Plan one decoded request: the domain payload arrives
-- already decoded and validated, so this entry never parses
-- 'reqInput' - byte decoding happens only at genuine
-- representation boundaries (the FFI frame decoders, the wire
-- codecs, and 'planCall''s legacy-bytes compat arms). Session
-- lookup precedes admission, exactly as in 'planCall'.
planDecoded :: Rules -> Model -> DecodedRequest -> PlanResult
planDecoded configured model dreq = case dreq of
  DRCreateObject sid tmpl -> unexpired sid $ \st ->
    oneMore (planCreateObject model st tmpl)
  DRCopyObject sid h tmpl -> unexpired sid $ \st ->
    oneMore (planCopyObject model st h tmpl)
  DRFindObjects sid tmpl -> withSessionSid model sid $ \st ->
    planFindObjects rules model st tmpl
  DRGetAttributeValue sid h wanted -> withSessionSid model sid $ \st ->
    planGetAttributes model st h wanted
  DRGetObjectSize sid h -> withSessionSid model sid $ \st ->
    planGetObjectSize model st h
  DRSetAttributeValue sid h tmpl -> withSessionSid model sid $ \st ->
    planSetAttributes model st h tmpl
  -- Plan a classic init from decoded arguments: validate against
  -- the registry, capabilities, and key binding, and persist the
  -- slot immediately. A denied init allocates nothing, so its
  -- delta is empty. Digest inits allocate the backend
  -- stream through an effect instead: the finisher records the
  -- resource on the slot (except the external-mu row, which
  -- buffers and commits its slot immediately).
  DRInit sid ifunc mkey mech permits auth params -> unexpired sid $ \_ ->
    planInit rules model sid ifunc mkey mech permits auth params Nothing id
  -- A recovery init: the 'DRInit' shape with the caller-fixed
  -- recover shape threaded into the init arguments (a non-recovery
  -- tag carrying a shape fails closed in 'checkRecover').
  DRInitRecover sid ifunc mkey mech permits auth params spec -> unexpired sid $ \_ ->
    planInit rules model sid ifunc mkey mech permits auth params (Just spec) id
  -- A verify init whose slot also keeps the signature.
  DRInitVerifySignature sid mkey mech permits auth params sig -> unexpired sid $ \_ ->
    planInit rules model sid InitVerify mkey mech permits auth params Nothing
      (keepSignature sig)
  where
    rules = liveRules model configured
    -- Calls that start using the token under the user's login.
    unexpired sid act = withSessionSid model sid $ \st ->
      if pinExpired model st then expired else act st
    -- Room for one more object, asked last: an error of the call
    -- itself goes before a full store.
    oneMore plan = case plan of
      Reject _ -> plan
      _ -> either admissionDenied (const plan)
        (admitObjects rules (Map.size (mObjects model)) 1)
    keepSignature sig ops = case lookupSingle ops SlotVerify of
      Just active ->
        insertOp (setCommon active (setSignature sig (commonOf active))) ops
      Nothing -> ops

-- | The refusal of a call while the user's PIN has to be changed.
expired :: PlanResult
expired = Reject Rejection
  { rejCode = CKR_PIN_EXPIRED
  , rejOutputs = []
  , rejDelta = StateDelta []
  , rejReleases = []
  , rejReasons = ["the user PIN must be changed first"]
  , rejCause = Nothing
  }

-- | Plan one init; the last argument completes the slot of an
-- accepted one. See the 'DRInit' arm of 'planDecoded'.
planInit
  :: Rules -> Model -> SessionId -> InitFunction -> Maybe ExternalHandle
  -> MechanismId -> [Operation] -> Bool -> BC8.ByteString -> Maybe RecoverSpec
  -> (SessionOps -> SessionOps) -> PlanResult
planInit rules model sid ifunc mkey mech permits auth params recover complete =
    withSessionSid model sid $ \st ->
      let op = Req.initOperation ifunc
          func = initFunctionId ifunc
      in case cipherShapeArg op mech of
        Nothing -> Reject Rejection
          { rejCode = CKR_MECHANISM_INVALID
          , rejOutputs = []
          , rejDelta = StateDelta []
          , rejReleases = []
          , rejReasons = ["no cipher shape for mechanism"]
          , rejCause = Nothing
          }
        Just cshape ->
          let key = fmap (\h -> KeyPolicy h permits auth) mkey
              args = InitArgs op mech params key cshape recover
              env = OpEnv (rulesRegistry rules) (rulesCaps rules) model
              (ops', outcome) = initOperation env (ssOps st) st args
          in if ioCode outcome /= CKR_OK
            then Reject Rejection
              { rejCode = ioCode outcome
              , rejOutputs = []
              , rejDelta = StateDelta []
              , rejReleases = []
              , rejReasons = ioReasons outcome
              , rejCause = Nothing
              }
            else if op == OpDigest && isNothing (muRecipeFor mech)
              then Execute
                (Reservation
                  { resOperation = "digest"
                  , resDeps = stepDeps st SlotDigest
                  , resResource = Nothing
                  , resStep = Just (CryptoStep func SlotDigest ""
                      (IntentBuffer 0) Nothing ops' st (ssOps st))
                  })
                (EffectCrypto (FxDigestInit mech))
              else Immediate PreparedCommit
                { pcCode = CKR_OK
                , pcDelta = StateDelta [DeltaSetSessionOps (ssId st) (complete ops')]
                , pcPersist = []
                , pcOutputs = []
                , pcReleases = []
                , pcReasons = ioReasons outcome
                }

-- | Legacy-bytes compat for one classic init shape: the
-- ONE decode of 'reqInput' for byte-carrying callers, then dispatch
-- to 'planDecoded'. The request handle (if any) rides through
-- untouched, exactly as the original init planner read it.
planInitCompat :: Rules -> Model -> Request -> InitFunction -> SessionState -> PlanResult
planInitCompat rules model req ifunc st = case decodeInitInput (reqInput req) of
  Nothing -> badArgs "malformed init arguments"
  Just (mech, permits, auth, params) ->
    planDecoded rules model (DRInit (ssId st) ifunc (reqHandle req) mech permits auth params)

-- | Plan OpenSession: decode @(slot, read-only)@ from the input,
-- admit against token presence, the session bound, and the SO/RO
-- exclusion, then commit the open immediately. The new session id is
-- allocated deterministically from the model counter.
planOpenSession :: Rules -> Model -> Request -> PlanResult
planOpenSession rules model req =
  case parseOpenArgs (reqInput req) of
    Nothing -> badArgs "malformed open-session arguments"
    Just (slot, readOnly) ->
      let mAuth = lookupTokenAuth model slot
          openCount = Map.size (mSessions model)
          -- Presence first, then write protection ("only read-only
          -- sessions may be opened", section 5.6.1).
          admitted = admitSession rules mAuth openCount readOnly
            *> admitWritable (tokenProtected model slot) False (not readOnly)
      in case admitted of
        Left deny -> Reject Rejection
          { rejCode = admitCode deny
          , rejOutputs = []
          , rejDelta = StateDelta []
          , rejReleases = []
          , rejReasons = ["admission denied: " ++ show deny]
          , rejCause = Nothing
          }
        Right () ->
          let sid = SessionId (mNextSession model)
          in Immediate PreparedCommit
            { pcCode = CKR_OK
            , pcDelta = StateDelta [DeltaOpenSession sid slot readOnly]
            , pcPersist = []
            , pcOutputs = []
            , pcReleases = []
            , pcReasons = ["opened session " ++ show sid]
            }

-- | Releases for the session's live backend contexts, if any
-- (closing a session mid-stream drains its contexts instead of
-- leaking them).
streamReleases :: SessionOps -> [ResourceRelease]
streamReleases ops =
  [ ReleaseEngineResource rid
  | kind <- [minBound .. maxBound]
  , Just active <- [lookupSingle ops kind]
  , Just rid <- [liveResourceOf (commonOf active)]
  ]

-- | Plan CloseSession: remove the session and destroy its session
-- objects (ownership, not visibility, decides destruction); when it
-- is the last session on its slot, the token logs out
-- (last-session-close logout rule) in the same atomic delta.
planCloseSession :: Model -> SessionState -> PlanResult
planCloseSession model st =
  let slot = ssSlot st
      remaining = length (sessionsOnSlot model slot) - 1
      closeOp = DeltaCloseSession (ssId st)
      ops = case lookupTokenAuth model slot of
        Nothing -> [closeOp]
        Just auth -> closeOp : logoutOps
          where
            auth' = closeSessionAuth auth remaining
            logoutOps
              | auth' /= auth = [DeltaSetTokenAuth slot auth']
              | otherwise = []
      destroys =
        [ DeltaDestroyObject oid
        | (oid, ost) <- Map.toAscList (mObjects model)
        , osOwner ost == Just (ssId st)
        ]
  in Immediate PreparedCommit
    { pcCode = CKR_OK
    , pcDelta = StateDelta (ops ++ destroys)
    , pcPersist = []
    , pcOutputs = []
    , pcReleases = streamReleases (ssOps st)
    , pcReasons = ["closed session " ++ show (ssId st)]
    }

-- | Plan SessionCancel: decode the CKF_* selector mask and drop the
-- selected operations immediately (pure state transition, no engine
-- effect - the MCT recovery path depends on cancel clearing
-- CKR_OPERATION_ACTIVE). A cancelled live digest stream drains its
-- backend context, exactly as session close drains it; cancelling
-- an idle selection commits an empty delta. Cancelling the granted
-- operation invalidates the session's context grant (a grant for
-- one operation never authorizes the next); cancelling anything
-- else leaves it alone. Unknown sessions
-- reject (via 'withSession'); malformed flags refuse.
planSessionCancel :: Request -> SessionState -> PlanResult
planSessionCancel req st = case decodeCancelInput (reqInput req) of
  Nothing -> badArgs "malformed session-cancel flags"
  Just flags -> Immediate (cancelCommit st
    (cancelOps flags (ssOps st))
    (cancelDropsPendingAuth flags (ssOps st))
    ("cancelled session operations: " ++ show flags))

-- | Plan the termination of one function's operation (an Init call
-- with a NULL mechanism). With none active nothing changes.
planTerminate :: Model -> SessionId -> Operation -> PlanResult
planTerminate model sid op = withSessionSid model sid $ \st ->
  let before = ssOps st
      after = cancelOperation op before
  in Immediate (cancelCommit st after
       (hasAuthPendingOp before && not (hasAuthPendingOp after))
       ("terminated " ++ show op))

-- | Commit a session's surviving operations after a cancellation.
cancelCommit :: SessionState -> SessionOps -> Bool -> String -> PreparedCommit
cancelCommit st after dropsGrant why =
  let before = ssOps st
      delta = [DeltaSetSessionOps (ssId st) after | after /= before]
      loginDelta = [DeltaSetSessionLogin (ssId st) LoginUser
        | ssLogin st == LoginContextUser
        , dropsGrant
        ]
  in PreparedCommit
    { pcCode = CKR_OK
    , pcDelta = StateDelta (delta ++ loginDelta)
    , pcPersist = []
    , pcOutputs = []
    , pcReleases = retiredReleases before after
    , pcReasons = [why]
    }

-- | Plan Login: decode @(kind, principal, PIN verdict)@, run the
-- attempt, and commit. A denied attempt still persists its counter
-- movement (a rejection carrying a state delta); a token-wide grant
-- updates every session on the slot so a login through A is visible
-- through B, while a context grant touches only the calling session.
-- A context grant needs exactly one eligible active marked
-- operation on the calling session (binding by uniqueness), and a
-- context-PIN lockout while the user is logged in performs the full
-- logout transition rather than leaving ordinary login in place.
planLogin :: Rules -> Model -> Request -> SessionState -> PlanResult
planLogin rules model req st =
  case parseLoginArgs (reqInput req) of
    Nothing -> badArgs "malformed login arguments"
    Just (kind, mName, pin) ->
      let slot = ssSlot st
      in case lookupTokenAuth model slot of
        Nothing -> Reject Rejection
          { rejCode = CKR_TOKEN_NOT_PRESENT
          , rejOutputs = []
          , rejDelta = StateDelta []
          , rejReleases = []
          , rejReasons = ["no token in slot"]
          , rejCause = Nothing
          }
        Just auth ->
          let roExists = any ssReadOnly (sessionsOnSlot model slot)
          in case loginAttempt rules auth roExists
              (hasSingleAuthPendingOp (ssOps st)) kind mName pin of
            LoginDenied deny auth'
              | contextLockout kind auth' ->
                  let (authOut, _) = logoutToken auth'
                      (lops, lrels) = logoutTransition model slot authOut
                  in Reject Rejection
                    { rejCode = denyCode deny
                    , rejOutputs = []
                    , rejDelta = StateDelta lops
                    , rejReleases = lrels
                    , rejReasons = ["login denied: " ++ show deny]
                    , rejCause = Nothing
                    }
              | otherwise -> Reject Rejection
              { rejCode = denyCode deny
              , rejOutputs = []
              , rejDelta = StateDelta (counterOps slot auth auth')
              , rejReleases = []
              , rejReasons = ["login denied: " ++ show deny]
              , rejCause = Nothing
              }
            LoginGranted auth' granted ->
              let others = case kind of
                    LoginAsContext -> [ssId st]
                    _ -> map ssId (sessionsOnSlot model slot)
                  ops = DeltaSetTokenAuth slot auth'
                    : map (`DeltaSetSessionLogin` granted) others
              in Immediate PreparedCommit
                { pcCode = CKR_OK
                , pcDelta = StateDelta ops
                , pcPersist = []
                , pcOutputs = []
                , pcReleases = []
                , pcReasons = ["login granted: " ++ show kind]
                }
  where
    counterOps slot before after
      | before /= after = [DeltaSetTokenAuth slot after]
      | otherwise = []
    -- A context-PIN lockout while the user is logged in performs
    -- the full logout transition (PKCS #11 3.2 section 4.10): the
    -- locked role must not leave ordinary login in place.
    contextLockout :: LoginKind -> TokenAuth -> Bool
    contextLockout kind auth' =
      kind == LoginAsContext
        && taLogin auth' == Just AuthUser
        && taUserLocked auth'

-- | Plan Logout: clear the token login, return every session on
-- the slot to public, delete every handle bound to a live
-- private object on the slot, destroy every private session object
-- on the slot (PKCS #11 3.2 section 5.6.10 - token objects and
-- public session objects survive), and retire every cached
-- operation bound to a private key on the slot
-- ('retirePrivateKeyOps'). Invalidated handles never resurrect: a
-- later login mints fresh bindings through discovery, and only for
-- objects that survived. Logging out a public token rejects with
-- 'CKR_USER_NOT_LOGGED_IN' and no mutation.
planLogout :: Model -> SessionState -> PlanResult
planLogout model st =
  let slot = ssSlot st
  in case lookupTokenAuth model slot of
    Nothing -> Reject Rejection
      { rejCode = CKR_TOKEN_NOT_PRESENT
      , rejOutputs = []
      , rejDelta = StateDelta []
      , rejReleases = []
      , rejReasons = ["no token in slot"]
      , rejCause = Nothing
      }
    Just auth -> case logoutToken auth of
      (_, False) -> Reject Rejection
        { rejCode = CKR_USER_NOT_LOGGED_IN
        , rejOutputs = []
        , rejDelta = StateDelta []
        , rejReleases = []
        , rejReasons = ["token not logged in"]
        , rejCause = Nothing
        }
      (auth', True) ->
        let (ops, releases) = logoutTransition model slot auth'
        in Immediate PreparedCommit
          { pcCode = CKR_OK
          , pcDelta = StateDelta ops
          , pcPersist = []
          , pcOutputs = []
          , pcReleases = releases
          , pcReasons = ["logout"]
          }

-- | The full logout transition for a slot from an already-cleared
-- token auth: public sessions, deleted private handles, destroyed
-- private session objects, and retired private-key operations
-- (plus the live-stream releases retirement strands). Shared by
-- 'planLogout' and context-PIN lockout ('planLogin').
logoutTransition :: Model -> SlotId -> TokenAuth -> ([DeltaOp], [ResourceRelease])
logoutTransition model slot auth' =
  let sessions = sessionsOnSlot model slot
      retired s = retirePrivateKeyOps model (ssOps s)
      ops = DeltaSetTokenAuth slot auth'
        : map ((`DeltaSetSessionLogin` LoginPublic) . ssId) sessions
        ++ map DeltaUnbindHandle (privateHandlesOnSlot model slot)
        ++ [ DeltaSetSessionOps (ssId s) (retired s)
           | s <- sessions, retired s /= ssOps s
           ]
        ++ [ DeltaDestroyObject oid
           | (oid, ost) <- Map.toAscList (mObjects model)
           , osSlot ost == slot
           , objectPrivate ost
           , isJust (osOwner ost)
           ]
      releases = concat
        [ retiredReleases (ssOps s) (retired s)
        | s <- sessions
        ]
  in (ops, releases)

-- | Plan InitToken: the pure half of token reinitialization -
-- fresh authentication state ('tokenAuthNew': public, epoch
-- zero, counters zero, nothing locked) plus the destruction of
-- every object on the slot. Handles bound to destroyed objects
-- go with them in 'publishDelta', so no
-- invalidated handle can resurrect. The durable half (token-row
-- replacement with the bumped generation and new label, owned
-- job drops, the new SO credential) commits alongside this
-- delta on the FFI's gate-held path; the new PIN bytes never
-- ride the request.
--
-- Authorization rides the request as the FFI's old-PIN verdict
-- (the SetPIN precedent: @so:ok|bad@, never the PIN bytes).
-- A bare slot argument is a first initialization - the token
-- carries no SO PIN yet, so there is nothing to check against
-- - and plans the wipe. A good verdict plans the wipe; a bad
-- verdict consumes one SO strike, exactly like a wrong SO
-- login (the reinit check is an authorization oracle, not a
-- free guess): the refusal carries the bumped SO counter and
-- locks deterministically at the policy limit, while objects
-- and every other auth half survive untouched. A locked SO
-- denies a bad verdict with @CKR_PIN_LOCKED@ and an empty
-- delta (the login/SetPIN locked-first order: a locked role
-- consumes nothing); the good verdict still grants through
-- the lock. The token check precedes the verdict either way:
-- a missing token reports @CKR_TOKEN_NOT_PRESENT@, since
-- there is no existing PIN to check against. A granted reinit
-- clears locks as part of the fresh-auth reset - presenting
-- the SO PIN authorizes the reset, which is the locked-SO
-- recovery path (besides the offline @store unlock@ repair,
-- no other call clears an SO lock).
--
-- Precondition: zero sessions on the slot. The FFI enforces it
-- (a snapshot pre-check plus a gate-held re-check, both
-- answering the FFI-owned @CKR_SESSION_EXISTS@): the core has
-- no slot universe for that code, the slot-scoped FFI
-- precedent, so the planner takes the precondition as given.
-- With zero sessions the login is necessarily already clear
-- (last-session-close logout), but the plan overwrites with
-- fresh state unconditionally rather than asserting it.
planInitToken :: Rules -> Model -> Request -> PlanResult
planInitToken rules model req =
  case parseInitTokenArgs (reqInput req) of
    Nothing -> badArgs "malformed init-token arguments"
    Just (slot, verdict) -> case lookupTokenAuth model slot of
      Nothing -> Reject Rejection
        { rejCode = CKR_TOKEN_NOT_PRESENT
        , rejOutputs = []
        , rejDelta = StateDelta []
        , rejReleases = []
        , rejReasons = ["no token in slot"]
        , rejCause = Nothing
        }
      -- Before the PIN: a refused call must not cost an attempt.
      Just _
        | Left deny <- admitWritable (tokenProtected model slot) False True ->
            Reject (writeProtected deny)
      Just auth -> case verdict of
        Just PinIncorrect
          | taSoLocked auth -> Reject Rejection
              { rejCode = CKR_PIN_LOCKED
              , rejOutputs = []
              , rejDelta = StateDelta []
              , rejReleases = []
              , rejReasons = ["SO PIN mismatch: reinit refused; role locked"]
              , rejCause = Nothing
              }
          | otherwise ->
              let limit = epMaxPinAttempts (effectivePolicy rules)
                  n' = taSoAttempts auth + 1
                  code = if locksAt limit n' then CKR_PIN_LOCKED else CKR_PIN_INCORRECT
                  auth' = auth { taSoAttempts = n', taSoLocked = locksAt limit n' }
              in Reject Rejection
                { rejCode = code
                , rejOutputs = []
                , rejDelta = StateDelta [DeltaSetTokenAuth slot auth']
                , rejReleases = []
                , rejReasons = ["SO PIN mismatch: reinit refused"]
                , rejCause = Nothing
                }
        _ ->
          let destroys =
                [ DeltaDestroyObject oid
                | (oid, ost) <- Map.toAscList (mObjects model)
                , osSlot ost == slot
                ]
          in Immediate PreparedCommit
            { pcCode = CKR_OK
            , pcDelta = StateDelta (DeltaSetTokenAuth slot tokenAuthNew : destroys)
            , pcPersist = []
            , pcOutputs = []
            , pcReleases = []
            , pcReasons = ["token reinitialized"]
            }

-- | Decode InitToken arguments: @slot=\<nat\>@ with an
-- optional @,so:ok|bad@ reinit verdict (the FFI's old-PIN
-- check outcome; absent on a first initialization).
parseInitTokenArgs :: BS.ByteString -> Maybe (SlotId, Maybe PinCheck)
parseInitTokenArgs bs = case BC8.split ',' bs of
  [slotPart] -> (, Nothing) <$> parseSlotPart slotPart
  [slotPart, verdictPart] ->
    (,) <$> parseSlotPart slotPart <*> (Just <$> parseVerdict verdictPart)
  _ -> Nothing
  where
    parseSlotPart part = do
      rest <- BS.stripPrefix (BC8.pack "slot=") part
      SlotId <$> parseNat rest
    parseVerdict part
      | part == BC8.pack "so:ok" = Just PinCorrect
      | part == BC8.pack "so:bad" = Just PinIncorrect
      | otherwise = Nothing

-- | Parse a non-negative decimal integer; rejects empty and
-- non-digit input (the 'Haskoki.Session' reader precedent,
-- which this module cannot reuse: it is not exported).
parseNat :: BS.ByteString -> Maybe Int
parseNat bs
  | BS.null bs = Nothing
  | BC8.all (`elem` ['0' .. '9']) bs =
      case BC8.readInt bs of
        Just (n, rest) | BS.null rest, n >= 0 -> Just n
        _ -> Nothing
  | otherwise = Nothing

-- | Plan SetPIN: the session's role changes its own PIN. The
-- request reuses the login-argument shape (@user:ok|bad@,
-- @so:ok|bad@: role plus the FFI's old-PIN verdict - never the
-- PIN bytes); a context kind refuses (a one-operation grant
-- never changes credentials). The role comes from the SESSION
-- state, exactly like the reference state machine: a
-- read/write SO session changes the SO PIN, while a
-- read/write public, user, or context-acting-for-user session
-- changes the user PIN (the old PIN authenticates, so no
-- login is required); a read-only session refuses with
-- 'CKR_SESSION_READ_ONLY'. Check order: read-only first,
-- then the kind must agree with the session role (a
-- contradiction refuses with 'CKR_ARGUMENTS_BAD' - the FFI
-- never sends one), then a locked role denies with
-- 'CKR_PIN_LOCKED' (consuming nothing), then the verdict
-- decides. A wrong
-- old PIN bumps the role counter and locks deterministically
-- at the policy limit (a SetPIN strike counts exactly like a
-- login strike); a correct old PIN resets the role counter
-- (never unlocking a locked role - unreachable here, since
-- locked denies above). The new PIN bytes commit as the
-- durable credential fragment alongside this delta. Sessions
-- stay logged in: a PIN change, granted or denied, never logs
-- the token out.
planSetPin :: Rules -> Model -> Request -> SessionState -> PlanResult
planSetPin rules model req st =
  case parseLoginArgs (reqInput req) of
    Nothing -> badArgs "malformed set-pin arguments"
    Just (kind, _, pin) -> case kind of
      LoginAsContext -> badArgs "context sessions never change PINs"
      _ ->
        let slot = ssSlot st
        in case lookupTokenAuth model slot of
          Nothing -> Reject Rejection
            { rejCode = CKR_TOKEN_NOT_PRESENT
            , rejOutputs = []
            , rejDelta = StateDelta []
            , rejReleases = []
            , rejReasons = ["no token in slot"]
            , rejCause = Nothing
            }
          Just auth ->
            let limit = epMaxPinAttempts (effectivePolicy rules)
                kindIsSO = case kind of
                  LoginAsSO -> True
                  _ -> False
                (roleLocked, roleAttempts) = case kind of
                  LoginAsSO -> (taSoLocked auth, taSoAttempts auth)
                  _ -> (taUserLocked auth, taUserAttempts auth)
            in case admitWritable (tokenProtected model (ssSlot st)) (ssReadOnly st) True of
              Left deny -> Reject Rejection
                { rejCode = admitCode deny
                , rejOutputs = []
                , rejDelta = StateDelta []
                , rejReleases = []
                , rejReasons = ["set-pin denied: " ++ show deny]
                , rejCause = Nothing
                }
              Right () -> if kindIsSO /= (ssLogin st == LoginSO)
                then badArgs "set-pin role contradicts the session login"
                else if roleLocked
                  then Reject Rejection
                    { rejCode = CKR_PIN_LOCKED
                    , rejOutputs = []
                    , rejDelta = StateDelta []
                    , rejReleases = []
                    , rejReasons = ["set-pin denied: role locked"]
                    , rejCause = Nothing
                    }
                  else case pin of
                    PinIncorrect ->
                      let n' = roleAttempts + 1
                          code = if locksAt limit n' then CKR_PIN_LOCKED else CKR_PIN_INCORRECT
                          auth' = case kind of
                            LoginAsSO -> auth
                              { taSoAttempts = n', taSoLocked = locksAt limit n' }
                            _ -> auth
                              { taUserAttempts = n', taUserLocked = locksAt limit n' }
                      in Reject Rejection
                        { rejCode = code
                        , rejOutputs = []
                        , rejDelta = StateDelta [DeltaSetTokenAuth slot auth']
                        , rejReleases = []
                        , rejReasons = ["set-pin denied: old PIN incorrect"]
                        , rejCause = Nothing
                        }
                    PinCorrect ->
                      let auth' = case kind of
                            LoginAsSO -> auth { taSoAttempts = 0 }
                            _ -> auth { taUserAttempts = 0, taPinChanged = True }
                          ops = [DeltaSetTokenAuth slot auth' | auth' /= auth]
                      in Immediate PreparedCommit
                        { pcCode = CKR_OK
                        , pcDelta = StateDelta ops
                        , pcPersist = []
                        , pcOutputs = []
                        , pcReleases = []
                        , pcReasons = ["PIN changed"]
                        }

-- | Handles bound to live private objects on a slot, ascending.
privateHandlesOnSlot :: Model -> SlotId -> [ExternalHandle]
privateHandlesOnSlot model slot =
  [ h
  | (h, b) <- Map.toAscList (mHandles model)
  , Just ost <- [Map.lookup (hbObject b) (mObjects model)]
  , osSlot ost == slot
  , objectPrivate ost
  ]

-- | Retire the cached operations a logout strands: every slot bound
-- to a private key object drops (its staged output retires with it
-- - staged bytes live in the same slot), as does every slot whose
-- key no longer resolves to a live object (destroy leaves 'ssOps'
-- intact, and staged recalls deliver without key resolution, so an
-- unresolvable key fails closed - its original classification is
-- unknowable and its staged bytes may be sensitive). Unkeyed
-- operations (digest) and live public-key operations survive: logout
-- ends private-key use, nothing else. The dual drops when either
-- side is private-keyed or unresolvable (a dual is one operation:
-- half-retiring it is unrepresentable, as in 'cancelOps').
retirePrivateKeyOps :: Model -> SessionOps -> SessionOps
retirePrivateKeyOps model ops =
  let singles' = foldr removeSingle ops
        [ kind | kind <- [minBound .. maxBound], killSingle kind ]
  in case dualOf singles' of
    Just du
      | killKey (duDigest du) || killKey (duCipher du) ->
          setDual Nothing singles'
    _ -> singles'
  where
    killSingle kind = case lookupSingle ops kind of
      Just active -> killKey (commonOf active)
      Nothing -> False
    killKey sc = case commonKey sc of
      Just oid -> case Map.lookup oid (mObjects model) of
        Just ost -> objectPrivate ost
        Nothing -> True
      Nothing -> False

-- | Releases for the live backend contexts retirement strands:
-- every dropped slot holding a live digest or HMAC context drains
-- with the commit, as the retired slot no longer references it
-- ('planSessionCancel', logout). Slots that survive keep theirs:
-- their finishers already released what they consumed.
retiredReleases :: SessionOps -> SessionOps -> [ResourceRelease]
retiredReleases before after =
  [ ReleaseEngineResource rid
  | kind <- [minBound .. maxBound]
  , Just active <- [lookupSingle before kind]
  , isNothing (lookupSingle after kind)
  , Just rid <- [liveResourceOf (commonOf active)]
  ]

-- ---------------------------------------------------------------------------
-- Operation routing
-- ---------------------------------------------------------------------------

-- | Reject a malformed routed call. Malformed requests never touch state.
rejectArgs :: String -> PlanResult
rejectArgs why = Reject Rejection
  { rejCode = CKR_ARGUMENTS_BAD
  , rejOutputs = []
  , rejDelta = StateDelta []
  , rejReleases = []
  , rejReasons = [why]
  , rejCause = Nothing
  }

-- | The single byte output region a data call must describe.
singleOutput :: Request -> Maybe (String, OutputIntent)
singleOutput req = case reqRegions req of
  [RegionBytes name intent] -> Just (name, intent)
  _ -> Nothing

-- | The output intent for an update call, if the caller attached a
-- byte region. Regionless updates (legacy model tests, silent
-- dialogues) plan unbounded: they stream everything releasable.
updateIntent :: Request -> Maybe OutputIntent
updateIntent req = fmap snd (singleOutput req)

-- | Run one pure planner step and pack the outcome: denies reject
-- (persisting any termination), effect-free successes commit
-- immediately, single-effect successes execute with a pinned step.
planData
  :: Request
  -> SlotKind
  -> (SessionOps -> SessionState -> (SessionOps, SessionState, StepOutcome))
  -> SessionState
  -> PlanResult
planData req kind step st =
  let (ops', st', outcome) = step (ssOps st) st
  in packStep req st kind ops' st' outcome

-- | 'planData' for calls producing output: malformed region
-- descriptions reject before planning, so they never touch state.
planOutput
  :: Request
  -> SlotKind
  -> (SessionOps -> SessionState -> (SessionOps, SessionState, StepOutcome))
  -> SessionState
  -> PlanResult
planOutput req kind step st = case singleOutput req of
  Nothing -> rejectArgs "data calls need exactly one byte output region"
  Just _ -> planData req kind step st

-- | 'planOutput' for one-shot and final calls: when the slot holds
-- staged output, the call is a retry with a fresh intent (PKCS#11
-- recall semantics); otherwise the normal step runs. Staged output
-- answers one input: a call with other input drops it and computes
-- again. Arguments
-- decode before the staged check, so malformed recalls reject
-- instead of retrying.
planRetryable
  :: Request
  -> SlotKind
  -> (SessionOps -> SessionState -> (SessionOps, SessionState, StepOutcome))
  -> (SessionOps -> OutputIntent -> (SessionOps, StepOutcome))
  -> SessionState
  -> PlanResult
planRetryable req kind step retry st = case singleOutput req of
  Nothing -> rejectArgs "data calls need exactly one byte output region"
  Just (_, intent)
    | stagedOneShotOnFinal (reqFunction req) kind (ssOps st) ->
        let ops' = removeSingle kind (ssOps st)
            outcome = denyOutcome (mkDeny CKR_OPERATION_NOT_INITIALIZED
              "one-shot answers its own init, not a staged final")
        in packStep req st kind ops' st outcome
    | stagedForAnother (reqFunction req) kind (ssOps st) ->
        planData req kind step st
    | Just input <- retriedInput req
    , Just ops <- reopenStaged (messageCall req) kind input (ssOps st) ->
        planData req kind step st { ssOps = ops }
    | slotStaged (ssOps st) kind ->
        let (ops', outcome) = retry (ssOps st) intent
        in packStep req st kind ops' st outcome
    | otherwise -> planData req kind step st

-- | Whether the slot's staged output belongs to another classic
-- operation family than the incoming call's: ordinary, recover
-- and verify shapes never answer each other's staged output, so
-- the call runs its normal step - which denies without mutation -
-- instead of retrying or reopening. Finals on one-shot-staged
-- output keep the family retry, which terminates with the
-- family's own code ('retryCipherFinal', 'retrySignFinal',
-- 'retryDigestFinal'). Message-involved pairs keep the legacy
-- path, which already separates them ('reopenStaged',
-- 'retryStaged').
stagedForAnother :: FunctionId -> SlotKind -> SessionOps -> Bool
stagedForAnother fun kind ops = case stagedOwners fun kind ops of
  Just ((wantFam, _), (haveFam, _)) -> wantFam /= haveFam
  _ -> False

-- | Whether the incoming call is a same-family one-shot while the
-- slot holds a final's staged output: a one-shot never takes a
-- final's staged result, and an erroring one-shot terminates the
-- active operation (PKCS#11: @C_Sign@, @C_Digest@, @C_Encrypt@ and
-- @C_Decrypt@ always terminate unless buffer-too-small or a
-- successful length probe), so the call refuses and retires the
-- slot instead of retrying or reopening.
stagedOneShotOnFinal :: FunctionId -> SlotKind -> SessionOps -> Bool
stagedOneShotOnFinal fun kind ops = case stagedOwners fun kind ops of
  Just ((wantFam, wantEntry), (haveFam, haveEntry)) ->
    wantFam == haveFam &&
      wantEntry == EntryOneShot && haveEntry == EntryFinal
  _ -> False

-- | The owning family and entry point of the incoming call and of
-- the slot's staged output, when both are classic retryable
-- shapes ('Nothing' keeps the legacy path).
stagedOwners
  :: FunctionId -> SlotKind -> SessionOps
  -> Maybe ((StagedOwner, StagedEntry), (StagedOwner, StagedEntry))
stagedOwners fun kind ops = case lookupSingle ops kind of
  Just active
    | isJust (stagedOf (commonOf active))
    , Just want <- classicOwner fun
    , Just have <- activeOwner active -> Just (want, have)
  _ -> Nothing

-- | The classic operation family a staged output belongs to: one
-- bucket per retryable shape, so a one-shot and its final share
-- while ordinary and recover never do.
-- | Which entry point a staged output answers. One-shot calls record
-- their input with it ('noteStagedCall'); final calls have no input
-- and record nothing, so a recorded call means one-shot.
data StagedEntry = EntryOneShot | EntryFinal deriving (Eq)

data StagedOwner
  = OwnerSign
  | OwnerSignRecover
  | OwnerVerify
  | OwnerVerifyRecover
  | OwnerDigest
  | OwnerEncrypt
  | OwnerDecrypt
  deriving (Eq)

-- | The owning family and entry point of an incoming call, if it is a
-- classic retryable shape ('Nothing' keeps the legacy path). Verify
-- never stages - verdicts carry no bytes - but maps uniformly.
classicOwner :: FunctionId -> Maybe (StagedOwner, StagedEntry)
classicOwner fun = case fun of
  F_Sign -> Just (OwnerSign, EntryOneShot)
  F_SignFinal -> Just (OwnerSign, EntryFinal)
  F_SignRecover -> Just (OwnerSignRecover, EntryOneShot)
  F_Verify -> Just (OwnerVerify, EntryOneShot)
  F_VerifyFinal -> Just (OwnerVerify, EntryFinal)
  F_VerifySignature -> Just (OwnerVerify, EntryOneShot)
  F_VerifySignatureFinal -> Just (OwnerVerify, EntryFinal)
  F_VerifyRecover -> Just (OwnerVerifyRecover, EntryOneShot)
  F_Digest -> Just (OwnerDigest, EntryOneShot)
  F_DigestFinal -> Just (OwnerDigest, EntryFinal)
  F_Encrypt -> Just (OwnerEncrypt, EntryOneShot)
  F_EncryptFinal -> Just (OwnerEncrypt, EntryFinal)
  F_Decrypt -> Just (OwnerDecrypt, EntryOneShot)
  F_DecryptFinal -> Just (OwnerDecrypt, EntryFinal)
  _ -> Nothing

-- | The owning family and entry point of the staged slot's
-- operation, if it is a classic shape ('Nothing' keeps the legacy
-- path). The entry point is the recorded call's presence.
activeOwner :: ActiveOp -> Maybe (StagedOwner, StagedEntry)
activeOwner active
  | isJust (activeSign active) = Just (OwnerSign, entry)
  | isJust (activeDigest active) = Just (OwnerDigest, entry)
  | isJust (activeVerify active) = Just (OwnerVerify, entry)
  | otherwise = case activeRecover active of
      Just (RoleSignRecover, _, _) -> Just (OwnerSignRecover, entry)
      Just (RoleVerifyRecover, _, _) -> Just (OwnerVerifyRecover, entry)
      Nothing -> case activeCipher active of
        Just (DirEncrypt, _, _) -> Just (OwnerEncrypt, entry)
        Just (DirDecrypt, _, _) -> Just (OwnerDecrypt, entry)
        Nothing -> Nothing
  where
    entry =
      if stagedFromOneShot (commonOf active) then EntryOneShot else EntryFinal

-- | The input of a call whose output can be staged. Final calls have
-- none: their input came with the updates.
retriedInput :: Request -> Maybe BS.ByteString
retriedInput req
  | messageCall req || reqFunction req `elem`
      [ F_Digest, F_Sign, F_SignRecover, F_VerifyRecover
      , F_Encrypt, F_Decrypt
      ] = Just (reqInput req)
  | otherwise = Nothing

-- | Whether the call is a message function with input and output.
messageCall :: Request -> Bool
messageCall req = reqFunction req `elem`
  [ F_EncryptMessage, F_DecryptMessage, F_SignMessage
  , F_EncryptMessageNext, F_DecryptMessageNext, F_SignMessageNext
  ]

-- | Whether the slot holds staged output awaiting a retry.
slotStaged :: SessionOps -> SlotKind -> Bool
slotStaged ops kind = case lookupSingle ops kind of
  Just active -> case stagedOf (commonOf active) of
    Just _ -> True
    Nothing -> False
  Nothing -> False

-- | A kind-pinned classic retry for 'planRetryable'.
retryFor :: SlotKind -> SessionOps -> OutputIntent -> (SessionOps, StepOutcome)
retryFor kind ops intent = retryStaged ops kind intent

-- | Pack one planner step into a plan. See 'planData'.
packStep
  :: Request -> SessionState -> SlotKind -> SessionOps -> SessionState
  -> StepOutcome -> PlanResult
packStep req st kind ops' st' outcome
  | soCode outcome /= CKR_OK = denyStep st st' ops' outcome
  | otherwise = case soEffects outcome of
      [] -> case soPlan outcome of
        Just plan -> case planToOutputs plan of
          Just outs -> Immediate PreparedCommit
            { pcCode = CKR_OK
            , pcDelta = StateDelta (opsDelta ++ loginDelta)
            , pcPersist = []
            , pcOutputs = outs
            , pcReleases = soReleases outcome
            , pcReasons = soReasons outcome
            }
          Nothing -> Reject Rejection
            { rejCode = CKR_GENERAL_ERROR
            , rejOutputs = []
            , rejDelta = StateDelta (opsDelta ++ loginDelta)
            , rejReleases = []
            , rejReasons = ["unencodable output plan"]
            , rejCause = Nothing
            }
        Nothing -> Immediate PreparedCommit
          { pcCode = CKR_OK
          , pcDelta = StateDelta (opsDelta ++ loginDelta)
          , pcPersist = []
          , pcOutputs = []
          , pcReleases = soReleases outcome
          , pcReasons = soReasons outcome
          }
      [fx] -> case singleOutput req of
        -- Silent steps (digest init/update, HMAC streaming
        -- updates) carry no output region: the step pins a dummy
        -- intent and produces no bytes. The silent path is SCOPED
        -- to these streaming shapes; any other regionless single
        -- effect refuses instead of silently executing, carrying
        -- the outcome's releases (draining a phantom rid is a
        -- no-op; dropping a real one would leak).
        Nothing
          | reqFunction req `elem`
              [ F_DigestInit, F_DigestUpdate
              , F_SignUpdate, F_VerifyUpdate, F_VerifySignatureUpdate
              ] -> Execute
              (Reservation
                { resOperation = opName (reqFunction req)
                , resDeps = stepDeps st kind
                , resResource = Nothing
                , resStep = Just (CryptoStep (reqFunction req) kind ""
                    (IntentBuffer 0) Nothing ops' st'' (ssOps st))
                })
              (EffectCrypto fx)
          | otherwise -> Reject Rejection
              { rejCode = CKR_ARGUMENTS_BAD
              , rejOutputs = []
              , rejDelta = StateDelta (opsDelta ++ loginDelta)
              , rejReleases = soReleases outcome
              , rejReasons = ["data calls need exactly one byte output region"]
              , rejCause = Nothing
              }
        Just (name, intent) -> Execute
          (Reservation
            { resOperation = opName (reqFunction req)
            , resDeps = stepDeps st kind
            , resResource = Nothing
            , resStep = Just (CryptoStep (reqFunction req) kind name intent
                (retriedInput req) ops' st'' (ssOps st))
            })
          (EffectCrypto fx)
      _ -> Reject Rejection
        { rejCode = CKR_GENERAL_ERROR
        , rejOutputs = []
        , rejDelta = StateDelta (opsDelta ++ loginDelta)
        , rejReleases = []
        , rejReasons = ["planner emitted multiple effects"]
        , rejCause = Nothing
        }
  where
    opsDelta = stepOpsDelta st ops'
    loginDelta = stepLoginDelta st st''
    st'' = invalidateStaleGrant ops' st'

-- | Pack one denying step into a plan: the ops delta plus the
-- stale-grant fixup, shared by 'packStep' and request-less aborts
-- ('planMessageAbort').
denyStep :: SessionState -> SessionState -> SessionOps -> StepOutcome -> PlanResult
denyStep st st' ops' outcome = Reject Rejection
  { rejCode = soCode outcome
  , rejOutputs = []
  , rejDelta = StateDelta (stepOpsDelta st ops' ++ stepLoginDelta st st'')
  , rejReleases = soReleases outcome
  , rejReasons = soReasons outcome
  , rejCause = Nothing
  }
  where
    st'' = invalidateStaleGrant ops' st'

-- | The ops delta of one step: the whole slot map when it changed.
stepOpsDelta :: SessionState -> SessionOps -> [DeltaOp]
stepOpsDelta st ops' = [DeltaSetSessionOps (ssId st) ops' | ops' /= ssOps st]

-- | The login delta of one step: the grant fixup when it changed.
-- A context grant whose operation is gone (the step terminated or
-- freed the granted slot without spending the grant) drops the
-- session back to a plain user login instead of stranding a
-- spendable grant. Steps that keep a pending slot - including
-- premature denials - leave the grant alone.
stepLoginDelta :: SessionState -> SessionState -> [DeltaOp]
stepLoginDelta st st'' =
  [DeltaSetSessionLogin (ssId st) (ssLogin st'') | ssLogin st'' /= ssLogin st]

-- | Abort one family's open message after a refused Next input
-- the FFI could not decode ('abortMessageFor').
planMessageAbort :: AbortInput -> MsgFamily -> SessionState -> PlanResult
planMessageAbort what fam st =
  case abortMessageFor what fam (ssOps st) st of
    (ops', st', outcome) -> denyStep st st' ops' outcome

-- | Drop a context grant with no pending operation left to spend it
-- on: 'LoginContextUser' requires an always-authenticate slot still
-- awaiting its first data call ('hasAuthPendingOp'). The gate spends
-- grants at first data use; this covers the complementary end - an
-- operation that terminates, is cancelled elsewhere, or is
-- otherwise freed before its first use - so a grant for one
-- operation never authorizes the next.
invalidateStaleGrant :: SessionOps -> SessionState -> SessionState
invalidateStaleGrant ops st
  | ssLogin st == LoginContextUser
  , not (hasAuthPendingOp ops) = st { ssLogin = LoginUser }
  | otherwise = st

-- | The init cipher shape for an operation: cipher ops resolve their
-- mechanism shape, anything else takes none.
cipherShapeArg :: Operation -> MechanismId -> Maybe (Maybe CipherSpec)
cipherShapeArg o m
  | o == OpEncrypt || o == OpDecrypt = fmap Just (cipherShapeFor m)
  | otherwise = Just Nothing

-- | Plan a message init: like the classic 'DRInit' arm against the family's
-- classic counterpart, recording the message operation tag.
planMessageInit :: Rules -> Model -> Request -> MsgFamily -> SessionState -> PlanResult
planMessageInit rules model req fam st = case decodeInitInput (reqInput req) of
  Nothing -> rejectArgs "malformed init arguments"
  Just (mech, permits, auth, params) ->
    let cop = msgFamilyOp fam
    in case cipherShapeArg cop mech of
      Nothing -> Reject Rejection
        { rejCode = CKR_MECHANISM_INVALID
        , rejOutputs = []
        , rejDelta = StateDelta []
        , rejReleases = []
        , rejReasons = ["no cipher shape for mechanism"]
        , rejCause = Nothing
        }
      Just cshape ->
        let key = fmap (\h -> KeyPolicy h permits auth) (reqHandle req)
            args = InitArgs cop mech params key cshape Nothing
            env = OpEnv (rulesRegistry rules) (rulesCaps rules) model
            (ops', outcome) = initMessageOperation fam env (ssOps st) st args
        in if ioCode outcome == CKR_OK
          then Immediate PreparedCommit
            { pcCode = CKR_OK
            , pcDelta = StateDelta [DeltaSetSessionOps (ssId st) ops']
            , pcPersist = []
            , pcOutputs = []
            , pcReleases = []
            , pcReasons = ioReasons outcome
            }
          else Reject Rejection
            { rejCode = ioCode outcome
            , rejOutputs = []
            , rejDelta = StateDelta []
            , rejReleases = []
            , rejReasons = ioReasons outcome
            , rejCause = Nothing
            }

-- | Plan a message-begin: decode the per-message parameters and open
-- the inner message.
planMsgBegin :: Request -> MsgFamily -> SessionState -> PlanResult
planMsgBegin req fam st = case decodeMsgBegin (reqInput req) of
  Nothing -> rejectArgs "malformed message-begin arguments"
  Just b -> planData req (msgFamilyKind fam)
    (\ops s -> planMessageBegin ops s fam b) st

-- | Plan a message-next part: decode and step the open message,
-- executing when the message concludes with output.
planMsgNext :: Request -> MsgFamily -> SessionState -> PlanResult
planMsgNext req fam st = case decodeMsgNext fam (reqInput req) of
  Nothing -> rejectArgs "malformed message-next arguments"
  Just n -> planRetryable req (msgFamilyKind fam)
    (\ops s -> planMessageNext ops s fam n) (retryMsgNextFor fam n) st

-- | Plan a one-shot message: decode and run the whole message,
-- executing its single effect.
planMsgOneShot :: Request -> MsgFamily -> SessionState -> PlanResult
planMsgOneShot req fam st = case decodeMsgOneShot fam (reqInput req) of
  Nothing -> rejectArgs "malformed one-shot message arguments"
  Just o -> planRetryable req (msgFamilyKind fam)
    (\ops s -> planMessageOneShot ops s fam "" o) (retryMsgOneShotFor fam o) st

-- | Plan a message final: conclude the outer context and free its slot.
planMsgFinal :: Request -> MsgFamily -> SessionState -> PlanResult
planMsgFinal req fam st =
  let (ops', outcome) = finalizeMessage fam (ssOps st)
  in packStep req st (msgFamilyKind fam) ops' st outcome

-- | Flatten a finisher's output plan into native outputs. 'Nothing'
-- when a payload is unencodable (the planner rejects those before
-- producing writes, so this only fires on internal mismatch).
planToOutputs :: OutputPlan -> Maybe [NativeOutput]
planToOutputs plan = traverse toOut (opWrites plan)
  where
    toOut w = NativeOutput (twRegion w) <$> typedWriteBytes w

-- | Finish an effect: validate the reservation dependencies against
-- the current model, then convert the engine result into a commit or
-- a rejection. A stale dependency rejects; it never retries the
-- native effect.
finishEffect
  :: Rules -> Model -> Reservation -> EngineResult
  -> Either Rejection PreparedCommit
finishEffect _rules model res result =
  case reservationStale model res of
    Just stale -> Left Rejection
      { rejCode = CKR_GENERAL_ERROR
      , rejOutputs = []
      , rejDelta = StateDelta []
      , rejReleases = staleReleases result
      , rejReasons = ["stale reservation: " ++ show stale]
      , rejCause = Nothing
      }
    Nothing -> case resStep res of
      Nothing -> legacy result
      Just step -> finishStep model step result
  where
    legacy :: EngineResult -> Either Rejection PreparedCommit
    legacy (EngineFail f) = Left (failureRejection f)
    legacy (EngineOkBytes bs) = Right PreparedCommit
      { pcCode = CKR_OK
      , pcDelta = StateDelta []
      , pcPersist = []
      , pcOutputs = []
      , pcReleases = []
      , pcReasons = ["engine ok: " ++ show (BS.length bs) ++ " bytes"]
      }
    legacy (EngineOkValid v) = Left (failureRejection
      (BackendBadParam "finish" ("verdict without a crypto step: " ++ show v)))
    legacy (EngineOkResource rid) = Right PreparedCommit
      { pcCode = CKR_OK
      , pcDelta = StateDelta []
      , pcPersist = []
      , pcOutputs = []
      -- Attach the rid (the stale-orphan precedent) -
      -- the commit-application site drains it instead of leaking it.
      , pcReleases = [ReleaseEngineResource rid]
      , pcReasons = ["engine resource: " ++ show rid]
      }
    failureRejection :: BackendFailure -> Rejection
    failureRejection f = Rejection
      { rejCode = CKR_GENERAL_ERROR
      , rejOutputs = []
      , rejDelta = StateDelta []
      , rejReleases = []
      , rejReasons = ["backend failure: " ++ show f]
      , rejCause = Nothing
      }

-- | Releases for a stale finish: a resource answer whose
-- reservation went stale is an orphan the backend allocated but no
-- slot recorded, so it drains instead of leaking. Bytes and
-- verdict answers allocate nothing.
staleReleases :: EngineResult -> [ResourceRelease]
staleReleases (EngineOkResource rid) = [ReleaseEngineResource rid]
staleReleases _ = []

-- | Finish a pinned crypto step: answer the planned effect through
-- the family's finisher and pack the commit or rejection. Staged
-- output (including short-buffer and signature-mismatch codes)
-- commits with its delta; plan-less denies reject carrying theirs.
finishStep :: Model -> CryptoStep -> EngineResult -> Either Rejection PreparedCommit
finishStep model step result = case runFinisher step (toCrypto result) of
  Nothing -> Left (stepRejection CKR_GENERAL_ERROR (csOps step) []
    ["no finisher for " ++ show (csFunction step)] Nothing)
  Just (finished, outcome) -> let ops'' = noteCall finished in case soPlan outcome of
    Just plan -> case planToOutputs plan of
      Nothing -> Left (stepRejection CKR_GENERAL_ERROR ops'' []
        ("unencodable output plan" : soReasons outcome)
        (keptCause (csFunction step) (toCrypto result) CKR_GENERAL_ERROR))
      Just outs -> Right PreparedCommit
        { pcCode = soCode outcome
        , pcDelta = StateDelta (stepDelta ops'')
        , pcPersist = []
        , pcOutputs = outs
        , pcReleases = soReleases outcome
        , pcReasons = soReasons outcome
        }
    Nothing
      | soCode outcome == CKR_OK -> Right PreparedCommit
          { pcCode = CKR_OK
          , pcDelta = StateDelta (stepDelta ops'')
          , pcPersist = []
          , pcOutputs = []
          , pcReleases = soReleases outcome
          , pcReasons = soReasons outcome
          }
      | otherwise -> Left (stepRejection (soCode outcome) ops''
          (soReleases outcome) (soReasons outcome)
          (keptCause (csFunction step) (toCrypto result) (soCode outcome)))
  where
    noteCall ops = case csInput step of
      Just input -> noteStagedCall (csKind step) input (ssOps (csSession step)) ops
      Nothing -> ops
    stepRejection code ops'' releases reasons cause = Rejection
      { rejCode = code
      , rejOutputs = []
      , rejDelta = StateDelta (stepDelta ops'')
      , rejReleases = releases
      , rejReasons = reasons
      , rejCause = cause
      }
    stepDelta ops'' =
      [DeltaSetSessionOps sid merged | Just merged /= fmap ssOps mst]
      ++ [DeltaSetSessionLogin sid planned | fmap ssLogin mst /= Just planned]
      where
        sid = ssId (csSession step)
        planned = ssLogin (csSession step)
        mst = lookupSession model sid
        -- Only the step's own slots move: an unrelated slot
        -- installed while the job pended keeps its fresh value
        -- instead of being wiped by the submit-time snapshot.
        merged = case mst of
          Just live -> mergeFinishedOps (csBaseOps step) ops'' (ssOps live)
          Nothing -> ops''

-- | Interpret an engine answer as the driver's crypto answer.
-- Finishers expecting bytes or verdicts treat a resource as a
-- driver-protocol violation and fail the step loudly.
toCrypto :: EngineResult -> CryptoResult
toCrypto result = case result of
  EngineOkBytes bs -> GotBytes bs
  EngineOkValid v -> GotValid v
  EngineOkResource rid -> GotResource rid
  EngineFail f -> GotCryptoError (toCryptoError f)

-- | Map a typed backend failure onto the planner's crypto errors.
-- Total and category-preserving: each failure maps to its
-- mirror crypto error with fields intact, never string soup. Every
-- case keeps the code its collapse produced.
toCryptoError :: BackendFailure -> CryptoError
toCryptoError f = case f of
  BackendUnsupported o w -> CryptoUnsupported o w
  BackendBadParam o w -> CryptoBadParam o w
  BackendBadKey o w -> CryptoBadKey o w
  BackendMechParamInvalid o w -> CryptoMechParamInvalid o w
  BackendAuthFailed o -> CryptoAuthFailed o
  BackendSigLenRange o -> CryptoSigLenRange o
  BackendInvalidState o w -> CryptoInvalidState o w
  BackendNative o c w -> CryptoNative o c w
  BackendResourceGone o r -> CryptoResourceGone o r

-- | Run the finishing function pinned by the step.
runFinisher :: CryptoStep -> CryptoResult -> Maybe (SessionOps, StepOutcome)
runFinisher step res = case csFunction step of
  F_Digest -> go F_Digest finishDigest
  F_DigestInit -> go F_DigestInit finishDigestInit
  F_DigestUpdate -> go F_DigestUpdate finishDigestFeed
  F_DigestFinal -> go F_DigestFinal finishDigest
  F_Sign -> go F_Sign finishSign
  F_SignUpdate -> go F_SignUpdate finishHmacUpdate
  F_SignFinal -> go F_SignFinal finishSign
  F_SignRecover -> go F_SignRecover finishSignRecover
  F_Verify -> go F_Verify finishVerify
  F_VerifyUpdate -> go F_VerifyUpdate finishHmacUpdate
  F_VerifyFinal -> go F_VerifyFinal finishVerify
  F_VerifySignature -> go F_VerifySignature finishVerify
  F_VerifySignatureUpdate -> go F_VerifySignatureUpdate finishHmacUpdate
  F_VerifySignatureFinal -> go F_VerifySignatureFinal finishVerify
  F_VerifyRecover -> go F_VerifyRecover finishVerifyRecover
  F_Encrypt -> go F_Encrypt finishCipher
  F_EncryptFinal -> go F_EncryptFinal finishCipher
  F_Decrypt -> go F_Decrypt finishCipher
  F_DecryptFinal -> go F_DecryptFinal finishCipher
  F_EncryptMessage -> goMsg F_EncryptMessage MsgEncrypt
  F_DecryptMessage -> goMsg F_DecryptMessage MsgDecrypt
  F_SignMessage -> goMsg F_SignMessage MsgSign
  F_VerifyMessage -> goMsg F_VerifyMessage MsgVerify
  F_EncryptMessageNext -> goMsg F_EncryptMessageNext MsgEncrypt
  F_DecryptMessageNext -> goMsg F_DecryptMessageNext MsgDecrypt
  F_SignMessageNext -> goMsg F_SignMessageNext MsgSign
  F_VerifyMessageNext -> goMsg F_VerifyMessageNext MsgVerify
  -- Exhaustive runFinisher - every 'FunctionId' has an
  -- explicit arm; functions without a finishing leg map to
  -- 'Nothing' (no wildcard). A new constructor fails validation
  -- via -Werror=incomplete-patterns, forcing an
  -- explicit arm choice here. Callers handle 'Nothing'
  -- (see 'finishStep').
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
  F_InitToken -> Nothing
  F_InitPIN -> Nothing
  F_SetPIN -> Nothing
  F_VerifySignatureInit -> Nothing
  F_EncryptInit -> Nothing
  F_EncryptUpdate -> go F_EncryptUpdate finishCipherUpdate
  F_DecryptInit -> Nothing
  F_DecryptUpdate -> go F_DecryptUpdate finishCipherUpdate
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
  -- Key-management and dual steps never become 'CryptoStep's
  -- (key finishers run over 'PendingWork', dual over
  -- 'finishDual'), so they have no finishing leg here; a step
  -- carrying one rejects loudly via 'finishStep'.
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
  where
    go fid fin = Just (fin fid (csOps step) (csKind step) (csName step) res (csIntent step))
    goMsg fid fam = Just
      (finishMessage fid fam (csOps step) (csKind step) (csName step) res (csIntent step))

-- | The first reservation dependency the model no longer satisfies,
-- if any. The runtime uses this for explicit invalidation checks.
reservationStale :: Model -> Reservation -> Maybe RevisionDep
reservationStale model res = firstStaleDep model (resDeps res)

-- | The deps for a crypto step on one slot: the session's login
-- revision plus the slot's own revision. A missing slot revision
-- pins the session revision; the check fails closed on a miss, so
-- the pin can only stale, never wrongly validate.
stepDeps :: SessionState -> SlotKind -> [RevisionDep]
stepDeps st kind =
  [ DepSession (ssId st) (ssRevision st) (ssGeneration st)
  , DepSessionOp (ssId st) kind (fromMaybe (ssRevision st) (slotRevision st kind))
  ]

-- | Find the first reservation dependency the model no longer
-- satisfies, if any.
firstStaleDep :: Model -> [RevisionDep] -> Maybe RevisionDep
firstStaleDep _model [] = Nothing
firstStaleDep model (d : ds) = case d of
  DepSession sid rev gen -> case lookupSession model sid of
    Nothing -> Just d
    Just st
      | ssRevision st /= rev || ssGeneration st /= gen -> Just d
      | otherwise -> firstStaleDep model ds
  DepSessionOp sid kind rev -> case lookupSession model sid of
    Nothing -> Just d
    Just st -> case slotRevision st kind of
      Just r | r == rev -> firstStaleDep model ds
      _ -> Just d
  DepObject oid rev -> case lookupObject model oid of
    Nothing -> Just d
    Just ost
      | osRevision ost /= rev -> Just d
      | otherwise -> firstStaleDep model ds
