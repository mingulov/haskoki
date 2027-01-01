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
  ( Model (..)
  , ObjectState (..)
  , SessionState (..)
  , lookupObject
  , lookupSession
  , liveRules
  , pinExpired
  , slotRevision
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
  , refusal
  , success
  )
import Haskoki.Object
  ( parseTemplate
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
  , denyOutcome
  , commonOf
  , hasAuthPendingOp
  , initMessageOperation
  , initOperation
  , insertOp
  , keptCause
  , lookupSingle
  , mergeFinishedOps
  , msgFamilyKind
  , msgFamilyOp
  , noteStagedCall
  , removeSingle
  , reopenStaged
  , retryStaged
  , setCommon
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
import Haskoki.Transition.Refuse
import Haskoki.Transition.Session
import Haskoki.Session
  ( SessionLogin (..)
  , admitObjects
  )
import Haskoki.Types
  ( ExternalHandle
  , ReturnCode (..)
  , SessionId (..)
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
  -- legacy-bytes 'Request' (see 'notPlannedHere'): totality arms, they
  -- reject loudly.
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
    okEmpty = (success [] [])

-- | Reject a function 'planCall' never plans: key-management
-- functions are planned through dedicated decoded-args entries
-- (the 'Haskoki.Operation.KeyManagement' planners, called
-- directly by the FFI and Detached layers); the FFI composes a dual
-- function from two single ones.
-- Neither arrives through a legacy-bytes 'Request' - no
-- producer builds one - so this is defensive totality only:
-- reject loudly instead of crashing, changing no observable
-- behavior.
notPlannedHere :: FunctionId -> PlanResult
notPlannedHere fid = Reject (refusal CKR_FUNCTION_FAILED ["not planned through planCall: " ++ show fid])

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
expired = Reject (refusal CKR_PIN_EXPIRED ["the user PIN must be changed first"])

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
        Nothing -> Reject (refusal CKR_MECHANISM_INVALID ["no cipher shape for mechanism"])
        Just cshape ->
          let key = fmap (\h -> KeyPolicy h permits auth) mkey
              args = InitArgs op mech params key cshape recover
              env = OpEnv (rulesRegistry rules) (rulesCaps rules) model
              (ops', outcome) = initOperation env (ssOps st) st args
          in if ioCode outcome /= CKR_OK
            then Reject (refusal (ioCode outcome) (ioReasons outcome))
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
              else Immediate (success [DeltaSetSessionOps (ssId st) (complete ops')] (ioReasons outcome))

-- | Legacy-bytes compat for one classic init shape: the
-- ONE decode of 'reqInput' for byte-carrying callers, then dispatch
-- to 'planDecoded'. The request handle (if any) rides through
-- untouched, exactly as the original init planner read it.
planInitCompat :: Rules -> Model -> Request -> InitFunction -> SessionState -> PlanResult
planInitCompat rules model req ifunc st = case decodeInitInput (reqInput req) of
  Nothing -> badArgs "malformed init arguments"
  Just (mech, permits, auth, params) ->
    planDecoded rules model (DRInit (ssId st) ifunc (reqHandle req) mech permits auth params)

-- ---------------------------------------------------------------------------
-- Operation routing
-- ---------------------------------------------------------------------------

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
  Nothing -> badArgs "data calls need exactly one byte output region"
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
  Nothing -> badArgs "data calls need exactly one byte output region"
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
          Just outs -> Immediate (success (opsDelta ++ loginDelta) (soReasons outcome))
            { pcOutputs = outs
            , pcReleases = soReleases outcome
            }
          Nothing -> Reject (refusal CKR_GENERAL_ERROR ["unencodable output plan"])
            { rejDelta = StateDelta (opsDelta ++ loginDelta)
            }
        Nothing -> Immediate (success (opsDelta ++ loginDelta) (soReasons outcome))
          { pcReleases = soReleases outcome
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
          | otherwise -> Reject (refusal CKR_ARGUMENTS_BAD ["data calls need exactly one byte output region"])
            { rejDelta = StateDelta (opsDelta ++ loginDelta)
            , rejReleases = soReleases outcome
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
      _ -> Reject (refusal CKR_GENERAL_ERROR ["planner emitted multiple effects"])
        { rejDelta = StateDelta (opsDelta ++ loginDelta)
        }
  where
    opsDelta = stepOpsDelta st ops'
    loginDelta = stepLoginDelta st st''
    st'' = invalidateStaleGrant ops' st'

-- | Pack one denying step into a plan: the ops delta plus the
-- stale-grant fixup, shared by 'packStep' and request-less aborts
-- ('planMessageAbort').
denyStep :: SessionState -> SessionState -> SessionOps -> StepOutcome -> PlanResult
denyStep st st' ops' outcome = Reject (refusal (soCode outcome) (soReasons outcome))
  { rejDelta = StateDelta (stepOpsDelta st ops' ++ stepLoginDelta st st'')
  , rejReleases = soReleases outcome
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
  Nothing -> badArgs "malformed init arguments"
  Just (mech, permits, auth, params) ->
    let cop = msgFamilyOp fam
    in case cipherShapeArg cop mech of
      Nothing -> Reject (refusal CKR_MECHANISM_INVALID ["no cipher shape for mechanism"])
      Just cshape ->
        let key = fmap (\h -> KeyPolicy h permits auth) (reqHandle req)
            args = InitArgs cop mech params key cshape Nothing
            env = OpEnv (rulesRegistry rules) (rulesCaps rules) model
            (ops', outcome) = initMessageOperation fam env (ssOps st) st args
        in if ioCode outcome == CKR_OK
          then Immediate (success [DeltaSetSessionOps (ssId st) ops'] (ioReasons outcome))
          else Reject (refusal (ioCode outcome) (ioReasons outcome))

-- | Plan a message-begin: decode the per-message parameters and open
-- the inner message.
planMsgBegin :: Request -> MsgFamily -> SessionState -> PlanResult
planMsgBegin req fam st = case decodeMsgBegin (reqInput req) of
  Nothing -> badArgs "malformed message-begin arguments"
  Just b -> planData req (msgFamilyKind fam)
    (\ops s -> planMessageBegin ops s fam b) st

-- | Plan a message-next part: decode and step the open message,
-- executing when the message concludes with output.
planMsgNext :: Request -> MsgFamily -> SessionState -> PlanResult
planMsgNext req fam st = case decodeMsgNext fam (reqInput req) of
  Nothing -> badArgs "malformed message-next arguments"
  Just n -> planRetryable req (msgFamilyKind fam)
    (\ops s -> planMessageNext ops s fam n) (retryMsgNextFor fam n) st

-- | Plan a one-shot message: decode and run the whole message,
-- executing its single effect.
planMsgOneShot :: Request -> MsgFamily -> SessionState -> PlanResult
planMsgOneShot req fam st = case decodeMsgOneShot fam (reqInput req) of
  Nothing -> badArgs "malformed one-shot message arguments"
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
    Just stale -> Left (refusal CKR_GENERAL_ERROR ["stale reservation: " ++ show stale])
      { rejReleases = staleReleases result
      }
    Nothing -> case resStep res of
      Nothing -> legacy result
      Just step -> finishStep model step result
  where
    legacy :: EngineResult -> Either Rejection PreparedCommit
    legacy (EngineFail f) = Left (failureRejection f)
    legacy (EngineOkBytes bs) = Right (success [] ["engine ok: " ++ show (BS.length bs) ++ " bytes"])
    legacy (EngineOkValid v) = Left (failureRejection
      (BackendBadParam "finish" ("verdict without a crypto step: " ++ show v)))
    legacy (EngineOkResource rid) = Right (success [] ["engine resource: " ++ show rid])
      { pcOutputs = []
      -- Attach the rid (the stale-orphan precedent) -
      -- the commit-application site drains it instead of leaking it.
      , pcReleases = [ReleaseEngineResource rid]
      }
    failureRejection :: BackendFailure -> Rejection
    failureRejection f = refusal CKR_GENERAL_ERROR ["backend failure: " ++ show f]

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
      | soCode outcome == CKR_OK -> Right (success (stepDelta ops'') (soReasons outcome))
        { pcReleases = soReleases outcome
        }
      | otherwise -> Left (stepRejection (soCode outcome) ops''
          (soReleases outcome) (soReasons outcome)
          (keptCause (csFunction step) (toCrypto result) (soCode outcome)))
  where
    noteCall ops = case csInput step of
      Just input -> noteStagedCall (csKind step) input (ssOps (csSession step)) ops
      Nothing -> ops
    stepRejection code ops'' releases reasons cause = (refusal code reasons)
      { rejDelta = StateDelta (stepDelta ops'')
      , rejReleases = releases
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
  -- Key-management and dual functions never become 'CryptoStep's
  -- (key finishers run over 'PendingWork', the FFI composes the
  -- duals), so they have no finishing leg here; a step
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
