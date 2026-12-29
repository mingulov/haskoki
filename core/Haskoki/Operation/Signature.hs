{- | Signature operation lifecycle (pure).

Sign and verify over their own slots: updates buffer purely, finals
and one-shots plan a single effect each. Verify answers carry no
output bytes, so verdicts finish through a hand-rolled terminating
plan instead of the byte stager; anything else stages through the
output planner with the usual short-buffer/failure dispositions.

Recovery flows are one-shot-only over @data \|\| tag@ model blocks:
sign-recover assembles the block from the buffered input plus the
driver tag (the block must fit the init-fixed capacity), and
verify-recover splits a driver-recovered payload out of the block.
The DG3 pair (raw RSA rows) instead runs the raw-RSA composition:
the input alone must fit the modulus-width capacity and the
driver block stages directly. Update, final, or plain one-shot
calls on a recovery slot are rejected, as are recovery calls on
a plain slot.
-}
module Haskoki.Operation.Signature
  ( planSignUpdate
  , validateSignatureIn
  , validateRecoverSigIn
  , planSignOneShot
  , planSignFinal
  , finishSign
  , finishHmacUpdate
  , retrySignFinal
  , isGenericPrehashMech
  , x931InputDeny
  , x931MultiDeny
  , planVerifyUpdate
  , planVerifyOneShot
  , planVerifyFinal
  , finishVerify
  , planVerifySignatureUpdate
  , planVerifySignature
  , planVerifySignatureFinal
  , planSignRecoverOneShot
  , finishSignRecover
  , planVerifyRecoverOneShot
  , finishVerifyRecover
  ) where

import Control.Applicative ((<|>))
import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import Data.Maybe (isJust)
import Data.Word (Word64)

import Haskoki.Model (SessionState)
import Haskoki.Operation
  ( ActiveOp
  , CryptoEffect (..)
  , CryptoResult (..)
  , DataGate (..)
  , RecoverRole (..)
  , RecoverSpec (..)
  , SessionOps
  , SlotCommon
  , SlotKind (..)
  , StepDeny (..)
  , StepOutcome (..)
  , TypedError (..)
  , interpretError
  , denyOutcome
  , denyOutcomeR
  , mkDeny
  , gateDataCall
  , hmacLiveOf
  , insertOp
  , lookupSingle
  , removeSingle
  , retryStaged
  , setHmacLive
  , setStaged
  , stageBytes
  , stagedOf
  , stagedFromOneShot
  , activeRecover
  , activeSign
  , activeVerify
  , bufferedOf
  , commonKey
  , commonMech
  , commonParams
  , mkActiveRecover
  , mkActiveSign
  , mkActiveVerify
  , setBuffered
  , signatureOf
  , validateOperationInWith
  )
import Haskoki.Outcome (ResourceRelease (..))
import Haskoki.Output (verdictPlan)
import Haskoki.Recipe.RsaPss (rsaPssRawInputLen)
import Haskoki.Recipe.RsaX931 (X931Refusal (..), rsaX931RawRefusal)
import Haskoki.Recipe.Dsa (dsaRawFloorFor)
import Haskoki.Recipe.MlDsa
  ( MldsaMode (..)
  , MldsaRecipe (..)
  , decodeMldsaPrehashParams
  , mldsaRecipeFor
  )
import Haskoki.Recipe.Otp (encodeOtpSignatureInfo, hotpRecipeFor)
import Haskoki.Recipe.SlhDsa
  ( SlhdsaMode (..)
  , SlhdsaRecipe (..)
  , decodeSlhdsaPrehashParams
  , slhdsaRecipeFor
  )
import Haskoki.Operation.Prehash (prehashOfCkm, prehashOutLen)
import Haskoki.Recipe.Hmac (hmacRecipeFor)
import Haskoki.Recipe.Kmac (kmacRecipeFor)
import Haskoki.Registry (MechanismId (..))
import Haskoki.Registry.Generated (ckm_RSA_PKCS, ckm_RSA_X_509)
import Haskoki.Request (FunctionId (..), OutputIntent)
import Haskoki.Types (ReturnCode (..))

-- ---------------------------------------------------------------------------
-- Shared verdict plans and slot checks
-- ---------------------------------------------------------------------------

-- | The DG3 pair: the only mechanisms whose recover flows run
-- the raw-RSA composition (exact ids through the generated
-- table - the PKCS digest rows share the recipe family but are
-- not members). Every other mechanism keeps the generic
-- @data || tag@ staging shape below.
isRecoverRsa :: MechanismId -> Bool
isRecoverRsa m =
  m == MechanismId ckm_RSA_X_509 || m == MechanismId ckm_RSA_PKCS

-- | The framing width counted against the capacity for one
-- sign-recover input: the raw-PKCS row frames block-type-1 in
-- the driver (@0x00 0x01 PS 0x00@ with an 8-byte minimum filler,
-- 11 bytes of overhead), so the input must fit @k - 11@; the
-- X.509 row stages the driver block directly, so the input alone
-- must fit the full @k@; other rows assemble @data \|\| tag@,
-- so the tag width counts too.
signRecoverAllowance :: SlotCommon -> RecoverSpec -> Int
signRecoverAllowance sc spec
  | commonMech sc == MechanismId ckm_RSA_PKCS = 11
  | isRecoverRsa (commonMech sc) = 0
  | otherwise = rsTagLen spec

-- | What a raw row cannot take as input. Raw DSA: the raw row signs a
-- caller-supplied digest of at least 'dsaRawFloorFor' bytes;
-- shorter input refuses @CKR_DATA_LEN_RANGE@ (the callers
-- terminate the slot). Hash-and-sign rows and non-DSA mechanisms
-- pass ('Nothing').
rawFloorDeny :: SlotCommon -> ByteString -> Maybe StepDeny
rawFloorDeny sc input
  | Just deny <- x931InputDeny sc input = Just deny
  | Just want <- rsaPssRawInputLen (commonMech sc) (commonParams sc)
  , len /= want =
      Just (mkDeny CKR_DATA_LEN_RANGE
        ("raw RSA-PSS input has " ++ show len ++ " bytes, want " ++ show want))
  | otherwise = case dsaRawFloorFor (commonMech sc) of
  Just fl
    | len < fl -> Just (mkDeny CKR_DATA_LEN_RANGE
        ("raw DSA digest is shorter than " ++ show fl ++ " bytes"))
  _ -> Nothing
  where
    len = BS.length input

-- | The raw X9.31 row's refusal of an input it cannot sign.
x931InputDeny :: SlotCommon -> ByteString -> Maybe StepDeny
x931InputDeny sc input = case rsaX931RawRefusal (commonMech sc) input of
  Just X931BadLength -> Just (mkDeny CKR_DATA_LEN_RANGE
    "raw RSA X9.31 takes a 20, 32, 48 or 64 byte digest")
  Just X931BadHashId -> Just (mkDeny CKR_DATA_INVALID
    "raw RSA X9.31 input carries another hash's identifier")
  Nothing -> Nothing

-- | The same refusal from a call that ends a multipart operation or
-- message: those do not list CKR_DATA_INVALID.
x931MultiDeny :: SlotCommon -> ByteString -> Maybe StepDeny
x931MultiDeny sc input = mkDeny CKR_DATA_LEN_RANGE
  "raw RSA X9.31 input is not a digest for this call"
    <$ rsaX931RawRefusal (commonMech sc) input

-- | Generic pre-hash digest-length denial (spec Tables
-- 283/293): the generic row signs a caller-hashed @PH(M)@ of
-- exactly the named digest's width; anything else refuses
-- @CKR_DATA_LEN_RANGE@ (the callers terminate the slot).
-- Applies to sign one-shots only (finals refuse as multipart
-- before any length check): verify takes any length (Tables
-- 283/293), and hash-specific variants hash arbitrary
-- messages. Non-generic mechanisms pass ('Nothing').
prehashLenDeny :: SlotCommon -> Int -> Maybe StepDeny
prehashLenDeny sc len
  | isMuMech (commonMech sc), len /= 64 = Just (mkDeny CKR_DATA_LEN_RANGE
      ("external-mu input has " ++ show len ++ " bytes, want 64"))
  | otherwise = case genericHashId (commonMech sc) (commonParams sc) of
  Just hashId -> case prehashOfCkm hashId of
    Just digest
      | len /= prehashOutLen digest -> Just (mkDeny CKR_DATA_LEN_RANGE
          ("generic pre-hash input has " ++ show len ++ " bytes, want "
            ++ show (prehashOutLen digest)))
    _ -> Nothing
  Nothing -> Nothing

-- | ML-DSA over a caller-computed mu: 64 bytes, single part.
isMuMech :: MechanismId -> Bool
isMuMech mech = fmap rmlMode (mldsaRecipeFor mech) == Just MlDsaMu

-- | The generic hash id for a slot's (mechanism, params), if the
-- mechanism is a generic pre-hash row with a well-formed
-- struct ('Nothing' otherwise - params validated at init, so
-- malformed images pass through to the driver's refusal).
genericHashId :: MechanismId -> ByteString -> Maybe Word64
genericHashId mech params = case mldsaRecipeFor mech of
  Just r | rmlMode r == MlDsaGeneric ->
    case decodeMldsaPrehashParams params of
      Just (_, _, hashId) -> Just hashId
      Nothing -> Nothing
  _ -> case slhdsaRecipeFor mech of
    Just r | rslMode r == SlhDsaGeneric ->
      case decodeSlhdsaPrehashParams params of
        Just (_, _, hashId) -> Just hashId
        Nothing -> Nothing
    _ -> Nothing

-- | Sign input-length denials: the raw-DSA floor plus the
-- generic pre-hash width (mutually exclusive by mechanism, so
-- order is irrelevant).
signLenDeny :: SlotCommon -> ByteString -> Maybe StepDeny
signLenDeny sc input = case rawFloorDeny sc input of
  Just d -> Just d
  Nothing -> prehashLenDeny sc (BS.length input)

-- | Generic pre-hash mechanisms, both families (single-part
-- only per spec Tables 283/293 prose): multipart updates
-- refuse.
isGenericPrehashMech :: MechanismId -> Bool
isGenericPrehashMech mech = mlGeneric || slhGeneric || isMuMech mech
  where
    mlGeneric = case mldsaRecipeFor mech of
      Just r -> rmlMode r == MlDsaGeneric
      Nothing -> False
    slhGeneric = case slhdsaRecipeFor mech of
      Just r -> rslMode r == SlhDsaGeneric
      Nothing -> False

-- | The active plain (non-recovery) operation in a sign/verify slot.
withPlainSlot :: SessionOps -> SlotKind -> Either StepDeny SlotCommon
withPlainSlot ops kind = case lookupSingle ops kind of
  Nothing -> Left (mkDeny CKR_OPERATION_NOT_INITIALIZED
    "no signature operation is active in this slot")
  Just active -> case kind of
    SlotSign -> case activeSign active of
      Just sc -> Right sc
      Nothing -> case activeRecover active of
        Just _ -> Left (mkDeny
          CKR_OPERATION_NOT_INITIALIZED "recovery operation takes no multipart calls")
        Nothing -> Left (mkDeny CKR_GENERAL_ERROR
          "signature slot holds a foreign operation")
    SlotVerify -> case activeVerify active of
      Just sc -> Right sc
      Nothing -> case activeRecover active of
        Just _ -> Left (mkDeny
          CKR_OPERATION_NOT_INITIALIZED "recovery operation takes no multipart calls")
        Nothing -> Left (mkDeny CKR_GENERAL_ERROR
          "signature slot holds a foreign operation")
    _ -> Left (mkDeny CKR_GENERAL_ERROR
      "signature slot holds a foreign operation")

-- | The active verify operation that gets its signature with the last
-- data call (C_VerifyInit).
withVerifySlot :: SessionOps -> Either StepDeny SlotCommon
withVerifySlot ops = withPlainSlot ops SlotVerify >>= \sc ->
  case signatureOf sc of
    Nothing -> Right sc
    Just _ -> Left (mkDeny CKR_OPERATION_NOT_INITIALIZED
      "the operation was started with its signature")

-- | The active verify operation that got its signature at init
-- (C_VerifySignatureInit), with that signature.
withSignatureSlot :: SessionOps -> Either StepDeny (SlotCommon, ByteString)
withSignatureSlot ops = withPlainSlot ops SlotVerify >>= \sc ->
  case signatureOf sc of
    Just sig -> Right (sc, sig)
    Nothing -> Left (mkDeny CKR_OPERATION_NOT_INITIALIZED
      "the operation was started without a signature")

-- | The active recovery operation in a sign/verify slot with the
-- expected role.
withRecoverSlot
  :: SessionOps -> SlotKind -> RecoverRole
  -> Either StepDeny (SlotCommon, RecoverSpec)
withRecoverSlot ops kind role = case lookupSingle ops kind of
  Nothing -> Left (mkDeny CKR_OPERATION_NOT_INITIALIZED
    "no recovery operation is active in this slot")
  Just active -> case activeRecover active of
    Just (role', sc, spec)
      | role' == role -> Right (sc, spec)
      | otherwise -> Left (mkDeny CKR_OPERATION_NOT_INITIALIZED
          "recovery role mismatch")
    Nothing -> Left (mkDeny CKR_OPERATION_NOT_INITIALIZED
      "not a recovery operation")

-- | Length preflight for signature accumulation: the monomorphic
-- signature entry over the slot's buffered bytes plus the incoming
-- part, decided from the two lengths alone. Admitted bytes are the
-- joined buffer the planners store; an over-limit pair rejects
-- without building it. Data inputs refuse with the data length
-- code, which names what is wrong (#96).
validateSignatureIn :: SlotCommon -> ByteString -> Either StepDeny ByteString
validateSignatureIn sc part =
  validateOperationInWith CKR_DATA_LEN_RANGE (bufferedOf sc) part

-- | Length preflight for verify-recover blocks: the block is
-- signature-shaped (section 5.15.6), so an over-limit pair refuses
-- with the signature length code.
validateRecoverSigIn :: SlotCommon -> ByteString -> Either StepDeny ByteString
validateRecoverSigIn sc part =
  validateOperationInWith CKR_SIGNATURE_LEN_RANGE (bufferedOf sc) part

-- | Whether the slot streams a MAC on this update: an HMAC or KMAC
-- mechanism over an empty buffer. A restored buffered prefix keeps
-- the buffered path with the documented limit - the prefix is never
-- discarded - and a live stream keeps streaming.
streamsMac :: SlotCommon -> Bool
streamsMac sc =
  (isJust (hmacRecipeFor (commonMech sc))
    || isJust (kmacRecipeFor (commonMech sc)))
  && BS.null (bufferedOf sc)

-- | The release for a slot's live HMAC context, if any.
hmacRelease :: SlotCommon -> [ResourceRelease]
hmacRelease sc = case hmacLiveOf sc of
  Just rid -> [ReleaseEngineResource rid]
  Nothing -> []

-- ---------------------------------------------------------------------------
-- Sign
-- ---------------------------------------------------------------------------

-- | Plan one sign update: buffer the part. No crypto is planned.
planSignUpdate
  :: SessionOps -> SessionState -> ByteString
  -> (SessionOps, SessionState, StepOutcome)
planSignUpdate ops st part = case withPlainSlot ops SlotSign of
  Left d -> (ops, st, denyOutcome d)
  Right sc -> runBuffer ops st SlotSign mkActiveSign sc part

-- | Buffer one multipart part for a plain sign/verify slot.
-- Generic pre-hash rows take no multipart calls (single-part
-- mechanisms): updates refuse @CKR_MECHANISM_INVALID@ (the
-- operation-shape mismatch code, the A42 non-classic
-- precedent) and terminate the slot. HMAC and KMAC slots stream
-- instead ('runMacUpdate'): only other mechanisms and MAC slots
-- holding a restored buffered prefix accumulate here.
runBuffer
  :: SessionOps -> SessionState -> SlotKind
  -> (SlotCommon -> ActiveOp) -> SlotCommon -> ByteString
  -> (SessionOps, SessionState, StepOutcome)
runBuffer ops st kind wrap sc part
  | isGenericPrehashMech (commonMech sc) =
      ( removeSingle kind ops
      , st
      , denyOutcome (mkDeny CKR_MECHANISM_INVALID
          "generic pre-hash takes no multipart calls")
      )
  | otherwise = case stagedOf sc of
      Just _ -> (ops, st, denyOutcome (mkDeny CKR_OPERATION_NOT_INITIALIZED
        "operation is finalized; retry the staged output instead"))
      Nothing -> case gateDataCall st sc of
        GateDeny d ->
          (removeSingle kind ops, st, denyOutcomeR d (hmacRelease sc))
        GateOk st' sc'
          | streamsMac sc' -> runMacUpdate ops st' wrap sc' part
          | otherwise -> case validateSignatureIn sc' part of
              Left d -> (removeSingle kind ops, st', denyOutcomeR d (hmacRelease sc'))
              Right joined ->
                let sc'' = setBuffered joined sc'
                in ( insertOp (wrap sc'') ops
                , st'
                , StepOutcome CKR_OK [] Nothing
                    ["buffered " ++ show (BS.length part)
                      ++ " bytes (" ++ show (BS.length (bufferedOf sc''))
                      ++ " total)"] [] Nothing
                )

-- | Plan one MAC update on the backend stream: the first update
-- over an empty buffer starts the context (allocation plus first
-- feed in one effect; the finisher records the resource id),
-- later updates feed it. The slot buffer stays empty on this
-- path, so streamed input never counts against the buffer bound.
-- The effects are the HMAC ones; the engine dispatches KMAC by
-- the carried mechanism.
runMacUpdate
  :: SessionOps -> SessionState
  -> (SlotCommon -> ActiveOp) -> SlotCommon -> ByteString
  -> (SessionOps, SessionState, StepOutcome)
runMacUpdate ops st wrap sc part = case hmacLiveOf sc of
  Just rid ->
    ( insertOp (wrap sc) ops
    , st
    , StepOutcome CKR_OK
        [FxHmacFeed rid part]
        Nothing
        ["fed " ++ show (BS.length part) ++ " bytes to the " ++ macName ++ " stream"]
        [] Nothing
    )
  Nothing ->
    ( insertOp (wrap sc) ops
    , st
    , StepOutcome CKR_OK
        [FxHmacStart (commonMech sc) (commonKey sc) (commonParams sc) part]
        Nothing
        [macName ++ " stream start planned over "
          ++ show (BS.length part) ++ " bytes"]
        [] Nothing
    )
  where
    macName
      | isJust (kmacRecipeFor (commonMech sc)) = "KMAC"
      | otherwise = "HMAC"

-- | Plan a sign one-shot. Allowed only before any update,
-- buffered or streamed.
planSignOneShot
  :: SessionOps -> SessionState -> String -> ByteString
  -> (SessionOps, SessionState, StepOutcome)
planSignOneShot ops st _name input = case withPlainSlot ops SlotSign of
  Left d -> (ops, st, denyOutcome d)
  Right sc -> case stagedOf sc of
    Just _ -> (ops, st, denyOutcome (mkDeny CKR_OPERATION_NOT_INITIALIZED
      "operation is finalized; retry the staged output instead"))
    Nothing
      | not (BS.null (bufferedOf sc)) ->
          (removeSingle SlotSign ops, st, denyOutcome (mkDeny CKR_OPERATION_ACTIVE
            "multipart input already buffered; re-init to continue"))
      | isJust (hmacLiveOf sc) ->
          ( removeSingle SlotSign ops
          , st
          , denyOutcomeR (mkDeny CKR_OPERATION_ACTIVE
              "multipart input already streamed; re-init to continue")
              (hmacRelease sc)
          )
      | otherwise -> case gateDataCall st sc of
          GateDeny d ->
            (removeSingle SlotSign ops, st, denyOutcomeR d (hmacRelease sc))
          GateOk st' sc' -> case validateSignatureIn sc' input of
            Left d -> (removeSingle SlotSign ops, st', denyOutcomeR d (hmacRelease sc'))
            Right joined ->
              let sc'' = setBuffered joined sc'
              in case signLenDeny sc'' (bufferedOf sc'') of
                Just d -> (removeSingle SlotSign ops, st', denyOutcomeR d (hmacRelease sc''))
                Nothing ->
                  ( insertOp (mkActiveSign sc'') ops
                  , st'
                  , StepOutcome CKR_OK
                      [FxSign (commonMech sc'') (commonKey sc'') (commonParams sc'')
                        (bufferedOf sc'')]
                      Nothing
                      ["sign one-shot planned over "
                        ++ show (BS.length input) ++ " bytes"] [] Nothing
                  )

-- | Plan a sign final: one effect over the concatenation, or the
-- stream consumption on a live HMAC slot. Generic pre-hash rows
-- take no multipart calls (single-part mechanisms): finals refuse
-- @CKR_MECHANISM_INVALID@ like updates and terminate the slot.
planSignFinal
  :: SessionOps -> SessionState -> String
  -> (SessionOps, SessionState, StepOutcome)
planSignFinal ops st _name = case withPlainSlot ops SlotSign of
  Left d -> (ops, st, denyOutcome d)
  Right sc
    | isGenericPrehashMech (commonMech sc) ->
        ( removeSingle SlotSign ops
        , st
        , denyOutcome (mkDeny CKR_MECHANISM_INVALID
            "generic pre-hash takes no multipart calls")
        )
    | otherwise -> case stagedOf sc of
        Just _ -> (ops, st, denyOutcome (mkDeny CKR_OPERATION_NOT_INITIALIZED
          "operation is finalized; retry the staged output instead"))
        Nothing -> case gateDataCall st sc of
          GateDeny d ->
            (removeSingle SlotSign ops, st, denyOutcomeR d (hmacRelease sc))
          GateOk st' sc' -> case hmacLiveOf sc' of
            Just rid ->
              ( insertOp (mkActiveSign sc') ops
              , st'
              , StepOutcome CKR_OK
                  [FxHmacSign rid]
                  Nothing
                  ["sign final consumes the HMAC stream"] [] Nothing
              )
            Nothing -> case x931MultiDeny sc' (bufferedOf sc')
                <|> signLenDeny sc' (bufferedOf sc') of
              Just d -> (removeSingle SlotSign ops, st', denyOutcomeR d (hmacRelease sc'))
              Nothing ->
                ( insertOp (mkActiveSign sc') ops
                , st'
                , StepOutcome CKR_OK
                    [FxSign (commonMech sc') (commonKey sc') (commonParams sc') (bufferedOf sc')]
                    Nothing
                    ["sign final planned over "
                      ++ show (BS.length (bufferedOf sc')) ++ " bytes"] [] Nothing
                )

-- | A sign-final-pinned staged retry ('planRetryable'):
-- generic pre-hash rows are single-part only, so a final recall
-- refuses @CKR_MECHANISM_INVALID@ (the update code) and, like every
-- other erroring final, terminates the operation; a final on
-- one-shot-staged output refuses @CKR_OPERATION_NOT_INITIALIZED@
-- and terminates the same way (the staged output goes with it;
-- the proper one-shot recall is a sign call, not a final, and
-- still drains through 'retryStaged'); every other slot retries
-- through 'retryStaged' exactly as before.
retrySignFinal :: SessionOps -> OutputIntent -> (SessionOps, StepOutcome)
retrySignFinal ops intent = case withPlainSlot ops SlotSign of
  Right sc | isGenericPrehashMech (commonMech sc) ->
    (removeSingle SlotSign ops, denyOutcome (mkDeny CKR_MECHANISM_INVALID
      "generic pre-hash takes no multipart calls"))
  Right sc | stagedFromOneShot sc ->
    (removeSingle SlotSign ops, denyOutcome (mkDeny CKR_OPERATION_NOT_INITIALIZED
      "sign final answers a multipart, not a staged one-shot"))
  _ -> retryStaged ops SlotSign intent

-- | Finish a planned sign final or one-shot: stage the signature, or
-- terminate on any failure or driver-protocol violation. Serves
-- the HMAC stream consumption too: its tag answers carry the same
-- bytes shape, and a failed consumption terminates with the live
-- context released.
finishSign
  :: FunctionId -> SessionOps -> SlotKind -> String -> CryptoResult -> OutputIntent
  -> (SessionOps, StepOutcome)
finishSign fid ops kind name result intent
  | kind /= SlotSign =
      (ops, denyOutcome (mkDeny CKR_ARGUMENTS_BAD "not a sign slot"))
  | otherwise = case withPlainSlot ops SlotSign of
      Left d -> (ops, denyOutcome d)
      Right sc -> case stagedOf sc of
        Just _ -> (ops, denyOutcome (mkDeny CKR_GENERAL_ERROR
          "signature already staged; use retry"))
        Nothing -> case result of
          GotBytes sig ->
            -- OTP answers carry the info struct, not the bare
            -- digits; staged with relative offsets, rebased onto
            -- the caller's buffer at copy-out (#94).
            let out = case hotpRecipeFor (commonMech sc) of
                  Just _ -> encodeOtpSignatureInfo sig
                  Nothing -> sig
                (staged, plan, freed) = stageBytes name out intent
            in if freed
              then (removeSingle SlotSign ops
                   , StepOutcome CKR_OK [] (Just plan) ["sign complete"] [] Nothing)
              else ( insertOp
                       (mkActiveSign (setStaged staged sc)) ops
                   , StepOutcome CKR_BUFFER_TOO_SMALL [] (Just plan)
                       ["signature staged; retry with the reported length"] [] Nothing)
          GotValid _ ->
            ( removeSingle SlotSign ops
            , denyOutcomeR (mkDeny CKR_GENERAL_ERROR
                "driver answered a sign step with a verdict")
                (hmacRelease sc))
          GotResource _ ->
            ( removeSingle SlotSign ops
            , denyOutcomeR (mkDeny CKR_GENERAL_ERROR
                "driver answered a sign step with a resource")
                (hmacRelease sc))
          -- Unreachable via 'toCrypto'; loud on violation.
          GotUnit ->
            ( removeSingle SlotSign ops
            , denyOutcomeR (mkDeny CKR_GENERAL_ERROR
                "driver answered a sign step with a feed unit")
                (hmacRelease sc))
          GotCryptoError err ->
            ( removeSingle SlotSign ops
            , denyOutcomeR (mkDeny (interpretError fid (TyCrypto err))
                ("sign crypto failed: " ++ show err))
                (hmacRelease sc))

-- | Finish an HMAC update step: a resource answer records the live
-- context the start allocated, a feed answer leaves the slot
-- unchanged, and any failure or driver-protocol violation
-- terminates the slot and releases the live context, if any. The
-- start and feed effects share this finisher: starts answer
-- resources, feeds answer units, so the result shape tells them
-- apart. Recording releases any previous context (a second answer
-- for one start - unreachable in real flows - drains instead of
-- leaking), and a resource answer for an already concluded slot
-- drains as an orphan while the staged conclusion stands.
finishHmacUpdate
  :: FunctionId -> SessionOps -> SlotKind -> String -> CryptoResult -> OutputIntent
  -> (SessionOps, StepOutcome)
finishHmacUpdate fid ops kind _name result _intent
  | kind /= SlotSign && kind /= SlotVerify =
      (ops, denyOutcome (mkDeny CKR_ARGUMENTS_BAD "not a sign/verify slot"))
  | otherwise = case withPlainSlot ops kind of
      Left d -> (ops, denyOutcome d)
      Right sc -> runFinish ops kind sc result
  where
    runFinish o k sc res = case stagedOf sc of
      Just _ -> case res of
        GotResource rid ->
          ( o
          , StepOutcome CKR_OK [] Nothing ["HMAC stream allocated"]
              [ReleaseEngineResource rid] Nothing
          )
        GotCryptoError err ->
          ( removeSingle k o
          , denyOutcome (mkDeny (interpretError fid (TyCrypto err))
              ("HMAC update failed: " ++ show err)))
        _ ->
          (o, StepOutcome CKR_OK [] Nothing ["HMAC update complete"] [] Nothing)
      Nothing -> case res of
        GotResource rid ->
          let sc' = setHmacLive rid sc
              wrap = if k == SlotSign then mkActiveSign else mkActiveVerify
          in ( insertOp (wrap sc') o
             , StepOutcome CKR_OK [] Nothing ["HMAC stream allocated"]
                 (hmacRelease sc) Nothing
             )
        GotBytes _ ->
          (o, StepOutcome CKR_OK [] Nothing ["HMAC feed complete"] [] Nothing)
        GotUnit ->
          (o, StepOutcome CKR_OK [] Nothing ["HMAC feed complete"] [] Nothing)
        GotValid _ ->
          ( removeSingle k o
          , denyOutcomeR (mkDeny CKR_GENERAL_ERROR
              "driver answered an HMAC update with a verdict")
              (hmacRelease sc)
          )
        GotCryptoError err ->
          ( removeSingle k o
          , denyOutcomeR (mkDeny (interpretError fid (TyCrypto err))
              ("HMAC update failed: " ++ show err))
              (hmacRelease sc)
          )

-- ---------------------------------------------------------------------------
-- Verify
-- ---------------------------------------------------------------------------

-- | Plan one verify update: buffer the part. No crypto is planned.
planVerifyUpdate
  :: SessionOps -> SessionState -> ByteString
  -> (SessionOps, SessionState, StepOutcome)
planVerifyUpdate ops st part = case withVerifySlot ops of
  Left d -> (ops, st, denyOutcome d)
  Right sc -> runBuffer ops st SlotVerify mkActiveVerify sc part

-- | Plan a verify one-shot. An empty witness is invalid without
-- planning an effect; one-shot is allowed only before any update.
planVerifyOneShot
  :: SessionOps -> SessionState -> String -> ByteString -> ByteString
  -> (SessionOps, SessionState, StepOutcome)
planVerifyOneShot ops st _name input sig = case withVerifySlot ops of
  Left d -> (ops, st, denyOutcome d)
  Right sc -> verifyOneShot ops st sc input sig CKR_OPERATION_ACTIVE

-- | Plan one C_VerifySignatureUpdate: 'planVerifyUpdate' for the
-- operation that got its signature at init.
planVerifySignatureUpdate
  :: SessionOps -> SessionState -> ByteString
  -> (SessionOps, SessionState, StepOutcome)
planVerifySignatureUpdate ops st part = case withSignatureSlot ops of
  Left d -> (ops, st, denyOutcome d)
  Right (sc, _) -> runBuffer ops st SlotVerify mkActiveVerify sc part

-- | Plan a C_VerifySignature one-shot. After an update it refuses
-- 'CKR_OPERATION_NOT_INITIALIZED': unlike C_Verify, its return list
-- (section 5.15.8) has no 'CKR_OPERATION_ACTIVE'.
planVerifySignature
  :: SessionOps -> SessionState -> ByteString
  -> (SessionOps, SessionState, StepOutcome)
planVerifySignature ops st input = case withSignatureSlot ops of
  Left d -> (ops, st, denyOutcome d)
  Right (sc, sig) ->
    verifyOneShot ops st sc input sig CKR_OPERATION_NOT_INITIALIZED

-- | Plan a C_VerifySignatureFinal.
planVerifySignatureFinal
  :: SessionOps -> SessionState
  -> (SessionOps, SessionState, StepOutcome)
planVerifySignatureFinal ops st = case withSignatureSlot ops of
  Left d -> (ops, st, denyOutcome d)
  Right (sc, sig) -> verifyFinal ops st sc sig

-- | The one-shot step of both verify forms; the code is the refusal
-- after an update.
verifyOneShot
  :: SessionOps -> SessionState -> SlotCommon -> ByteString -> ByteString
  -> ReturnCode -> (SessionOps, SessionState, StepOutcome)
verifyOneShot ops st sc input sig afterUpdate = case stagedOf sc of
  Just _ -> (ops, st, denyOutcome (mkDeny CKR_OPERATION_NOT_INITIALIZED
    "operation is finalized"))
  Nothing
    | not (BS.null (bufferedOf sc)) ->
        (removeSingle SlotVerify ops, st, denyOutcome (mkDeny afterUpdate
          "multipart input already buffered; re-init to continue"))
    | isJust (hmacLiveOf sc) ->
        ( removeSingle SlotVerify ops
        , st
        , denyOutcomeR (mkDeny afterUpdate
            "multipart input already streamed; re-init to continue")
            (hmacRelease sc)
        )
    | BS.null sig ->
        ( removeSingle SlotVerify ops
        , st
        , StepOutcome CKR_SIGNATURE_LEN_RANGE [] Nothing ["empty signature"] [] Nothing)
    | otherwise -> case gateDataCall st sc of
        GateDeny d ->
          (removeSingle SlotVerify ops, st, denyOutcomeR d (hmacRelease sc))
        GateOk st' sc' -> case validateSignatureIn sc' input of
          Left d -> (removeSingle SlotVerify ops, st', denyOutcomeR d (hmacRelease sc'))
          Right joined ->
            let sc'' = setBuffered joined sc'
            in case rawFloorDeny sc'' (bufferedOf sc'') of
              Just d -> (removeSingle SlotVerify ops, st', denyOutcomeR d (hmacRelease sc''))
              Nothing ->
                ( insertOp (mkActiveVerify sc'') ops
                , st'
                , StepOutcome CKR_OK
                    [FxVerify (commonMech sc'') (commonKey sc'') (commonParams sc'')
                      (bufferedOf sc'') sig]
                    Nothing
                    ["verify one-shot planned over "
                      ++ show (BS.length input) ++ " bytes"] [] Nothing
                )

-- | Plan a verify final: one effect over the concatenation plus the
-- witness. An empty witness is invalid without an effect.
-- Generic pre-hash rows take no multipart calls (single-part
-- mechanisms): finals refuse @CKR_MECHANISM_INVALID@ like updates
-- and terminate the slot.
planVerifyFinal
  :: SessionOps -> SessionState -> String -> ByteString
  -> (SessionOps, SessionState, StepOutcome)
planVerifyFinal ops st _name sig = case withVerifySlot ops of
  Left d -> (ops, st, denyOutcome d)
  Right sc -> verifyFinal ops st sc sig

-- | The final step of both verify forms: one effect over the
-- concatenation, or the stream consumption on a live HMAC slot.
verifyFinal
  :: SessionOps -> SessionState -> SlotCommon -> ByteString
  -> (SessionOps, SessionState, StepOutcome)
verifyFinal ops st sc sig
  | isGenericPrehashMech (commonMech sc) =
      ( removeSingle SlotVerify ops
      , st
      , denyOutcome (mkDeny CKR_MECHANISM_INVALID
          "generic pre-hash takes no multipart calls")
      )
  | otherwise = case stagedOf sc of
      Just _ -> (ops, st, denyOutcome (mkDeny CKR_OPERATION_NOT_INITIALIZED
        "operation is finalized"))
      Nothing
        | BS.null sig ->
            ( removeSingle SlotVerify ops
            , st
            , StepOutcome CKR_SIGNATURE_LEN_RANGE [] Nothing ["empty signature"]
                (hmacRelease sc) Nothing)
        | otherwise -> case gateDataCall st sc of
            GateDeny d ->
              (removeSingle SlotVerify ops, st, denyOutcomeR d (hmacRelease sc))
            GateOk st' sc' -> case hmacLiveOf sc' of
              Just rid ->
                ( insertOp (mkActiveVerify sc') ops
                , st'
                , StepOutcome CKR_OK
                    [FxHmacVerify rid sig]
                    Nothing
                    ["verify final consumes the HMAC stream"] [] Nothing
                )
              Nothing -> case x931MultiDeny sc' (bufferedOf sc')
                  <|> rawFloorDeny sc' (bufferedOf sc') of
                Just d -> (removeSingle SlotVerify ops, st', denyOutcomeR d (hmacRelease sc'))
                Nothing ->
                  ( insertOp (mkActiveVerify sc') ops
                  , st'
                  , StepOutcome CKR_OK
                      [FxVerify (commonMech sc') (commonKey sc') (commonParams sc')
                        (bufferedOf sc') sig]
                      Nothing
                      ["verify final planned over "
                        ++ show (BS.length (bufferedOf sc')) ++ " bytes"] [] Nothing
                  )

-- | Finish a planned verify final or one-shot. A valid witness
-- completes, a mismatch reports 'CKR_SIGNATURE_INVALID', and bytes
-- where a verdict belongs are a driver-protocol violation; all paths
-- terminate the slot. Serves the HMAC stream consumption too: its
-- verdict answers carry the same shape, and a failed consumption
-- terminates with the live context released.
finishVerify
  :: FunctionId -> SessionOps -> SlotKind -> String -> CryptoResult -> OutputIntent
  -> (SessionOps, StepOutcome)
finishVerify fid ops kind name result _intent
  | kind /= SlotVerify =
      (ops, denyOutcome (mkDeny CKR_ARGUMENTS_BAD "not a verify slot"))
  | otherwise = case withPlainSlot ops SlotVerify of
      Left d -> (ops, denyOutcome d)
      Right sc -> case result of
        GotValid True ->
          ( removeSingle SlotVerify ops
          , StepOutcome CKR_OK [] (Just (verdictPlan name CKR_OK "verify valid"))
              ["verify valid"] [] Nothing)
        GotValid False ->
          ( removeSingle SlotVerify ops
          , StepOutcome CKR_SIGNATURE_INVALID []
              (Just (verdictPlan name CKR_SIGNATURE_INVALID "signature mismatch"))
              ["signature mismatch"] [] Nothing)
        GotBytes _ ->
          ( removeSingle SlotVerify ops
          , denyOutcomeR (mkDeny CKR_GENERAL_ERROR
              "driver answered a verify step with bytes")
              (hmacRelease sc))
        GotResource _ ->
          ( removeSingle SlotVerify ops
          , denyOutcomeR (mkDeny CKR_GENERAL_ERROR
              "driver answered a verify step with a resource")
              (hmacRelease sc))
        -- Unreachable via 'toCrypto'; loud on violation.
        GotUnit ->
          ( removeSingle SlotVerify ops
          , denyOutcomeR (mkDeny CKR_GENERAL_ERROR
              "driver answered a verify step with a feed unit")
              (hmacRelease sc))
        GotCryptoError err ->
          ( removeSingle SlotVerify ops
          , denyOutcomeR (mkDeny (interpretError fid (TyCrypto err))
              ("verify crypto failed: " ++ show err))
              (hmacRelease sc))

-- ---------------------------------------------------------------------------
-- Sign-recover
-- ---------------------------------------------------------------------------

-- | Plan a sign-recover one-shot: the single effect whose driver tag
-- plus the buffered input assembles the @data \|\| tag@ block. The
-- block must fit the init-fixed capacity; oversize input terminates
-- the slot without planning an effect. Pair rows ('isRecoverRsa')
-- run the raw-RSA composition instead: the X.509 row takes the
-- input alone against the full capacity (the modulus width, fixed
-- at init) while the raw-PKCS row reserves the 11-byte type-1
-- framing ('signRecoverAllowance'), and the driver block stages
-- directly (see 'finishSignRecover').
planSignRecoverOneShot
  :: SessionOps -> SessionState -> String -> ByteString
  -> (SessionOps, SessionState, StepOutcome)
planSignRecoverOneShot ops st _name input =
  case withRecoverSlot ops SlotSign RoleSignRecover of
    Left d -> (ops, st, denyOutcome d)
    Right (sc, spec) -> case stagedOf sc of
      Just _ -> (ops, st, denyOutcome (mkDeny CKR_OPERATION_NOT_INITIALIZED
        "operation is finalized; retry the staged output instead"))
      Nothing
        | not (BS.null (bufferedOf sc)) ->
            (ops, st, denyOutcome (mkDeny CKR_OPERATION_ACTIVE
              "recovery input already buffered"))
        | BS.length input + signRecoverAllowance sc spec > rsCapacity spec ->
            ( removeSingle SlotSign ops
            , st
            , denyOutcome (mkDeny CKR_DATA_LEN_RANGE
                "recovery data exceeds the signature capacity"))
        | otherwise -> case gateDataCall st sc of
            GateDeny d ->
              (removeSingle SlotSign ops, st, denyOutcome d)
            GateOk st' sc' -> case validateSignatureIn sc' input of
              Left d -> (removeSingle SlotSign ops, st', denyOutcome d)
              Right joined ->
                let sc'' = setBuffered joined sc'
                in ( insertOp
                       (mkActiveRecover RoleSignRecover sc'' spec) ops
                , st'
                , StepOutcome CKR_OK
                    [FxSignRecover (commonMech sc'') (commonKey sc'') (commonParams sc'')
                      (bufferedOf sc'') (rsTagLen spec)]
                    Nothing
                    ["sign-recover one-shot planned over "
                      ++ show (BS.length input) ++ " bytes"] [] Nothing
                )

-- | Finish a planned sign-recover one-shot: assemble @data \|\| tag@
-- and stage the block. A wrong-width driver tag is a
-- driver-protocol violation; all failures terminate the slot.
-- Pair rows ('isRecoverRsa') stage the driver block directly
-- (the raw-RSA composition: the block is the signature, not an
-- assembled @data \|\| tag@ pair).
finishSignRecover
  :: FunctionId -> SessionOps -> SlotKind -> String -> CryptoResult -> OutputIntent
  -> (SessionOps, StepOutcome)
finishSignRecover fid ops kind name result intent
  | kind /= SlotSign =
      (ops, denyOutcome (mkDeny CKR_ARGUMENTS_BAD "not a sign slot"))
  | otherwise = case withRecoverSlot ops SlotSign RoleSignRecover of
      Left d -> (ops, denyOutcome d)
      Right (sc, spec) -> case stagedOf sc of
        Just _ -> (ops, denyOutcome (mkDeny CKR_GENERAL_ERROR
          "recovery block already staged; use retry"))
        Nothing -> case result of
          GotBytes tag
            | BS.length tag /= rsTagLen spec ->
                ( removeSingle SlotSign ops
                , denyOutcome (mkDeny CKR_GENERAL_ERROR
                    "driver tag width mismatch"))
            | otherwise ->
                let block = if isRecoverRsa (commonMech sc)
                            then tag
                            else bufferedOf sc <> tag
                    (staged, plan, freed) = stageBytes name block intent
                in if freed
                  then (removeSingle SlotSign ops
                       , StepOutcome CKR_OK [] (Just plan) ["sign-recover complete"] [] Nothing)
                  else ( insertOp
                           (mkActiveRecover RoleSignRecover
                             (setStaged staged sc) spec) ops
                       , StepOutcome CKR_BUFFER_TOO_SMALL [] (Just plan)
                           ["recovery block staged; retry with the reported length"] [] Nothing)
          GotValid _ ->
            ( removeSingle SlotSign ops
            , denyOutcome (mkDeny CKR_GENERAL_ERROR
                "driver answered a sign-recover step with a verdict"))
          GotResource _ ->
            ( removeSingle SlotSign ops
            , denyOutcome (mkDeny CKR_GENERAL_ERROR
                "driver answered a sign-recover step with a resource"))
          -- Unreachable via 'toCrypto'; loud on violation.
          GotUnit ->
            ( removeSingle SlotSign ops
            , denyOutcome (mkDeny CKR_GENERAL_ERROR
                "driver answered a sign-recover step with a feed unit"))
          GotCryptoError err ->
            ( removeSingle SlotSign ops
            , denyOutcome (mkDeny (interpretError fid (TyCrypto err))
                ("sign-recover crypto failed: " ++ show err)))

-- ---------------------------------------------------------------------------
-- Verify-recover
-- ---------------------------------------------------------------------------

-- | Plan a verify-recover one-shot over a @data \|\| tag@ block. A
-- block no longer than the tag alone holds no data and reports
-- @CKR_SIGNATURE_LEN_RANGE@ without an effect (the empty-signature
-- shape); both shape failures terminate the slot. Length-invalid
-- blocks refuse @CKR_SIGNATURE_LEN_RANGE@ (section 5.15.6): a short
-- pair-row block and any over-capacity block, on every row. The
-- length arms fire before any output staging, so they outrank
-- @CKR_BUFFER_TOO_SMALL@. Pair rows ('isRecoverRsa') take the
-- raw-RSA composition instead: the block must cover exactly the
-- capacity (the modulus width, fixed at init), and the driver
-- payload stages directly.
planVerifyRecoverOneShot
  :: SessionOps -> SessionState -> String -> ByteString
  -> (SessionOps, SessionState, StepOutcome)
planVerifyRecoverOneShot ops st _name sig =
  case withRecoverSlot ops SlotVerify RoleVerifyRecover of
    Left d -> (ops, st, denyOutcome d)
    Right (sc, spec) -> case stagedOf sc of
      Just _ -> (ops, st, denyOutcome (mkDeny CKR_OPERATION_NOT_INITIALIZED
        "operation is finalized; retry the staged output instead"))
      Nothing
        | not (BS.null (bufferedOf sc)) ->
            (ops, st, denyOutcome (mkDeny CKR_OPERATION_ACTIVE
              "recovery input already buffered"))
        | BS.length sig <= rsTagLen spec
            && not (isRecoverRsa (commonMech sc)) ->
            ( removeSingle SlotVerify ops
            , st
            , StepOutcome CKR_SIGNATURE_LEN_RANGE [] Nothing
                ["recovery block holds no data"] [] Nothing)
        | isRecoverRsa (commonMech sc)
            && BS.length sig < rsCapacity spec ->
            ( removeSingle SlotVerify ops
            , st
            , StepOutcome CKR_SIGNATURE_LEN_RANGE [] Nothing
                ["recovery block is shorter than the modulus width"] [] Nothing)
        | BS.length sig > rsCapacity spec ->
            ( removeSingle SlotVerify ops
            , st
            , denyOutcome (mkDeny CKR_SIGNATURE_LEN_RANGE
                "recovery block exceeds the signature capacity"))
        | otherwise -> case gateDataCall st sc of
            GateDeny d ->
              (removeSingle SlotVerify ops, st, denyOutcome d)
            GateOk st' sc' -> case validateRecoverSigIn sc' sig of
              Left d -> (removeSingle SlotVerify ops, st', denyOutcome d)
              Right joined ->
                let sc'' = setBuffered joined sc'
                in ( insertOp
                       (mkActiveRecover RoleVerifyRecover sc'' spec) ops
                , st'
                , StepOutcome CKR_OK
                    [FxVerifyRecover (commonMech sc'') (commonKey sc'') (commonParams sc'')
                      (bufferedOf sc'') (rsTagLen spec)]
                    Nothing
                    ["verify-recover one-shot planned over "
                      ++ show (BS.length sig) ++ " bytes"] [] Nothing
                )

-- | Finish a planned verify-recover one-shot: stage the recovered
-- payload. A mismatch reports 'CKR_SIGNATURE_INVALID'; a bare
-- positive verdict is a driver-protocol violation (there is nothing
-- to stage); all paths terminate the slot.
finishVerifyRecover
  :: FunctionId -> SessionOps -> SlotKind -> String -> CryptoResult -> OutputIntent
  -> (SessionOps, StepOutcome)
finishVerifyRecover fid ops kind name result intent
  | kind /= SlotVerify =
      (ops, denyOutcome (mkDeny CKR_ARGUMENTS_BAD "not a verify slot"))
  | otherwise = case withRecoverSlot ops SlotVerify RoleVerifyRecover of
      Left d -> (ops, denyOutcome d)
      Right (sc, spec) -> case stagedOf sc of
        Just _ -> (ops, denyOutcome (mkDeny CKR_GENERAL_ERROR
          "recovered data already staged; use retry"))
        Nothing -> case result of
          GotBytes dat ->
            let (staged, plan, freed) = stageBytes name dat intent
            in if freed
              then (removeSingle SlotVerify ops
                   , StepOutcome CKR_OK [] (Just plan) ["verify-recover complete"] [] Nothing)
              else ( insertOp
                       (mkActiveRecover RoleVerifyRecover
                         (setStaged staged sc) spec) ops
                   , StepOutcome CKR_BUFFER_TOO_SMALL [] (Just plan)
                       ["recovered data staged; retry with the reported length"] [] Nothing)
          GotValid False ->
            ( removeSingle SlotVerify ops
            , StepOutcome CKR_SIGNATURE_INVALID []
                (Just (verdictPlan name CKR_SIGNATURE_INVALID "recovery mismatch"))
                ["recovery mismatch"] [] Nothing)
          GotValid True ->
            ( removeSingle SlotVerify ops
            , denyOutcome (mkDeny CKR_GENERAL_ERROR
                "driver answered a verify-recover step with a bare verdict"))
          GotResource _ ->
            ( removeSingle SlotVerify ops
            , denyOutcome (mkDeny CKR_GENERAL_ERROR
                "driver answered a verify-recover step with a resource"))
          -- Unreachable via 'toCrypto'; loud on violation.
          GotUnit ->
            ( removeSingle SlotVerify ops
            , denyOutcome (mkDeny CKR_GENERAL_ERROR
                "driver answered a verify-recover step with a feed unit"))
          GotCryptoError err ->
            ( removeSingle SlotVerify ops
            , denyOutcome (mkDeny (interpretError fid (TyCrypto err))
                ("verify-recover crypto failed: " ++ show err)))