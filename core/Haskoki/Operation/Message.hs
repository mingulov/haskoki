{- | Message operation lifecycle (pure).

Outer message contexts plus the inner per-message lifecycle, on top
of the classic operation slots. A message init occupies the family's
classic slot ('initMessageOperation'), so message and classic inits
conflict exactly like two classic inits. Within one outer context
any number of messages run: one-shot (@C_XxxMessage@) or multipart
(@C_XxxMessageBegin@ then @C_XxxMessageNext@ one or more times),
each ended correctly, until the outer final (@C_MessageXxxFinal@)
frees the slot.

Dispositions follow PKCS#11 v3.0 sections 5.9\/5.11\/5.14\/5.16, and
differ deliberately from classic-final semantics: a failed message
terminates the MESSAGE and the outer context survives, so the next
message begins without a re-init. Only the outer final frees the
slot. Short-buffered message output stages on the outer common and
replays through 'retryMessageStaged', which likewise keeps the
slot; the classic 'retryStaged' refuses message slots.

Per-family codecs: cipher families bind per-message parameters and
AAD into 'FxMessageCipher'; sign\/verify carry parameters only
(their C signatures have no AAD channel) and end their multipart
messages through the output convention (signature requested\/
witness supplied) rather than an end flag.
-}
module Haskoki.Operation.Message
  ( MsgBegin (..)
  , MsgNext (..)
  , MsgOneShot (..)
  , familyAad
  , aeadMessageLength
  , lookupMessage
  , messageBuffered
  , validateMessageIn
  , planMessageBegin
  , planMessageNext
  , planMessageOneShot
  , finishMessage
  , retryMessageStaged
  , retryMsgNextFor
  , retryMsgOneShotFor
  , finalizeMessage
  , endOpenMessage
  , abortMessageFor
  , AbortInput (..)
  ) where

import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import Data.Maybe (isJust, isNothing)

import Haskoki.Model (SessionState)
import Haskoki.Operation
  ( CipherDir (..)
  , CryptoError (..)
  , CipherSpec (..)
  , CryptoEffect (..)
  , CryptoResult (..)
  , DataGate (..)
  , MsgFamily (..)
  , MsgInner (..)
  , MsgState (..)
  , SessionOps
  , SlotKind (..)
  , StagedOutput (..)
  , StepDeny (..)
  , StepOutcome (..)
  , TypedError (..)
  , interpretError
  , denyOutcome
  , isAesStreamMech
  , isCtsMech
  , isDesStreamMech
  , isRsaPkcsCipherMech
  , isUnframedCipher
  , isXtsMech
  , mkDeny
  , gateDataCall
  , insertOp
  , lookupSingle
  , maxBuffered
  , msgFamilyKind
  , removeSingle
  , setStaged
  , stageBytes
  , stagedOf
  , activeMessage
  , commonKey
  , commonMech
  , commonParams
  , mkActiveMessage
  , resetToBuffered
  , validateOperationIn
  )
import Haskoki.Operation.Cipher (pkcs7Pad, pkcs7Unpad)
import Haskoki.Operation.Signature
  (isGenericPrehashMech, x931InputDeny, x931MultiDeny)
import Haskoki.Output (OutputPlan (..), planOneShot, verdictPlan)
import Haskoki.Recipe.Ccm (ccmRecipeFor)
import Haskoki.Recipe.MessageAead
  ( AeadMessage (..)
  , IvRefusal (..)
  , IvSource (..)
  , decodeAeadMessage
  , encodeAeadMessage
  , isMessageAead
  , makeIv
  )
import Haskoki.Recipe.MlDsa
  ( MldsaMode (..)
  , MldsaRecipe (..)
  , mldsaRecipeFor
  )
import Haskoki.Recipe.RsaOaep (rsaOaepRecipeFor)
import Haskoki.Recipe.RsaPkcs1 (rsaPkcs1ParamsValid, rsaPkcs1RecipeFor)
import Haskoki.Recipe.RsaX509 (rsaX509ParamsValid, rsaX509RecipeFor)
import Haskoki.Recipe.RsaX931 (rsaX931ParamsValid, rsaX931RecipeFor)
import Haskoki.Recipe.SlhDsa
  ( SlhdsaMode (..)
  , SlhdsaRecipe (..)
  , slhdsaRecipeFor
  )
import Haskoki.Registry.Types (MechanismId)
import Haskoki.Request (FunctionId (..), OutputIntent (..))
import Haskoki.Types (ReturnCode (..))

-- ---------------------------------------------------------------------------
-- Per-message codecs
-- ---------------------------------------------------------------------------

-- | One message-begin: per-message parameters (typically a nonce or
-- IV) plus the AEAD associated data. Sign\/verify families reject
-- nonempty AAD: their C signatures carry no AAD channel.
data MsgBegin = MsgBegin
  { mbParams :: !ByteString
  , mbAad :: !ByteString
  } deriving (Eq, Show)

-- | One message-next part. Cipher families signal the last part
-- with an end flag (@CKF_END_OF_MESSAGE@); sign families signal it
-- by requesting the signature (@pulSignatureLen@ non-null); verify
-- families signal it by supplying the witness (@pSignature@
-- non-null, hence 'mnWitness').
data MsgNext
  = MsgNextCipher
      { mnParams :: !ByteString
      , mnPart :: !ByteString
      , mnEnd :: !Bool
      }
  | MsgNextSign
      { mnParams :: !ByteString
      , mnPart :: !ByteString
      , mnEnd :: !Bool
      }
  | MsgNextVerify
      { mnParams :: !ByteString
      , mnPart :: !ByteString
      , mnWitness :: !(Maybe ByteString)
      }
  deriving (Eq, Show)

-- | One one-shot message: the whole input plus, for verify, the
-- witness. A one-shot begins and terminates a message within the
-- call and is refused in the middle of a multipart message.
data MsgOneShot
  = MsgOneShotCipher
      { moParams :: !ByteString
      , moAad :: !ByteString
      , moInput :: !ByteString
      }
  | MsgOneShotSign
      { moParams :: !ByteString
      , moInput :: !ByteString
      }
  | MsgOneShotVerify
      { moParams :: !ByteString
      , moInput :: !ByteString
      , moWitness :: !ByteString
      }
  deriving (Eq, Show)

-- ---------------------------------------------------------------------------
-- Slot access
-- ---------------------------------------------------------------------------

-- | The active outer message context in one slot, if any.
lookupMessage :: SessionOps -> SlotKind -> Maybe MsgState
lookupMessage ops kind = case lookupSingle ops kind of
  Just active -> activeMessage active
  Nothing -> Nothing

-- | Buffered inner bytes of the open message in one slot, if a
-- message context is active there ('Just 0' while idle).
messageBuffered :: SessionOps -> SlotKind -> Maybe Int
messageBuffered ops kind = case lookupMessage ops kind of
  Nothing -> Nothing
  Just ms -> Just $ case msInner ms of
    MsgIdle -> 0
    MsgOpen _ _ buf -> BS.length buf

-- | Resolve the family's outer context: the slot must hold a
-- message operation of exactly this family. A classic-occupied
-- slot reports the message process as uninitialized (it is: only
-- a message init starts one).
withMessageSlot
  :: SessionOps -> MsgFamily -> Either StepDeny MsgState
withMessageSlot ops fam = case lookupSingle ops kind of
  Nothing -> Left (mkDeny CKR_OPERATION_NOT_INITIALIZED
    "no message operation is active in this slot")
  Just active -> case activeMessage active of
    Just ms
      | msFamily ms == fam -> Right ms
      | otherwise -> Left (mkDeny CKR_GENERAL_ERROR
          "message slot holds the wrong family")
    Nothing -> Left (mkDeny CKR_OPERATION_NOT_INITIALIZED
      "slot holds a classic operation; message calls need a message init")
  where kind = msgFamilyKind fam

-- | Install an outer context back into its family slot.
storeMessage :: SessionOps -> MsgState -> SessionOps
storeMessage ops ms = insertOp (mkActiveMessage ms) ops

-- | Abort the open message: the inner state idles WITHOUT counting
-- a delivery, and the outer context survives. Every message error
-- funnels through here or its no-mutation denies; only the outer
-- final frees the slot.
abortMessage :: MsgState -> MsgState
abortMessage ms = ms { msInner = MsgIdle }

-- | End the open message of one family, with any output staged for it.
-- The outer context survives; without one nothing changes.
endOpenMessage :: MsgFamily -> SessionOps -> SessionOps
endOpenMessage fam ops = case withMessageSlot ops fam of
  Left _ -> ops
  Right ms -> storeMessage ops
    (abortMessage ms { msCommon = resetToBuffered (msCommon ms) })

-- | Abort one family's open message after an over-bound part the
-- FFI could not decode, mirroring the Next runners' order: every
-- error other than BUFFER_TOO_SMALL terminates, so a staged
-- output clears instead of keeping retry-first; an idle family
-- reports the input's code with no other state change, the auth
-- gate answers for its denials, and anything else idles the
-- inner state without counting a delivery while the outer
-- context survives.
--
-- Which refused Next input the FFI reports: the code and the
-- reason travel together, so an over-bound witness reports a
-- bad-length signature while parts, parameters and malformed
-- inputs report bad arguments.
data AbortInput
  = OversizeParams
  | OversizePart
  | OversizeWitness
  | MalformedNext
  deriving (Eq, Show)

abortDeny :: AbortInput -> StepDeny
abortDeny OversizeParams = mkDeny CKR_ARGUMENTS_BAD
  "multipart parameters exceed the buffer bound"
abortDeny OversizePart = mkDeny CKR_ARGUMENTS_BAD
  "multipart input exceeds the buffer bound"
abortDeny OversizeWitness = mkDeny CKR_SIGNATURE_LEN_RANGE
  "multipart witness exceeds the buffer bound"
abortDeny MalformedNext = mkDeny CKR_ARGUMENTS_BAD
  "multipart next input is malformed"

abortMessageFor
  :: AbortInput -> MsgFamily -> SessionOps -> SessionState
  -> (SessionOps, SessionState, StepOutcome)
abortMessageFor what fam ops st = case withMessageSlot ops fam of
  Left _ -> (ops, st, denyOutcome (abortDeny what))
  Right ms -> case msInner ms of
    MsgIdle -> case stagedOf (msCommon ms) of
      Just _ -> ( storeMessage ops (ms { msCommon = resetToBuffered (msCommon ms) })
                , st
                , denyOutcome (abortDeny what))
      Nothing -> (ops, st, denyOutcome (abortDeny what))
    MsgOpen _ _ _ -> case gateMessage ops st ms of
      Left denied -> denied
      Right (o, s, ms') ->
        ( storeMessage o
            (abortMessage ms' { msCommon = resetToBuffered (msCommon ms') })
        , s
        , denyOutcome (abortDeny what))

-- | Conclude a fully delivered message: idle the inner state and
-- count the delivery. Short-buffer staging does not conclude.
deliverMessage :: MsgState -> MsgState
deliverMessage ms = ms { msInner = MsgIdle, msMessages = msMessages ms + 1 }

-- | Whether the family carries an AAD channel on its C signatures.
-- Single source for the family AAD rule: the FFI parameter
-- codecs import this predicate instead of mirroring it.
familyAad :: MsgFamily -> Bool
familyAad fam = case fam of
  MsgEncrypt -> True
  MsgDecrypt -> True
  MsgSign -> False
  MsgVerify -> False

-- | AAD policy: cipher families bind any bounded AAD into the
-- planned effect; sign\/verify have no AAD channel and reject it.
checkAad :: MsgFamily -> ByteString -> Either StepDeny ()
checkAad fam aad
  | familyAad fam = Right ()
  | BS.null aad = Right ()
  | otherwise = case fam of
      MsgSign -> Left (mkDeny CKR_ARGUMENTS_BAD
        "sign messages carry no associated data")
      _ -> Left (mkDeny CKR_ARGUMENTS_BAD
        "verify messages carry no associated data")

-- | 'checkAad' plus the row rule: the raw single-part RSA cipher
-- rows (v1.5, X.509, OAEP) are not AEAD and carry no associated
-- data, so a nonempty AAD refuses 'CKR_ARGUMENTS_BAD' at plan time
-- instead of reaching the driver after the auth gate.
checkMsgAad :: MsgFamily -> MechanismId -> ByteString -> Either StepDeny ()
checkMsgAad fam mech aad = checkAad fam aad >> rowRule
  where
    rowRule
      | familyAad fam, not (BS.null aad), nonAeadRsa =
          Left (mkDeny CKR_ARGUMENTS_BAD
            "single-part cipher mechanism takes no associated data")
      | otherwise = Right ()
    nonAeadRsa = isRsaPkcsCipherMech mech
      || isJust (rsaX509RecipeFor mech)
      || isJust (rsaOaepRecipeFor mech)

-- | Per-message parameter check: an AEAD message needs parameters
-- that its recipe accepts ('decodeAeadMessage'). The raw single-part RSA
-- rows (v1.5 and X.509) and the parameterless sign rows (hash-bound
-- v1.5, X.509, X9.31) take no per-message parameters at all and
-- refuse any nonempty block the same way. Every other mechanism
-- passes untouched (their rows keep today's behavior and codes).
checkMsgCipherParams :: MechanismId -> ByteString -> Either StepDeny ()
checkMsgCipherParams mech params
  | isMessageAead mech, isNothing (decodeAeadMessage mech params) =
      Left (mkDeny CKR_MECHANISM_PARAM_INVALID
        "AEAD message parameters rejected by the recipe")
  -- Single-part raw RSA rows take no parameters at all: refuse
  -- here instead of failing in the driver after the gate.
  | isRsaPkcsCipherMech mech, not (BS.null params) =
      Left (mkDeny CKR_ARGUMENTS_BAD
        "single-part cipher mechanism takes no per-message parameters")
  | Just r <- rsaX509RecipeFor mech
  , not (rsaX509ParamsValid r params) =
      Left (mkDeny CKR_ARGUMENTS_BAD
        "single-part cipher mechanism takes no per-message parameters")
  | Just r <- rsaPkcs1RecipeFor mech
  , not (rsaPkcs1ParamsValid r params) =
      Left (mkDeny CKR_ARGUMENTS_BAD
        "RSA v1.5 takes no per-message parameters")
  | Just r <- rsaX931RecipeFor mech
  , not (rsaX931ParamsValid r params) =
      Left (mkDeny CKR_ARGUMENTS_BAD
        "RSA X9.31 takes no per-message parameters")
  | otherwise = Right ()

-- | Check the parameters a message starts with. An AEAD message gets its
-- IV here, and the parameters that are kept name that IV. The new state
-- counts the IV as used, whatever becomes of the message. A non-AEAD
-- message without parameters runs on the init parameters (the
-- documented fallback); explicit parameters still win, and AEAD rows
-- keep their per-message requirement (#120).
openParams :: MsgState -> ByteString -> Either StepDeny (MsgState, ByteString)
openParams ms params = do
  checkMsgCipherParams mech params
  case decodeAeadMessage mech params of
    Nothing
      | isMessageAead mech -> Right (ms, params)
      | otherwise -> Right (ms, nextParams (commonParams (msCommon ms)) params)
    Just msg -> case makeIv (msIv ms) msg of
      Left (IvBadRequest why) -> Left (mkDeny CKR_MECHANISM_PARAM_INVALID why)
      Left IvUsedUp -> Left (mkDeny CKR_FUNCTION_FAILED
        "the IV counter of this operation is used up")
      Right (iv, made) -> Right
        ( ms { msIv = made }
        , encodeAeadMessage mech msg { amIv = iv, amSource = IvGiven }
        )
  where mech = commonMech (msCommon ms)

-- | The parameters after a message part. An AEAD message keeps those it
-- started with; the last part brings the tag, so its tag length counts.
partParams :: MechanismId -> ByteString -> ByteString -> Bool -> Either StepDeny ByteString
partParams mech stored incoming end
  | not (isMessageAead mech) = Right (nextParams stored incoming)
  | BS.null incoming = Right stored
  | otherwise = do
      checkMsgCipherParams mech incoming
      Right $ case (decodeAeadMessage mech stored, decodeAeadMessage mech incoming) of
        (Just kept, Just new) | end ->
          encodeAeadMessage mech kept { amTagLen = amTagLen new }
        _ -> stored

-- | CCM names the length of the message in its parameters (6.13.4).
checkDataLen :: CipherDir -> MechanismId -> ByteString -> Int -> Either StepDeny ()
checkDataLen dir mech params size
  | isJust (ccmRecipeFor mech)
  , Just msg <- decodeAeadMessage mech params
  , size /= amDataLen msg + tagIn msg = Left (mkDeny code
      "CCM data length differs from the length of the message")
  | otherwise = Right ()
  where
    (code, tagIn) = case dir of
      DirEncrypt -> (CKR_DATA_LEN_RANGE, const 0)
      DirDecrypt -> (CKR_ENCRYPTED_DATA_LEN_RANGE, amTagLen)

-- | How many bytes of output an AEAD message call gives, the tag not
-- counted, so that a caller with a small buffer is told before anything is
-- used up. 'Nothing' if the call gives no output or will be refused.
aeadMessageLength
  :: SessionOps -> MsgFamily -> Either MsgNext MsgOneShot -> Maybe Int
aeadMessageLength ops fam call = do
  ms <- either (const Nothing) Just (withMessageSlot ops fam)
  let mech = commonMech (msCommon ms)
      size params n = do
        msg <- decodeAeadMessage mech params
        Just (if fam == MsgDecrypt then n - amTagLen msg else n)
  case (stagedOf (msCommon ms), msInner ms, call) of
    (Nothing, MsgIdle, Right (MsgOneShotCipher params _ input)) ->
      size params (BS.length input)
    (Nothing, MsgOpen _ _ buf, Left (MsgNextCipher params part True)) ->
      size params (BS.length buf + BS.length part)
    _ -> Nothing

-- | Per-call parameters override when present: a nonempty 'MsgNext'
-- parameter block replaces the stored one, an empty block keeps it.
nextParams :: ByteString -> ByteString -> ByteString
nextParams stored incoming
  | BS.null incoming = stored
  | otherwise = incoming

-- | Pre-hash rows, both families and both cases (the generic row
-- plus the ten hash-specific variants): pure rows excluded.
isPrehashMech :: MechanismId -> Bool
isPrehashMech mech = mlPre || slhPre
  where
    mlPre = case mldsaRecipeFor mech of
      Just r -> rmlMode r /= MlDsaPure
      Nothing -> False
    slhPre = case slhdsaRecipeFor mech of
      Just r -> rslMode r /= SlhDsaPure
      Nothing -> False

-- | Resolve the effect parameters for one sign/verify message
-- step. Pre-hash rows run on the validated init parameters
-- exactly like the classic calls (the context, hedge, and
-- generic hash id ride the init): any per-message bytes refuse
-- 'CKR_ARGUMENTS_BAD' (pre-hash rows take no per-message
-- parameters; the native images are not canonical and would
-- fail in the driver). The stored block is ignored for
-- pre-hash rows ('planMessageBegin' refuses nonempty blocks,
-- so it is always empty). Every other row keeps the
-- 'nextParams' merge; a call that supplies no block at all runs on
-- the init parameters, and a merged nonempty block on a
-- parameterless row refuses 'CKR_ARGUMENTS_BAD' here (plan time,
-- before the gate on the one-shots) instead of surfacing from the
-- driver as 'CKR_GENERAL_ERROR'.
msgEffectParams :: MechanismId -> ByteString -> ByteString -> ByteString -> Either StepDeny ByteString
msgEffectParams mech initPa stored incoming
  | isPrehashMech mech, BS.null incoming = Right initPa
  | isPrehashMech mech = Left (mkDeny CKR_ARGUMENTS_BAD
      "pre-hash rows take no per-message parameters")
  | otherwise = effective <$ checkMsgCipherParams mech merged
  where
    merged = nextParams stored incoming
    effective = nextParams initPa merged

-- | Length preflight for message accumulation: the monomorphic
-- message entry over the open message's buffered bytes plus the
-- incoming part, decided from the two lengths alone through
-- 'validateOperationIn'. Admitted bytes are the joined buffer the
-- next-paths store; an over-limit pair rejects without building
-- it. Callers abort the open message on denial while the outer
-- context survives.
validateMessageIn :: ByteString -> ByteString -> Either StepDeny ByteString
validateMessageIn = validateOperationIn

-- | Gate one message data call on the outer auth state. A grantless
-- first call on a pending slot terminates the whole outer context
-- (classic late-grant semantics: a later grant finds nothing to
-- spend on); a premature grant denies without consuming.
gateMessage
  :: SessionOps -> SessionState -> MsgState
  -> Either (SessionOps, SessionState, StepOutcome) (SessionOps, SessionState, MsgState)
gateMessage ops st ms =
  let kind = msgFamilyKind (msFamily ms)
  in case gateDataCall st (msCommon ms) of
    GateDeny d ->
      Left (removeSingle kind ops, st, denyOutcome d)
    GateOk st' sc' -> Right (ops, st', ms { msCommon = sc' })

-- ---------------------------------------------------------------------------
-- Begin
-- ---------------------------------------------------------------------------

-- | Begin one multipart message. The outer context must be idle
-- (no open message, no staged output); argument checks run before
-- the auth gate so a doomed call consumes no grant.
-- Single-part-only cipher rows (raw PKCS#1 v1.5) refuse multipart
-- begins outright ('CKR_MECHANISM_INVALID'): one-shot messages
-- still run, and the outer context survives for them. Sign/verify
-- begins refuse the generic pre-hash rows outright (single-part
-- only, the same code), and a nonempty parameter block on a
-- parameterless row or AAD on a non-AEAD RSA cipher row refuses
-- 'CKR_ARGUMENTS_BAD' here, before the gate.
planMessageBegin
  :: SessionOps -> SessionState -> MsgFamily -> MsgBegin
  -> (SessionOps, SessionState, StepOutcome)
planMessageBegin ops st fam begin = case withMessageSlot ops fam of
  Left d -> (ops, st, denyOutcome d)
  Right ms -> case stagedOf (msCommon ms) of
    Just _ -> (ops, st, denyOutcome (mkDeny CKR_OPERATION_ACTIVE
      "message output staged; retry it before beginning"))
    Nothing -> case msInner ms of
      MsgOpen {} -> (ops, st, denyOutcome (mkDeny CKR_OPERATION_ACTIVE
        "a message is already open"))
      MsgIdle -> case checkMsgAad fam (commonMech (msCommon ms)) (mbAad begin) of
        Left d -> (ops, st, denyOutcome d)
        Right ()
          -- Generic pre-hash rows are single-part only (the classic
          -- updates and finals refuse them the same way).
          | fam == MsgSign || fam == MsgVerify
          , isGenericPrehashMech (commonMech (msCommon ms)) ->
              (ops, st, denyOutcome (mkDeny CKR_MECHANISM_INVALID
                "single-part mechanism takes no multipart messages"))
          | fam == MsgEncrypt || fam == MsgDecrypt
          , isRsaPkcsCipherMech (commonMech (msCommon ms)) ->
              (ops, st, denyOutcome (mkDeny CKR_MECHANISM_INVALID
                "single-part cipher mechanism takes no multipart messages"))
          | BS.length (mbParams begin) > maxBuffered
              || BS.length (mbAad begin) > maxBuffered ->
              (ops, st, denyOutcome (mkDeny CKR_ARGUMENTS_BAD
                "message parameters exceed the buffer bound"))
          -- Present-but-invalid parameters (any block on the raw RSA
          -- rows) refuse here; an empty block on a non-AEAD row
          -- stores the init parameters, so the message runs on them
          -- unless a later part supplies its own (the 'nextParams'
          -- override rule, #120). An AEAD message starts with its IV.
          | Left d <- opened -> (ops, st, denyOutcome d)
          -- Pre-hash rows take no per-message parameters (their
          -- context rides the init): refuse here so stored bytes
          -- can never shadow the init parameters (see
          -- 'msgEffectParams'). Inert for cipher families.
          | isPrehashMech (commonMech (msCommon ms))
          , not (BS.null (mbParams begin)) ->
              (ops, st, denyOutcome (mkDeny CKR_ARGUMENTS_BAD
                "pre-hash rows take no per-message parameters"))
          | Right (ms1, params) <- opened -> case gateMessage ops st ms1 of
              Left denied -> denied
              Right (o, s, ms') ->
                ( storeMessage o (ms' { msInner = MsgOpen
                    { miParams = params
                    , miAad = mbAad begin
                    , miBuffered = BS.empty
                    } })
                , s
                , StepOutcome CKR_OK [] Nothing ["message begun"] [] Nothing
                )
        where
          opened
            | BS.null (mbParams begin)
            , not (isMessageAead (commonMech (msCommon ms))) =
                Right (ms, commonParams (msCommon ms))
            | otherwise = openParams ms (mbParams begin)

-- ---------------------------------------------------------------------------
-- Next
-- ---------------------------------------------------------------------------

-- | Feed one message part, continuing or ending the open message.
-- Intermediate parts buffer purely and plan no crypto; the ending
-- part plans the single effect over the concatenation. Any error
-- terminates the open message (the outer context survives) except
-- a ragged unpadded encrypt ending, which keeps the message open
-- so further parts can repair the alignment.
planMessageNext
  :: SessionOps -> SessionState -> MsgFamily -> MsgNext
  -> (SessionOps, SessionState, StepOutcome)
planMessageNext ops st fam next = case (fam, next) of
  (MsgEncrypt, MsgNextCipher params part end) ->
    runCipherNext ops st fam DirEncrypt params part end
  (MsgDecrypt, MsgNextCipher params part end) ->
    runCipherNext ops st fam DirDecrypt params part end
  (MsgSign, MsgNextSign params part end) ->
    runSignNext ops st fam params part end
  (MsgVerify, MsgNextVerify params part witness) ->
    runVerifyNext ops st fam params part witness
  _ -> (ops, st, denyOutcome (mkDeny CKR_ARGUMENTS_BAD
    "per-message codec mismatches the family"))

-- | Cipher next for one direction: buffer the part, or plan the
-- single end effect (padded first for encrypt).
runCipherNext
  :: SessionOps -> SessionState -> MsgFamily -> CipherDir
  -> ByteString -> ByteString -> Bool
  -> (SessionOps, SessionState, StepOutcome)
runCipherNext ops st fam dir params part end = case withMessageSlot ops fam of
  Left d -> (ops, st, denyOutcome d)
  Right ms -> case stagedOf (msCommon ms) of
    Just _ -> (ops, st, denyOutcome (mkDeny CKR_OPERATION_ACTIVE
      "message output staged; retry it before continuing"))
    Nothing -> case msInner ms of
      MsgIdle -> (ops, st, denyOutcome (mkDeny CKR_OPERATION_NOT_INITIALIZED
        "no message is open; begin one first"))
      MsgOpen storedPa storedAad buf -> case gateMessage ops st ms of
        Left denied -> denied
        Right (o, s, ms') ->
          -- Length preflight before joining: an over-limit pair
          -- rejects without building the concatenation.
          case (,) <$> partParams (commonMech (msCommon ms')) storedPa params end
                   <*> validateMessageIn buf part of
            Left d -> ( storeMessage o (abortMessage ms')
                      , s
                      , denyOutcome d)
            Right (pa, buf') -> runEnd o s ms' pa storedAad buf'
  where
    runEnd o s ms' pa aad buf'
      | not end =
          ( storeMessage o (ms' { msInner = MsgOpen pa aad buf' })
          , s
          , StepOutcome CKR_OK [] Nothing
              ["buffered " ++ show (BS.length part)
                ++ " bytes (" ++ show (BS.length buf') ++ " total)"] [] Nothing
          )
      -- An ending part with invalid merged parameters or a wrong
      -- CCM length terminates the message (that is not repairable
      -- alignment): the outer context survives for the next
      -- message.
      | Left d <- checkMsgCipherParams (commonMech (msCommon ms')) pa
          >> checkDataLen dir (commonMech (msCommon ms')) pa (BS.length buf') =
          ( storeMessage o (abortMessage ms')
          , s
          , denyOutcome d
          )
      | otherwise = case (dir, msCipher ms') of
          (DirEncrypt, Just spec)
            -- Asymmetric rows skip framing: the backend owns
            -- their length bound. CTS rows take the stealing
            -- floor (>= 1 block) instead of block alignment.
            | isUnframedCipher (commonMech (msCommon ms')) ->
                ( storeMessage o (ms' { msInner = MsgOpen pa aad buf' })
                , s
                , StepOutcome CKR_OK
                    [FxMessageCipher dir (commonMech sc) (commonKey sc) pa aad buf']
                    Nothing
                    ["message end planned over "
                      ++ show (BS.length buf') ++ " bytes"] [] Nothing
                )
            | isAesStreamMech (commonMech (msCommon ms'))
            || isDesStreamMech (commonMech (msCommon ms')) ->
                ( storeMessage o (ms' { msInner = MsgOpen pa aad buf' })
                , s
                , StepOutcome CKR_OK
                    [FxMessageCipher dir (commonMech sc) (commonKey sc) pa aad buf']
                    Nothing
                    ["message end planned over "
                      ++ show (BS.length buf') ++ " bytes"] [] Nothing
                )
            | isCtsMech (commonMech (msCommon ms'))
            , BS.length buf' < csBlock spec ->
                ( storeMessage o (abortMessage ms')
                , s
                , denyOutcome (mkDeny CKR_DATA_LEN_RANGE
                    "cts encrypt needs at least one block of input"))
            | isXtsMech (commonMech (msCommon ms'))
            , BS.length buf' < 16 ->
                ( storeMessage o (abortMessage ms')
                , s
                , denyOutcome (mkDeny CKR_DATA_LEN_RANGE
                    "xts encrypt needs at least 16 bytes of input"))
            | csPad spec -> case pkcs7Pad (csBlock spec) buf' of
                Nothing ->
                  ( storeMessage o (abortMessage ms')
                  , s
                  , denyOutcome (mkDeny CKR_GENERAL_ERROR
                      "cipher shape escapes the PKCS#7 range"))
                Just padded ->
                  ( storeMessage o (ms' { msInner = MsgOpen pa aad buf' })
                  , s
                  , StepOutcome CKR_OK
                      [FxMessageCipher dir (commonMech sc) (commonKey sc) pa aad padded]
                      Nothing
                      ["message end planned over "
                        ++ show (BS.length buf') ++ " bytes"] [] Nothing
                  )
            | BS.length buf' `mod` csBlock spec /= 0
            , not (isCtsMech (commonMech (msCommon ms')))
            , not (isXtsMech (commonMech (msCommon ms'))) ->
                ( storeMessage o (abortMessage ms')
                , s
                , denyOutcome (mkDeny CKR_DATA_LEN_RANGE
                    "unpadded encrypt needs block-aligned input"))
            | otherwise ->
                ( storeMessage o (ms' { msInner = MsgOpen pa aad buf' })
                , s
                , StepOutcome CKR_OK
                    [FxMessageCipher dir (commonMech sc) (commonKey sc) pa aad buf']
                    Nothing
                    ["message end planned over "
                      ++ show (BS.length buf') ++ " bytes"] [] Nothing
                )
          (DirDecrypt, Just _) ->
            ( storeMessage o (ms' { msInner = MsgOpen pa aad buf' })
            , s
            , StepOutcome CKR_OK
                [FxMessageCipher dir (commonMech sc) (commonKey sc) pa aad buf']
                Nothing
                ["message end planned over "
                  ++ show (BS.length buf') ++ " bytes"] [] Nothing
            )
          _ ->
            ( storeMessage o (abortMessage ms')
            , s
            , denyOutcome (mkDeny CKR_GENERAL_ERROR
                "message cipher lacks its block shape"))
      where sc = msCommon ms'

-- | Sign next: buffer the part, or plan the single end effect over
-- the concatenation. The end signal is the signature request
-- (@pulSignatureLen@ non-null), carried here as the end flag.
runSignNext
  :: SessionOps -> SessionState -> MsgFamily
  -> ByteString -> ByteString -> Bool
  -> (SessionOps, SessionState, StepOutcome)
runSignNext ops st fam params part end = case withMessageSlot ops fam of
  Left d -> (ops, st, denyOutcome d)
  Right ms -> case stagedOf (msCommon ms) of
    Just _ -> (ops, st, denyOutcome (mkDeny CKR_OPERATION_ACTIVE
      "message output staged; retry it before continuing"))
    Nothing -> case msInner ms of
      MsgIdle -> (ops, st, denyOutcome (mkDeny CKR_OPERATION_NOT_INITIALIZED
        "no message is open; begin one first"))
      MsgOpen storedPa _ buf -> case gateMessage ops st ms of
        Left denied -> denied
        Right (o, s, ms') ->
          let sc = msCommon ms'
              merged = nextParams storedPa params
          in case msgEffectParams (commonMech sc) (commonParams sc) storedPa params of
            Left d -> ( storeMessage o (abortMessage ms')
                      , s
                      , denyOutcome d)
            Right pa -> case validateMessageIn buf part of
              Left d -> ( storeMessage o (abortMessage ms')
                        , s
                        , denyOutcome d)
              Right buf' | end, Just d <- x931MultiDeny sc buf' ->
                ( storeMessage o (abortMessage ms'), s, denyOutcome d)
              Right buf' ->
                ( storeMessage o (ms' { msInner = MsgOpen merged BS.empty buf' })
                , s
                , if end
                  then StepOutcome CKR_OK
                    [FxMessageSign (commonMech sc) (commonKey sc) pa buf']
                    Nothing
                    ["message end planned over "
                      ++ show (BS.length buf') ++ " bytes"] [] Nothing
                  else StepOutcome CKR_OK [] Nothing
                    ["buffered " ++ show (BS.length part)
                      ++ " bytes (" ++ show (BS.length buf') ++ " total)"] [] Nothing
                )

-- | Verify next: buffer the part, or plan the single end effect
-- over the concatenation plus the supplied witness. An empty
-- witness is invalid without an effect, before the gate (classic
-- mirror): the message ends, the slot survives.
runVerifyNext
  :: SessionOps -> SessionState -> MsgFamily
  -> ByteString -> ByteString -> Maybe ByteString
  -> (SessionOps, SessionState, StepOutcome)
runVerifyNext ops st fam params part witness = case withMessageSlot ops fam of
  Left d -> (ops, st, denyOutcome d)
  Right ms -> case stagedOf (msCommon ms) of
    Just _ -> (ops, st, denyOutcome (mkDeny CKR_OPERATION_ACTIVE
      "message output staged; retry it before continuing"))
    Nothing -> case msInner ms of
      MsgIdle -> (ops, st, denyOutcome (mkDeny CKR_OPERATION_NOT_INITIALIZED
        "no message is open; begin one first"))
      MsgOpen storedPa _ buf -> case witness of
        Just wit | BS.null wit ->
          ( storeMessage ops (abortMessage ms)
          , st
          , StepOutcome CKR_SIGNATURE_LEN_RANGE [] Nothing ["empty signature"] [] Nothing)
        _ -> case gateMessage ops st ms of
          Left denied -> denied
          Right (o, s, ms') ->
            let sc = msCommon ms'
                merged = nextParams storedPa params
            in case msgEffectParams (commonMech sc) (commonParams sc) storedPa params of
              Left d -> ( storeMessage o (abortMessage ms')
                        , s
                        , denyOutcome d)
              Right pa -> case validateMessageIn buf part of
                Left d -> ( storeMessage o (abortMessage ms')
                          , s
                          , denyOutcome d)
                Right buf' -> case witness of
                  Nothing ->
                    ( storeMessage o (ms' { msInner = MsgOpen merged BS.empty buf' })
                    , s
                    , StepOutcome CKR_OK [] Nothing
                        ["buffered " ++ show (BS.length part)
                          ++ " bytes (" ++ show (BS.length buf') ++ " total)"] [] Nothing
                    )
                  Just _ | Just d <- x931MultiDeny sc buf' ->
                    ( storeMessage o (abortMessage ms'), s, denyOutcome d)
                  Just wit ->
                    ( storeMessage o (ms' { msInner = MsgOpen merged BS.empty buf' })
                    , s
                    , StepOutcome CKR_OK
                        [FxMessageVerify (commonMech sc) (commonKey sc)
                          pa buf' wit]
                        Nothing
                        ["message end planned over "
                          ++ show (BS.length buf') ++ " bytes"] [] Nothing
                    )

-- ---------------------------------------------------------------------------
-- One-shot
-- ---------------------------------------------------------------------------

-- | Run one whole message in a single call. Refused while a
-- multipart message is open or staged; otherwise the message opens
-- pending its finish and the single effect plans immediately.
planMessageOneShot
  :: SessionOps -> SessionState -> MsgFamily -> String -> MsgOneShot
  -> (SessionOps, SessionState, StepOutcome)
planMessageOneShot ops st fam _name one = case (fam, one) of
  (MsgEncrypt, MsgOneShotCipher params aad input) ->
    runCipherOneShot ops st fam DirEncrypt params aad input
  (MsgDecrypt, MsgOneShotCipher params aad input) ->
    runCipherOneShot ops st fam DirDecrypt params aad input
  (MsgSign, MsgOneShotSign params input) ->
    runSignOneShot ops st fam params input
  (MsgVerify, MsgOneShotVerify params input witness) ->
    runVerifyOneShot ops st fam params input witness
  _ -> (ops, st, denyOutcome (mkDeny CKR_ARGUMENTS_BAD
    "per-message codec mismatches the family"))

-- | Cipher one-shot: the input becomes the buffered message the
-- single planned effect runs over. A ragged unpadded encrypt input
-- denies on an idle context (no message opens); an oversize input
-- denies likewise, since the one-shot message begins and
-- terminates within the call.
runCipherOneShot
  :: SessionOps -> SessionState -> MsgFamily -> CipherDir
  -> ByteString -> ByteString -> ByteString
  -> (SessionOps, SessionState, StepOutcome)
runCipherOneShot ops st fam dir params aad input = case withMessageSlot ops fam of
  Left d -> (ops, st, denyOutcome d)
  Right ms -> case stagedOf (msCommon ms) of
    Just _ -> (ops, st, denyOutcome (mkDeny CKR_OPERATION_ACTIVE
      "message output staged; retry it before a one-shot"))
    Nothing -> case msInner ms of
      MsgOpen {} -> (ops, st, denyOutcome (mkDeny CKR_OPERATION_ACTIVE
        "cannot run a one-shot in the middle of a multipart message"))
      MsgIdle -> case checkMsgAad fam (commonMech (msCommon ms)) aad of
        Left d -> (ops, st, denyOutcome d)
        Right ()
          | BS.length params > maxBuffered
              || BS.length aad > maxBuffered
              || BS.length input > maxBuffered ->
              (ops, st, denyOutcome (mkDeny CKR_ARGUMENTS_BAD
                "one-shot message exceeds the buffer bound"))
          | Left d <- opened -> (ops, st, denyOutcome d)
          | Left d <- checkDataLen dir (commonMech (msCommon ms)) params
              (BS.length input) ->
              (ops, st, denyOutcome d)
          -- Input-length refusals need only init fields, so they
          -- run BEFORE the gate: a doomed call spends no grant.
          | Just d <- encryptLengthDeny dir ms input ->
              (ops, st, denyOutcome d)
          | Right (ms1, used) <- opened -> case gateMessage ops st ms1 of
              Left denied -> denied
              Right (o, s, ms') -> case (dir, msCipher ms') of
                (DirEncrypt, Just spec)
                  -- Asymmetric rows skip framing: the backend
                  -- owns their length bound. CTS rows take the
                  -- stealing floor instead of block alignment.
                  | isUnframedCipher (commonMech (msCommon ms')) ->
                      planEffect o s ms' used input
                  | isAesStreamMech (commonMech (msCommon ms')) ->
                      planEffect o s ms' used input
                  | csPad spec -> case pkcs7Pad (csBlock spec) input of
                      Nothing ->
                        (o, s, denyOutcome (mkDeny CKR_GENERAL_ERROR
                          "cipher shape escapes the PKCS#7 range"))
                      Just padded -> planEffect o s ms' used padded
                  | otherwise -> planEffect o s ms' used input
                (DirDecrypt, Just _) -> planEffect o s ms' used input
                _ -> (o, s, denyOutcome (mkDeny CKR_GENERAL_ERROR
                  "message cipher lacks its block shape"))
        where opened = openParams ms params
  where
    planEffect o s ms' used effectInput =
      ( storeMessage o (ms' { msInner = MsgOpen used aad input })
      , s
      , StepOutcome CKR_OK
          [FxMessageCipher dir (commonMech sc) (commonKey sc) used aad effectInput]
          Nothing
          ["message one-shot planned over "
            ++ show (BS.length input) ++ " bytes"] [] Nothing
      )
      where sc = msCommon ms'

-- | Pre-gate length refusals for a cipher one-shot encrypt: the CTS
-- stealing floor and unpadded block alignment. Framed rows only
-- (asymmetric and AES stream rows take any length).
encryptLengthDeny :: CipherDir -> MsgState -> ByteString -> Maybe StepDeny
encryptLengthDeny DirEncrypt ms input
  | Just spec <- msCipher ms
  , not (isUnframedCipher mech || isAesStreamMech mech)
  , isCtsMech mech
  , BS.length input < csBlock spec =
      Just (mkDeny CKR_DATA_LEN_RANGE
        "cts encrypt needs at least one block of input")
  | Just _ <- msCipher ms
  , isXtsMech mech
  , BS.length input < 16 =
      Just (mkDeny CKR_DATA_LEN_RANGE
        "xts encrypt needs at least 16 bytes of input")
  | Just spec <- msCipher ms
  , not (isUnframedCipher mech || isAesStreamMech mech)
  , not (isCtsMech mech)
  , not (isDesStreamMech mech)
  , not (isXtsMech mech)
  , not (csPad spec)
  , BS.length input `mod` csBlock spec /= 0 =
      Just (mkDeny CKR_DATA_LEN_RANGE
        "unpadded encrypt needs block-aligned input")
  where mech = commonMech (msCommon ms)
encryptLengthDeny _ _ _ = Nothing

-- | Sign one-shot: the input becomes the buffered message the
-- single planned effect signs.
runSignOneShot
  :: SessionOps -> SessionState -> MsgFamily -> ByteString -> ByteString
  -> (SessionOps, SessionState, StepOutcome)
runSignOneShot ops st fam params input = case withMessageSlot ops fam of
  Left d -> (ops, st, denyOutcome d)
  Right ms -> case stagedOf (msCommon ms) of
    Just _ -> (ops, st, denyOutcome (mkDeny CKR_OPERATION_ACTIVE
      "message output staged; retry it before a one-shot"))
    Nothing -> case msInner ms of
      MsgOpen {} -> (ops, st, denyOutcome (mkDeny CKR_OPERATION_ACTIVE
        "cannot run a one-shot in the middle of a multipart message"))
      MsgIdle
        | BS.length params > maxBuffered || BS.length input > maxBuffered ->
            (ops, st, denyOutcome (mkDeny CKR_ARGUMENTS_BAD
              "one-shot message exceeds the buffer bound"))
        -- The per-message parameter refusal needs only the init
        -- fields, so it runs BEFORE the gate: a doomed call spends
        -- no context-specific grant.
        | otherwise -> case msgEffectParams (commonMech (msCommon ms))
            (commonParams (msCommon ms)) BS.empty params
            >>= \pa -> maybe (Right pa) Left (x931InputDeny (msCommon ms) input) of
          Left d -> (ops, st, denyOutcome d)
          Right pa -> case gateMessage ops st ms of
            Left denied -> denied
            Right (o, s, ms') ->
              let sc = msCommon ms'
              in ( storeMessage o (ms' { msInner = MsgOpen params BS.empty input })
                 , s
                 , StepOutcome CKR_OK
                     [FxMessageSign (commonMech sc) (commonKey sc) pa input]
                     Nothing
                     ["message one-shot planned over "
                       ++ show (BS.length input) ++ " bytes"] [] Nothing
                 )

-- | Verify one-shot: the single effect over the input plus the
-- witness. An empty witness is invalid without an effect, before
-- the gate: nothing opens, nothing mutates.
runVerifyOneShot
  :: SessionOps -> SessionState -> MsgFamily
  -> ByteString -> ByteString -> ByteString
  -> (SessionOps, SessionState, StepOutcome)
runVerifyOneShot ops st fam params input witness = case withMessageSlot ops fam of
  Left d -> (ops, st, denyOutcome d)
  Right ms -> case stagedOf (msCommon ms) of
    Just _ -> (ops, st, denyOutcome (mkDeny CKR_OPERATION_ACTIVE
      "message output staged; retry it before a one-shot"))
    Nothing -> case msInner ms of
      MsgOpen {} -> (ops, st, denyOutcome (mkDeny CKR_OPERATION_ACTIVE
        "cannot run a one-shot in the middle of a multipart message"))
      MsgIdle
        | BS.null witness ->
            ( ops
            , st
            , StepOutcome CKR_SIGNATURE_LEN_RANGE [] Nothing ["empty signature"] [] Nothing)
        | BS.length params > maxBuffered || BS.length input > maxBuffered ->
            (ops, st, denyOutcome (mkDeny CKR_ARGUMENTS_BAD
              "one-shot message exceeds the buffer bound"))
        -- The per-message parameter refusal needs only the init
        -- fields, so it runs BEFORE the gate: a doomed call spends
        -- no context-specific grant.
        | otherwise -> case msgEffectParams (commonMech (msCommon ms))
            (commonParams (msCommon ms)) BS.empty params
            >>= \pa -> maybe (Right pa) Left (x931InputDeny (msCommon ms) input) of
          Left d -> (ops, st, denyOutcome d)
          Right pa -> case gateMessage ops st ms of
            Left denied -> denied
            Right (o, s, ms') ->
              let sc = msCommon ms'
              in ( storeMessage o (ms' { msInner = MsgOpen params BS.empty input })
                 , s
                 , StepOutcome CKR_OK
                     [FxMessageVerify (commonMech sc) (commonKey sc) pa input witness]
                     Nothing
                     ["message one-shot planned over "
                       ++ show (BS.length input) ++ " bytes"] [] Nothing
                 )

-- ---------------------------------------------------------------------------
-- Finish and retry
-- ---------------------------------------------------------------------------

-- | Finish a planned message end or one-shot. Bytes stage through
-- the output planner (a short buffer stages for the message retry
-- and does NOT end the message); any crypto failure or
-- driver-protocol violation terminates the message while the outer
-- context survives for the next message.
finishMessage
  :: FunctionId -> MsgFamily -> SessionOps -> SlotKind -> String -> CryptoResult -> OutputIntent
  -> (SessionOps, StepOutcome)
finishMessage fid fam ops kind name result intent
  | kind /= msgFamilyKind fam =
      (ops, denyOutcome (mkDeny CKR_ARGUMENTS_BAD
        "slot kind mismatches the message family"))
  | otherwise = case withMessageSlot ops fam of
      Left d -> (ops, denyOutcome d)
      Right ms -> case fam of
        MsgEncrypt -> runFinishBytes fid ops ms name result intent
        MsgDecrypt -> runFinishDecrypt fid ops ms name result intent
        MsgSign -> runFinishBytes fid ops ms name result intent
        MsgVerify -> runFinishVerify fid ops ms name result

-- | Finish a bytes-producing message (encrypt in slice A): stage
-- the driver bytes, or terminate the message on any failure.
runFinishBytes
  :: FunctionId -> SessionOps -> MsgState -> String -> CryptoResult -> OutputIntent
  -> (SessionOps, StepOutcome)
runFinishBytes fid ops ms name result intent = case stagedOf (msCommon ms) of
  Just _ -> (ops, denyOutcome (mkDeny CKR_GENERAL_ERROR
    "message output already staged; use retry"))
  Nothing -> case msInner ms of
    MsgIdle -> (ops, denyOutcome (mkDeny CKR_OPERATION_NOT_INITIALIZED
      "no message output pending"))
    MsgOpen {} -> case result of
      GotBytes out ->
        let (staged, plan, freed) = stageBytes name out intent
            sc = msCommon ms
        in if freed
          then ( storeMessage ops (deliverMessage (ms { msCommon = sc }))
               , StepOutcome CKR_OK [] (Just plan) ["message complete"] [] Nothing)
          else ( storeMessage ops
                   (ms { msCommon = setStaged staged sc })
               , StepOutcome CKR_BUFFER_TOO_SMALL [] (Just plan)
                   ["message output staged; retry with the reported length"] [] Nothing)
      GotValid _ ->
        ( storeMessage ops (abortMessage ms)
        , denyOutcome (mkDeny CKR_GENERAL_ERROR
            "driver answered a message step with a verdict"))
      GotResource _ ->
        ( storeMessage ops (abortMessage ms)
        , denyOutcome (mkDeny CKR_GENERAL_ERROR
            "driver answered a message step with a resource"))
      -- Unreachable via 'toCrypto'; loud on violation.
      GotUnit ->
        ( storeMessage ops (abortMessage ms)
        , denyOutcome (mkDeny CKR_GENERAL_ERROR
            "driver answered a message step with a feed unit"))
      GotCryptoError err ->
        ( storeMessage ops (abortMessage ms)
        , denyOutcome (mkDeny (interpretError fid (TyCrypto err))
            ("message crypto failed: " ++ show err)))

-- | Finish a decrypt message: strip padding (padded) or check
-- alignment (unpadded), then stage. Corrupt pads, ragged answers,
-- verdict-shaped results, and crypto failures all terminate the
-- message while the outer context survives.
runFinishDecrypt
  :: FunctionId -> SessionOps -> MsgState -> String -> CryptoResult -> OutputIntent
  -> (SessionOps, StepOutcome)
runFinishDecrypt fid ops ms name result intent = case stagedOf (msCommon ms) of
  Just _ -> (ops, denyOutcome (mkDeny CKR_GENERAL_ERROR
    "message output already staged; use retry"))
  Nothing -> case msInner ms of
    MsgIdle -> (ops, denyOutcome (mkDeny CKR_OPERATION_NOT_INITIALIZED
      "no message output pending"))
    MsgOpen {} -> case msCipher ms of
      Nothing ->
        ( storeMessage ops (abortMessage ms)
        , denyOutcome (mkDeny CKR_GENERAL_ERROR
            "message cipher lacks its block shape"))
      Just spec -> case result of
        GotBytes raw
          -- Asymmetric rows stage the answer raw. CTS rows stage
          -- any answer at or above the stealing floor. AES stream
          -- rows stage any answer (length-preserving).
          | isUnframedCipher (commonMech (msCommon ms)) -> stagePlain raw
          | isAesStreamMech (commonMech (msCommon ms)) -> stagePlain raw
          | isDesStreamMech (commonMech (msCommon ms)) -> stagePlain raw
          | isCtsMech (commonMech (msCommon ms))
          , BS.length raw >= csBlock spec -> stagePlain raw
          | isCtsMech (commonMech (msCommon ms)) ->
              ( storeMessage ops (abortMessage ms)
              , denyOutcome (mkDeny CKR_ENCRYPTED_DATA_LEN_RANGE
                  "cts decrypt answer is shorter than one block")
              )
          | isXtsMech (commonMech (msCommon ms))
          , BS.length raw >= 16 -> stagePlain raw
          | isXtsMech (commonMech (msCommon ms)) ->
              ( storeMessage ops (abortMessage ms)
              , denyOutcome (mkDeny CKR_ENCRYPTED_DATA_LEN_RANGE
                  "xts decrypt answer is shorter than 16 bytes")
              )
          | csPad spec -> case pkcs7Unpad (csBlock spec) raw of
              Just plain -> stagePlain plain
              Nothing ->
                ( storeMessage ops (abortMessage ms)
                , denyOutcome (mkDeny CKR_ENCRYPTED_DATA_INVALID
                    "decrypt padding check failed")
                )
          | BS.length raw `mod` csBlock spec == 0 -> stagePlain raw
          | otherwise ->
              ( storeMessage ops (abortMessage ms)
              , denyOutcome (mkDeny CKR_ENCRYPTED_DATA_LEN_RANGE
                  "unpadded decrypt answer is not block-aligned")
              )
        GotValid _ ->
          ( storeMessage ops (abortMessage ms)
          , denyOutcome (mkDeny CKR_GENERAL_ERROR
              "driver answered a message step with a verdict"))
        GotResource _ ->
          ( storeMessage ops (abortMessage ms)
          , denyOutcome (mkDeny CKR_GENERAL_ERROR
              "driver answered a message step with a resource"))
        -- Unreachable via 'toCrypto'; loud on violation.
        GotUnit ->
          ( storeMessage ops (abortMessage ms)
          , denyOutcome (mkDeny CKR_GENERAL_ERROR
              "driver answered a message step with a feed unit"))
        GotCryptoError err ->
          ( storeMessage ops (abortMessage ms)
          , denyOutcome (mkDeny (failureCode err)
              ("message crypto failed: " ++ show err)))
  where
    failureCode err = case err of
      CryptoAuthFailed _
        | isMessageAead (commonMech (msCommon ms)) -> CKR_AEAD_DECRYPT_FAILED
      _ -> interpretError fid (TyCrypto err)
    stagePlain plain =
      let (staged, plan, freed) = stageBytes name plain intent
          sc = msCommon ms
      in if freed
        then ( storeMessage ops (deliverMessage (ms { msCommon = sc }))
             , StepOutcome CKR_OK [] (Just plan) ["message complete"] [] Nothing)
        else ( storeMessage ops
                 (ms { msCommon = setStaged staged sc })
             , StepOutcome CKR_BUFFER_TOO_SMALL [] (Just plan)
                 ["message output staged; retry with the reported length"] [] Nothing)

-- | Finish a verify message. A valid witness completes, a mismatch
-- reports 'CKR_SIGNATURE_INVALID' (both counted deliveries), and
-- bytes where a verdict belongs are a driver-protocol violation;
-- every path terminates the message while the outer context
-- survives.
runFinishVerify
  :: FunctionId -> SessionOps -> MsgState -> String -> CryptoResult
  -> (SessionOps, StepOutcome)
runFinishVerify fid ops ms name result = case stagedOf (msCommon ms) of
  Just _ -> (ops, denyOutcome (mkDeny CKR_GENERAL_ERROR
    "message output already staged; use retry"))
  Nothing -> case msInner ms of
    MsgIdle -> (ops, denyOutcome (mkDeny CKR_OPERATION_NOT_INITIALIZED
      "no message output pending"))
    MsgOpen {} -> case result of
      GotValid True ->
        ( storeMessage ops (deliverMessage ms)
        , StepOutcome CKR_OK [] (Just (verdictPlan name CKR_OK "verify valid"))
            ["verify valid"] [] Nothing)
      GotValid False ->
        ( storeMessage ops (deliverMessage ms)
        , StepOutcome CKR_SIGNATURE_INVALID []
            (Just (verdictPlan name CKR_SIGNATURE_INVALID "signature mismatch"))
            ["signature mismatch"] [] Nothing)
      GotBytes _ ->
        ( storeMessage ops (abortMessage ms)
        , denyOutcome (mkDeny CKR_GENERAL_ERROR
            "driver answered a verify step with bytes"))
      GotResource _ ->
        ( storeMessage ops (abortMessage ms)
        , denyOutcome (mkDeny CKR_GENERAL_ERROR
            "driver answered a verify step with a resource"))
      -- Unreachable via 'toCrypto'; loud on violation.
      GotUnit ->
        ( storeMessage ops (abortMessage ms)
        , denyOutcome (mkDeny CKR_GENERAL_ERROR
            "driver answered a verify step with a feed unit"))
      GotCryptoError err ->
        ( storeMessage ops (abortMessage ms)
        , denyOutcome (mkDeny (interpretError fid (TyCrypto err))
            ("message crypto failed: " ++ show err)))

-- | Retry a staged message output with a fresh intent. Success
-- concludes the message (counted) and keeps the outer context; a
-- still-short buffer keeps the staged bytes again. A null-intent
-- re-query re-reports the staged length and keeps everything.
retryMessageStaged
  :: MsgFamily -> SessionOps -> SlotKind -> OutputIntent
  -> (SessionOps, StepOutcome)
retryMessageStaged fam ops kind intent
  | kind /= msgFamilyKind fam =
      (ops, denyOutcome (mkDeny CKR_ARGUMENTS_BAD
        "slot kind mismatches the message family"))
  | otherwise = case withMessageSlot ops fam of
      Left d -> (ops, denyOutcome d)
      Right ms -> case stagedOf (msCommon ms) of
        Nothing -> (ops, denyOutcome (mkDeny CKR_OPERATION_NOT_INITIALIZED
          "slot holds no staged message output"))
        Just staged ->
          let (st', plan) = planOneShot (stState staged)
                (stName staged) (stBytes staged) intent
              sc = msCommon ms
          in case (intent, opCode plan) of
            -- A re-query re-reports the staged length and keeps the
            -- slot; only a fitting buffer completes the retry.
            -- Mirrors the classic 'retryStaged' IntentNull arm, but
            -- the outer message context survives (storeMessage,
            -- never removeSingle).
            (IntentNull, _) ->
              ( storeMessage ops
                  (ms { msCommon = setStaged (Just (staged { stState = st' })) sc })
              , StepOutcome CKR_BUFFER_TOO_SMALL [] (Just plan)
                  ["message re-query re-reports the staged length"] [] Nothing
              )
            (_, CKR_OK) ->
              ( storeMessage ops
                  (deliverMessage (ms { msCommon = resetToBuffered sc }))
              , StepOutcome CKR_OK [] (Just plan) ["message retry complete"] [] Nothing
              )
            _ ->
              ( storeMessage ops
                  (ms { msCommon = setStaged (Just (staged { stState = st' })) sc })
              , StepOutcome (opCode plan) [] (Just plan)
                  ["retry still short; staged output retained"] [] Nothing
              )

-- | A staged message retry pinned to the recall's per-message
-- parameters. Pre-hash rows take no per-message parameters, so a
-- staged retry carrying any refuses 'CKR_ARGUMENTS_BAD' WITHOUT
-- consuming the staged output (a retry with empty parameters still
-- drains it); every other recall retries through
-- 'retryMessageStaged' exactly as before.
retryMessageStagedFor
  :: MsgFamily -> ByteString -> SessionOps -> SlotKind -> OutputIntent
  -> (SessionOps, StepOutcome)
retryMessageStagedFor fam params ops kind intent
  | kind /= msgFamilyKind fam = retryMessageStaged fam ops kind intent
  | not (BS.null params)
  , Right ms <- withMessageSlot ops fam
  , Just _ <- stagedOf (msCommon ms)
  , isPrehashMech (commonMech (msCommon ms)) =
      (ops, denyOutcome (mkDeny CKR_ARGUMENTS_BAD
        "pre-hash rows take no per-message parameters"))
  | otherwise = retryMessageStaged fam ops kind intent

-- | A staged message retry for a decoded next recall: the recall's
-- per-message parameters gate the retry (see
-- 'retryMessageStagedFor'), then the family's slot replays.
retryMsgNextFor
  :: MsgFamily -> MsgNext -> SessionOps -> OutputIntent
  -> (SessionOps, StepOutcome)
retryMsgNextFor fam next ops =
  retryMessageStagedFor fam (mnParams next) ops (msgFamilyKind fam)

-- | A staged message retry for a decoded one-shot recall: the
-- recall's per-message parameters gate the retry (see
-- 'retryMessageStagedFor'), then the family's slot replays.
retryMsgOneShotFor
  :: MsgFamily -> MsgOneShot -> SessionOps -> OutputIntent
  -> (SessionOps, StepOutcome)
retryMsgOneShotFor fam one ops =
  retryMessageStagedFor fam (moParams one) ops (msgFamilyKind fam)

-- ---------------------------------------------------------------------------
-- Outer final
-- ---------------------------------------------------------------------------

-- | Finalize the outer message process. The context must be idle:
-- finalizing with an open or staged message is rejected WITHOUT
-- mutation, so the message and the context both survive. An idle
-- context frees its slot.
finalizeMessage :: MsgFamily -> SessionOps -> (SessionOps, StepOutcome)
finalizeMessage fam ops = case withMessageSlot ops fam of
  Left d -> (ops, denyOutcome d)
  Right ms -> case stagedOf (msCommon ms) of
    Just _ -> (ops, denyOutcome (mkDeny CKR_OPERATION_ACTIVE
      "a message output is still staged; retry it before finalizing"))
    Nothing -> case msInner ms of
      MsgOpen {} -> (ops, denyOutcome (mkDeny CKR_OPERATION_ACTIVE
        "a message is still open; end it before finalizing"))
      MsgIdle ->
        ( removeSingle (msgFamilyKind fam) ops
        , StepOutcome CKR_OK [] Nothing ["message process finalized"] [] Nothing
        )
