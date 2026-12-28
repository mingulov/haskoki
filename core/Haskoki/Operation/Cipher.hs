{- | Cipher operation lifecycle (pure).

Multipart sequencing over one encrypt or decrypt slot: updates
stream every block the padding rules release through one
'FxCipher' effect and retain the suffix (framed block ciphers);
stream ciphers ('StreamMode') give out every byte at once;
AEAD and OAEP/X.509 asymmetric updates still buffer, while
raw PKCS#1 v1.5 updates refuse outright - that row is
single-part only); the final plans a single 'FxCipher' effect
over the retained bytes, chained from the running IV. A short
update buffer refuses 'CKR_BUFFER_TOO_SMALL' with no state
change. Padding is decided in the pure layer with real PKCS#7
framing: an encrypt final pads before the effect input is fixed,
a decrypt final strips after the driver answers. Every plan-time
deny (ragged one-shot/final, one-shot over buffered or streamed
input, single-part multipart entries) terminates the slot -
spec: every error other than BUFFER_TOO_SMALL terminates - as do
a corrupt pad and a ragged driver answer at finish time.
-}
{-# LANGUAGE OverloadedStrings #-}
module Haskoki.Operation.Cipher
  ( planCipherUpdate
  , planCipherOneShot
  , planCipherFinal
  , retryCipherFinal
  , finishCipher
  , finishCipherUpdate
  , cipherUpdateSplit
  , cipherUpdateLength
  , validateCipherIn
  , pkcs7Pad
  , pkcs7Unpad
  ) where

import Data.Bits (xor)
import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import Data.Maybe (isJust)

import Haskoki.Bytes (pkcs7Pad, pkcs7Unpad)
import Haskoki.Model (SessionState)
import Haskoki.Operation
  ( CipherDir (..)
  , CipherSpec (..)
  , CryptoEffect (..)
  , CryptoResult (..)
  , DataGate (..)
  , SessionOps
  , SlotCommon
  , SlotKind (..)
  , StepDeny (..)
  , StepOutcome (..)
  , TypedError (..)
  , interpretError
  , denyOutcome
  , isAesStreamMech
  , isDesStreamMech
  , isAesWrapMech
  , isCtsMech
  , isKwpMech
  , isKwPkcs7Mech
  , isRc4Mech
  , isRsaPkcsCipherMech
  , isUnframedCipher
  , isXtsMech
  , mkDeny
  , gateDataCall
  , insertOp
  , lookupSingle
  , removeSingle
  , setStaged
  , setChainIv
  , setDualLink
  , stageBytes
  , stagedOf
  , stagedFromOneShot
  , chainIvOf
  , hasStreamed
  , activeCipher
  , bufferedOf
  , commonKey
  , commonMech
  , commonParams
  , mkActiveCipher
  , setBuffered
  , openBytesOf
  , setOpenBytes
  , retryStaged
  , validateOperationIn
  )
import Haskoki.Outcome (ResourceRelease)
import Haskoki.Output (OutputPlan (..), planOneShot)
import Haskoki.Registry (MechanismId)
import Haskoki.Request (FunctionId (..), OutputIntent (..))
import Haskoki.Recipe.Chacha20 (Chacha20Recipe (..), chachaNextImage, chachaRecipeFor)
import Haskoki.Recipe.Cipher (BlockCipherRecipe (..), cipherRecipeFor, ctrDataConsumesLast, ctrNextImage, ctrRecipeFor, desOfbName, desStreamNames, ofbName, rc2RecipeFor, streamNames)
import Haskoki.Types (Consumption (..), OpState (..))
import Haskoki.Types (ReturnCode (..))

-- ---------------------------------------------------------------------------
-- PKCS#7 framing
-- ---------------------------------------------------------------------------

-- PKCS#7 padding lives in Haskoki.Bytes (re-exported here).

-- ---------------------------------------------------------------------------
-- Slot validation
-- ---------------------------------------------------------------------------

-- | Resolve a cipher slot: the kind must be a cipher kind, the slot
-- must hold a cipher operation, and the direction must match.
withCipherSlot
  :: SessionOps -> SlotKind -> Either StepDeny (CipherDir, SlotCommon, CipherSpec)
withCipherSlot ops kind = do
  dir <- case kind of
    SlotEncrypt -> Right DirEncrypt
    SlotDecrypt -> Right DirDecrypt
    _ -> Left (mkDeny CKR_ARGUMENTS_BAD "not a cipher slot")
  active <- case lookupSingle ops kind of
    Nothing -> Left (mkDeny CKR_OPERATION_NOT_INITIALIZED
      "no cipher operation is active in this slot")
    Just a -> Right a
  case activeCipher active of
    Just (dir', sc, spec)
      | dir' == dir -> Right (dir, sc, spec)
      | otherwise -> Left (mkDeny CKR_GENERAL_ERROR
          "cipher slot holds the wrong direction")
    Nothing -> Left (mkDeny CKR_GENERAL_ERROR
      "cipher slot holds a foreign operation")

-- | Length preflight for cipher accumulation: the monomorphic cipher
-- entry over the slot's buffered bytes plus the incoming part,
-- decided from the two lengths alone through 'validateOperationIn'.
-- Admitted bytes are the joined buffer the planners split and
-- retain; an over-limit pair rejects without building it.
validateCipherIn :: SlotCommon -> ByteString -> Either StepDeny ByteString
validateCipherIn sc part = validateOperationIn (bufferedOf sc) part

-- | The effect input for an encrypt step: padded bytes, or the raw
-- buffer when unpadded (which must already be block-aligned; the
-- denial keeps the slot so later updates can repair it).
-- Asymmetric rows ('isUnframedCipher') skip framing entirely: the
-- backend owns their length bound. CTS rows ('isCtsMech') replace
-- alignment with the stealing floor: >= 1 block, any length above.
-- AES stream rows ('isAesStreamMech') accept any length outright
-- (length-preserving, empty included), as do the DES stream rows
-- ('isDesStreamMech'). XTS ('isXtsMech') replaces
-- alignment with the data-unit floor: >= 16 bytes, any length
-- above (stealing covers ragged tails). Wrap rows
-- ('isAesWrapMech') enforce the wrap floors: KW needs
-- multiple-of-8 input >= 16 bytes, KWP ('isKwpMech') any length
-- >= 1 (the provider answers empty KWP with a vacuous success,
-- refused here). KW-PKCS7 ('isKwPkcs7Mech') needs raw input >= 8
-- bytes (shorter pads below the 16-byte KW minimum); the 'csPad'
-- arm below applies the PKCS#7 framing.
encryptInput :: MechanismId -> CipherSpec -> ByteString -> Either StepDeny ByteString
encryptInput mech spec buf
  | isUnframedCipher mech = Right buf
  | isAesStreamMech mech = Right buf
  | isDesStreamMech mech = Right buf
  | isCtsMech mech
  , BS.length buf >= csBlock spec = Right buf
  | isCtsMech mech = Left (mkDeny CKR_DATA_LEN_RANGE
      "cts encrypt needs at least one block of input")
  | isXtsMech mech
  , BS.length buf >= 16 = Right buf
  | isXtsMech mech = Left (mkDeny CKR_DATA_LEN_RANGE
      "xts encrypt needs at least 16 bytes of input")
  | isKwpMech mech
  , not (BS.null buf) = Right buf
  | isKwpMech mech = Left (mkDeny CKR_DATA_LEN_RANGE
      "kwp encrypt needs non-empty input")
  | isKwPkcs7Mech mech
  , BS.length buf < 8 = Left (mkDeny CKR_DATA_LEN_RANGE
      "kw-pkcs7 encrypt needs at least 8 bytes of input")
  | isAesWrapMech mech
  , BS.length buf >= 16 && BS.length buf `mod` 8 == 0 = Right buf
  | isAesWrapMech mech = Left (mkDeny CKR_DATA_LEN_RANGE
      "kw encrypt needs multiple-of-8 input of at least 16 bytes")
  | csPad spec = case pkcs7Pad (csBlock spec) buf of
      Just padded -> Right padded
      Nothing -> Left (mkDeny CKR_GENERAL_ERROR
        "cipher shape escapes the PKCS#7 range")
  -- Totality guard: init and snapshot restore both validate the
  -- shape, but the planner refuses a corrupt width anyway instead
  -- of dividing by zero below.
  | csBlock spec <= 0 = Left (mkDeny CKR_GENERAL_ERROR
      "cipher block width out of range")
  | BS.length buf `mod` csBlock spec == 0 = Right buf
  | otherwise = Left (mkDeny CKR_DATA_LEN_RANGE
      "unpadded encrypt needs block-aligned input")

-- ---------------------------------------------------------------------------
-- Planners
-- ---------------------------------------------------------------------------

-- | How a stream cipher names a later position of its key stream as
-- effect parameters.
data StreamMode
  = StreamCtr | StreamChacha -- ^ the counter moves on
  | StreamOfb -- ^ the last block of key stream
  | StreamCfb -- ^ the last block of ciphertext

-- | The stream ciphers that can start again at a later position, with
-- the width that such a position is a multiple of. An update runs from
-- the last such position ('chainIvOf'), the bytes since then
-- ('bufferedOf') going in a second time and their output being
-- dropped: so every update gives out all its bytes, the state is plain
-- data that C_GetOperationState can save, and at most one block runs
-- twice. RC4 has no such position.
streamModeOf :: MechanismId -> Maybe (StreamMode, Int)
streamModeOf mech
  | isJust (ctrRecipeFor mech) = Just (StreamCtr, 16)
  | Just r <- chachaRecipeFor mech, chachaName r == "CKM_CHACHA20" =
      Just (StreamChacha, 64)
  | Just r <- cipherRecipeFor mech = case crName r of
      n | n `elem` [ofbName, desOfbName] -> Just (StreamOfb, crBlockBytes r)
        | n `elem` ["CKM_AES_CFB8", "CKM_AES_CFB1", "CKM_DES_CFB8"] ->
            Just (StreamCfb, 1)
        | n `elem` streamNames || n `elem` desStreamNames ->
            Just (StreamCfb, crBlockBytes r)
      _ -> Nothing
  | otherwise = Nothing

-- | Split one update's total input (already-buffered plus the new
-- part) into the streamable prefix and the retained suffix, in
-- bytes. Unframed ciphers (AEAD, asymmetric) never stream: AEAD
-- decryption must not release plaintext before the tag verifies,
-- and asymmetric multipart is degenerate. CTS buffers its whole
-- input by haskoki's choice (CBC-CS1 could stream the prefix as
-- ordinary CBC): only the final (which sees the whole buffer)
-- runs the effect. Wraps never stream either: one-shot integrity covers the whole buffer (KW-PKCS7
-- joins them despite its padded shape). XTS never
-- streams either: within-call tweak evolution is GF doubling per
-- block, unadvanceable from the answer tail, so the whole data
-- unit buffers to the final.
-- Framed block ciphers
-- stream every block the padding rules release: unpadded modes
-- emit all full blocks both directions, and so does padded encrypt
-- (the pad block follows even an aligned input); padded decrypt
-- always holds the last block (it carries the pad). Stream ciphers
-- stream everything ('streamModeOf').
cipherUpdateSplit
  :: MechanismId -> CipherSpec -> CipherDir -> Int -> (Int, Int)
cipherUpdateSplit mech spec dir total
  | csBlock spec <= 0 = (0, total)
  | isJust (streamModeOf mech) = (total, 0)
  | isUnframedCipher mech = (0, total)
  | isCtsMech mech = (0, total)
  | isAesWrapMech mech = (0, total)
  | isKwPkcs7Mech mech = (0, total)
  | isXtsMech mech = (0, total)
  | isRc4Mech mech = (0, total)
  | isEcb = (total - total `mod` block, total `mod` block)
  | csPad spec, DirDecrypt <- dir =
      if total < 2 * block then (0, total) else (total - hold, hold)
  | otherwise = (total - total `mod` block, total `mod` block)
  where
    block = csBlock spec
    hold = block + (total - block) `mod` block
    isEcb = maybe False ((== 0) . crIvBytes) (cipherRecipeFor mech)

-- | How many bytes an update with a part of the given length gives
-- out. The bytes that a stream cipher buffers are given out already.
cipherUpdateLength :: SlotCommon -> CipherSpec -> CipherDir -> Int -> Int
cipherUpdateLength sc spec dir partLen
  | isJust (streamModeOf (commonMech sc)) = partLen
  | otherwise = fst (cipherUpdateSplit (commonMech sc) spec dir
      (BS.length (bufferedOf sc) + partLen))

-- | The parameters for a cipher effect: the init image until the
-- slot has streamed, then the running chain value in its place. RC2
-- carries its effective bits beside the IV, so there the chain value
-- replaces only the IV part.
effectParamsFor :: SlotCommon -> ByteString
effectParamsFor sc = case chainIvOf sc of
  Nothing -> commonParams sc
  Just chain
    | Just _ <- rc2RecipeFor (commonMech sc) ->
        BS.take rc2BitsBytes (commonParams sc) <> chain
    | otherwise -> chain
  where
    rc2BitsBytes = 8

-- | Slot-local CTR-exhaustion marker: stored as the chaining value
-- once a multipart update consumes the last counter value. It is
-- not a parameter image (13 bytes: 'decodeCtrParams' refuses it),
-- not a CBC tail (16 bytes), not the ECB marker (empty), and never
-- a valid init image (24 bytes) — and it never reaches the driver:
-- exhausted slots refuse nonempty input before planning, and the
-- final runs over no input with the init image ('finalParamsFor'). It
-- serializes as an opaque chaining value, so save/restore preserves
-- exhaustion verbatim.
exhaustedCtrImage :: ByteString
exhaustedCtrImage = BS.pack (map (toEnum . fromEnum) ("CTR-EXHAUSTED" :: String))

-- | Whether a CTR slot consumed its last counter value: only a CTR
-- row carrying the exhaustion marker. Non-CTR rows never match,
-- even if foreign bytes equaled the marker.
ctrSlotExhausted :: SlotCommon -> Bool
ctrSlotExhausted sc = case ctrRecipeFor (commonMech sc) of
  Just _ -> chainIvOf sc == Just exhaustedCtrImage
  Nothing -> False

-- | Advance one CTR chaining image by whole blocks consumed,
-- marking exhaustion when the run ends at the counter maximum
-- instead of storing the wrapped image. 'Nothing' on a corrupt
-- chain (the callers fall through to their fail-closed arm).
advanceCtrChain :: ByteString -> Int -> Maybe ByteString
advanceCtrChain img blocks = do
  next <- ctrNextImage img blocks
  pure (if ctrDataConsumesLast img blocks then exhaustedCtrImage else next)

-- | The directional length code the CTR guards serve: data-len on
-- encrypt legs, encrypted-data-len on decrypt legs — the same code
-- the one-shot driver guard serves through 'badParamCode'.
ctrLengthCode :: CipherDir -> ReturnCode
ctrLengthCode DirEncrypt = CKR_DATA_LEN_RANGE
ctrLengthCode DirDecrypt = CKR_ENCRYPTED_DATA_LEN_RANGE

-- | The parameters for a cipher final's effect: the running chain,
-- except an exhausted slot finishes with the init image — the marker
-- is slot-local and no marker byte ever reaches the driver.
finalParamsFor :: SlotCommon -> ByteString
finalParamsFor sc
  | ctrSlotExhausted sc = commonParams sc
  | otherwise = effectParamsFor sc

-- | Plan a cipher update: stream the releasable prefix through one
-- effect, retain the suffix. A short output buffer refuses
-- 'CKR_BUFFER_TOO_SMALL' with NO state change (no gate spend, no
-- append): the caller repeats the same part with room. Empty
-- streamable input buffers exactly as before (zero bytes out). A
-- successful update drops the slot's combined link (a separate
-- cipher call feeds no peer, so the peer missed these bytes; the
-- combined path re-establishes its link after success).
-- Single-part-only rows (raw PKCS#1 v1.5) refuse multipart
-- updates outright ('CKR_MECHANISM_INVALID', the operation-shape
-- mismatch code): the refusal precedes length preflight and the
-- auth gate (a doomed call consumes no grant) and terminates the
-- slot. Staged slots keep their retry refusal (a stray update
-- never drains staged output).
planCipherUpdate
  :: SessionOps -> SessionState -> SlotKind -> ByteString
  -> Maybe OutputIntent
  -> (SessionOps, SessionState, StepOutcome)
planCipherUpdate ops st kind part mIntent = case withCipherSlot ops kind of
  Left d -> (ops, st, denyOutcome d)
  Right (dir, sc, spec) -> case (stagedOf sc, isRsaPkcsCipherMech (commonMech sc)) of
    (Just _, _) -> (ops, st, denyOutcome (mkDeny CKR_OPERATION_NOT_INITIALIZED
      "cipher operation is finalized; retry the staged output instead"))
    (Nothing, True) ->
      ( removeSingle kind ops
      , st
      , denyOutcome (mkDeny CKR_MECHANISM_INVALID
          "single-part cipher mechanism takes no multipart updates")
      )
    -- A CTR slot that consumed its last counter value refuses
    -- further nonempty input with the directional length code (the
    -- same code the one-shot guard serves) and terminates — never
    -- a wrapped keystream. The refusal precedes length preflight
    -- and the auth gate (a doomed call consumes no grant), like
    -- the single-part arm above; empty updates still buffer.
    -- Length preflight first (unchanged check order: the bound
    -- refusal terminates before the short-buffer and gate checks):
    -- an over-limit pair rejects without building the joined
    -- buffer. The admitted bytes below are exactly the old 'full'.
    (Nothing, False)
      | ctrSlotExhausted sc, not (BS.null part) ->
          ( removeSingle kind ops
          , st
          , denyOutcome (mkDeny (ctrLengthCode dir)
              "ctr counter exhausted: no counter value left for further input")
          )
      | otherwise -> case validateCipherIn sc part of
      Left d -> (removeSingle kind ops, st, denyOutcome d)
      Right full ->
        let (streamable, _) =
              cipherUpdateSplit (commonMech sc) spec dir (BS.length full)
            outLen = cipherUpdateLength sc spec dir (BS.length part)
            cap = case mIntent of
              Just (IntentBuffer n)
                | n > fromIntegral (maxBound :: Int) -> maxBound
                | otherwise -> fromIntegral n
              _ -> maxBound
            block = csBlock spec
            isEcbMech =
              maybe False ((== 0) . crIvBytes) (cipherRecipeFor (commonMech sc))
            -- Retention rule: every small slice this module stores
            -- in a slot is an independent copy ('BS.copy'), never a
            -- view sharing its backing allocation. Async snapshots
            -- pin slot state, so a 16-byte slice of a 16 MiB buffer
            -- would keep the whole allocation alive behind a
            -- 16-byte retention price.
            lastBlock bs = BS.copy (BS.drop (max 0 (BS.length bs - block)) bs)
        in if outLen > cap
          then (ops, st, denyOutcome (mkDeny CKR_BUFFER_TOO_SMALL
            ("update output needs " ++ show outLen ++ " bytes")))
          else case gateDataCall st sc of
            GateDeny d ->
              (removeSingle kind ops, st, denyOutcome d)
            GateOk st' sc'
              -- The gate spends auth only; the buffer is unchanged,
              -- so the preflighted bytes store directly (the old
              -- re-append could not fail here).
              | outLen == 0 ->
                  let sc'' = setBuffered full sc'
                  in ( insertOp (mkActiveCipher dir (setDualLink Nothing sc'') spec) ops
                     , st'
                     , StepOutcome CKR_OK [] Nothing
                         ["buffered " ++ show (BS.length part)
                           ++ " bytes (" ++ show (BS.length (bufferedOf sc''))
                           ++ " total)"] [] Nothing
                     )
              | isJust (streamModeOf (commonMech sc)) ->
                  let sc'' = setOpenBytes (BS.length (bufferedOf sc))
                        (setBuffered full sc')
                  in ( insertOp (mkActiveCipher dir (setDualLink Nothing sc'') spec) ops
                     , st'
                     , StepOutcome CKR_OK
                         [FxCipher dir (commonMech sc) (commonKey sc)
                           (effectParamsFor sc) full]
                         Nothing
                         ["stream cipher update over " ++ show outLen
                           ++ " bytes"] [] Nothing
                     )
              | otherwise ->
                  let (streamBytes, retainBytes) = BS.splitAt streamable full
                      -- Independent copy per the retention rule
                      -- above (the suffix is tiny, 'full' is not).
                      scRetain = setBuffered (BS.copy retainBytes) sc'
                      scAdv = case dir of
                        DirDecrypt
                          | isEcbMech -> setChainIv (Just BS.empty) scRetain
                          | otherwise -> setChainIv (Just (lastBlock streamBytes)) scRetain
                        DirEncrypt
                          | isEcbMech -> setChainIv (Just BS.empty) scRetain
                          | otherwise -> scRetain
                  in ( insertOp (mkActiveCipher dir (setDualLink Nothing scAdv) spec) ops
                     , st'
                     , StepOutcome CKR_OK
                         [FxCipher dir (commonMech sc) (commonKey sc)
                           (effectParamsFor sc) streamBytes]
                         Nothing
                         ["cipher update streams " ++ show streamable
                           ++ " bytes (" ++ show (BS.length retainBytes)
                           ++ " retained)"] [] Nothing
                     )

-- | Plan a cipher one-shot over the full input. Allowed only before
-- any update. One-shot denies terminate the slot (spec: every error
-- other than BUFFER_TOO_SMALL terminates); a re-init, not a final,
-- follows a denied one-shot. A planned one-shot drops the slot's
-- combined link (a one-shot feeds no peer).
planCipherOneShot
  :: SessionOps -> SessionState -> SlotKind -> String -> ByteString
  -> (SessionOps, SessionState, StepOutcome)
planCipherOneShot ops st kind _name input = case withCipherSlot ops kind of
  Left d -> (ops, st, denyOutcome d)
  Right (dir, sc, spec) -> case stagedOf sc of
    Just _ -> (ops, st, denyOutcome (mkDeny CKR_OPERATION_NOT_INITIALIZED
      "cipher operation is finalized; retry the staged output instead"))
    Nothing
      | not (BS.null (bufferedOf sc)) || hasStreamed sc ->
          (removeSingle kind ops, st, denyOutcome (mkDeny CKR_OPERATION_ACTIVE
            "multipart input already buffered or streamed; re-init to continue"))
      | otherwise -> case gateDataCall st sc of
          GateDeny d ->
            (removeSingle kind ops, st, denyOutcome d)
          GateOk st' sc' -> case dir of
            DirEncrypt -> case encryptInput (commonMech sc') spec input of
              Left d -> (removeSingle kind ops, st', denyOutcome d)
              Right padded -> runOneShot ops st' kind dir sc' spec input padded
            DirDecrypt -> runOneShot ops st' kind dir sc' spec input input
  where
    runOneShot o s k d sc' spec raw effectInput =
      case validateCipherIn sc' raw of
        Left deny -> (removeSingle k o, s, denyOutcome deny)
        Right joined ->
          let sc'' = setBuffered joined sc'
          in ( insertOp (mkActiveCipher d (setDualLink Nothing sc'') spec) o
          , s
          , StepOutcome CKR_OK
              [FxCipher d (commonMech sc'') (commonKey sc'') (commonParams sc'') effectInput]
              Nothing
              ["cipher one-shot planned over " ++ show (BS.length raw) ++ " bytes"] [] Nothing
          )

-- | Plan a cipher final: one effect over the buffered input (padded
-- first for encrypt). The buffer is retained until the finisher runs.
-- Single-part-only rows (raw PKCS#1 v1.5) refuse multipart finals
-- outright ('CKR_MECHANISM_INVALID', like updates): the refusal
-- precedes the auth gate and terminates the slot, while staged
-- slots keep their retry refusal.
planCipherFinal
  :: SessionOps -> SessionState -> SlotKind -> String
  -> (SessionOps, SessionState, StepOutcome)
planCipherFinal ops st kind _name = case withCipherSlot ops kind of
  Left d -> (ops, st, denyOutcome d)
  Right (dir, sc, spec) -> case (stagedOf sc, isRsaPkcsCipherMech (commonMech sc)) of
    (Just _, _) -> (ops, st, denyOutcome (mkDeny CKR_OPERATION_NOT_INITIALIZED
      "cipher operation is finalized; retry the staged output instead"))
    (Nothing, True) ->
      ( removeSingle kind ops
      , st
      , denyOutcome (mkDeny CKR_MECHANISM_INVALID
          "single-part cipher mechanism takes no multipart final")
      )
    (Nothing, False) -> case gateDataCall st sc of
      GateDeny d ->
        (removeSingle kind ops, st, denyOutcome d)
      GateOk st' sc0 ->
       let -- The updates of a stream cipher gave everything out.
           sc' | isJust (streamModeOf (commonMech sc0)) = setBuffered BS.empty sc0
               | otherwise = sc0
       in case dir of
        DirEncrypt -> case encryptInput (commonMech sc') spec (bufferedOf sc') of
          Left d -> (removeSingle kind ops, st', denyOutcome d)
          Right padded ->
            ( insertOp (mkActiveCipher dir sc' spec) ops
            , st'
            , StepOutcome CKR_OK
                [FxCipher dir (commonMech sc') (commonKey sc') (finalParamsFor sc') padded]
                Nothing
                ["cipher final planned over "
                  ++ show (BS.length (bufferedOf sc')) ++ " bytes"] [] Nothing
            )
        DirDecrypt ->
          ( insertOp (mkActiveCipher dir sc' spec) ops
          , st'
          , StepOutcome CKR_OK
              [FxCipher dir (commonMech sc') (commonKey sc') (finalParamsFor sc') (bufferedOf sc')]
              Nothing
              ["cipher final planned over "
                ++ show (BS.length (bufferedOf sc')) ++ " bytes"] [] Nothing
          )

-- | A cipher-final-pinned staged retry ('planRetryable'):
-- single-part-only rows (raw PKCS#1 v1.5) refuse a final recall
-- with 'CKR_MECHANISM_INVALID' (the update/final code) and, like
-- every other erroring final, terminate the operation; a final on
-- one-shot-staged output refuses 'CKR_OPERATION_NOT_INITIALIZED'
-- and terminates the same way (the staged output goes with it;
-- the proper one-shot recall is not a final and still drains
-- through 'retryStaged'); every other slot retries through
-- 'retryStaged' exactly as before. (The generic pre-hash
-- 'retrySignFinal' precedent.)
retryCipherFinal :: SlotKind -> SessionOps -> OutputIntent -> (SessionOps, StepOutcome)
retryCipherFinal kind ops intent = case withCipherSlot ops kind of
  Right (_, sc, _) | isRsaPkcsCipherMech (commonMech sc) ->
    (removeSingle kind ops, denyOutcome (mkDeny CKR_MECHANISM_INVALID
      "single-part cipher mechanism takes no multipart final"))
  Right (_, sc, _) | stagedFromOneShot sc ->
    (removeSingle kind ops, denyOutcome (mkDeny CKR_OPERATION_NOT_INITIALIZED
      "cipher final answers a multipart, not a staged one-shot"))
  _ -> retryStaged ops kind intent

-- | Drop a decrypt final's link to its combined peer (digest or
-- verify) WITHOUT feeding the peer. PKCS #11 v3.0 section 5.17.2
-- (section 5.17.4 for verify) links the operations only through the
-- combined update call: the decrypt final feeds nothing, and the
-- caller passes the recovered tail through an explicit peer
-- update before the peer final. An auto-feed here would feed a
-- spec-compliant caller's tail twice (wrong digest, CKR_OK).
-- Encrypt finals and unlinked slots pass through untouched.
-- Releases nothing: nothing is fed, so no peer bound can be
-- violated and no peer state changes.
feedDualTail
  :: SessionOps -> CipherDir -> SlotCommon -> ByteString
  -> (SessionOps, SlotCommon, [ResourceRelease])
feedDualTail ops dir sc _tail
  | dir /= DirDecrypt = (ops, sc, [])
  | otherwise = (ops, setDualLink Nothing sc, [])

-- | Finish a planned cipher final or one-shot. Encrypt stages the
-- driver bytes; decrypt strips padding (padded) or checks alignment
-- (unpadded). A linked decrypt final drops its combined peer link
-- without feeding the peer ('feedDualTail'): section 5.17.2/section 5.17.4
-- leave the recovered tail to an explicit peer update. Corrupt
-- pads, ragged answers, verdict-shaped results, and crypto
-- failures all terminate the slot.
finishCipher
  :: FunctionId -> SessionOps -> SlotKind -> String -> CryptoResult -> OutputIntent
  -> (SessionOps, StepOutcome)
finishCipher fid ops kind name result intent = case withCipherSlot ops kind of
  Left d -> (ops, denyOutcome d)
  Right (dir, sc, spec) -> case stagedOf sc of
    Just _ -> (ops, denyOutcome (mkDeny CKR_GENERAL_ERROR
      "cipher output already staged; use retry"))
    Nothing ->
      let stageRaw bytes =
            let (opsFed, scFed, rel) = feedDualTail ops dir sc bytes
                (staged, plan, freed) = stageBytes name bytes intent
            in if freed
              then (removeSingle kind opsFed
                   , StepOutcome CKR_OK [] (Just plan) ["cipher step complete"] rel Nothing)
              else ( insertOp
                       (mkActiveCipher dir (setStaged staged scFed) spec) opsFed
                   , StepOutcome CKR_BUFFER_TOO_SMALL [] (Just plan)
                       ["cipher output staged; retry with the reported length"] rel Nothing)
      in case result of
        GotBytes raw -> case dir of
          DirEncrypt -> stageRaw raw
          DirDecrypt
            | isUnframedCipher (commonMech sc) -> stageRaw raw
            | isAesStreamMech (commonMech sc) -> stageRaw raw
            | isDesStreamMech (commonMech sc) -> stageRaw raw
            | isAesWrapMech (commonMech sc) -> stageRaw raw
            | isCtsMech (commonMech sc)
            , BS.length raw >= csBlock spec -> stageRaw raw
            | isCtsMech (commonMech sc) ->
                ( removeSingle kind ops
                , denyOutcome (mkDeny CKR_ENCRYPTED_DATA_LEN_RANGE
                    "cts decrypt answer is shorter than one block")
                )
            | isXtsMech (commonMech sc)
            , BS.length raw >= 16 -> stageRaw raw
            | isXtsMech (commonMech sc) ->
                ( removeSingle kind ops
                , denyOutcome (mkDeny CKR_ENCRYPTED_DATA_LEN_RANGE
                    "xts decrypt answer is shorter than one block")
                )
            | csPad spec -> case pkcs7Unpad (csBlock spec) raw of
                Just plain -> stageRaw plain
                Nothing ->
                  ( removeSingle kind ops
                  , denyOutcome (mkDeny CKR_ENCRYPTED_DATA_INVALID
                      "decrypt padding check failed")
                  )
            -- Totality guard, as in 'encryptInput': refuse a corrupt
            -- width instead of dividing by zero.
            | csBlock spec <= 0 ->
                ( removeSingle kind ops
                , denyOutcome (mkDeny CKR_GENERAL_ERROR
                    "cipher block width out of range")
                )
            | BS.length raw `mod` csBlock spec == 0 -> stageRaw raw
            | otherwise ->
                ( removeSingle kind ops
                , denyOutcome (mkDeny CKR_ENCRYPTED_DATA_LEN_RANGE
                    "unpadded decrypt answer is not block-aligned")
                )
        GotValid _ ->
          ( removeSingle kind ops
          , denyOutcome (mkDeny CKR_GENERAL_ERROR
              "driver answered a cipher step with a verdict"))
        GotResource _ ->
          ( removeSingle kind ops
          , denyOutcome (mkDeny CKR_GENERAL_ERROR
              "driver answered a cipher step with a resource"))
        -- Unreachable via 'toCrypto' (which never produces
        -- 'GotUnit'); loud failure if the driver protocol is ever
        -- violated.
        GotUnit ->
          ( removeSingle kind ops
          , denyOutcome (mkDeny CKR_GENERAL_ERROR
              "driver answered a cipher step with a feed unit"))
        GotCryptoError err ->
          ( removeSingle kind ops
          , denyOutcome (mkDeny (interpretError fid (TyCrypto err))
              ("cipher crypto failed: " ++ show err)))

-- | Take the answer of a stream cipher update, which covers the open
-- block again: what the caller gets, and the slot at the new position.
-- Everything kept is a copy, never a view of the whole part.
advanceStream
  :: (StreamMode, Int) -> CipherDir -> SlotCommon -> ByteString
  -> Either String (SlotCommon, ByteString)
advanceStream (mode, width) dir sc raw
  | BS.length raw /= BS.length input =
      Left "stream cipher answer has another length than its input"
  | whole == 0 = Right (keep sc, out)
  -- Forced: an unevaluated chain would hold the whole part.
  | Just !chain <- next = Right (keep (setChainIv (Just chain) sc), out)
  | otherwise = Left "stream cipher position cannot move on"
  where
    input = bufferedOf sc
    params = effectParamsFor sc
    whole = BS.length input - BS.length input `mod` width
    out = BS.drop (openBytesOf sc) raw
    keep = setOpenBytes 0 . setBuffered (BS.copy (BS.drop whole input))
    lastOf n = BS.takeEnd n . BS.take whole
    next = case mode of
      StreamCtr -> advanceCtrChain params (whole `div` width)
      StreamChacha -> chachaNextImage params (whole `div` width)
      StreamOfb -> Just (BS.packZipWith xor (lastOf width input) (lastOf width raw))
      -- The register holds the last bytes of ciphertext, also where
      -- the feedback is narrower than the register.
      StreamCfb ->
        let register = BS.length params
            cipherText = if dir == DirEncrypt then raw else input
        in Just (BS.copy (BS.takeEnd register
             (params <> lastOf register cipherText)))

-- | Finish a planned cipher update: write the streamed chunk through
-- the output intent and advance the encrypt chaining value from
-- the answer (CBC: the ciphertext tail; decrypt chaining and the ECB
-- marker advance at plan time, when their inputs are known; stream
-- ciphers: 'advanceStream'). The
-- slot stays open with the retained suffix. Anything unexpected -
-- a verdict, a resource, a short answer, an over-cap answer, a
-- null intent (queries never execute) - terminates the slot
-- instead of releasing bytes.
finishCipherUpdate
  :: FunctionId -> SessionOps -> SlotKind -> String -> CryptoResult -> OutputIntent
  -> (SessionOps, StepOutcome)
finishCipherUpdate fid ops kind name result intent = case withCipherSlot ops kind of
  Left d -> (ops, denyOutcome d)
  Right (dir, sc, spec) -> case stagedOf sc of
    Just _ -> (ops, denyOutcome (mkDeny CKR_GENERAL_ERROR
      "cipher output already staged; use retry"))
    Nothing ->
      let block = csBlock spec
          isEcbMech =
            maybe False ((== 0) . crIvBytes) (cipherRecipeFor (commonMech sc))
          advance raw
            | Just mode <- streamModeOf (commonMech sc) =
                advanceStream mode dir sc raw
            | dir == DirDecrypt || isEcbMech = Right (sc, raw)
            | BS.length raw < block || block <= 0 =
                Left "cipher update answer shorter than one block"
            -- The CBC tail is 16 bytes of a potentially 16 MiB
            -- answer and is retained in the slot, so it must be
            -- an independent copy: a slice would keep the whole
            -- answer alive behind a 16-byte retention price (async
            -- snapshots pin slot state). Same retention rule as
            -- the plan-time 'lastBlock' copy above.
            | otherwise = Right (setChainIv
                (Just (BS.copy (BS.drop (BS.length raw - block) raw))) sc, raw)
      in case result of
        GotBytes raw -> case advance raw of
          Left why ->
            (removeSingle kind ops, denyOutcome (mkDeny CKR_GENERAL_ERROR why))
          Right (scAdv, out) ->
            let (_, plan) = planOneShot (OpLive (Consumption 0)) name out intent
            in case opCode plan of
              CKR_OK ->
                ( insertOp (mkActiveCipher dir scAdv spec) ops
                , StepOutcome CKR_OK [] (Just plan)
                    ["cipher update streamed " ++ show (BS.length out)
                      ++ " bytes"] [] Nothing
                )
              _ -> (removeSingle kind ops, denyOutcome (mkDeny CKR_GENERAL_ERROR
                "cipher update answer exceeds the checked output cap"))
        GotCryptoError err ->
          ( removeSingle kind ops
          , denyOutcome (mkDeny (interpretError fid (TyCrypto err))
              ("cipher update crypto failed: " ++ show err)))
        _ ->
          ( removeSingle kind ops
          , denyOutcome (mkDeny CKR_GENERAL_ERROR
              "driver answered a cipher update with a non-bytes result"))
