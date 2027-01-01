{- | Standard surface: encrypt, decrypt, dual updates, random.

Split from 'Haskoki.FFI.Standard'; behaviour unchanged.
-}
{-# LANGUAGE ForeignFunctionInterface #-}
{-# LANGUAGE OverloadedStrings #-}

module Haskoki.FFI.Standard.Cipher
  ( haskokiStdDecrypt
  , haskokiStdDecryptFinal
  , haskokiStdDecryptInit
  , haskokiStdDecryptUpdate
  , haskokiStdEncrypt
  , haskokiStdEncryptFinal
  , haskokiStdEncryptInit
  , haskokiStdEncryptUpdate
  , haskokiStdGenerateRandom
  , runCryptoUpdateBuffered
  , runCryptoUpdateQuery
  ) where

import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import qualified Data.ByteString.Unsafe as BSU
import Data.Maybe ( isJust, isNothing)
import Data.Word ( Word64, Word8)
import Foreign.C.Types ( CULong (..))
import Foreign.Ptr ( Ptr, castPtr, nullPtr)
import Foreign.StablePtr
  ( StablePtr
  )
import Foreign.Marshal.Utils (copyBytes)
import Foreign.Storable ( peek)

import Haskoki.FFI.Guards (rvOf)
import Haskoki.Engine.Backend
  ( BackendError (..)
  , CryptoBackend (..)
  , EngineResult (..)
  , generateRandomMaxBytes
  , seedRandomMaxBytes
  )
import Haskoki.FFI.Decode (DecodeError (..), decodeInputBytes)
import Haskoki.FFI.Encode
  ( encodeLength
  )
import Haskoki.Model
  ( Model (..)
  , SessionState (..)
  , lookupSession
  )
import Haskoki.Operation
  ( commonMech
  , SessionOps
  , SlotKind (..)
  , activeCipher
  , activeDigest
  , activeSign
  , activeVerify
  , commonOf
  , dualLinkOf
  , insertOp
  , lookupSingle
  , setCommon
  , setDualLink
  , signatureOf
  , slotLinkFresh
  , stagedOf
  )
import Haskoki.Operation.Cipher (cipherUpdateLength)
import Haskoki.Recipe.MuGen (muRecipeFor)
import Haskoki.Outcome
  ( DeltaOp (..)
  , EffectRequest (..)
  , NativeOutput (..)
  , PlanResult (..)
  , PreparedCommit (..)
  , Rejection (..)
  , StateDelta (..)
  )
import Haskoki.Request
  ( FunctionId (..)
  , InitFunction (..)
  , OutputIntent (..)
  , OutputRegion (..)
  , Request (..)
  )
import Haskoki.Runtime.Lifecycle
  ( envRules
  , snapshotModel
  )
import Haskoki.Transition ( planCall)
import Haskoki.Types
  ( Pkcs11Version (..)
  , ReturnCode (..)
  , SessionId (..)
  )


import Haskoki.FFI.Standard.Instance
import Haskoki.FFI.Standard.Sign
import Haskoki.FFI.Standard.Publish
import Haskoki.FFI.Standard.Crypto

-- ---------------------------------------------------------------------------
-- encrypt/decrypt
-- ---------------------------------------------------------------------------

foreign export ccall "haskoki_std_encrypt_init" haskokiStdEncryptInit
  :: StablePtr StdInstance -> CULong -> CULong -> Ptr Word8 -> CULong -> CULong
  -> IO CULong
foreign export ccall "haskoki_std_encrypt" haskokiStdEncrypt
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8
  -> Ptr CULong -> IO CULong
foreign export ccall "haskoki_std_encrypt_update" haskokiStdEncryptUpdate
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8
  -> Ptr CULong -> IO CULong
foreign export ccall "haskoki_std_encrypt_final" haskokiStdEncryptFinal
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> Ptr CULong -> IO CULong
foreign export ccall "haskoki_std_decrypt_init" haskokiStdDecryptInit
  :: StablePtr StdInstance -> CULong -> CULong -> Ptr Word8 -> CULong -> CULong
  -> IO CULong
foreign export ccall "haskoki_std_decrypt" haskokiStdDecrypt
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8
  -> Ptr CULong -> IO CULong
foreign export ccall "haskoki_std_decrypt_update" haskokiStdDecryptUpdate
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8
  -> Ptr CULong -> IO CULong
foreign export ccall "haskoki_std_decrypt_final" haskokiStdDecryptFinal
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> Ptr CULong -> IO CULong

-- | Cipher-update dialogue: stream the releasable prefix, or buffer
-- when nothing releases (zero bytes out). A short buffer refuses
-- with the re-derived streamable length; the planner changed no
-- state, so the caller repeats the same part with room.
runCryptoUpdateBuffered
  :: StdInstance -> SessionId -> SlotKind -> FunctionId -> ByteString -> String
  -> Ptr Word8 -> Ptr CULong -> Word64 -> IO CULong
runCryptoUpdateBuffered inst sid kind func input regionName pOut pLen cap = do
  m <- snapshotModel (siEnv inst)
  let req = Request Pkcs11_3_2 func (Just sid) Nothing input
        [RegionBytes regionName (IntentBuffer cap)]
  epc <- runCryptoPlan inst m req
  case epc of
    Left rv
      | rv == ckrBufferTooSmall -> reportUpdateShortLength inst sid kind input pLen
      | otherwise -> usdtNonTerminalRV inst m sid kind func Nothing rv
    Right pc
      | pcCode pc == CKR_OK && null (pcOutputs pc) -> do
          _ <- encodeLength pLen 0
          pure ckrOk
      | otherwise ->
          encodeCryptoCommit inst sid kind func m EncodeUpdate Nothing
            pOut pLen cap pc

-- | Report an update short-buffer length: re-derive the planner's
-- own split from the live slot (the SMALL rejection changed no
-- state, so the slot still holds the pre-call buffer).
reportUpdateShortLength
  :: StdInstance -> SessionId -> SlotKind -> ByteString -> Ptr CULong -> IO CULong
reportUpdateShortLength inst sid kind part pLen = do
  m <- snapshotModel (siEnv inst)
  case updateLength m sid kind part of
    Just n -> encodeLength pLen (fromIntegral n) >> pure ckrBufferTooSmall
    Nothing -> pure ckrGeneralError

-- | What an update with this part gives out from the live slot.
updateLength :: Model -> SessionId -> SlotKind -> ByteString -> Maybe Int
updateLength m sid kind part = do
  st <- lookupSession m sid
  (dir, sc, spec) <- lookupSingle (ssOps st) kind >>= activeCipher
  pure (cipherUpdateLength sc spec dir (BS.length part))

-- | Update size-query dialogue: dry-run the planner and report the
-- streamable length WITHOUT committing or executing anything (no
-- append, no gate spend, no crypto). Rejections (missing slot,
-- bound violation) publish and report exactly as the real call.
runCryptoUpdateQuery
  :: StdInstance -> SessionId -> SlotKind -> FunctionId -> ByteString -> String
  -> Ptr CULong -> IO CULong
runCryptoUpdateQuery inst sid kind func input regionName pLen = do
  m <- snapshotModel (siEnv inst)
  let req = Request Pkcs11_3_2 func (Just sid) Nothing input
        [RegionBytes regionName IntentNull]
  case planCall (envRules (siEnv inst)) m req of
    Reject rej -> do
      publishRejection inst rej
      usdtNonTerminalRV inst m sid kind func Nothing (rvOf (rejCode rej))
    Immediate _ -> do
      _ <- encodeLength pLen 0
      pure ckrOk
    Execute _ (EffectCrypto _) -> case updateLength m sid kind input of
      Just n -> encodeLength pLen (fromIntegral n) >> pure ckrOk
      Nothing -> pure ckrGeneralError

-- | Initialize an encrypt operation over one key.
haskokiStdEncryptInit
  :: StablePtr StdInstance -> CULong -> CULong -> Ptr Word8 -> CULong -> CULong
  -> IO CULong
haskokiStdEncryptInit ctx h mech pParams paramsLen key =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid ->
    runKeyedInitParams inst sid InitEncrypt mech pParams paramsLen key

-- | Encrypt one-shot (size-query and short-buffer recall per the
-- shared dialogue).
haskokiStdEncrypt
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8
  -> Ptr CULong -> IO CULong
haskokiStdEncrypt ctx h pData (CULong dataLen) pOut pLen =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid ->
    if pLen == nullPtr
      then refuseArgsTerminate inst sid SlotEncrypt
      else do
        eInput <- decodeInputBytes pData dataLen
        case eInput of
          Left _ -> refuseArgsTerminate inst sid SlotEncrypt
          Right input
            | pOut == nullPtr -> runCryptoQuery inst sid SlotEncrypt F_Encrypt
                input "encrypt" pLen
            | otherwise -> do
                CULong cap <- peek pLen
                runCryptoBuffered inst sid SlotEncrypt F_Encrypt input "encrypt"
                  pOut pLen cap

-- | Encrypt multipart update (streams releasable blocks; retains
-- the suffix; short buffers refuse without consuming).
haskokiStdEncryptUpdate
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8
  -> Ptr CULong -> IO CULong
haskokiStdEncryptUpdate ctx h pPart (CULong partLen) pOut pLen =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid ->
    if pLen == nullPtr
      then refuseArgsTerminate inst sid SlotEncrypt
      else do
        eInput <- decodeInputBytes pPart partLen
        case eInput of
          Left _ -> refuseArgsTerminate inst sid SlotEncrypt
          Right input
            | pOut == nullPtr -> runCryptoUpdateQuery inst sid SlotEncrypt
                F_EncryptUpdate input "encrypt" pLen
            | otherwise -> do
                CULong cap <- peek pLen
                runCryptoUpdateBuffered inst sid SlotEncrypt F_EncryptUpdate
                  input "encrypt" pOut pLen cap

-- | Encrypt final (size-query and short-buffer recall per the
-- shared dialogue).
haskokiStdEncryptFinal
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> Ptr CULong -> IO CULong
haskokiStdEncryptFinal ctx h pOut pLen =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid ->
    if pLen == nullPtr
      then refuseArgsTerminate inst sid SlotEncrypt
      else
        if pOut == nullPtr
          then runCryptoQuery inst sid SlotEncrypt F_EncryptFinal BS.empty
            "encrypt" pLen
          else do
            CULong cap <- peek pLen
            runCryptoBuffered inst sid SlotEncrypt F_EncryptFinal BS.empty
              "encrypt" pOut pLen cap

-- | Initialize a decrypt operation over one key.
haskokiStdDecryptInit
  :: StablePtr StdInstance -> CULong -> CULong -> Ptr Word8 -> CULong -> CULong
  -> IO CULong
haskokiStdDecryptInit ctx h mech pParams paramsLen key =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid ->
    runKeyedInitParams inst sid InitDecrypt mech pParams paramsLen key

-- | Decrypt one-shot (size-query and short-buffer recall per the
-- shared dialogue).
haskokiStdDecrypt
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8
  -> Ptr CULong -> IO CULong
haskokiStdDecrypt ctx h pData (CULong dataLen) pOut pLen =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid ->
    if pLen == nullPtr
      then refuseArgsTerminate inst sid SlotDecrypt
      else do
        eInput <- decodeInputBytes pData dataLen
        case eInput of
          Left _ -> refuseArgsTerminate inst sid SlotDecrypt
          Right input
            | pOut == nullPtr -> runCryptoQuery inst sid SlotDecrypt F_Decrypt
                input "decrypt" pLen
            | otherwise -> do
                CULong cap <- peek pLen
                runCryptoBuffered inst sid SlotDecrypt F_Decrypt input "decrypt"
                  pOut pLen cap

-- | Decrypt multipart update (streams releasable blocks; retains
-- the suffix; short buffers refuse without consuming).
haskokiStdDecryptUpdate
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8
  -> Ptr CULong -> IO CULong
haskokiStdDecryptUpdate ctx h pPart (CULong partLen) pOut pLen =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid ->
    if pLen == nullPtr
      then refuseArgsTerminate inst sid SlotDecrypt
      else do
        eInput <- decodeInputBytes pPart partLen
        case eInput of
          Left _ -> refuseArgsTerminate inst sid SlotDecrypt
          Right input
            | pOut == nullPtr -> runCryptoUpdateQuery inst sid SlotDecrypt
                F_DecryptUpdate input "decrypt" pLen
            | otherwise -> do
                CULong cap <- peek pLen
                runCryptoUpdateBuffered inst sid SlotDecrypt F_DecryptUpdate
                  input "decrypt" pOut pLen cap

-- | Decrypt final (size-query and short-buffer recall per the
-- shared dialogue).
haskokiStdDecryptFinal
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> Ptr CULong -> IO CULong
haskokiStdDecryptFinal ctx h pOut pLen =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid ->
    if pLen == nullPtr
      then refuseArgsTerminate inst sid SlotDecrypt
      else
        if pOut == nullPtr
          then runCryptoQuery inst sid SlotDecrypt F_DecryptFinal BS.empty
            "decrypt" pLen
          else do
            CULong cap <- peek pLen
            runCryptoBuffered inst sid SlotDecrypt F_DecryptFinal BS.empty
              "decrypt" pOut pLen cap

-- ---------------------------------------------------------------------------
-- dual updates
-- ---------------------------------------------------------------------------

foreign export ccall "haskoki_std_dual_digest_encrypt" haskokiStdDualDigestEncrypt
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8
  -> Ptr CULong -> IO CULong
foreign export ccall "haskoki_std_dual_decrypt_digest" haskokiStdDualDecryptDigest
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8
  -> Ptr CULong -> IO CULong
foreign export ccall "haskoki_std_dual_sign_encrypt" haskokiStdDualSignEncrypt
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8
  -> Ptr CULong -> IO CULong
foreign export ccall "haskoki_std_dual_decrypt_verify" haskokiStdDualDecryptVerify
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8
  -> Ptr CULong -> IO CULong

-- | Refuse a dual data call with ARGS_BAD after terminating both
-- sides (a malformed dual call ends the joint step on both slots).
-- Staged bytes dying on either side get their abandoned end from
-- 'terminateSlot' itself, which flushes.
refuseDualArgsTerminate :: StdInstance -> SessionId -> SlotKind -> SlotKind -> IO CULong
refuseDualArgsTerminate inst sid ka kb =
  terminateSlot inst sid ka >> terminateSlot inst sid kb >> pure ckrArgsBad

-- | 'refuseDualArgsTerminate' with the decoded-input code: both
-- sides still terminate, but an overlong input reports the length
-- code that names it.
refuseDualDecodeTerminate
  :: StdInstance -> SessionId -> SlotKind -> SlotKind -> ReturnCode -> DecodeError
  -> IO CULong
refuseDualDecodeTerminate inst sid ka kb tooLarge err =
  terminateSlot inst sid ka >> terminateSlot inst sid kb
    >> pure (rvOf (decodeFailureRv tooLarge err))

-- | The cipher output bytes of an update commit: exactly the one
-- byte region updates emit (nothing buffered yields no regions).
-- Anything else is an internal mismatch the caller reports loudly.
dualCipherBytes :: [NativeOutput] -> Maybe ByteString
dualCipherBytes [] = Just BS.empty
dualCipherBytes [NativeOutput (RegionBytes _ _) bs] = Just bs
dualCipherBytes _ = Nothing

-- | Run the digest/sign/verify side of a dual update over its input
-- (the caller's part for encrypt direction, the cipher output for
-- decrypt direction). Silent dialogue: the side produces no bytes.
runDualPeer :: StdInstance -> SessionId -> FunctionId -> ByteString -> IO CULong
runDualPeer inst sid func input = do
  m <- snapshotModel (siEnv inst)
  let req = Request Pkcs11_3_2 func (Just sid) Nothing input []
  epc <- runCryptoPlan inst m req
  encodeSilent epc

-- | Whether a decrypt-dual update may link its cipher slot to
-- its peer slot: the link continues (a previous combined update
-- linked THIS pair - the kind must match, so a decrypt-verify
-- flow never continues onto a digest peer), or both slots are
-- byte-fresh (a new combined flow). Checked BEFORE the cipher
-- plan runs (the plan drops the link); the set lands after cipher
-- success, before the peer runs. A broken link (separate cipher
-- activity cleared it while the peer holds combined bytes) never
-- re-forms, so the peer's stream-vs-buffer accumulation choice
-- can never flip mid-flow (the decrypt final itself feeds
-- nothing per section 5.17.2/section 5.17.4).
dualLinkAuth :: SessionOps -> SlotKind -> SlotKind -> Bool
dualLinkAuth ops cKind dKind =
  case (lookupSingle ops cKind, lookupSingle ops dKind) of
    (Just cActive, Just dActive) ->
      dualLinkOf (commonOf cActive) == Just dKind
        || (slotLinkFresh (commonOf cActive) && slotLinkFresh (commonOf dActive))
    _ -> False

-- | Establish the decrypt-dual peer link on the cipher slot. Runs
-- after cipher success and before the peer, so the peer planner
-- observes the link. A failed publication terminates both sides
-- and reports failure: running the peer unlinked would
-- desynchronize the pair (the cipher side proceeds as if the
-- peer buffered this part).
establishDualLink :: StdInstance -> SessionId -> SlotKind -> SlotKind -> IO Bool
establishDualLink inst sid cKind dKind = do
  m <- snapshotModel (siEnv inst)
  case lookupSession m sid of
    Nothing -> pure False
    Just st -> case lookupSingle (ssOps st) cKind of
      Nothing -> pure False
      Just cActive -> do
        let ops' = insertOp
              (setCommon cActive (setDualLink (Just dKind) (commonOf cActive)))
              (ssOps st)
        pr <- publishStd inst (StateDelta [DeltaSetSessionOps sid ops'])
        case pr of
          Left _ -> do
            terminateSlot inst sid cKind
            terminateSlot inst sid dKind
            pure False
          Right () -> pure True

-- | Run the peer side of a linked decrypt-dual update: establish
-- the peer link first (the cipher plan dropped it), then run the
-- peer over its input.
runLinkedPeer
  :: StdInstance -> SessionId -> SlotKind -> SlotKind -> FunctionId
  -> ByteString -> IO CULong
runLinkedPeer inst sid cKind dKind dFunc bytes = do
  ok <- establishDualLink inst sid cKind dKind
  if ok then runDualPeer inst sid dFunc bytes
        else pure ckrGeneralError

-- | Whether the peer side of a dual update may take input: the
-- peer slot must hold a classic multipart operation and be
-- unstaged. A message-only (or otherwise foreign) occupant is
-- not a classic peer, a concluded (staged) peer is not
-- update-eligible, and the external-mu row is never a peer (it
-- buffers: a joint update could advance the cipher and then
-- refuse on the digest buffer bound); refusing here keeps the
-- joint call atomic -- the cipher side never advances ahead of
-- a peer refusal. Checked BEFORE either dialogue touches
-- cipher state.
dualPeerEligible :: SessionOps -> SlotKind -> Bool
dualPeerEligible ops dKind = case lookupSingle ops dKind of
  Just dActive ->
    isNothing (stagedOf (commonOf dActive)) && peerClassic dKind dActive
  Nothing -> False
  where
    peerClassic SlotDigest a =
      isJust (activeDigest a) && isNothing (muRecipeFor (commonMech (commonOf a)))
    peerClassic SlotSign a = isJust (activeSign a)
    peerClassic SlotVerify a = isJust (activeVerify a)
    peerClassic _ _ = False

-- | Whether the cipher side of a dual update may run: the
-- cipher slot must hold a classic cipher operation (its
-- direction is fixed by the slot). A message-only occupant
-- refuses like a missing cipher -- OPERATION_NOT_INITIALIZED
-- with no state change -- instead of running the cipher plan
-- into its foreign-operation denial. Checked BEFORE either
-- dialogue runs, together with 'dualPeerEligible'.
dualCipherEligible :: SessionOps -> SlotKind -> Bool
dualCipherEligible ops cKind = case lookupSingle ops cKind of
  Just cActive -> isJust (activeCipher cActive)
  Nothing -> False

-- | Whether a dual update may run on this slot pair: both
-- sides must hold classic multipart operations (and the peer
-- must be unstaged). Checked BEFORE either dialogue runs, so
-- a foreign occupant refuses exactly like a missing
-- operation.
dualPairEligible :: SessionOps -> SlotKind -> SlotKind -> Bool
dualPairEligible ops cKind dKind =
  dualCipherEligible ops cKind && dualPeerEligible ops dKind

-- | Dual-update dialogue: both slots must hold classic multipart
-- operations ('dualPairEligible') or the call refuses
-- OPERATION_NOT_INITIALIZED with no state change. The peer must
-- also be unstaged: a concluded peer refuses before the cipher
-- side runs. The cipher side runs
-- first (its short-buffer refusal changes no state, so the caller
-- repeats the same part with room); its output encodes to the
-- caller before the peer runs, so delivered bytes always match a
-- successful cipher step exactly as the separate cipher update
-- would deliver them. Each side otherwise behaves exactly as its
-- separate update (same planner, same codes, same state effects),
-- in cipher-first order. Decrypt direction additionally links the
-- cipher slot to the peer slot after cipher success ('dualLinkAuth'
-- pre-check, 'establishDualLink' set), so the decrypt final can
-- complete the peer input with its recovered tail; the peer
-- planner observes the link.
runDualUpdateBuffered
  :: StdInstance -> SessionId -> SlotKind -> FunctionId -> String
  -> SlotKind -> FunctionId -> Bool
  -> ByteString -> Ptr Word8 -> Ptr CULong -> Word64 -> IO CULong
runDualUpdateBuffered inst sid cKind cFunc cRegion dKind dFunc isDecrypt input pOut pLen cap = do
  m <- snapshotModel (siEnv inst)
  case lookupSession m sid of
    Nothing -> pure (rvOf CKR_SESSION_HANDLE_INVALID)
    Just st -> case (lookupSingle (ssOps st) cKind, lookupSingle (ssOps st) dKind) of
      (Just _, Just _) | dualPairEligible (ssOps st) cKind dKind -> do
        let link = isDecrypt && dualLinkAuth (ssOps st) cKind dKind
            runPeer = if link then runLinkedPeer inst sid cKind dKind dFunc
                              else runDualPeer inst sid dFunc
            cReq = Request Pkcs11_3_2 cFunc (Just sid) Nothing input
              [RegionBytes cRegion (IntentBuffer cap)]
        epcC <- runCryptoPlan inst m cReq
        case epcC of
          Left rv
            | rv == ckrBufferTooSmall -> reportUpdateShortLength inst sid cKind input pLen
            | otherwise -> usdtNonTerminalRV inst m sid cKind cFunc Nothing rv
          Right pcC
            | pcCode pcC == CKR_OK && null (pcOutputs pcC) -> do
                _ <- encodeLength pLen 0
                peerRv <- runPeer (if isDecrypt then BS.empty else input)
                usdtNonTerminalRV inst m sid dKind dFunc Nothing peerRv
            | otherwise -> do
                enc <- encodeCryptoCommit inst sid cKind cFunc m
                  EncodeUpdate Nothing pOut pLen cap pcC
                if enc /= ckrOk then pure enc
                else case dualCipherBytes (pcOutputs pcC) of
                  Nothing -> usdtNonTerminalRV inst m sid dKind dFunc Nothing ckrGeneralError
                  Just cBytes -> do
                    peerRv <- runPeer
                      (if isDecrypt then cBytes else input)
                    usdtNonTerminalRV inst m sid dKind dFunc Nothing peerRv
      _ -> usdtNonTerminalRV inst m sid cKind cFunc Nothing
        (rvOf CKR_OPERATION_NOT_INITIALIZED)

-- | Dual size-query dialogue: both sides must hold classic multipart
-- operations with an unstaged peer ('dualPairEligible' -- a query
-- for a call that would refuse is itself a refusal), then the
-- cipher side dry-runs
-- exactly as the separate update query (no commit, no peer
-- append, no gate spend).
runDualUpdateQuery
  :: StdInstance -> SessionId -> SlotKind -> FunctionId -> String
  -> SlotKind -> ByteString -> Ptr CULong -> IO CULong
runDualUpdateQuery inst sid cKind cFunc cRegion dKind input pLen = do
  m <- snapshotModel (siEnv inst)
  case lookupSession m sid of
    Nothing -> usdtNonTerminalRV inst m sid cKind cFunc Nothing
      (rvOf CKR_SESSION_HANDLE_INVALID)
    Just st -> case (lookupSingle (ssOps st) cKind, lookupSingle (ssOps st) dKind) of
      (Just _, Just _) | dualPairEligible (ssOps st) cKind dKind ->
        runCryptoUpdateQuery inst sid cKind cFunc input cRegion pLen
      _ -> usdtNonTerminalRV inst m sid cKind cFunc Nothing
        (rvOf CKR_OPERATION_NOT_INITIALIZED)

-- | Digest+encrypt combined update (digests and encrypts the part).
haskokiStdDualDigestEncrypt
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8
  -> Ptr CULong -> IO CULong
haskokiStdDualDigestEncrypt ctx h pPart (CULong partLen) pOut pLen =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid ->
    if pLen == nullPtr
      then refuseDualArgsTerminate inst sid SlotDigest SlotEncrypt
      else do
        eInput <- decodeInputBytes pPart partLen
        case eInput of
          Left err -> refuseDualDecodeTerminate inst sid SlotDigest SlotEncrypt
            CKR_DATA_LEN_RANGE err
          Right input
            | pOut == nullPtr -> runDualUpdateQuery inst sid SlotEncrypt
                F_EncryptUpdate "encrypt" SlotDigest input pLen
            | otherwise -> do
                CULong cap <- peek pLen
                runDualUpdateBuffered inst sid SlotEncrypt F_EncryptUpdate "encrypt"
                  SlotDigest F_DigestUpdate False input pOut pLen cap

-- | Decrypt+digest combined update (decrypts the part, digests the
-- recovered plaintext).
haskokiStdDualDecryptDigest
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8
  -> Ptr CULong -> IO CULong
haskokiStdDualDecryptDigest ctx h pPart (CULong partLen) pOut pLen =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid ->
    if pLen == nullPtr
      then refuseDualArgsTerminate inst sid SlotDigest SlotDecrypt
      else do
        eInput <- decodeInputBytes pPart partLen
        case eInput of
          Left err -> refuseDualDecodeTerminate inst sid SlotDigest SlotDecrypt
            CKR_ENCRYPTED_DATA_LEN_RANGE err
          Right input
            | pOut == nullPtr -> runDualUpdateQuery inst sid SlotDecrypt
                F_DecryptUpdate "decrypt" SlotDigest input pLen
            | otherwise -> do
                CULong cap <- peek pLen
                runDualUpdateBuffered inst sid SlotDecrypt F_DecryptUpdate "decrypt"
                  SlotDigest F_DigestUpdate True input pOut pLen cap

-- | Sign+encrypt combined update (signs and encrypts the part).
haskokiStdDualSignEncrypt
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8
  -> Ptr CULong -> IO CULong
haskokiStdDualSignEncrypt ctx h pPart (CULong partLen) pOut pLen =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid ->
    if pLen == nullPtr
      then refuseDualArgsTerminate inst sid SlotSign SlotEncrypt
      else do
        eInput <- decodeInputBytes pPart partLen
        case eInput of
          Left err -> refuseDualDecodeTerminate inst sid SlotSign SlotEncrypt
            CKR_DATA_LEN_RANGE err
          Right input
            | pOut == nullPtr -> runDualUpdateQuery inst sid SlotEncrypt
                F_EncryptUpdate "encrypt" SlotSign input pLen
            | otherwise -> do
                CULong cap <- peek pLen
                runDualUpdateBuffered inst sid SlotEncrypt F_EncryptUpdate "encrypt"
                  SlotSign F_SignUpdate False input pOut pLen cap

-- | Decrypt+verify combined update (decrypts the part, verifies the
-- recovered plaintext).
haskokiStdDualDecryptVerify
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8
  -> Ptr CULong -> IO CULong
haskokiStdDualDecryptVerify ctx h pPart (CULong partLen) pOut pLen =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid ->
    if pLen == nullPtr
      then refuseDualArgsTerminate inst sid SlotVerify SlotDecrypt
      else do
        eInput <- decodeInputBytes pPart partLen
        case eInput of
          Left err -> refuseDualDecodeTerminate inst sid SlotVerify SlotDecrypt
            CKR_ENCRYPTED_DATA_LEN_RANGE err
          Right input
            | pOut == nullPtr -> runDualUpdateQuery inst sid SlotDecrypt
                F_DecryptUpdate "decrypt" SlotVerify input pLen
            | otherwise -> do
                CULong cap <- peek pLen
                m <- snapshotModel (siEnv inst)
                -- Either verify form may be the peer.
                let withSignature = isJust $ do
                      st <- lookupSession m sid
                      active <- lookupSingle (ssOps st) SlotVerify
                      signatureOf (commonOf active)
                    peerFunc
                      | withSignature = F_VerifySignatureUpdate
                      | otherwise = F_VerifyUpdate
                runDualUpdateBuffered inst sid SlotDecrypt F_DecryptUpdate "decrypt"
                  SlotVerify peerFunc True input pOut pLen cap

-- ---------------------------------------------------------------------------
-- random
-- ---------------------------------------------------------------------------

foreign export ccall "haskoki_std_generate_random" haskokiStdGenerateRandom
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> IO CULong

-- | Fill the caller buffer with backend random bytes. Session
-- validity is the only model check (no state changes); a zero
-- length is a vacuous OK. Lengths past 'generateRandomMaxBytes'
-- refuse with @DATA_LEN_RANGE@ before any allocation: the backend
-- would otherwise try to materialize the full request (the
-- oracle's 4 GiB probe OOM-killed the process pre-bound).
haskokiStdGenerateRandom
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> IO CULong
haskokiStdGenerateRandom ctx h pOut (CULong len) =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \_ ->
    if pOut == nullPtr
      then pure ckrArgsBad
      else
        if len == 0
          then pure ckrOk
          else
            if len > fromIntegral generateRandomMaxBytes
              then pure (rvOf CKR_DATA_LEN_RANGE)
              else do
                eBs <- randomBytes (siBackend inst) (fromIntegral len)
                case eBs of
                  EngineFail _ -> pure ckrGeneralError
                  EngineOk bs
                    | BS.length bs /= fromIntegral len -> pure ckrGeneralError
                    | otherwise -> do
                        BSU.unsafeUseAsCString bs $ \src ->
                          copyBytes (castPtr pOut) src (fromIntegral len)
                        pure ckrOk

foreign export ccall "haskoki_std_seed_random" haskokiStdSeedRandom
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> IO CULong

-- | Mix caller seed bytes into the backend RNG. Session
-- validity is the only model check (no state changes) and runs
-- FIRST; a zero length is a vacuous OK (NULL allowed); NULL with a
-- nonzero length is ARGS_BAD. Oversize seeds refuse with ARGS_BAD
-- BEFORE the caller buffer is copied (copying first would let one
-- call amplify into gigabytes of allocator pressure); backend bad
-- params stay ARGS_BAD; anything else fails closed as GENERAL_ERROR.
haskokiStdSeedRandom
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> IO CULong
haskokiStdSeedRandom ctx h pSeed (CULong len) =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \_ ->
    if pSeed == nullPtr && len /= 0
      then pure ckrArgsBad
      else
        if len == 0
          then pure ckrOk
          else
            if len > fromIntegral seedRandomMaxBytes
              then pure ckrArgsBad
              else do
                seed <- BS.packCStringLen (castPtr pSeed, fromIntegral len)
                eRes <- seedRandom (siBackend inst) seed
                case eRes of
                  EngineFail (BackendBadParam _ _) -> pure ckrArgsBad
                  EngineFail _ -> pure ckrGeneralError
                  EngineOk () -> pure ckrOk
