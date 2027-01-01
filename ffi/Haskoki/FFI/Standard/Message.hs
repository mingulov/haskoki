{- | Standard surface: message-region engine and message entry points.

Split from 'Haskoki.FFI.Standard'; behaviour unchanged.
-}
{-# LANGUAGE ForeignFunctionInterface #-}
{-# LANGUAGE OverloadedStrings #-}

module Haskoki.FFI.Standard.Message
  ( haskokiStdMessageAbortNext
  , haskokiStdMessageDecrypt
  , haskokiStdMessageDecryptBegin
  , haskokiStdMessageDecryptFinal
  , haskokiStdMessageDecryptInit
  , haskokiStdMessageDecryptNext
  , haskokiStdMessageEncrypt
  , haskokiStdMessageEncryptBegin
  , haskokiStdMessageEncryptFinal
  , haskokiStdMessageEncryptInit
  , haskokiStdMessageEncryptNext
  , haskokiStdMessageSign
  , haskokiStdMessageSignBegin
  , haskokiStdMessageSignFinal
  , haskokiStdMessageSignInit
  , haskokiStdMessageSignNext
  , haskokiStdMessageVerify
  , haskokiStdMessageVerifyBegin
  , haskokiStdMessageVerifyFinal
  , haskokiStdMessageVerifyInit
  , haskokiStdMessageVerifyNext
  , pokeBytes
  , withAeadParams
  ) where

import Control.Monad ( mfilter, when)
import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import qualified Data.ByteString.Unsafe as BSU
import qualified Data.Map.Strict as Map
import Data.Maybe ( fromMaybe, isJust)
import Data.Word ( Word64, Word8)
import Foreign.C.Types ( CULong (..))
import Foreign.Ptr ( Ptr, castPtr, nullPtr, plusPtr)
import Foreign.StablePtr
  ( StablePtr
  )
import Foreign.Marshal.Alloc (alloca, allocaBytes)
import Foreign.Marshal.Utils (copyBytes)
import Foreign.Storable ( peek, poke)

import Haskoki.FFI.CShared (operationOfCode)
import Haskoki.FFI.Guards (rvOf)
import Haskoki.Engine.Backend
  ( DigestAlg (..)
  , CryptoBackend (..)
  , EngineResult (..)
  )
import Haskoki.FFI.Decode ( decodeInputBytes, maxInputBytes)
import Haskoki.FFI.Encode
  ( encodeLength
  )
import Haskoki.FFI.NativeParams (normalizeMechParams)
import Haskoki.FFI.MessageParams
  ( decodeMessageInitFrame
  , decodeMessageBeginFrame
  , decodeMessageCipherFrame
  , decodeMessageSignFrame
  , decodeMessageVerifyFrame
  , decodeMessageCipherNextFrame
  , decodeMessageSignNextFrame
  , decodeMessageVerifyNextFrame
  , AeadCall (..)
  , AeadUse (..)
  , CounterUse (..)
  , MsgParamError (MsgInitBare)
  , readAeadParams
  , NoIv (..)
  )
import Haskoki.Model
  ( Model (..)
  , SessionState (..)
  , lookupSession
  )
import Haskoki.Operation
  ( commonKey
  , commonMech
  , MsgFamily (..)
  , MsgState (..)
  , SlotKind (..)
  , StagedOutput (..)
  , msgFamilyKind
  , stagedOf
  , functionCName
  )
import Haskoki.Operation.Codec ( decodeMsgNext, encodeMsgBegin, encodeMsgNext, encodeMsgOneShot)
import Haskoki.Operation.Message (MsgBegin (..), MsgNext (..), MsgOneShot (..), aeadMessageLength, lookupMessage, messageTooLong)
import Haskoki.Recipe.MessageAead ( IvState (ivsLast), isMessageAead)
import Haskoki.Operation.KeyManagement
  ( keyBytesOf
  )
import Haskoki.Outcome
  ( PlanResult (..)
  , PreparedCommit (..)
  )
import Haskoki.Registry
  ( MechanismId (..)
  , Operation (..)
  )
import Haskoki.Request
  ( FunctionId (..)
  , OutputIntent (..)
  , OutputRegion (..)
  , Request (..)
  )
import Haskoki.Runtime.Lifecycle
  ( emitEnvGeneralError
  , envRules
  , snapshotModel
  )
import Haskoki.Runtime.Usdt ( OpMode (..), usdtSlotStaged)
import Haskoki.Transition (AbortInput (..), planCall, planMessageAbort)
import Haskoki.Types
  ( ExternalHandle (..)
  , Pkcs11Version (..)
  , ReturnCode (..)
  , SessionId (..)
  )


import Haskoki.FFI.Standard.Instance
import Haskoki.FFI.Standard.Crypto
import Haskoki.FFI.Standard.Pure

messageRegion :: MsgFamily -> String
messageRegion MsgEncrypt = "message-encrypt"
messageRegion MsgDecrypt = "message-decrypt"
messageRegion MsgSign = "message-sign"
messageRegion MsgVerify = "message-verify"

matchingMessageLength :: MsgFamily -> Model -> SessionId -> Maybe Word64
matchingMessageLength fam m sid = do
  st <- lookupSession m sid
  msg <- lookupMessage (ssOps st) (msgFamilyKind fam)
  if msFamily msg /= fam then Nothing else do
    staged <- stagedOf (msCommon msg)
    pure (fromIntegral (BS.length (stBytes staged)))

messageContinuation :: MsgFamily -> FunctionId -> ByteString -> Bool
messageContinuation fam func input = case (fam, func, decodeMsgNext fam input) of
  (MsgEncrypt, F_EncryptMessageNext, Just (MsgNextCipher _ _ False)) -> True
  (MsgDecrypt, F_DecryptMessageNext, Just (MsgNextCipher _ _ False)) -> True
  _ -> False

runMessageBuffered :: StdInstance -> SessionId -> MsgFamily -> FunctionId -> ByteString -> Ptr Word8 -> Ptr CULong -> Word64 -> UsdtEncodeMode -> IO CULong
runMessageBuffered inst sid fam func input pOut pLen cap mode = do
  m <- snapshotModel (siEnv inst)
  let kind = msgFamilyKind fam
      -- A recall on a staged slot delivers the staged (final)
      -- output however the caller's end flag reads: the staged
      -- state, not the flag, decides terminality. Without this a
      -- non-final recall delivers with zero ends and strands the
      -- retention for the next delivery to misread (N1). NULL
      -- queries keep flag finality: they never deliver, so the
      -- staged state must not promote them.
      mode' = if usdtSlotStaged m sid kind then EncodeTerminal else mode
      req = Request Pkcs11_3_2 func (Just sid) Nothing input
        [RegionBytes (messageRegion fam) (IntentBuffer cap)]
  result <- runCryptoPlan inst m req
  case result of
    Left rv
      | rv == ckrBufferTooSmall -> do
          mPost <- snapshotModel (siEnv inst)
          -- Only final parts retain: a non-final short stages
          -- nothing reportable (and shorts never arm anyway). A
          -- re-short on a staged slot re-retains identically.
          when (mode' == EncodeTerminal
                && usdtSlotStaged mPost sid kind) $
            usdtRetainFor inst mPost sid kind func
          reportShortLength inst sid kind pLen
      | otherwise -> case mode' of
          EncodeTerminal -> usdtTerminalRV inst m sid kind func
            ModeSync PathReject Nothing rv
          EncodeUpdate -> usdtNonTerminalRV inst m sid kind func
            Nothing rv
    Right pc
      -- No output: the caller's end flag alone says whether the message
      -- ended, for a part that is not the recall of a staged output too.
      | pcCode pc == CKR_OK && null (pcOutputs pc) -> do
          _ <- encodeLength pLen 0
          case mode of
            EncodeTerminal -> usdtTerminalRV inst m sid kind func
              ModeSync PathCommit Nothing ckrOk
            EncodeUpdate -> pure ckrOk
      | otherwise ->
          encodeCryptoCommit inst sid kind func m mode' Nothing
            pOut pLen cap pc

runMessageQuery :: StdInstance -> SessionId -> MsgFamily -> FunctionId -> ByteString -> Ptr CULong -> UsdtEncodeMode -> IO CULong
runMessageQuery inst sid fam func input pLen mode = do
  m <- snapshotModel (siEnv inst)
  let kind = msgFamilyKind fam
      req = Request Pkcs11_3_2 func (Just sid) Nothing input
        [RegionBytes (messageRegion fam) IntentNull]
      planned = planCall (envRules (siEnv inst)) m req
      report n = encodeLength pLen n >> pure ckrOk
      -- Short legs retain staged metadata like the classical query
      -- path (a later teardown must find it); failures report like
      -- the buffered path (terminally for final parts, as updates
      -- otherwise), so finality never depends on a NULL pointer.
      retainShort = do
        mPost <- snapshotModel (siEnv inst)
        when (mode == EncodeTerminal
              && usdtSlotStaged mPost sid kind) $
          usdtRetainFor inst mPost sid kind func
        reportCryptoQuery inst sid kind pLen
      reportFailure path rv = case mode of
        EncodeTerminal -> usdtTerminalRV inst m sid kind func ModeSync
          path Nothing rv
        EncodeUpdate -> usdtNonTerminalRV inst m sid kind func
          Nothing rv
      execute = do
        result <- runCryptoPlanOn inst m planned
        case result of
          Left rv
            | rv == ckrBufferTooSmall -> retainShort
            | otherwise -> reportFailure PathReject rv
          Right pc
            | pcCode pc == CKR_BUFFER_TOO_SMALL -> retainShort
            | pcCode pc /= CKR_OK -> reportFailure PathCommit
                (rvOf (pcCode pc))
            | otherwise -> reportFailure PathReject ckrGeneralError
  case planned of
    Reject _ -> execute
    Execute _ _ -> execute
    Immediate pc
      | pcCode pc /= CKR_OK -> reportFailure PathReject
          (rvOf (pcCode pc))
      -- The plan decides, not the staged output: the same bytes without
      -- the end flag are one more part.
      | null (pcOutputs pc), messageContinuation fam func input -> report 0
      | Just n <- matchingMessageLength fam m sid -> report n
      | otherwise -> reportFailure PathReject ckrGeneralError

messageBytes :: StdInstance -> SessionId -> MsgFamily -> FunctionId -> ByteString -> Ptr Word8 -> Ptr CULong -> UsdtEncodeMode -> IO CULong
messageBytes inst sid fam func frame pOut pLen mode
  | pLen == nullPtr = pure ckrArgsBad
  | pOut == nullPtr = runMessageQuery inst sid fam func frame pLen mode
  | otherwise = do
      cap <- fromIntegral <$> peek pLen
      runMessageBuffered inst sid fam func frame pOut pLen cap mode

-- | The mechanism of the active message operation.
messageMech :: StdInstance -> SessionId -> MsgFamily -> IO (Maybe MechanismId)
messageMech inst sid fam = do
  m <- snapshotModel (siEnv inst)
  pure $ do
    st <- lookupSession m sid
    msg <- lookupMessage (ssOps st) (msgFamilyKind fam)
    if msFamily msg == fam then Just (commonMech (msCommon msg)) else Nothing

messageAeadMech :: StdInstance -> SessionId -> MsgFamily -> IO (Maybe MechanismId)
messageAeadMech inst sid fam = mfilter isMessageAead <$> messageMech inst sid fam

-- | The parameter of a message that is not AEAD, in the form that Init
-- makes of the same C structure. One that cannot be read stays as it is,
-- for the decoder or the recipe to refuse.
withParameter :: StdInstance -> SessionId -> MsgFamily -> Ptr Word8 -> CULong -> (Ptr Word8 -> Word64 -> IO a) -> IO a
withParameter inst sid fam p pn use = do
  mech <- messageMech inst sid fam
  raw <- decodeInputBytes p n
  case (mech, raw) of
    (Just mid, Right bytes) | not (BS.null bytes) -> do
      image <- normalizeMechParams mid p n bytes
      let given = if BS.null image then BS.singleton 0 else image
      BSU.unsafeUseAsCStringLen given (\(q, len) -> use (castPtr q) (fromIntegral len))
    _ -> use p n
  where n = fromIntegral pn

-- | The material of the open message operation's key, if it has
-- material to count on.
messageKeyMaterial :: Model -> SessionId -> MsgFamily -> Maybe ByteString
messageKeyMaterial m sid fam = do
  st <- lookupSession m sid
  msg <- lookupMessage (ssOps st) (msgFamilyKind fam)
  if msFamily msg == fam
    then do
      key <- commonKey (msCommon msg)
      ost <- Map.lookup key (mObjects m)
      keyBytesOf ost
    else Nothing

-- | The counter reservation for a message start: the operation key's
-- next durable value, or a failing reservation when the operation
-- has no key material or the store is write-protected. The callers
-- plan with a dummy value first and reserve only when the plan
-- executes, so rejected and short calls spend nothing and pin
-- nothing. An operation that already holds IV state skips the key
-- checks: the core owns within-operation consistency, with its
-- precise codes.
messageReserve :: StdInstance -> SessionId -> MsgFamily -> IO (CounterUse -> Word -> IO (Either NoIv (Word64, Integer)))
messageReserve inst sid fam = do
  m <- snapshotModel (siEnv inst)
  protected <- storeWriteProtected inst sid
  let hasIvState = isJust
        (lookupSession m sid >>= \st -> lookupMessage (ssOps st) (msgFamilyKind fam) >>= msIv)
      checks fixed = if hasIvState then Nothing else Just fixed
  pure $ case messageKeyMaterial m sid fam of
    Just mat -> \use fixed -> do
      eDig <- digestOneShot (siBackend inst) D_SHA256 mat
      case eDig of
        EngineOk dig | BS.length dig == 32 ->
          reserveIvCounter inst dig protected use (checks fixed)
        _ -> pure (Left (IvUnavailable "the key cannot be digested"))
    Nothing -> \_ _ -> pure (Left (IvUnavailable "the key is gone"))

-- | Read the message structure of an AEAD call, or give the code of the
-- call when the token makes no IV for it.
withAeadParams
  :: StdInstance -> FunctionId -> (CounterUse -> Word -> IO (Either NoIv (Word64, Integer)))
  -> AeadUse -> MechanismId -> Ptr Word8 -> CULong -> IO (Either CULong AeadCall)
withAeadParams inst func reserve use mech p (CULong pn) =
  readAeadParams random reserve use mech p (fromIntegral pn) >>= \r -> case r of
    Right call -> pure (Right call)
    Left IvOtherUse -> pure (Left (rvOf CKR_MECHANISM_PARAM_INVALID))
    Left (IvUnavailable why) -> do
      emitEnvGeneralError (siEnv inst) (functionCName func) why
      pure (Left ckrGeneralError)
  where
    random n = do
      drawn <- randomBytes (siBackend inst) n
      pure $ case drawn of
        EngineOk bs | BS.length bs == n -> Just bs
        _ -> Nothing

-- | Write the IV that the token made for this message.
writeMadeIv :: StdInstance -> SessionId -> AeadCall -> IO ()
writeMadeIv inst sid call = when (acMakesIv call) $ do
  m <- snapshotModel (siEnv inst)
  let made = lookupSession m sid >>= \st ->
        lookupMessage (ssOps st) SlotEncrypt >>= msIv
  maybe (pure ()) (pokeBytes (acIv call) . ivsLast) made

pokeBytes :: Ptr Word8 -> ByteString -> IO ()
pokeBytes to bs = BSU.unsafeUseAsCStringLen bs $ \(from, n) ->
  copyBytes to (castPtr from) n

-- | @C_EncryptMessageBegin@ and @C_DecryptMessageBegin@. The
-- parameters are planned with a dummy reservation first; the real
-- one runs only when the plan executes, so a rejected begin spends
-- nothing and pins nothing.
messageBegin :: StdInstance -> SessionId -> MsgFamily -> FunctionId -> Ptr Word8 -> CULong -> Ptr Word8 -> CULong -> IO CULong
messageBegin inst sid fam func p pn a an = do
  mAead <- messageAeadMech inst sid fam
  case mAead of
    Nothing -> do
      frame <- withParameter inst sid fam p pn $ \q qn ->
        decodeMessageBeginFrame fam q qn a (fromIntegral an)
      either (const (pure ckrArgsBad)) run frame
    Just mech -> decodeInputBytes a (fromIntegral an) >>= \eAad -> case eAad of
      Left _ -> pure ckrArgsBad
      Right aad -> do
        mCall0 <- withAeadParams inst func queryReserve use mech p pn
        case mCall0 of
          Left rv -> pure rv
          Right call0 -> do
            m <- snapshotModel (siEnv inst)
            let frame0 = encodeMsgBegin (MsgBegin (acParams call0) aad)
                req0 = Request Pkcs11_3_2 func (Just sid) Nothing frame0 []
            case planCall (envRules (siEnv inst)) m req0 of
              planned
                | executes planned -> do
                    reserve <- messageReserve inst sid fam
                    mCall1 <- withAeadParams inst func reserve use mech p pn
                    case mCall1 of
                      Left rv -> pure rv
                      Right call1 -> do
                        rv <- run (encodeMsgBegin (MsgBegin (acParams call1) aad))
                        when (rv == ckrOk) $ writeMadeIv inst sid call1
                        pure rv
                -- A rejection reserves nothing; 'run' re-plans before
                -- acting, so only a model change between the two plans
                -- could execute this dummy frame — a concurrent admin
                -- act inside one call, with no honest instance (noted,
                -- not handled).
                | otherwise -> run frame0
  where
    use = AeadUse True (fam == MsgEncrypt) False
    run input = runCryptoSilent inst (Request Pkcs11_3_2 func (Just sid) Nothing input [])
    executes (Execute _ _) = True
    executes (Immediate pc) = pcCode pc == CKR_OK
    executes _ = False

-- | A message in one call that is too long is refused before anything
-- else looks at it. The context stays, as after any such error.
withinMessageLimit :: MsgFamily -> CULong -> IO CULong -> IO CULong
withinMessageLimit fam dn run
  | dn > fromIntegral maxInputBytes = pure (rvOf (messageTooLong fam))
  | otherwise = run

-- | @C_EncryptMessage@ and @C_DecryptMessage@. The parameters are
-- planned with a dummy reservation first; the real one runs only
-- when the plan executes, so a rejected or short call spends
-- nothing and pins nothing.
messageOneShot :: StdInstance -> SessionId -> MsgFamily -> FunctionId -> Ptr Word8 -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> Ptr CULong -> IO CULong
messageOneShot inst sid fam func p pn a an d dn out len = withinMessageLimit fam dn $ do
  mAead <- messageAeadMech inst sid fam
  case mAead of
    Nothing -> do
      frame <- withParameter inst sid fam p pn $ \q qn ->
        decodeMessageCipherFrame fam q qn a (fromIntegral an) d (fromIntegral dn)
      case frame of
        Left _ -> pure ckrArgsBad
        Right input -> messageBytes inst sid fam func input out len EncodeTerminal
    Just mech -> do
      eAad <- decodeInputBytes a (fromIntegral an)
      eInput <- decodeInputBytes d (fromIntegral dn)
      case (,) <$> eAad <*> eInput of
        Left _ -> pure ckrArgsBad
        Right (aad, input) -> do
          mCall0 <- withAeadParams inst func queryReserve use mech p pn
          case mCall0 of
            Left rv -> pure rv
            Right call0 -> do
              tag0 <- givenTag fam call0
              let what0 = Right (MsgOneShotCipher (acParams call0) aad (input <> tag0))
                  -- Only the parameter structure is re-read; the
                  -- decoded inputs are captured, never re-read. A
                  -- caller mutating the structure between the reads
                  -- gets fail-closed codes from the runner's
                  -- re-plan; the spend is safe-direction.
                  reread = do
                    reserve <- messageReserve inst sid fam
                    mCall <- withAeadParams inst func reserve use mech p pn
                    case mCall of
                      Left rv -> pure (Left rv)
                      Right call1 -> do
                        tag1 <- givenTag fam call1
                        pure (Right (call1, Right (MsgOneShotCipher (acParams call1) aad (input <> tag1))))
              aeadMessageBytes inst sid fam func call0 what0 reread out len EncodeTerminal
  where
    use = AeadUse True (fam == MsgEncrypt) True

-- | Abort one family's open message after a refused Next input:
-- over-bound lengths alone prove the excess, and a malformed frame
-- fails its own decode, so the planner aborts through
-- 'planMessageAbort' without touching the caller's bytes (an idle
-- message planning no state change). Reports the input's code with
-- no USDT trace, like any FFI refusal.
abortRefusedMessage :: AbortInput -> StdInstance -> SessionId -> MsgFamily -> IO CULong
abortRefusedMessage what inst sid fam = do
  m <- snapshotModel (siEnv inst)
  case lookupSession m sid of
    Nothing -> pure ckrArgsBad
    Just st -> do
      epc <- runCryptoPlanOn inst m (planMessageAbort what fam st)
      encodeSilent epc

foreign export ccall "haskoki_std_message_abort_next" haskokiStdMessageAbortNext
  :: StablePtr StdInstance -> CULong -> CULong -> IO CULong
-- | Abort one family's open message after the C surface refused a
-- malformed Next input (NULL with length, bad flags, missing
-- length word): the planner aborts and the call still reports
-- bad arguments. Unknown families answer general error; unknown
-- sessions answer bad arguments, like the refusal itself.
haskokiStdMessageAbortNext :: StablePtr StdInstance -> CULong -> CULong -> IO CULong
haskokiStdMessageAbortNext ctx h code =
  withStdCtx ctx $ \inst -> case operationOfCode (fromIntegral code) >>= opFamily of
    Nothing -> pure ckrGeneralError
    Just fam -> abortRefusedMessage MalformedNext inst (SessionId (fromIntegral h)) fam
  where
    opFamily OpMessageEncrypt = Just MsgEncrypt
    opFamily OpMessageDecrypt = Just MsgDecrypt
    opFamily OpMessageSign = Just MsgSign
    opFamily OpMessageVerify = Just MsgVerify
    opFamily _ = Nothing

-- | @C_EncryptMessageNext@ and @C_DecryptMessageNext@.
messageNext :: StdInstance -> SessionId -> MsgFamily -> FunctionId -> Ptr Word8 -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> Ptr CULong -> CULong -> IO CULong
messageNext inst sid fam func p pn d dn out len flags
  -- Invalid flags are a malformed Next: they abort the open
  -- message like any other decode failure.
  | flags /= 0 && flags /= 1 = abortRefusedMessage MalformedNext inst sid fam
  | dn > fromIntegral maxInputBytes = abortRefusedMessage OversizePart inst sid fam
  | otherwise = do
      mAead <- messageAeadMech inst sid fam
      case mAead of
        Nothing
          | pn > fromIntegral maxInputBytes ->
              abortRefusedMessage OversizeParams inst sid fam
          | otherwise -> do
              frame <- withParameter inst sid fam p pn $ \q qn ->
                decodeMessageCipherNextFrame fam q qn d (fromIntegral dn) end
              case frame of
                Left _ -> abortRefusedMessage MalformedNext inst sid fam
                Right input -> messageBytes inst sid fam func input out len mode
        Just mech -> decodeInputBytes d (fromIntegral dn) >>= \ePart -> case ePart of
          Left _ -> abortRefusedMessage MalformedNext inst sid fam
          -- Parts keep the IV the message started with: no
          -- reservation, so no second read either.
          Right part -> do
            mCall0 <- withAeadParams inst func queryReserve (AeadUse False (fam == MsgEncrypt) end) mech p pn
            case mCall0 of
              Left rv -> pure rv
              Right call0 -> do
                tag <- if end then givenTag fam call0 else pure BS.empty
                let what0 = Left (MsgNextCipher (acParams call0) (part <> tag) end)
                aeadMessageBytes inst sid fam func call0 what0 (pure (Right (call0, what0))) out len mode
  where
    end = flags == 1
    mode = if end then EncodeTerminal else EncodeUpdate

-- | The tag that comes with a message to decrypt.
givenTag :: MsgFamily -> AeadCall -> IO ByteString
givenTag fam call
  | fam == MsgDecrypt && acTag call /= nullPtr =
      BS.packCStringLen (castPtr (acTag call), acTagLen call)
  | otherwise = pure BS.empty

-- | Run an AEAD message call that can give output. The length of the
-- output is known before: a query and a small buffer are answered from the
-- plan alone, so they use up nothing and make no IV. The caller's memory is
-- written only after success. The call arrives with a dummy reservation;
-- 'reread' re-reads the parameters with a real one, and runs only when
-- the dummy plan executes — so rejected and short calls spend nothing
-- and pin nothing.
aeadMessageBytes :: StdInstance -> SessionId -> MsgFamily -> FunctionId -> AeadCall -> Either MsgNext MsgOneShot
  -> IO (Either CULong (AeadCall, Either MsgNext MsgOneShot)) -> Ptr Word8 -> Ptr CULong -> UsdtEncodeMode -> IO CULong
aeadMessageBytes inst sid fam func call0 what0 reread pOut pLen mode
  | pLen == nullPtr = pure ckrArgsBad
  | otherwise = do
      m <- snapshotModel (siEnv inst)
      CULong cap <- peek pLen
      let (frame0, size0, room0) = frameSize m what0
          req0 = Request Pkcs11_3_2 func (Just sid) Nothing frame0
            [RegionBytes (messageRegion fam) (IntentBuffer room0)]
          report n rv = encodeLength pLen (fromIntegral n) >> pure rv
      case (planCall (envRules (siEnv inst)) m req0, size0) of
        (Execute _ _, Just n)
          | pOut == nullPtr -> report n ckrOk
          | n > fromIntegral cap -> report n ckrBufferTooSmall
          | otherwise -> rereadBuffered
        -- Without a known size the query path may still publish, so
        -- it takes the real frame too; only the two pure reports
        -- above run dummy.
        (Execute _ _, Nothing)
          | pOut == nullPtr -> rereadQuery
          | otherwise -> rereadBuffered
        (Immediate pc, _)
          | pcCode pc == CKR_OK && pOut /= nullPtr -> rereadBuffered
          | otherwise -> dummyFallback frame0
        _ -> dummyFallback frame0
  where
    frameSize mm what =
      let frame = either encodeMsgNext encodeMsgOneShot what
          size = lookupSession mm sid >>= \st -> aeadMessageLength (ssOps st) fam what
          room = maybe 0 fromIntegral size + 16 :: Word64
      in (frame, size, room)
    rereadBuffered = do
      mReal <- reread
      case mReal of
        Left rv -> pure rv
        Right (call1, what1) -> buffered call1 what1
    rereadQuery = do
      mReal <- reread
      case mReal of
        Left rv -> pure rv
        Right (_, what1) ->
          messageBytes inst sid fam func (either encodeMsgNext encodeMsgOneShot what1) pOut pLen mode
    dummyFallback frame
      | pOut == nullPtr = messageBytes inst sid fam func frame pOut pLen mode
      | otherwise =
          -- A rejection reserves nothing: the dummy frame costs no
          -- counter value. The runners re-plan before acting, so only
          -- a model change between the two plans could execute it — a
          -- concurrent admin act inside one call, with no honest
          -- instance (noted, not handled).
          buffered call0 what0
    buffered call what = do
      m1 <- snapshotModel (siEnv inst)
      let (frame, size, room) = frameSize m1 what
      allocaBytes (fromIntegral room) $ \tmp -> alloca $ \tmpLen -> do
        poke tmpLen (fromIntegral room)
        rv <- runMessageBuffered inst sid fam func frame tmp tmpLen room mode
        if rv /= ckrOk then pure rv else do
          CULong total <- peek tmpLen
          let n = fromMaybe (fromIntegral total) size
              tagLen = fromIntegral total - n
          when (tagLen > 0) $ copyBytes (acTag call) (tmp `plusPtr` n) tagLen
          writeMadeIv inst sid call
          copyBytes pOut tmp n
          encodeLength pLen (fromIntegral n) >> pure ckrOk





foreign export ccall "haskoki_std_message_encrypt_init" haskokiStdMessageEncryptInit
  :: StablePtr StdInstance -> CULong -> CULong -> Ptr Word8 -> CULong -> CULong -> IO CULong
haskokiStdMessageEncryptInit :: StablePtr StdInstance -> CULong -> CULong -> Ptr Word8 -> CULong -> CULong -> IO CULong
haskokiStdMessageEncryptInit ctx h mech p pn key =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid -> do
    frame <- decodeMessageInitFrame MsgEncrypt mech p (fromIntegral pn)
    case frame of
      Left MsgInitBare -> pure (rvOf CKR_MECHANISM_INVALID)
      Left _ -> pure ckrArgsBad
      Right input -> runCryptoSilent inst
        (Request Pkcs11_3_2 F_MessageEncryptInit (Just sid)
          (Just (ExternalHandle (fromIntegral key))) input [])

foreign export ccall "haskoki_std_message_encrypt" haskokiStdMessageEncrypt
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> Ptr CULong -> IO CULong
haskokiStdMessageEncrypt :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> Ptr CULong -> IO CULong
haskokiStdMessageEncrypt ctx h p pn a an d dn out len =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid ->
    messageOneShot inst sid MsgEncrypt F_EncryptMessage p pn a an d dn out len

foreign export ccall "haskoki_std_message_encrypt_begin" haskokiStdMessageEncryptBegin
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> CULong -> IO CULong
haskokiStdMessageEncryptBegin :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> CULong -> IO CULong
haskokiStdMessageEncryptBegin ctx h p pn a an =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid ->
    messageBegin inst sid MsgEncrypt F_EncryptMessageBegin p pn a an

foreign export ccall "haskoki_std_message_encrypt_next" haskokiStdMessageEncryptNext
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> Ptr CULong -> CULong -> IO CULong
haskokiStdMessageEncryptNext :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> Ptr CULong -> CULong -> IO CULong
haskokiStdMessageEncryptNext ctx h p pn d dn out len end =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid ->
    messageNext inst sid MsgEncrypt F_EncryptMessageNext p pn d dn out len end

foreign export ccall "haskoki_std_message_encrypt_final" haskokiStdMessageEncryptFinal
  :: StablePtr StdInstance -> CULong -> IO CULong
haskokiStdMessageEncryptFinal :: StablePtr StdInstance -> CULong -> IO CULong
haskokiStdMessageEncryptFinal ctx h =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid -> do
    runCryptoSilent inst
      (Request Pkcs11_3_2 F_MessageEncryptFinal (Just sid) Nothing BS.empty [])

foreign export ccall "haskoki_std_message_decrypt_init" haskokiStdMessageDecryptInit
  :: StablePtr StdInstance -> CULong -> CULong -> Ptr Word8 -> CULong -> CULong -> IO CULong
haskokiStdMessageDecryptInit :: StablePtr StdInstance -> CULong -> CULong -> Ptr Word8 -> CULong -> CULong -> IO CULong
haskokiStdMessageDecryptInit ctx h mech p pn key =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid -> do
    frame <- decodeMessageInitFrame MsgDecrypt mech p (fromIntegral pn)
    case frame of
      Left MsgInitBare -> pure (rvOf CKR_MECHANISM_INVALID)
      Left _ -> pure ckrArgsBad
      Right input -> runCryptoSilent inst
        (Request Pkcs11_3_2 F_MessageDecryptInit (Just sid)
          (Just (ExternalHandle (fromIntegral key))) input [])

foreign export ccall "haskoki_std_message_decrypt" haskokiStdMessageDecrypt
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> Ptr CULong -> IO CULong
haskokiStdMessageDecrypt :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> Ptr CULong -> IO CULong
haskokiStdMessageDecrypt ctx h p pn a an d dn out len =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid ->
    messageOneShot inst sid MsgDecrypt F_DecryptMessage p pn a an d dn out len

foreign export ccall "haskoki_std_message_decrypt_begin" haskokiStdMessageDecryptBegin
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> CULong -> IO CULong
haskokiStdMessageDecryptBegin :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> CULong -> IO CULong
haskokiStdMessageDecryptBegin ctx h p pn a an =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid ->
    messageBegin inst sid MsgDecrypt F_DecryptMessageBegin p pn a an

foreign export ccall "haskoki_std_message_decrypt_next" haskokiStdMessageDecryptNext
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> Ptr CULong -> CULong -> IO CULong
haskokiStdMessageDecryptNext :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> Ptr CULong -> CULong -> IO CULong
haskokiStdMessageDecryptNext ctx h p pn d dn out len end =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid ->
    messageNext inst sid MsgDecrypt F_DecryptMessageNext p pn d dn out len end

foreign export ccall "haskoki_std_message_decrypt_final" haskokiStdMessageDecryptFinal
  :: StablePtr StdInstance -> CULong -> IO CULong
haskokiStdMessageDecryptFinal :: StablePtr StdInstance -> CULong -> IO CULong
haskokiStdMessageDecryptFinal ctx h =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid -> do
    runCryptoSilent inst
      (Request Pkcs11_3_2 F_MessageDecryptFinal (Just sid) Nothing BS.empty [])

foreign export ccall "haskoki_std_message_sign_init" haskokiStdMessageSignInit
  :: StablePtr StdInstance -> CULong -> CULong -> Ptr Word8 -> CULong -> CULong -> IO CULong
haskokiStdMessageSignInit :: StablePtr StdInstance -> CULong -> CULong -> Ptr Word8 -> CULong -> CULong -> IO CULong
haskokiStdMessageSignInit ctx h mech p pn key =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid -> do
    frame <- decodeMessageInitFrame MsgSign mech p (fromIntegral pn)
    case frame of
      Left _ -> pure ckrArgsBad
      Right input -> runCryptoSilent inst
        (Request Pkcs11_3_2 F_MessageSignInit (Just sid)
          (Just (ExternalHandle (fromIntegral key))) input [])

foreign export ccall "haskoki_std_message_sign" haskokiStdMessageSign
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> Ptr CULong -> IO CULong
haskokiStdMessageSign :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> Ptr CULong -> IO CULong
haskokiStdMessageSign ctx h p pn d dn out len =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid -> withinMessageLimit MsgSign dn $ do
    frame <- withParameter inst sid MsgSign p pn $ \q qn ->
      decodeMessageSignFrame q qn d (fromIntegral dn)
    case frame of
      Left _ -> pure ckrArgsBad
      Right input -> messageBytes inst sid MsgSign F_SignMessage input out len EncodeTerminal

foreign export ccall "haskoki_std_message_sign_begin" haskokiStdMessageSignBegin
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> IO CULong
haskokiStdMessageSignBegin :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> IO CULong
haskokiStdMessageSignBegin ctx h p pn =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid -> do
    frame <- withParameter inst sid MsgSign p pn $ \q qn ->
      decodeMessageBeginFrame MsgSign q qn nullPtr 0
    case frame of
      Left _ -> pure ckrArgsBad
      Right input -> runCryptoSilent inst
        (Request Pkcs11_3_2 F_SignMessageBegin (Just sid) Nothing input [])

foreign export ccall "haskoki_std_message_sign_next" haskokiStdMessageSignNext
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> Ptr CULong -> IO CULong
haskokiStdMessageSignNext :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> Ptr CULong -> IO CULong
haskokiStdMessageSignNext ctx h p pn d dn out len =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid -> do
    -- Over-bound inputs abort through 'abortRefusedMessage' in
    -- decode order instead of leaving the message open (#119
    -- follow-up).
    if pn > fromIntegral maxInputBytes then abortRefusedMessage OversizeParams inst sid MsgSign
    else if dn > fromIntegral maxInputBytes then abortRefusedMessage OversizePart inst sid MsgSign
    else do
      frame <- withParameter inst sid MsgSign p pn $ \q qn ->
        decodeMessageSignNextFrame q qn d (fromIntegral dn) (len /= nullPtr)
      case frame of
        Left _ -> abortRefusedMessage MalformedNext inst sid MsgSign
        Right input
          | len == nullPtr -> runCryptoSilent inst
              (Request Pkcs11_3_2 F_SignMessageNext (Just sid) Nothing input
                [RegionBytes "message-sign" (IntentBuffer 0)])
          | otherwise -> messageBytes inst sid MsgSign F_SignMessageNext input out len EncodeTerminal

foreign export ccall "haskoki_std_message_sign_final" haskokiStdMessageSignFinal
  :: StablePtr StdInstance -> CULong -> IO CULong
haskokiStdMessageSignFinal :: StablePtr StdInstance -> CULong -> IO CULong
haskokiStdMessageSignFinal ctx h =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid -> do
    runCryptoSilent inst
      (Request Pkcs11_3_2 F_MessageSignFinal (Just sid) Nothing BS.empty [])

foreign export ccall "haskoki_std_message_verify_init" haskokiStdMessageVerifyInit
  :: StablePtr StdInstance -> CULong -> CULong -> Ptr Word8 -> CULong -> CULong -> IO CULong
haskokiStdMessageVerifyInit :: StablePtr StdInstance -> CULong -> CULong -> Ptr Word8 -> CULong -> CULong -> IO CULong
haskokiStdMessageVerifyInit ctx h mech p pn key =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid -> do
    frame <- decodeMessageInitFrame MsgVerify mech p (fromIntegral pn)
    case frame of
      Left _ -> pure ckrArgsBad
      Right input -> runCryptoSilent inst
        (Request Pkcs11_3_2 F_MessageVerifyInit (Just sid)
          (Just (ExternalHandle (fromIntegral key))) input [])

foreign export ccall "haskoki_std_message_verify" haskokiStdMessageVerify
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> CULong -> IO CULong
haskokiStdMessageVerify :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> CULong -> IO CULong
haskokiStdMessageVerify ctx h p pn d dn out wn =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid -> withinMessageLimit MsgVerify dn $ do
    frame <- withParameter inst sid MsgVerify p pn $ \q qn ->
      decodeMessageVerifyFrame q qn d (fromIntegral dn) out (fromIntegral wn)
    case frame of
      Left _ -> pure ckrArgsBad
      Right input -> runCryptoSilent inst (Request Pkcs11_3_2 F_VerifyMessage (Just sid) Nothing input [RegionBytes "message-verify" (IntentBuffer 0)])

foreign export ccall "haskoki_std_message_verify_begin" haskokiStdMessageVerifyBegin
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> IO CULong
haskokiStdMessageVerifyBegin :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> IO CULong
haskokiStdMessageVerifyBegin ctx h p pn =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid -> do
    frame <- withParameter inst sid MsgVerify p pn $ \q qn ->
      decodeMessageBeginFrame MsgVerify q qn nullPtr 0
    case frame of
      Left _ -> pure ckrArgsBad
      Right input -> runCryptoSilent inst
        (Request Pkcs11_3_2 F_VerifyMessageBegin (Just sid) Nothing input [])

foreign export ccall "haskoki_std_message_verify_next" haskokiStdMessageVerifyNext
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> CULong -> IO CULong
haskokiStdMessageVerifyNext :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> CULong -> IO CULong
haskokiStdMessageVerifyNext ctx h p pn d dn out wn =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid -> do
    -- Over-bound inputs abort through 'abortRefusedMessage' in
    -- decode order instead of leaving the message open (#119
    -- follow-up).
    if pn > fromIntegral maxInputBytes then abortRefusedMessage OversizeParams inst sid MsgVerify
    else if dn > fromIntegral maxInputBytes then abortRefusedMessage OversizePart inst sid MsgVerify
    else if wn > fromIntegral maxInputBytes then abortRefusedMessage OversizeWitness inst sid MsgVerify
    else do
      frame <- withParameter inst sid MsgVerify p pn $ \q qn ->
        decodeMessageVerifyNextFrame q qn d (fromIntegral dn) out (fromIntegral wn)
      case frame of
        Left _ -> abortRefusedMessage MalformedNext inst sid MsgVerify
        -- A part carrying the candidate signature is the final part:
        -- its verdict reports terminally, like a classic final.
        Right input -> runCryptoSilentVerifyNext inst
          (Request Pkcs11_3_2 F_VerifyMessageNext (Just sid) Nothing input
            [RegionBytes "message-verify" (IntentBuffer 0)])
          (out /= nullPtr)

foreign export ccall "haskoki_std_message_verify_final" haskokiStdMessageVerifyFinal
  :: StablePtr StdInstance -> CULong -> IO CULong
haskokiStdMessageVerifyFinal :: StablePtr StdInstance -> CULong -> IO CULong
haskokiStdMessageVerifyFinal ctx h =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid -> do
    runCryptoSilent inst
      (Request Pkcs11_3_2 F_MessageVerifyFinal (Just sid) Nothing BS.empty [])
