{- | Message parameter codecs: caller pointers become normalized
per-message parameters and AAD.

Decode reuses 'Haskoki.FFI.Decode.decodeInputBytes' (the bound is
checked before any dereference, null-with-zero is empty,
null-with-length rejects) and adds the family AAD rule: cipher
families bind AAD, sign\/verify families reject it, mirroring the
core parameter check.
-}
module Haskoki.FFI.MessageParams
  ( MsgParams (..)
  , MsgParamError (..)
  , decodeMessageParams
  , decodeMessageInitFrame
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
  , NoIv (..)
  , readAeadParams
  ) where

import Control.Monad (guard)
import Data.Bits (shiftL, xor, (.&.), (.|.))
import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import Data.Maybe (isJust)
import Data.Word (Word8, Word64)
import Foreign.C.Types (CULong (..))
import Foreign.Ptr (Ptr, castPtr, nullPtr)

import Haskoki.Bytes (foldBE, w64be)
import Haskoki.FFI.Decode (DecodeError (..), decodeInputBytes, maxInputBytes)
import Haskoki.FFI.NativeParams (chachaPolyNonceBytes, normalizeMechParams)
import Haskoki.FFI.Memory (readable, writable)
import Haskoki.FFI.Struct (Struct, pointer, readStruct, structSize, word)
import Haskoki.Operation (MsgFamily (..))
import Haskoki.Operation.Codec (encodeInitInput, encodeMsgBegin, encodeMsgOneShot, encodeMsgNext)
import Haskoki.Operation.Message (MsgBegin (..), MsgOneShot (..), MsgNext (..), familyAad)
import Haskoki.Operation.State (msgFamilyOp)
import Haskoki.Recipe.Ccm (ccmRecipeFor)
import Haskoki.Recipe.Chacha20 (chachaPolyTagLen)
import Haskoki.Recipe.Gcm (gcmRecipeFor)
import Haskoki.Recipe.MessageAead
import Haskoki.Registry (MechanismId (..))

-- | Normalized per-message parameters: the opaque parameter block
-- (typically a nonce or IV) plus the AEAD associated data.
data MsgParams = MsgParams
  { mpParams :: !ByteString
  , mpAad :: !ByteString
  } deriving (Eq, Show)

-- | Message-parameter failures: caller-memory faults shared with
-- the byte decoder and the family AAD rule.
data MsgParamError
  = MsgParamBadPointer !Word64
  | MsgParamTooLarge !Word64
  | MsgParamAadRejected
  | MsgInitBare  -- ^ An AEAD message init without parameters.
  deriving (Eq, Show)

fromDecode :: DecodeError -> MsgParamError
fromDecode err = case err of
  DecodeNullInput n -> MsgParamBadPointer n
  DecodeTooLarge n -> MsgParamTooLarge n

-- | Decode one call's per-message parameter block and AAD half
-- into owned bytes. Lengths are bound-checked before any
-- dereference; nonzero AAD for a family without an AAD channel
-- rejects.
decodeMessageParams
  :: MsgFamily -> Ptr Word8 -> Word64 -> Ptr Word8 -> Word64
  -> IO (Either MsgParamError MsgParams)
decodeMessageParams fam pPtr pLen aPtr aLen = do
  eParams <- decodeInputBytes pPtr pLen
  eAad <- decodeInputBytes aPtr aLen
  pure $ case (eParams, eAad) of
    (Left e, _) -> Left (fromDecode e)
    (_, Left e) -> Left (fromDecode e)
    (Right params, Right aad)
      | not (familyAad fam) && not (BS.null aad) -> Left MsgParamAadRejected
      | otherwise -> Right (MsgParams params aad)

copyMessageBytes :: Ptr Word8 -> Word64 -> IO (Either MsgParamError ByteString)
copyMessageBytes p n = fmap (either (Left . fromDecode) Right) (decodeInputBytes p n)

bindMessage :: IO (Either MsgParamError a) -> (a -> IO (Either MsgParamError b)) -> IO (Either MsgParamError b)
bindMessage action next = action >>= either (pure . Left) next

decodeMessageInitFrame :: MsgFamily -> CULong -> Ptr Word8 -> Word64 -> IO (Either MsgParamError ByteString)
decodeMessageInitFrame fam mech p n = bindMessage (copyMessageBytes p n) $ \raw -> do
  let mid = MechanismId (fromIntegral mech)
  -- An AEAD init needs the structure but keeps nothing of it: every
  -- message brings its own parameters. NSS sends an init without
  -- parameters and falls back to 'C_EncryptInit' only for
  -- CKR_MECHANISM_INVALID or CKR_FUNCTION_NOT_SUPPORTED.
  params <- if isMessageAead mid
    then pure (if n == fromIntegral (structSize (aeadStruct mid)) then BS.empty else badAead)
    else normalizeMechParams mid p n raw
  pure (if isMessageAead mid && n == 0 then Left MsgInitBare
    else Right (encodeInitInput mid [msgFamilyOp fam] False params))

decodeMessageBeginFrame :: MsgFamily -> Ptr Word8 -> Word64 -> Ptr Word8 -> Word64 -> IO (Either MsgParamError ByteString)
decodeMessageBeginFrame fam p pn a an =
  bindMessage (decodeMessageParams fam p pn a an) $ \mp ->
    pure (Right (encodeMsgBegin (MsgBegin (mpParams mp) (mpAad mp))))

decodeMessageCipherFrame :: MsgFamily -> Ptr Word8 -> Word64 -> Ptr Word8 -> Word64 -> Ptr Word8 -> Word64 -> IO (Either MsgParamError ByteString)
decodeMessageCipherFrame fam p pn a an d dn =
  bindMessage (decodeMessageParams fam p pn a an) $ \mp ->
  bindMessage (copyMessageBytes d dn) $ \input ->
    pure (Right (encodeMsgOneShot (MsgOneShotCipher (mpParams mp) (mpAad mp) input)))

decodeMessageSignFrame :: Ptr Word8 -> Word64 -> Ptr Word8 -> Word64 -> IO (Either MsgParamError ByteString)
decodeMessageSignFrame p pn d dn =
  bindMessage (decodeMessageParams MsgSign p pn nullPtr 0) $ \mp ->
  bindMessage (copyMessageBytes d dn) $ \input ->
    pure (Right (encodeMsgOneShot (MsgOneShotSign (mpParams mp) input)))

decodeMessageVerifyFrame :: Ptr Word8 -> Word64 -> Ptr Word8 -> Word64 -> Ptr Word8 -> Word64 -> IO (Either MsgParamError ByteString)
decodeMessageVerifyFrame p pn d dn w wn =
  bindMessage (decodeMessageParams MsgVerify p pn nullPtr 0) $ \mp ->
  bindMessage (copyMessageBytes d dn) $ \input ->
  bindMessage (copyMessageBytes w wn) $ \witness ->
    pure (Right (encodeMsgOneShot (MsgOneShotVerify (mpParams mp) input witness)))

decodeMessageCipherNextFrame :: MsgFamily -> Ptr Word8 -> Word64 -> Ptr Word8 -> Word64 -> Bool -> IO (Either MsgParamError ByteString)
decodeMessageCipherNextFrame fam p pn d dn end =
  bindMessage (decodeMessageParams fam p pn nullPtr 0) $ \mp ->
  bindMessage (copyMessageBytes d dn) $ \part ->
    pure (Right (encodeMsgNext (MsgNextCipher (mpParams mp) part end)))

decodeMessageSignNextFrame :: Ptr Word8 -> Word64 -> Ptr Word8 -> Word64 -> Bool -> IO (Either MsgParamError ByteString)
decodeMessageSignNextFrame p pn d dn end =
  bindMessage (decodeMessageParams MsgSign p pn nullPtr 0) $ \mp ->
  bindMessage (copyMessageBytes d dn) $ \part ->
    pure (Right (encodeMsgNext (MsgNextSign (mpParams mp) part end)))

decodeMessageVerifyNextFrame :: Ptr Word8 -> Word64 -> Ptr Word8 -> Word64 -> Ptr Word8 -> Word64 -> IO (Either MsgParamError ByteString)
decodeMessageVerifyNextFrame p pn d dn w wn =
  bindMessage (decodeMessageParams MsgVerify p pn nullPtr 0) $ \mp ->
  bindMessage (copyMessageBytes d dn) $ \part ->
  bindMessage (copyMessageBytes w wn) $ \bytes ->
    let witness = if w == nullPtr then Nothing else Just bytes
    in pure (Right (encodeMsgNext (MsgNextVerify (mpParams mp) part witness)))

-- | What a call does with the structure of an AEAD message.
data AeadUse = AeadUse
  { auIv :: !Bool -- ^ the message starts, so the IV is read
  , auEncrypts :: !Bool -- ^ the token makes the tag, and the IV if there is a generator
  , auTag :: !Bool -- ^ the tag is read or written
  }

-- | The structure of an AEAD message: the parameters for the planner, and
-- where the IV and the tag of the caller are.
data AeadCall = AeadCall
  { acParams :: !ByteString
  , acIv :: !(Ptr Word8)
  , acTag :: !(Ptr Word8)
  , acTagLen :: !Int
  , acMakesIv :: !Bool
  }

-- | Parameters that no AEAD recipe accepts. The planner refuses them, so
-- the order of refusals and the end of the message stay its business.
badAead :: ByteString
badAead = BS.singleton 0

-- | The fields of an AEAD message struct. 'Nothing' is a length that is
-- no whole number of bytes, or no length of the mechanism.
data AeadFields = AeadFields
  { afIv :: !(Ptr Word8)
  , afIvLen :: !(Maybe Word64)
  , afFixedBits :: !Word64
  , afGenerator :: !Word64
  , afTag :: !(Ptr Word8)
  , afTagLen :: !(Maybe Word64)
  }

-- | @CK_GCM_MESSAGE_PARAMS@, @CK_CCM_MESSAGE_PARAMS@ or
-- @CK_SALSA20_CHACHA20_POLY1305_MSG_PARAMS@. The data length comes with
-- CCM only.
aeadStruct :: MechanismId -> Struct (Word64, AeadFields)
aeadStruct mech
  | isJust (gcmRecipeFor mech) = (0,) <$> withTagLen (wholeBytes <$> word)
  | isJust (ccmRecipeFor mech) = (,) <$> word <*> withTagLen (Just <$> word)
  | otherwise = (\iv ivLen tag ->
      (0, AeadFields iv (chachaPolyNonceBytes ivLen) 0 0 tag (Just (fromIntegral chachaPolyTagLen))))
      <$> pointer <*> word <*> pointer
  where
    withTagLen tagLen =
      AeadFields <$> pointer <*> (Just <$> word) <*> word <*> word <*> pointer <*> tagLen
    wholeBytes bits = if bits `mod` 8 == 0 then Just (bits `div` 8) else Nothing

-- | What a counter reservation is for: plain counting, or XOR with
-- the caller's candidate basis (the first basis wins for the key;
-- all generators share the key's counter).
data CounterUse
  = CounterPlain
  | CounterXor !Integer
  deriving (Eq, Show, Read)

-- | Why the token makes no IV.
data NoIv
  = IvOtherUse -- ^ the key counts with another generator or other fixed bits
  | IvUnavailable !String -- ^ no random data, or the counter cannot be kept
  deriving (Eq, Show)

-- | Read the message structure of an AEAD mechanism. The IV is read only
-- when a message starts, and the tag is never read here. A counter that
-- cannot be reserved never counts from a guess.
readAeadParams
  :: (Int -> IO (Maybe ByteString)) -> (CounterUse -> Word -> IO (Either NoIv (Word64, Integer)))
  -> AeadUse -> MechanismId
  -> Ptr Word8 -> Word64 -> IO (Either NoIv AeadCall)
readAeadParams random reserve use mech p size
  | size == 0 && not (auIv use || auTag use) = pure (Right (refused BS.empty))
  | otherwise = readStruct (aeadStruct mech) p size >>=
      maybe (pure (Right (refused badAead))) (uncurry finish)
  where
    refused image = AeadCall image nullPtr nullPtr 0 False
    finish dataLen AeadFields
      { afIv = iv, afIvLen = mIvLen, afFixedBits = fixed, afGenerator = gen
      , afTag = tag, afTagLen = mTagLen } =
      case checked of
        Nothing -> pure (Right (refused badAead))
        Just (ivLen, tagLen, mGen) -> ifThere ivLen tagLen mGen $ do
          ivBytes <- if auIv use
            then BS.packCStringLen (castPtr iv, ivLen)
            else pure (BS.replicate ivLen 0)
          let low = lowFor ivLen
              allBits = allBitsFor ivLen
              candidate = foldBE ivBytes .&. low
          mMint <- case mGen of
            Nothing -> pure (Right (ivBytes, IvGiven))
            Just g
              | needsRandom g ->
                  maybe (Left (IvUnavailable "no random data for the IV"))
                    (\bs -> Right (ivBytes, IvMade g fixedI bs)) <$> random ivLen
              | g == IvCounterXor -> do
                  mVB <- reserve (CounterXor candidate) fixedW
                  pure $ do
                    (v, basis) <- mVB
                    -- The minted IV counts the key's stored basis,
                    -- not whatever the buffer holds now.
                    let iv' = toBytes ivLen ((foldBE ivBytes .&. (low `xor` allBits)) .|. (basis .&. low))
                    Right (iv', IvMade g fixedI (w64be v))
              | isCounterGenerator g -> do
                  mVB <- reserve CounterPlain fixedW
                  pure $ do
                    (v, _) <- mVB
                    Right (ivBytes, IvMade g fixedI (w64be v))
              | otherwise -> pure (Right (ivBytes, IvMade g fixedI BS.empty))
          pure $ do
            (ivForEncode, source) <- mMint
            let msg = AeadMessage ivForEncode tagLen (fromIntegral dataLen) source
            Right (AeadCall (encodeAeadMessage mech msg) iv tag tagLen (isJust mGen))
      where
        ifThere ivLen tagLen mGen act = do
          there <- and <$> sequence (
            [(if isJust mGen then writable else readable) iv (fromIntegral ivLen) | auIv use]
            <> [(if auEncrypts use then writable else readable) tag (fromIntegral tagLen) | auTag use])
          if there then act else pure (Right (refused badAead))
        fixedI = fromIntegral fixed :: Int
        fixedW = fromIntegral fixed :: Word
        widthOf n = 8 * n - fixedI
        lowFor n = (1 `shiftL` widthOf n) - 1 :: Integer
        allBitsFor n = (1 `shiftL` (8 * n)) - 1 :: Integer
        -- The longest tag of any recipe has 16 bytes.
        checked = do
          ivLen <- mIvLen
          tagLen <- mTagLen
          guard (ivLen > 0 && ivLen <= maxInputBytes && tagLen <= 16)
          guard (dataLen <= maxInputBytes)
          mGen <- if not (auIv use && auEncrypts use) || gen == 0
            then Just Nothing
            else do
              -- A longer IV can be given, but not made here.
              guard (ivLen <= 256 && fixed <= 8 * ivLen && gen <= 4)
              Just <$> ivGeneratorFor (fromIntegral gen)
          Just (fromIntegral ivLen, fromIntegral tagLen, mGen)
