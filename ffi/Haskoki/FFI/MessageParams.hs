{- | Message parameter codecs: caller pointers become normalized
per-message parameters and AAD, and generated nonces \/ detached
tags plan nested writeback through the output machinery.

Decode reuses 'Haskoki.FFI.Decode.decodeInputBytes' (the bound is
checked before any dereference, null-with-zero is empty,
null-with-length rejects) and adds the family AAD rule: cipher
families bind AAD, sign\/verify families reject it, mirroring the
core parameter check.

Writeback plans are pure 'OutputPlan's over nested regions
(@struct\/nonce@, @struct\/tag@): a wrong-length value rejects
with 'CKR_ARGUMENTS_BAD' before any planning; otherwise
size-query, short-buffer (with the required length), and exact
intents plan through 'planOutputs'. The encode side
("Haskoki.FFI.Encode") applies them to bound caller buffers.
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
  , readAeadParams
  , splitTag
  , planNonceWriteback
  , planTagWriteback
  ) where

import Control.Monad (guard)
import Data.Bits (shiftL, xor, (.&.), (.|.))
import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import Data.Maybe (isJust)
import Data.Word (Word, Word8, Word64)
import Foreign.C.Types (CULong (..))
import Foreign.Ptr (Ptr, castPtr, nullPtr)
import Foreign.Storable (peekByteOff, sizeOf)

import Haskoki.Bytes (foldBE, w64be)
import Haskoki.FFI.Decode (DecodeError (..), decodeInputBytes, maxInputBytes)
import Haskoki.FFI.NativeParams (chachaPolyNonceBytes, normalizeMechParams)
import Haskoki.Operation (MsgFamily (..))
import Haskoki.Operation.Codec (encodeInitInput, encodeMsgBegin, encodeMsgOneShot, encodeMsgNext)
import Haskoki.Operation.Message (MsgBegin (..), MsgOneShot (..), MsgNext (..), familyAad)
import Haskoki.Operation.State (msgFamilyOp)
import Haskoki.Output
  ( DataSource (..)
  , OpDisposition (..)
  , OutputPlan (..)
  , RegionOutcome (..)
  , ResultDisposition (..)
  , planOutputs
  )
import Haskoki.Recipe.Ccm (ccmRecipeFor)
import Haskoki.Recipe.Chacha20 (chachaPolyTagLen)
import Haskoki.Recipe.Gcm (gcmRecipeFor)
import Haskoki.Recipe.MessageAead
import Haskoki.Registry (MechanismId (..))
import Haskoki.Request (OutputIntent, OutputRegion (..))
import Haskoki.Types (ReturnCode (..))

-- | Normalized per-message parameters: the opaque parameter block
-- (typically a nonce or IV) plus the AEAD associated data.
data MsgParams = MsgParams
  { mpParams :: !ByteString
  , mpAad :: !ByteString
  } deriving (Eq, Show)

-- | Message-parameter failures: caller-memory faults shared with
-- the byte decoder, the family AAD rule, and short tag blobs.
data MsgParamError
  = MsgParamBadPointer !Word64
  | MsgParamTooLarge !Word64
  | MsgParamAadRejected
  | MsgParamShortTag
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
    then pure (if n == aeadStructSize mid then BS.empty else badAead)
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
  , auMakeIv :: !Bool -- ^ the generator counts (encryption only)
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

wordSize, ptrSize :: Int
wordSize = sizeOf (0 :: CULong)
ptrSize = sizeOf (nullPtr :: Ptr Word8)

-- | The size of @CK_GCM_MESSAGE_PARAMS@, @CK_CCM_MESSAGE_PARAMS@ or
-- @CK_SALSA20_CHACHA20_POLY1305_MSG_PARAMS@.
aeadStructSize :: MechanismId -> Word64
aeadStructSize mech = fromIntegral $ case () of
  _ | isJust (gcmRecipeFor mech) -> 4 * wordSize + 2 * ptrSize
    | isJust (ccmRecipeFor mech) -> 5 * wordSize + 2 * ptrSize
    | otherwise -> wordSize + 2 * ptrSize

-- | What a counter reservation is for: plain counting, or XOR with
-- the caller's candidate basis (the first basis wins for the key;
-- all generators share the key's counter).
data CounterUse
  = CounterPlain
  | CounterXor !Integer
  deriving (Eq, Show, Read)

-- | Read the message structure of an AEAD mechanism. The IV is read only
-- when a message starts, and the tag is never read here. 'Nothing' if the
-- random source fails, or if a counter generator's reservation fails
-- (a counter without a reservation never counts from a guess).
readAeadParams
  :: (Int -> IO (Maybe ByteString)) -> (CounterUse -> Word -> IO (Maybe (Word64, Integer)))
  -> AeadUse -> MechanismId
  -> Ptr Word8 -> Word64 -> IO (Maybe AeadCall)
readAeadParams random reserve use mech p size
  | size == 0 && not (auIv use || auTag use) = pure (Just (refused BS.empty))
  | size /= aeadStructSize mech = pure (Just (refused badAead))
  | isJust (gcmRecipeFor mech) = do
      iv <- ptrAt 0
      ivLen <- wordAt ptrSize
      fixed <- wordAt (ptrSize + wordSize)
      gen <- wordAt (ptrSize + 2 * wordSize)
      tag <- ptrAt (ptrSize + 3 * wordSize)
      tagBits <- wordAt (2 * ptrSize + 3 * wordSize)
      finish iv (Just ivLen) fixed gen tag (wholeBytes tagBits) 0
  | isJust (ccmRecipeFor mech) = do
      dataLen <- wordAt 0
      iv <- ptrAt wordSize
      ivLen <- wordAt (wordSize + ptrSize)
      fixed <- wordAt (2 * wordSize + ptrSize)
      gen <- wordAt (3 * wordSize + ptrSize)
      tag <- ptrAt (4 * wordSize + ptrSize)
      tagLen <- wordAt (4 * wordSize + 2 * ptrSize)
      finish iv (Just ivLen) fixed gen tag (Just tagLen) dataLen
  | otherwise = do
      iv <- ptrAt 0
      ivLen <- wordAt ptrSize
      tag <- ptrAt (ptrSize + wordSize)
      finish iv (chachaPolyNonceBytes ivLen) 0 0 tag
        (Just (fromIntegral chachaPolyTagLen)) 0
  where
    refused image = AeadCall image nullPtr nullPtr 0 False
    ptrAt = peekByteOff p :: Int -> IO (Ptr Word8)
    wordAt off = (\(CULong w) -> fromIntegral w) <$> peekByteOff p off :: IO Word64
    wholeBytes bits = if bits `mod` 8 == 0 then Just (bits `div` 8) else Nothing
    finish iv mIvLen fixed gen tag mTagLen dataLen =
      case checked of
        Nothing -> pure (Just (refused badAead))
        Just (ivLen, tagLen, mGen) -> do
          ivBytes <- if auIv use
            then BS.packCStringLen (castPtr iv, ivLen)
            else pure (BS.replicate ivLen 0)
          let low = lowFor ivLen
              allBits = allBitsFor ivLen
              candidate = foldBE ivBytes .&. low
          mMint <- case mGen of
            Nothing -> pure (Just (ivBytes, IvGiven))
            Just g
              | needsRandom g -> fmap (\bs -> (ivBytes, IvMade g fixedI bs)) <$> random ivLen
              | g == IvCounterXor -> do
                  mVB <- reserve (CounterXor candidate) fixedW
                  pure $ do
                    (v, basis) <- mVB
                    -- The minted IV counts the key's stored basis,
                    -- not whatever the buffer holds now.
                    let iv' = toBytes ivLen ((foldBE ivBytes .&. (low `xor` allBits)) .|. (basis .&. low))
                    Just (iv', IvMade g fixedI (w64be v))
              | isCounterGenerator g -> do
                  mVB <- reserve CounterPlain fixedW
                  pure $ do
                    (v, _) <- mVB
                    Just (ivBytes, IvMade g fixedI (w64be v))
              | otherwise -> pure (Just (ivBytes, IvMade g fixedI BS.empty))
          pure $ do
            (ivForEncode, source) <- mMint
            let msg = AeadMessage ivForEncode tagLen (fromIntegral dataLen) source
            Just (AeadCall (encodeAeadMessage mech msg) iv tag tagLen (isJust mGen))
      where
        fixedI = fromIntegral fixed :: Int
        fixedW = fromIntegral fixed :: Word
        widthOf n = 8 * n - fixedI
        lowFor n = (1 `shiftL` widthOf n) - 1 :: Integer
        allBitsFor n = (1 `shiftL` (8 * n)) - 1 :: Integer
        -- The longest IV of any recipe has 256 bytes, the longest tag 16.
        checked = do
          ivLen <- mIvLen
          tagLen <- mTagLen
          guard (ivLen > 0 && ivLen <= 256 && tagLen <= 16)
          guard (dataLen <= maxInputBytes)
          guard (not (auIv use) || iv /= nullPtr)
          guard (not (auTag use) || tag /= nullPtr)
          mGen <- if not (auIv use && auMakeIv use) || gen == 0
            then Just Nothing
            else do
              guard (fixed <= 8 * ivLen && gen <= 4)
              Just <$> ivGeneratorFor (fromIntegral gen)
          Just (fromIntegral ivLen, fromIntegral tagLen, mGen)

-- | Split a trailing tag off a @ciphertext \|\| tag@ blob. The
-- comparison runs in 'Integer' so a gigantic tag length rejects
-- instead of wrapping the split point.
splitTag :: Word64 -> ByteString -> Either MsgParamError (ByteString, ByteString)
splitTag tagLen blob
  | toInteger (BS.length blob) < toInteger tagLen = Left MsgParamShortTag
  | otherwise = Right (BS.splitAt (BS.length blob - fromIntegral tagLen) blob)

-- | Plan one generated-value writeback into a nested params field:
-- @struct@ names the params block, @field@ the leaf, @wanted@ the
-- mechanism's exact length. A wrong-length value rejects with
-- 'CKR_ARGUMENTS_BAD' before any planning.
planFieldWriteback :: String -> String -> Word64 -> ByteString -> OutputIntent -> OutputPlan
planFieldWriteback struct field wanted bytes intent
  | fromIntegral (BS.length bytes) /= wanted = OutputPlan
      { opCode = CKR_ARGUMENTS_BAD
      , opWrites = []
      , opLengths = []
      , opDispositions = [ResultDisposition [struct, field] CKR_ARGUMENTS_BAD OpKeep]
      , opReasons =
          [ field ++ " length " ++ show (BS.length bytes)
            ++ " mismatches mechanism length " ++ show wanted
          ]
      }
  | otherwise = planOutputs
      [ RegionOutcome
          (RegionNested struct [RegionBytes field intent])
          (Right (SourceNested [(field, SourceBytes bytes)]))
      ]

-- | Plan a generated-nonce writeback into the params block.
planNonceWriteback :: String -> Word64 -> ByteString -> OutputIntent -> OutputPlan
planNonceWriteback struct = planFieldWriteback struct "nonce"

-- | Plan a detached-tag writeback into the params block.
planTagWriteback :: String -> Word64 -> ByteString -> OutputIntent -> OutputPlan
planTagWriteback struct = planFieldWriteback struct "tag"
