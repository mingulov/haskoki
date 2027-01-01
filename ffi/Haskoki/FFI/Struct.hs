{- | Reading caller C structs.

A 'Struct' is written once, field by field, in the order of the header.
Its size and every offset follow from that, so they cannot disagree. All
PKCS#11 parameter structs are made of words, pointers and flag bytes
that the compiler pads to a word, on every ABI where a pointer is as wide
as @CK_ULONG@.

A 'Struct' answers 'Nothing' when it refuses what it reads; the fields
after a refusal are not read.
-}
module Haskoki.FFI.Struct
  ( Struct
  , structSize
  , readStruct
  , readArray
    -- * Fields
  , word
  , pointer
  , flag
  , flags2
  , byte
  , inline
  , skip
  , slot
  , place
  , pointed
    -- * Pointed-to bytes
  , blob
  , blobLengthFirst
  , blobOf
  , chaseBytes
    -- * Checks
  , orRefuse
  , refine
  , chased
  ) where

import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import Data.Word (Word64, Word8)
import Foreign.C.Types (CULong (..))
import Foreign.Ptr (Ptr, castPtr, nullPtr, plusPtr)
import Foreign.Storable (peekByteOff, sizeOf)

import Haskoki.FFI.Decode (maxInputBytes)
import Haskoki.FFI.Memory (readable, writable)

data Struct a = Struct
  { structSize :: !Int -- ^ the size in bytes
  , readAt :: Ptr Word8 -> IO (Maybe a)
  }

instance Functor Struct where
  fmap f (Struct n r) = Struct n (fmap (fmap f) . r)

instance Applicative Struct where
  pure a = Struct 0 (const (pure (Just a)))
  Struct n rf <*> Struct m ra = Struct (n + m) $ \p ->
    rf p >>= maybe (pure Nothing) (\f -> fmap f <$> ra (p `plusPtr` n))

-- | Read the struct at a pointer. A null pointer, memory that is not there
-- and an image of another size are refused.
readStruct :: Struct a -> Ptr Word8 -> Word64 -> IO (Maybe a)
readStruct s p len
  | len /= fromIntegral (structSize s) = pure Nothing
  | otherwise = whenThere (readable p len) (readAt s p)

whenThere :: IO Bool -> IO (Maybe a) -> IO (Maybe a)
whenThere there act = there >>= \ok -> if ok then act else pure Nothing

-- | Read an array of structs, in order, up to the first refusal. The
-- caller bounds the count.
readArray :: Struct a -> Ptr Word8 -> Word64 -> IO (Maybe [a])
readArray s p count
  | count == 0 = pure (Just [])
  | otherwise = whenThere (readable p (count * fromIntegral (structSize s))) (go 0)
  where
    go i
      | i >= count = pure (Just [])
      | otherwise = readAt s (p `plusPtr` (fromIntegral i * structSize s))
          >>= maybe (pure Nothing) (\a -> fmap (a :) <$> go (i + 1))

wordSize :: Int
wordSize = sizeOf (undefined :: CULong)

-- | A @CK_ULONG@.
word :: Struct Word64
word = Struct wordSize $ \p -> do
  CULong w <- peekByteOff p 0
  pure (Just (fromIntegral w))

pointer :: Struct (Ptr a)
pointer = Struct (sizeOf (nullPtr :: Ptr ())) (\p -> Just <$> peekByteOff p 0)

-- | One byte, padded to a word.
byte :: Struct Word8
byte = Struct wordSize (\p -> Just <$> peekByteOff p 0)

-- | A @CK_BBOOL@, padded to a word. Only 0 and 1 are accepted.
flag :: Struct Bool
flag = refine boolOf byte

-- | Two adjacent @CK_BBOOL@, padded to a word.
flags2 :: Struct (Bool, Bool)
flags2 = Struct wordSize $ \p -> do
  a <- peekByteOff p 0
  b <- peekByteOff p 1
  pure ((,) <$> boolOf a <*> boolOf b)

boolOf :: Word8 -> Maybe Bool
boolOf 0 = Just False
boolOf 1 = Just True
boolOf _ = Nothing

-- | Bytes that are part of the struct.
inline :: Int -> Struct ByteString
inline n = Struct n (\p -> Just <$> BS.packCStringLen (castPtr p, n))

-- | Fields that are not read.
skip :: Struct a -> Struct ()
skip s = Struct (structSize s) (const (pure (Just ())))

-- | Where a field is, for a value that the caller wants back.
slot :: Struct a -> Struct (Ptr b)
slot s = Struct (structSize s) $ \p ->
  whenThere (writable p (fromIntegral (structSize s))) (pure (Just (castPtr p)))

-- | A pointer to a place for that many bytes, which the caller wants
-- back. It may be null.
place :: Word64 -> Struct (Ptr a)
place n = chased (\p -> if p == nullPtr then pure (Just p) else whenThere (writable p n) (pure (Just p))) pointer

-- | A pointer to another struct. A null pointer is refused.
pointed :: Struct a -> Struct a
pointed s = chased (\p -> readStruct s p (fromIntegral (structSize s))) pointer

-- | A pointer and a byte count, chased.
blob :: Struct ByteString
blob = blobOf Just

-- | A byte count and a pointer, chased.
blobLengthFirst :: Struct ByteString
blobLengthFirst = chased (uncurry (flip chaseBytes)) ((,) <$> word <*> pointer)

-- | A pointer and a length in some other unit, which the function turns
-- into bytes.
blobOf :: (Word64 -> Maybe Word64) -> Struct ByteString
blobOf toBytes = chased (\(p, n) -> maybe (pure Nothing) (chaseBytes p) (toBytes n))
  ((,) <$> pointer <*> word)

-- | Copy one bounded byte string from caller memory. A zero length reads
-- nothing; a null pointer with a length, and a length over
-- 'maxInputBytes', are refused, and so is memory that is not there.
chaseBytes :: Ptr Word8 -> Word64 -> IO (Maybe ByteString)
chaseBytes ptr len
  | len == 0 = pure (Just BS.empty)
  | len > maxInputBytes = pure Nothing
  | otherwise = whenThere (readable ptr len) $
      Just <$> BS.packCStringLen (castPtr ptr, fromIntegral len)

orRefuse :: Struct (Maybe a) -> Struct a
orRefuse = refine id

refine :: (a -> Maybe b) -> Struct a -> Struct b
refine f = chased (pure . f)

-- | Follow what was read into more caller memory.
chased :: (a -> IO (Maybe b)) -> Struct a -> Struct b
chased f (Struct n r) = Struct n (\p -> r p >>= maybe (pure Nothing) f)
