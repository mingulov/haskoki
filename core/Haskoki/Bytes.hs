{- | Canonical big-endian integer framing.

The one home for the @u16be@\/@u32be@\/@u64be@ encoders and the
'foldBE' decoder, previously copied per module (div\/mod form in
'Int', shift form in 'Word16'\/'Word32'\/'Word64', and day-one
local copies in tests). Callers converting from a 'Word'
type do so at the boundary with 'fromIntegral': for 16\/32
bits the conversion is exact, and for 64 bits the mod-2^64
wrap matches the shift form bit for bit (pinned by the
equivalence properties in @CodecProps@, full-range
'QuickCheck' over every form, negatives included).

The little-endian pair is the 'Word64' of a caller's @CK_ULONG@.

Deliberately NOT consolidated here: masked folds, variable-length DER
length folds and zero-padding decodes.

Pure leaf: @base@ and @bytestring@ only.
-}
module Haskoki.Bytes
  ( u16be
  , u32be
  , u64be
  , w64be
  , w64le
  , prefixed
  , foldBE
  , pkcs7Pad
  , pkcs7Unpad
  , bitsOf
  , takeU16be
  , takeU32be
  , takeU64be
  , takeW64be
  , takeW64le
  , exactU64be
  , exactW64le
  , takeSized
  , takePrefixed
  ) where

import Control.Monad (guard)
import Data.Bits (countLeadingZeros, shiftL, shiftR, (.|.))
import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import Data.Word (Word64)

-- | 2-byte big-endian framing.
u16be :: Int -> ByteString
u16be n = BS.pack
  [ fromIntegral (n `div` 256 `mod` 256)
  , fromIntegral (n `mod` 256)
  ]

-- | 4-byte big-endian framing.
u32be :: Int -> ByteString
u32be n = BS.pack
  [ fromIntegral (n `div` 16777216 `mod` 256)
  , fromIntegral (n `div` 65536 `mod` 256)
  , fromIntegral (n `div` 256 `mod` 256)
  , fromIntegral (n `mod` 256)
  ]

-- | 8-byte big-endian framing.
u64be :: Int -> ByteString
u64be n = BS.pack
  [ fromIntegral (n `div` 72057594037927936 `mod` 256)
  , fromIntegral (n `div` 281474976710656 `mod` 256)
  , fromIntegral (n `div` 1099511627776 `mod` 256)
  , fromIntegral (n `div` 4294967296 `mod` 256)
  , fromIntegral (n `div` 16777216 `mod` 256)
  , fromIntegral (n `div` 65536 `mod` 256)
  , fromIntegral (n `div` 256 `mod` 256)
  , fromIntegral (n `mod` 256)
  ]

-- | 8-byte big-endian 'Word64' (the 'Int' 'u64be' cannot hold values
-- past 2^63).
w64be :: Word64 -> ByteString
w64be w = BS.pack (map byte [56, 48 .. 0])
  where
    byte s = fromIntegral (w `shiftR` s)

-- | The 8 bytes of a @CK_ULONG@ in the memory of the caller.
w64le :: Word64 -> ByteString
w64le w = BS.pack [fromIntegral (w `shiftR` s) | s <- [0, 8 .. 56]]

-- | A blob behind its 4-byte length.
prefixed :: ByteString -> ByteString
prefixed bs = u32be (BS.length bs) <> bs

-- | Big-endian fold computed in 'Integer' so large values never wrap.
foldBE :: ByteString -> Integer
foldBE = BS.foldl' (\acc b -> acc * 256 + fromIntegral b) 0

-- | Pad to a multiple of the block width, always adding at least one
-- byte. 'Nothing' for block widths outside the PKCS#7 byte range.
pkcs7Pad :: Int -> ByteString -> Maybe ByteString
pkcs7Pad block bs
  | block < 1 || block > 255 = Nothing
  | otherwise = Just (bs <> BS.replicate n (fromIntegral n))
  where
    n = block - (BS.length bs `mod` block)

-- | Strip PKCS#7 padding, checking the framing strictly: non-empty
-- block-aligned input, a pad length in @1..block@, and every pad byte
-- equal to the length. Anything else is 'Nothing'.
pkcs7Unpad :: Int -> ByteString -> Maybe ByteString
pkcs7Unpad block bs = do
  guard (block >= 1 && block <= 255)
  let len = BS.length bs
  guard (len > 0 && len `mod` block == 0)
  let padByte = BS.index bs (len - 1)
      n = fromIntegral padByte
  guard (n >= 1 && n <= min block len)
  let (plain, pad) = BS.splitAt (len - n) bs
  guard (BS.all (== padByte) pad)
  pure plain

-- | Bit length of an unsigned big-endian integer: leading zero bytes
-- contribute nothing, the empty (all-zero) input has 0 bits.
bitsOf :: ByteString -> Int
bitsOf bs = case BS.dropWhile (== 0) bs of
  stripped
    | BS.null stripped -> 0
    | otherwise -> BS.length stripped * 8 - countLeadingZeros (BS.head stripped)

-- | Take a 2-byte big-endian frame, 'Nothing' on truncation.
takeU16be :: ByteString -> Maybe (Int, ByteString)
takeU16be bs
  | BS.length bs < 2 = Nothing
  | otherwise =
      let (w, rest) = BS.splitAt 2 bs
      in Just (fromInteger (foldBE w), rest)

-- | Take a 4-byte big-endian frame, 'Nothing' on truncation.
takeU32be :: ByteString -> Maybe (Int, ByteString)
takeU32be bs
  | BS.length bs < 4 = Nothing
  | otherwise =
      let (w, rest) = BS.splitAt 4 bs
      in Just (fromInteger (foldBE w), rest)

-- | Take an 8-byte big-endian frame, 'Nothing' on truncation.
takeU64be :: ByteString -> Maybe (Int, ByteString)
takeU64be bs
  | BS.length bs < 8 = Nothing
  | otherwise =
      let (w, rest) = BS.splitAt 8 bs
      in Just (fromInteger (foldBE w), rest)

-- | Take an 8-byte big-endian 'Word64', 'Nothing' on truncation.
takeW64be :: ByteString -> Maybe (Word64, ByteString)
takeW64be bs
  | BS.length bs < 8 = Nothing
  | otherwise =
      let (w, rest) = BS.splitAt 8 bs
      in Just (fromInteger (foldBE w), rest)

-- | Take one caller-native @CK_ULONG@, 'Nothing' on truncation.
takeW64le :: ByteString -> Maybe (Word64, ByteString)
takeW64le bs
  | BS.length bs < 8 = Nothing
  | otherwise =
      let (w, rest) = BS.splitAt 8 bs
      in Just (BS.foldr (\b acc -> acc `shiftL` 8 .|. fromIntegral b) 0 w, rest)

-- | The whole input as one 8-byte big-endian number.
exactU64be :: ByteString -> Maybe Int
exactU64be = exactly . takeU64be

-- | The whole input as one caller-native @CK_ULONG@.
exactW64le :: ByteString -> Maybe Word64
exactW64le = exactly . takeW64le

exactly :: Maybe (a, ByteString) -> Maybe a
exactly taken = case taken of
  Just (a, rest) | BS.null rest -> Just a
  _ -> Nothing

-- | Take a blob behind its 8-byte length.
takeSized :: ByteString -> Maybe (ByteString, ByteString)
takeSized bs = takeU64be bs >>= takeCounted

-- | Take a blob behind its 4-byte length ('prefixed').
takePrefixed :: ByteString -> Maybe (ByteString, ByteString)
takePrefixed bs = takeU32be bs >>= takeCounted

takeCounted :: (Int, ByteString) -> Maybe (ByteString, ByteString)
takeCounted (n, rest)
  | n < 0 || n > BS.length rest = Nothing
  | otherwise = Just (BS.splitAt n rest)
