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

Deliberately NOT consolidated here: little-endian pairs (the
'Word64' @CK_ULONG@ shape), masked folds, variable-length DER
length folds, zero-padding decodes, and the 'Word'-typed takes in
'Haskoki.Operation.Codec', which form their own single-owner family.

Pure leaf: @base@ and @bytestring@ only.
-}
module Haskoki.Bytes
  ( u16be
  , u32be
  , u64be
  , w64be
  , foldBE
  , pkcs7Pad
  , pkcs7Unpad
  , bitsOf
  , takeU16be
  , takeU32be
  , takeU64be
  ) where

import Control.Monad (guard)
import Data.Bits (countLeadingZeros, shiftR)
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
