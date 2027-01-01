{- | Hex text: fixed 16-digit numbers of the stores and byte strings.
-}
module Haskoki.Runtime.Storage.FixedHex
  ( hexDigit
  , hexVal
  , hexBytes
  , encodeHex16
  , decodeHex16
  , encodeHexWord64
  , decodeHexWord64
  ) where

import Control.Monad (guard)
import Data.Bits (shiftR, (.&.))
import Data.ByteString (ByteString)
import qualified Data.ByteString as BS
import Data.Char (digitToInt, intToDigit, isHexDigit)
import Data.Word (Word64)

-- | One hex digit, lowercase.
hexDigit :: Int -> Char
hexDigit = intToDigit

-- | One hex digit value (either case on decode).
hexVal :: Char -> Int
hexVal = digitToInt

-- | Bytes as lowercase hex.
hexBytes :: ByteString -> String
hexBytes = concatMap byte . BS.unpack
  where
    byte w = [hexDigit (fromIntegral (w `shiftR` 4)), hexDigit (fromIntegral (w .&. 15))]

-- | A 'Word64' as 16 lowercase hex characters.
encodeHexWord64 :: Word64 -> String
encodeHexWord64 w =
  [hexDigit (fromIntegral ((w `shiftR` s) .&. 0xF)) | s <- [60, 56 .. 0]]

-- | Exactly 16 hex characters as a 'Word64'; anything else fails.
decodeHexWord64 :: String -> Maybe Word64
decodeHexWord64 s
  | length s == 16, all isHexDigit s =
      Just (foldl (\acc c -> acc * 16 + fromIntegral (hexVal c)) 0 s)
  | otherwise = Nothing

-- | A non-negative 'Int' as 16 lowercase hex characters.
encodeHex16 :: Int -> String
encodeHex16 = encodeHexWord64 . fromIntegral

-- | Exactly 16 hex characters as a non-negative 'Int'; a value past the
-- 'Int' range fails.
decodeHex16 :: String -> Maybe Int
decodeHex16 s = do
  w <- decodeHexWord64 s
  guard (w <= fromIntegral (maxBound :: Int))
  pure (fromIntegral w)
