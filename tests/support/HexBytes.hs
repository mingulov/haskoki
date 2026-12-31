-- | Shared test-only hex decoder.
--
-- The engine and recipe specs decoded hex vectors with a local
-- copy each; one definition keeps them from drifting apart.
module HexBytes
  ( hex
  ) where

import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import Data.Char (digitToInt, isHexDigit)

-- | Decode a hex string (whitespace-tolerant).
hex :: String -> ByteString
hex s = BS.pack (go (filter isHexDigit s))
  where
    go [] = []
    go (a : b : rest) = fromIntegral (digitToInt a * 16 + digitToInt b) : go rest
    go [_] = error "hex: odd digit count"
