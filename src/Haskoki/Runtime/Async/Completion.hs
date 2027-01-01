{- | Async completion records and codecs.
-}
module Haskoki.Runtime.Async.Completion
  ( Completion (..)
  , encodeCompletion
  , decodeCompletion
  ) where

import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import Haskoki.Bytes (foldBE, u32be)
import Haskoki.Output (maxOutputBytes)

-- ---------------------------------------------------------------------------
-- Completion records and codecs
-- ---------------------------------------------------------------------------

-- | One delivered completion: the exact bytes (sign\/digest).
newtype Completion = CompBytes ByteString
  deriving (Eq, Show)

-- | Canonical completion bytes: @0x01@, the length as @u32BE@, the
-- bytes. Encode sides only ever emit exact frames.
encodeCompletion :: Completion -> ByteString
encodeCompletion (CompBytes bs) =
  BS.pack [0x01] <> u32be (BS.length bs) <> bs

-- | Strict completion decode: exact-length frames only. Bad tags,
-- short or trailing bytes, and byte lengths past 'maxOutputBytes'
-- all reject.
decodeCompletion :: ByteString -> Maybe Completion
decodeCompletion bs = case BS.uncons bs of
  Just (0x01, rest)
    | BS.length rest >= 4 ->
        let (bLen, payload) = BS.splitAt 4 rest
            n = foldBE bLen
        in if n > toInteger maxOutputBytes
          then Nothing
          else if fromInteger n /= BS.length payload
            then Nothing
            else Just (CompBytes payload)
  _ -> Nothing

-- Integer framing lives in Haskoki.Bytes (u32be/foldBE).
