{- | Bytes that grow part by part.

Multipart input comes in parts of any size. Joining each part to one
strict string copies all earlier bytes again; this keeps a few strings
of falling size and joins equals only, so a byte is copied a
logarithmic number of times at most.
-}
module Haskoki.ByteBuffer
  ( ByteBuffer
  , emptyBuffer
  , bufferFrom
  , appendBytes
  , bufferLength
  , bufferBytes
  ) where

import qualified Data.ByteString as BS
import Data.ByteString (ByteString)

-- | The length, and the parts, the last one first. Each part is longer
-- than the one before it in the list.
data ByteBuffer = ByteBuffer !Int ![ByteString]

instance Eq ByteBuffer where
  a == b = bufferLength a == bufferLength b && bufferBytes a == bufferBytes b

instance Show ByteBuffer where
  showsPrec d = showsPrec d . bufferBytes

emptyBuffer :: ByteBuffer
emptyBuffer = ByteBuffer 0 []

bufferFrom :: ByteString -> ByteBuffer
bufferFrom = appendBytes emptyBuffer

appendBytes :: ByteBuffer -> ByteString -> ByteBuffer
appendBytes buffer@(ByteBuffer n parts) part
  | BS.null part = buffer
  | otherwise = ByteBuffer (n + BS.length part) (push parts part)
  where
    push (top : rest) !new
      | BS.length top <= BS.length new = push rest (top <> new)
    push older !new = new : older

bufferLength :: ByteBuffer -> Int
bufferLength (ByteBuffer n _) = n

-- | All bytes in one string: a copy, unless there is one part only.
bufferBytes :: ByteBuffer -> ByteString
bufferBytes (ByteBuffer _ parts) = BS.concat (reverse parts)
