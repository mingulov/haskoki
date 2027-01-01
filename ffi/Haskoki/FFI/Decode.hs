{- | Native decode side: caller pointers become normalized,
address-free values.

Input bytes are copied into owned 'ByteString's under 'maxInputBytes';
the bound is checked before any dereference.
-}
module Haskoki.FFI.Decode
  ( DecodeError (..)
  , maxInputBytes
  , decodeInputBytes
  ) where

import Data.ByteString (ByteString)
import qualified Data.ByteString as BS
import Data.Word (Word8, Word64)
import Foreign.Ptr (Ptr, castPtr, nullPtr)

-- | Bound on any single decoded input (16 MiB, matching
-- 'Haskoki.Output.maxOutputBytes'). Lengths past this bound reject
-- before any pointer is dereferenced.
maxInputBytes :: Word64
maxInputBytes = 16 * 1024 * 1024

-- | Input-decoding failure: a null pointer carrying a nonzero
-- length, or a length past 'maxInputBytes'.
data DecodeError
  = DecodeNullInput !Word64
  | DecodeTooLarge !Word64
  deriving (Eq, Show)

-- | Copy @len@ input bytes into owned storage. The bound is checked
-- first (a huge length rejects even from null); null-with-zero is
-- empty; null-with-length rejects.
decodeInputBytes :: Ptr Word8 -> Word64 -> IO (Either DecodeError ByteString)
decodeInputBytes ptr len
  | len > maxInputBytes = pure (Left (DecodeTooLarge len))
  | ptr == nullPtr =
      if len == 0
        then pure (Right BS.empty)
        else pure (Left (DecodeNullInput len))
  | otherwise = Right <$> BS.packCStringLen (castPtr ptr, fromIntegral len)
