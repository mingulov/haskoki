-- | Is the memory there that a caller names? See @cbits/caller_memory.h@.
module Haskoki.FFI.Memory
  ( ifThere
  , readable
  , readableName
  , writable
  ) where

import Data.Word (Word64, Word8)
import Foreign.C.Types (CInt (..), CULong)
import Foreign.Ptr (Ptr, castPtr)

import Haskoki.FFI.Guards (rvOf)
import Haskoki.Types (ReturnCode (CKR_ARGUMENTS_BAD))

-- | Go on if the memory is there. Otherwise the argument is bad.
ifThere :: IO Bool -> IO CULong -> IO CULong
ifThere there act = there >>= \ok -> if ok then act else pure (rvOf CKR_ARGUMENTS_BAD)

-- | Whether the bytes can be read. Null has none.
readable :: Ptr a -> Word64 -> IO Bool
readable p n = (/= 0) <$> c_readable (castPtr p) n

-- | Whether the bytes can be written.
writable :: Ptr a -> Word64 -> IO Bool
writable p n = (/= 0) <$> c_writable (castPtr p) n

-- | Whether a name can be read up to its end, or up to 32 bytes.
readableName :: Ptr a -> IO Bool
readableName p = (/= 0) <$> c_readableName (castPtr p)

foreign import ccall unsafe "haskoki_readable"
  c_readable :: Ptr Word8 -> Word64 -> IO CInt
foreign import ccall unsafe "haskoki_writable"
  c_writable :: Ptr Word8 -> Word64 -> IO CInt
foreign import ccall unsafe "haskoki_readable_name"
  c_readableName :: Ptr Word8 -> IO CInt
