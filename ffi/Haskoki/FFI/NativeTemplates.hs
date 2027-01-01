{- | Attribute arrays that a caller struct or an attribute value points to.

The C side packs the primary template of a call
(@haskoki_std_pack_template@). These readers give the same records for
the templates it cannot reach: the additional keys of an SP 800-108
derive, and the attributes whose value is itself a template. Values are
not decoded here; the shared frame decoder does that, so every template is
admitted, refused and coded alike.
-}
{-# LANGUAGE OverloadedStrings #-}
module Haskoki.FFI.NativeTemplates
  ( ckAttrSize
  , chaseAttrRecords
  , expandTemplates
  ) where

import Data.Bits (shiftR)
import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import Data.IORef (newIORef, readIORef, writeIORef)
import Data.Word (Word64, Word8)
import Foreign.Ptr (Ptr, castPtr)

import Haskoki.Attribute (maxAttributeBytes)
import Haskoki.Attribute.Generated (attributeIdByName)
import Haskoki.FFI.Decode (maxInputBytes)
import Haskoki.FFI.Struct (Struct, chaseBytes, pointer, readArray, readStruct, structSize, word)
import Haskoki.Object (maxTemplateEntries)

-- | @CK_ATTRIBUTE@: the type, the value pointer and the value length.
attribute :: Struct (Word64, Ptr Word8, Word64)
attribute = (,,) <$> word <*> pointer <*> word

ckAttrSize :: Int
ckAttrSize = structSize attribute

-- | Copy an attribute array into raw records, in order. It has the
-- bounds of the C packer: the entry count, 16 MiB for one value, and
-- the size of the packed frame (an 8-byte count, 16 bytes per entry and
-- 16 MiB of values). A value is checked before it is copied.
chaseAttrRecords :: Ptr Word8 -> Word64 -> IO (Maybe [(Word64, ByteString)])
chaseAttrRecords pAttrs n
  | n > fromIntegral maxTemplateEntries = pure Nothing
  | otherwise = readArray attribute pAttrs n
      >>= maybe (pure Nothing) (copy 8) >>= maybe (pure Nothing) expandTemplates
  where
    copy _ [] = pure (Just [])
    copy total ((typ, pVal, len) : rest)
      | len > maxInputBytes || total + 16 + len > frameBound = pure Nothing
      | otherwise = chaseBytes pVal len >>= maybe (pure Nothing)
          (\val -> fmap ((typ, val) :) <$> copy (total + 16 + len) rest)
    frameBound = maxInputBytes + 8 + 16 * fromIntegral maxTemplateEntries

-- | Follow the pointers of the attributes whose value is a template, an
-- array of @CK_ATTRIBUTE@: each such value becomes a template frame. The
-- templates in one call have at most 'maxTemplateEntries' attributes and
-- 'maxAttributeBytes' in all and are nested four deep, so an array that
-- contains itself ends. 'Nothing' when a value is no such array or
-- passes a bound.
expandTemplates :: [(Word64, ByteString)] -> IO (Maybe [(Word64, ByteString)])
expandTemplates records = do
  left <- newIORef (maxTemplateEntries, maxAttributeBytes)
  sequence <$> mapM (expand left (4 :: Int)) records
  where
    expand left depth (typ, val)
      | typ `notElem` templateIds = pure (Just (typ, val))
      | wrong /= 0 || n > maxTemplateEntries || depth == 0 = pure Nothing
      | otherwise = fmap ((,) typ . pack) . sequence <$>
          mapM (\i -> entry left depth (BS.drop (i * ckAttrSize) val)) [0 .. n - 1]
      where (n, wrong) = BS.length val `divMod` ckAttrSize
    entry left depth image = do
      header <- BS.useAsCStringLen image $ \(el, _) ->
        readStruct attribute (castPtr el) (fromIntegral ckAttrSize)
      (entries, bytes) <- readIORef left
      case header of
        Just (typ, pVal, len) | entries > 0 && len <= fromIntegral bytes -> do
          writeIORef left (entries - 1, bytes - fromIntegral len)
          chaseBytes pVal len >>=
            maybe (pure Nothing) (\val -> expand left (depth - 1) (typ, val))
        _ -> pure Nothing
    pack entries = BS.concat (le (length entries)
      : concat [[leWord t, le (BS.length v), v] | (t, v) <- entries])
    le = leWord . fromIntegral
    leWord :: Word64 -> ByteString
    leWord w = BS.pack [fromIntegral (w `shiftR` (8 * i)) | i <- [0 .. 7]]
    templateIds = [w | Just w <- map attributeIdByName
      [ "CKA_WRAP_TEMPLATE", "CKA_UNWRAP_TEMPLATE", "CKA_DERIVE_TEMPLATE"
      , "CKA_ENCAPSULATE_TEMPLATE", "CKA_DECAPSULATE_TEMPLATE" ]]

