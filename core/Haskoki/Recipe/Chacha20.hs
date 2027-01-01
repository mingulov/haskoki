{- | ChaCha20 stream + ChaCha20-Poly1305 AEAD mechanism recipe.

Two rows, two codecs:

* @CKM_CHACHA20_POLY1305@ takes the canonical
  @chacha20poly1305-params/1@ image: tag length (u64be, always
  16 - the Poly1305 tag is fixed), nonce length (u64be, always
  12 - the IETF 96-bit nonce), nonce, AAD (the remainder).
* @CKM_CHACHA20@ takes the canonical @chacha20-params/1@
  image: initial block counter (u64be, the full 32-bit space),
  nonce length (u64be, always 12), nonce.

Encoding is total; validation is strict.
-}
{-# LANGUAGE OverloadedStrings #-}
module Haskoki.Recipe.Chacha20
  ( Chacha20Recipe (..)
  , chachaRecipes
  , chachaRecipeFor
  , chachaKeyLen
  , chachaPolyCodec
  , chachaStreamCodec
  , chachaCodecFor
  , encodeChachaPolyParams
  , decodeChachaPolyParams
  , chachaPolyParamsValid
  , encodeChachaStreamParams
  , decodeChachaStreamParams
  , encodeChachaIv
  , chachaNextImage
  , chachaStreamParamsValid
  , chachaParamsValid
  , chachaBlocksLeft
  , chachaPolyTagLen
  , chachaNonceLen
  ) where

import Data.Bits (shiftR, (.&.))
import Data.ByteString (ByteString)
import qualified Data.ByteString as BS
import Data.Word (Word8)

import Haskoki.Bytes (exactU64be, u64be)
import Haskoki.Registry.Generated (mustGeneratedId)
import Haskoki.Registry.Types (MechanismId (..), MechanismName, ParameterCodec (..))

-- | One ChaCha20 recipe row.
data Chacha20Recipe = Chacha20Recipe
  { chachaName :: !MechanismName
  } deriving (Eq, Show)

-- | The recipe rows (AEAD + raw stream).
chachaRecipes :: [Chacha20Recipe]
chachaRecipes =
  [ Chacha20Recipe "CKM_CHACHA20_POLY1305"
  , Chacha20Recipe "CKM_CHACHA20"
  ]

-- | The AEAD parameter codec.
chachaPolyCodec :: ParameterCodec
chachaPolyCodec = ParameterCodec "chacha20poly1305-params" 1

-- | The raw-stream parameter codec.
chachaStreamCodec :: ParameterCodec
chachaStreamCodec = ParameterCodec "chacha20-params" 1

-- | The codec for one recipe row.
chachaCodecFor :: Chacha20Recipe -> ParameterCodec
chachaCodecFor r
  | chachaName r == "CKM_CHACHA20_POLY1305" = chachaPolyCodec
  | otherwise = chachaStreamCodec

-- | Recipe row by mechanism id.
chachaRecipeFor :: MechanismId -> Maybe Chacha20Recipe
chachaRecipeFor (MechanismId m)
  | m == mustGeneratedId "CKM_CHACHA20_POLY1305" =
      Just (Chacha20Recipe "CKM_CHACHA20_POLY1305")
  | m == mustGeneratedId "CKM_CHACHA20" =
      Just (Chacha20Recipe "CKM_CHACHA20")
  | otherwise = Nothing

-- | The fixed Poly1305 tag width in bytes.
chachaPolyTagLen :: Int
chachaPolyTagLen = 16

-- | The IETF 96-bit nonce width in bytes (both rows).
chachaNonceLen :: Int
chachaNonceLen = 12

-- | The nonce of the original ChaCha20, which has a 64-bit counter.
chachaOriginalNonceLen :: Int
chachaOriginalNonceLen = 8

-- | Encode AEAD parameters: tag length, nonce length, nonce, AAD.
encodeChachaPolyParams :: ByteString -> ByteString -> Int -> ByteString
encodeChachaPolyParams nonce aad tagLen =
  u64be tagLen <> u64be (BS.length nonce) <> nonce <> aad

-- | Decode AEAD parameters: @(nonce, aad, tagLen)@. 'Nothing' on
-- truncation or negative lengths (which cannot encode).
decodeChachaPolyParams :: ByteString -> Maybe (ByteString, ByteString, Int)
decodeChachaPolyParams bs = do
  let (wTag, r1) = BS.splitAt 8 bs
  let (wNonce, r2) = BS.splitAt 8 r1
  tagLen <- exactU64be wTag
  nonceLen <- exactU64be wNonce
  if nonceLen < 0 || BS.length r2 < nonceLen
    then Nothing
    else let (nonce, aad) = BS.splitAt nonceLen r2
         in Just (nonce, aad, tagLen)

-- | Validate canonical AEAD parameters: the image decodes, the
-- tag is the fixed 16 bytes, and the nonce is the IETF 12.
chachaPolyParamsValid :: Chacha20Recipe -> ByteString -> Bool
chachaPolyParamsValid _ bs = case decodeChachaPolyParams bs of
  Just (nonce, _, tagLen) ->
    tagLen == chachaPolyTagLen
      && BS.length nonce == chachaNonceLen
  Nothing -> False

-- | Encode raw-stream parameters: counter, nonce length, nonce.
encodeChachaStreamParams :: Int -> ByteString -> ByteString
encodeChachaStreamParams counter nonce =
  u64be counter <> u64be (BS.length nonce) <> nonce

-- | Decode raw-stream parameters: @(counter, nonce)@. 'Nothing'
-- on truncation, negative lengths, or trailing garbage (the
-- stream image is exact-length).
decodeChachaStreamParams :: ByteString -> Maybe (Int, ByteString)
decodeChachaStreamParams bs = do
  let (wCtr, r1) = BS.splitAt 8 bs
  let (wNonce, r2) = BS.splitAt 8 r1
  counter <- exactU64be wCtr
  nonceLen <- exactU64be wNonce
  if nonceLen < 0 || BS.length r2 /= nonceLen
    then Nothing
    else Just (counter, r2)

-- | Encode the backend ChaCha20 IV framing, the 16 bytes that
-- @EVP_chacha20@ takes: the little-endian initial block counter, four
-- bytes of it or eight, and the nonce (RFC 8439 section 2.4.2).
encodeChachaIv :: Int -> ByteString -> ByteString
encodeChachaIv counter nonce
  | BS.length nonce == chachaOriginalNonceLen =
      encodeWord32LE counter <> encodeWord32LE (counter `shiftR` 32) <> nonce
  | otherwise = encodeWord32LE counter <> nonce

-- | How many more blocks a raw-stream image has after its counter. The
-- 32-bit counter of a 96-bit nonce ends at 256 GB; the other one is cut at
-- 63 bits, which nobody reaches.
chachaBlocksLeft :: ByteString -> Int
chachaBlocksLeft bs = case decodeChachaStreamParams bs of
  Just (counter, nonce)
    | BS.length nonce == chachaNonceLen -> 0x100000000 - counter
    | otherwise -> maxBound - counter
  Nothing -> 0

-- | Advance a raw-stream image by whole 64-byte blocks. 'Nothing' on a
-- malformed image or past the last block.
chachaNextImage :: ByteString -> Int -> Maybe ByteString
chachaNextImage bs blocks = do
  (counter, nonce) <- decodeChachaStreamParams bs
  if blocks < chachaBlocksLeft bs
    then Just (encodeChachaStreamParams (counter + blocks) nonce)
    else Nothing

-- | Encode one 4-byte little-endian word.
encodeWord32LE :: Int -> ByteString
encodeWord32LE n = BS.pack [byte s | s <- [0, 8, 16, 24]]
  where
    byte :: Int -> Word8
    byte s = fromIntegral ((n `shiftR` s) .&. 0xff)

-- | Validate canonical raw-stream parameters: the image decodes
-- exactly, the nonce is the IETF one or the original one, and the
-- counter fits with it.
chachaStreamParamsValid :: Chacha20Recipe -> ByteString -> Bool
chachaStreamParamsValid _ bs = case decodeChachaStreamParams bs of
  Just (counter, nonce) ->
    counter >= 0
      && chachaBlocksLeft bs > 0
      && BS.length nonce `elem` [chachaNonceLen, chachaOriginalNonceLen]
  Nothing -> False

-- | Validate canonical parameters for either row.
chachaParamsValid :: Chacha20Recipe -> ByteString -> Bool
chachaParamsValid r bs
  | chachaName r == "CKM_CHACHA20_POLY1305" = chachaPolyParamsValid r bs
  | otherwise = chachaStreamParamsValid r bs

-- | The only key length in bytes.
chachaKeyLen :: Int
chachaKeyLen = 32
