{- | MACs over a block cipher: CMAC, XCBC-MAC and the plain CBC-MACs.

All are the last block of a CBC encryption under a zero IV. They differ
in the keys and in what they do to the last block of input, so the
backend gets one call for the whole blocks and one for the last block.
-}
{-# LANGUAGE OverloadedStrings #-}
module Haskoki.Engine.Driver.BlockMac
  ( blockMacFor
  , cmacSpecFor
  , xcbcSpecFor
  , cbcmacSpecFor
  , des3macSpecFor
  , cmacTag
  ) where

import Control.Monad (guard)
import Data.Bits ((.&.), (.|.), shiftL, shiftR, xor)
import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import Data.Maybe (isJust, listToMaybe)

import Haskoki.Engine.Backend
  ( BackendEnv
  , CipherSpec (..)
  , CryptoBackend (..)
  , EngineResult (..)
  , KeyMaterial (..)
  , cipherIvLen
  )
import Haskoki.Engine.Driver.Cipher (cipherCtor)
import Haskoki.Engine.Driver.Common (Tagger, tagWithKeyBytes)
import Haskoki.Recipe.CbcMac
  ( CbcMacCipher (..)
  , CbcMacRecipe (..)
  , cbcmacBlockLen
  , cbcmacPlainOutLen
  , cbcmacRecipeFor
  )
import Haskoki.Recipe.Cmac (CmacRecipe (..), cmacBlockLen, cmacRecipeFor)
import Haskoki.Recipe.Des3Mac
  ( Des3MacRecipe (..)
  , des3macBlockLen
  , des3macPlainOutLen
  , des3macRecipeFor
  )
import Haskoki.Recipe.Hmac (decodeMacGeneral)
import Haskoki.Recipe.XcbcMac (xcbcOutLen, xcbcRecipeFor)
import Haskoki.Registry (MechanismId)

-- | The cipher of a MAC and the length its tag is cut to ('Nothing': the
-- whole block), from the mechanism, its parameters and the key length.
-- 'Nothing' for a mechanism of another family, malformed parameters or
-- a key length that the mechanism does not take.
type MacSpecFor = MechanismId -> ByteString -> Int -> Maybe (CipherSpec, Maybe Int)

-- | How to compute the tag, if the mechanism is such a MAC.
blockMacFor :: CryptoBackend b => BackendEnv b -> MechanismId -> ByteString -> Maybe Tagger
blockMacFor env mech params = listToMaybe
  [ tagWithKeyBytes name (specFor mech params . BS.length) $ \(spec, cut) key input ->
      fmap (maybe id BS.take cut) <$> tag env spec key input
  | (True, name, specFor, tag) <-
      [ (isJust (cmacRecipeFor mech), "CMAC", cmacSpecFor, cmacTag)
      , (isJust (des3macRecipeFor mech), "3DES-MAC", des3macSpecFor, zeroPaddedTag)
      , (isJust (cbcmacRecipeFor mech), "CBC-MAC", cbcmacSpecFor, zeroPaddedTag)
      , (isJust (xcbcRecipeFor mech), "XCBC-MAC", xcbcSpecFor, xcbcTag)
      ]
  ]

cmacSpecFor :: MacSpecFor
cmacSpecFor mech params keyLen = do
  r <- cmacRecipeFor mech
  spec <- cipherCtor (if rcDes3 r then "CKM_DES3_CBC" else "CKM_AES_CBC") keyLen
  (,) spec <$> tagCut (rcGeneral r) (cmacBlockLen r) Nothing params

xcbcSpecFor :: MacSpecFor
xcbcSpecFor mech params keyLen = do
  r <- xcbcRecipeFor mech
  guard (keyLen == 16)
  (,) C_AES128_CBC <$> tagCut False 16 (Just (xcbcOutLen r)) params

cbcmacSpecFor :: MacSpecFor
cbcmacSpecFor mech params keyLen = do
  r <- cbcmacRecipeFor mech
  let cipher = case cbmCipher r of
        CbcAes -> "CKM_AES_CBC"
        CbcAria -> "CKM_ARIA_CBC"
        CbcCamellia -> "CKM_CAMELLIA_CBC"
  spec <- cipherCtor cipher keyLen
  (,) spec <$> tagCut (cbmGeneral r) (cbcmacBlockLen r) (Just (cbcmacPlainOutLen r)) params

des3macSpecFor :: MacSpecFor
des3macSpecFor mech params keyLen = do
  r <- des3macRecipeFor mech
  spec <- cipherCtor "CKM_DES3_CBC" keyLen
  (,) spec <$> tagCut (rdmGeneral r) (des3macBlockLen r) (Just (des3macPlainOutLen r)) params

-- | The tag length: a parameter of the GENERAL mechanisms, of at most a
-- block; the others take no parameter and have a fixed one.
tagCut :: Bool -> Int -> Maybe Int -> ByteString -> Maybe (Maybe Int)
tagCut general block fixed params
  | general = do
      n <- decodeMacGeneral params
      guard (n >= 1 && n <= block)
      pure (Just n)
  | otherwise = fixed <$ guard (BS.null params)

type Tag b = BackendEnv b -> CipherSpec -> KeyMaterial -> ByteString -> IO (EngineResult ByteString)

-- | CBC-MAC with the input filled up with zero bytes; no input counts as
-- one block of zeros.
zeroPaddedTag :: CryptoBackend b => Tag b
zeroPaddedTag env spec key input = cbcMac env spec key front (zeroFill block lastPart)
  where
    block = cipherIvLen spec
    (front, lastPart) = splitLast block input

-- | NIST SP 800-38B.
cmacTag :: CryptoBackend b => Tag b
cmacTag env spec key input = oneBlock env spec key 0 `andThen` \l ->
  let k1 = gfDouble l
      k2 = gfDouble k1
  in maskedTag env spec key k1 k2 input

-- | RFC 3566: three keys made from the given one.
xcbcTag :: CryptoBackend b => Tag b
xcbcTag env spec key input =
  oneBlock env spec key 1 `andThen` \k1 ->
  oneBlock env spec key 2 `andThen` \k2 ->
  oneBlock env spec key 3 `andThen` \k3 ->
  maskedTag env spec (KeyBytes k1) k2 k3 input

-- | CBC-MAC that masks a full last block with the first value and a
-- short one, padded with a one bit and zeros, with the second.
maskedTag
  :: CryptoBackend b
  => BackendEnv b -> CipherSpec -> KeyMaterial -> ByteString -> ByteString -> ByteString
  -> IO (EngineResult ByteString)
maskedTag env spec key full short input = cbcMac env spec key front (BS.packZipWith xor mask lastBlock)
  where
    block = cipherIvLen spec
    (front, lastPart) = splitLast block input
    (mask, lastBlock)
      | BS.length lastPart == block = (full, lastPart)
      | otherwise = (short, zeroFill block (BS.snoc lastPart 0x80))

-- | The last block of the CBC encryption of whole blocks and one more.
cbcMac
  :: CryptoBackend b
  => BackendEnv b -> CipherSpec -> KeyMaterial -> ByteString -> ByteString
  -> IO (EngineResult ByteString)
cbcMac env spec key front lastBlock
  | BS.null front = cipherEncrypt env spec key zeros lastBlock
  | otherwise = cipherEncrypt env spec key zeros front `andThen` \chain ->
      cipherEncrypt env spec key (BS.takeEnd block chain) lastBlock
  where
    block = cipherIvLen spec
    zeros = BS.replicate block 0

-- | One encrypted block that holds the same byte everywhere.
oneBlock
  :: CryptoBackend b
  => BackendEnv b -> CipherSpec -> KeyMaterial -> Int -> IO (EngineResult ByteString)
oneBlock env spec key byte =
  cbcMac env spec key BS.empty (BS.replicate (cipherIvLen spec) (fromIntegral byte))

andThen :: IO (EngineResult a) -> (a -> IO (EngineResult b)) -> IO (EngineResult b)
andThen first next = first >>= \r -> case r of
  EngineOk a -> next a
  EngineFail err -> pure (EngineFail err)

-- | The input before its last block, and that block: 1 to @block@ bytes,
-- or none when there is no input.
splitLast :: Int -> ByteString -> (ByteString, ByteString)
splitLast block input = BS.splitAt (max 0 (BS.length input - 1) `div` block * block) input

zeroFill :: Int -> ByteString -> ByteString
zeroFill block part = part <> BS.replicate (block - BS.length part) 0

-- | Doubling in GF(2^n), n being the width of the block: 128 or 64 bits.
gfDouble :: ByteString -> ByteString
gfDouble w = BS.pack (zipWith3 step [1 ..] bytes (drop 1 bytes ++ [0]))
  where
    bytes = BS.unpack w
    reduction = if BS.length w == 16 then 0x87 else 0x1b
    carryOut = any (\b -> b .&. 0x80 /= 0) (take 1 bytes)
    step i b next
      | i == BS.length w, carryOut = shifted `xor` reduction
      | otherwise = shifted
      where shifted = (b `shiftL` 1) .|. (next `shiftR` 7)
