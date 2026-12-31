-- | Shared engine-test oracle vectors.
--
-- The FIPS/RFC/NIST answers the engine specs pin against, each
-- previously pasted into every spec that needed it. One definition
-- keeps the oracles from drifting apart.
{-# LANGUAGE OverloadedStrings #-}
module EngineVectors
  ( aes256Ct
  , aes256Iv
  , aes256Key
  , aes256Pt
  , hmacKey1
  , hmacMsg1
  , hmacOut1
  , longMsg
  , sha256Abc
  , sha256Long
  ) where

import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import HexBytes (hex)

-- FIPS 180-4: SHA-256("abc").
sha256Abc :: ByteString
sha256Abc = hex "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

-- FIPS 180-4: SHA-256 over the 112-byte "abcdbc..." message.
sha256Long :: ByteString
sha256Long = hex "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"

-- FIPS 180-4 long message ("abcdbcdec...nopq", 112 bytes).
longMsg :: ByteString
longMsg = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"

-- RFC 4231 test case 1: key = 0x0b * 20, data = "Hi There".
hmacKey1 :: ByteString
hmacKey1 = BS.replicate 20 0x0b

hmacMsg1 :: ByteString
hmacMsg1 = "Hi There"

-- RFC 4231 test case 1 HMAC-SHA-256 output.
hmacOut1 :: ByteString
hmacOut1 = hex "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"

-- NIST SP 800-38A F.2.5 AES-256-CBC: key, IV, first plaintext
-- block, and first ciphertext block.
aes256Key :: ByteString
aes256Key = hex "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4"

aes256Iv :: ByteString
aes256Iv = hex "000102030405060708090a0b0c0d0e0f"

aes256Pt :: ByteString
aes256Pt = hex "6bc1bee22e409f96e93d7e117393172a"

aes256Ct :: ByteString
aes256Ct = hex "f58c4c04d6e5f1ba779eabfb5f7bfbd6"
