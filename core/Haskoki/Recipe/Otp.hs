{- | OTP recipe: the eleventh shape-group recipe.

One header mechanism executes: @CKM_HOTP@ is HOTP (RFC 4226) as a
keyed sign\/verify MAC over HMAC-SHA1. Its parameters are
@hotp-params\/1@: @counter:u64be digits:u64be@ (16 bytes, digits
6-8), the canonical image the FFI builds from the caller's standard
@CK_OTP_PARAMS@ ('Haskoki.FFI.NativeParams.otpEntriesToCanonical');
the input is always empty (HOTP signs the counter only) and
the output is ASCII decimal digits, zero-padded to the width.
@CKM_HOTP_KEY_GEN@ mints 16-64 byte @CKK_HOTP@ secrets and has no
sign recipe row (the @CKM_AES_KEY_GEN@ precedent: keygen lengths
arrive via @CKA_VALUE_LEN@, not parameters).

This module owns the group's canonical codec, parameter
validation, RFC 4226 dynamic truncation, keygen bounds, and
mechanism table. Pure core only.

Consumers:

* 'Haskoki.Registry' builds the HOTP behavior descriptor from
  'hotpCodecFor' (never a re-typed codec literal);
* 'Haskoki.Operation.validateInit' enforces HOTP parameters via
  'hotpRecipeFor' + 'hotpParamsValid';
* 'Haskoki.Engine.Driver.hotpParamsFor' maps (mechanism, params) to
  (counter, digits); RecipeOtpSpec pins the mapping;
* the driver executes the HMAC-SHA1-plus-truncate composition over
  the backend MAC route (real HMAC-SHA1 on the real backend, test
  constructions on synthetic) - pinned by RoutingE2ESpec KATs and
  SyntheticSpec constructions;
* 'Haskoki.Operation.KeyManagement.planGenerateKey' enforces the
  keygen bounds 'hotpKeygenMinBytes'\/'hotpKeygenMaxBytes'.
-}
{-# LANGUAGE OverloadedStrings #-}
module Haskoki.Recipe.Otp
  ( OtpRecipe (..)
  , hotpRecipes
  , hotpRecipeFor
  , hotpCodec
  , hotpCodecFor
  , encodeHotpCounter
  , encodeHotpParams
  , decodeHotpParams
  , hotpParamsValid
  , OtpRequest (..)
  , encodeOtpRequest
  , decodeOtpRequest
  , otpParamPin
  , otpParamChallenge
  , otpParamTime
  , hotpTruncate
  , hotpKeygenMinBytes
  , hotpKeygenMaxBytes
  , encodeOtpSignatureInfo
  ) where

import Control.Monad (guard)
import Data.Bits (bit, testBit, (.&.), shiftL, shiftR, (.|.))
import Data.ByteString (ByteString)
import qualified Data.ByteString as BS
import Data.ByteString.Builder (toLazyByteString, word64LE)
import qualified Data.ByteString.Lazy as BL
import Data.Maybe (fromMaybe, isJust)
import Data.Word (Word64, Word8)

import Haskoki.Bytes (foldBE)
import Haskoki.Recipe.Lookup (recipeLookup)
import Haskoki.Registry.Generated (mustGeneratedId)
import Haskoki.Registry.Types (MechanismId (..), MechanismName, ParameterCodec (..))

-- | One OTP recipe: the mechanism name and the key type name
-- (@CKK_HOTP@) the Init key-type matrix requires. The table carries
-- the sign\/verify row only; keygen has no parameter shape.
data OtpRecipe = OtpRecipe
  { otpName :: !MechanismName
  , otpKeyType :: !MechanismName
  } deriving (Eq, Show)

-- | HOTP parameters: @counter:u64be digits:u64be@.
hotpCodec :: ParameterCodec
hotpCodec = ParameterCodec "hotp-params" 1

-- | The codec for one recipe row.
hotpCodecFor :: OtpRecipe -> ParameterCodec
hotpCodecFor _ = hotpCodec

-- | Encode one 8-byte big-endian word: the HOTP counter (the
-- HMAC input) and the digit count share this shape.
encodeHotpCounter :: Word64 -> ByteString
encodeHotpCounter n = BS.pack [byte s | s <- [56, 48 .. 0]]
  where
    byte :: Int -> Word8
    byte s = fromIntegral ((n `shiftR` s) .&. 0xff)

-- | Encode HOTP parameters (two 8-byte big-endians). Total:
-- out-of-range digit counts encode and are refused by
-- 'decodeHotpParams'\/'hotpParamsValid' (the @mac-general\/1@
-- convention).
encodeHotpParams :: Word64 -> Int -> ByteString
encodeHotpParams counter digits =
  encodeHotpCounter counter <> encodeHotpCounter (fromIntegral digits)

-- | Strict decode: exactly 16 bytes and digits 6-8.
decodeHotpParams :: ByteString -> Maybe (Word64, Int)
decodeHotpParams bs
  | BS.length bs /= 16 = Nothing
  | otherwise =
      let (bCounter, bDigits) = BS.splitAt 8 bs
          digits = foldBE bDigits
      in if digits >= 6 && digits <= 8
           then Just (fromInteger (foldBE bCounter), fromInteger digits)
           else Nothing

-- | What a caller asks for in @CK_OTP_PARAMS@, before the key is known:
-- the counter, the output length, the flags, the output format, and which
-- other parameters are there.
data OtpRequest = OtpRequest
  { orCounter :: !(Maybe Word64)
  , orDigits :: !(Maybe Word64)
  , orFlags :: !Word64
  , orFormat :: !(Maybe Word64)
  , orOthers :: ![Word64]
  } deriving (Eq, Show)

-- | @CK_OTP_PIN@, @CK_OTP_CHALLENGE@ and @CK_OTP_TIME@.
otpParamPin, otpParamChallenge, otpParamTime :: Word64
otpParamPin = 1
otpParamChallenge = 2
otpParamTime = 3

-- | @otp-request\/1@: @given:u64be counter:u64be digits:u64be
-- flags:u64be format:u64be@. Bit n of the first word says that the
-- parameter of type n is there. At Init the planner turns it into
-- @hotp-params\/1@ with the attributes of the key
-- ('Haskoki.Object.Otp.otpUse'); the lengths differ, so neither reads as
-- the other.
encodeOtpRequest :: OtpRequest -> ByteString
encodeOtpRequest r = BS.concat (map encodeHotpCounter
  [ foldr (\n acc -> acc .|. bit (fromIntegral n)) 0
      (orOthers r ++ [4 | isJust (orCounter r)] ++ [6 | isJust (orDigits r)]
        ++ [7 | isJust (orFormat r)])
  , fromMaybe 0 (orCounter r), fromMaybe 0 (orDigits r), orFlags r
  , fromMaybe 0 (orFormat r) ])

decodeOtpRequest :: ByteString -> Maybe OtpRequest
decodeOtpRequest bs
  | BS.length bs /= 40 = Nothing
  | otherwise = Just OtpRequest
      { orCounter = counter <$ guard (testBit given 4)
      , orDigits = digits <$ guard (testBit given 6)
      , orFlags = flags
      , orFormat = format <$ guard (testBit given 7)
      , orOthers = [n | n <- [otpParamPin .. otpParamTime], testBit given (fromIntegral n)] }
  where
    word i = fromInteger (foldBE (BS.take 8 (BS.drop (8 * i) bs))) :: Word64
    (given, counter, digits, flags, format) = (word 0, word 1, word 2, word 3, word 4)

-- | HOTP parameter validation: the strict decode accepts.
hotpParamsValid :: OtpRecipe -> ByteString -> Bool
hotpParamsValid _ params = case decodeHotpParams params of
  Just _ -> True
  Nothing -> False

-- | RFC 4226 dynamic truncation: the low 4 bits of the last MAC
-- byte select the offset, 4 bytes at the offset mask to 31 bits
-- and reduce mod @10^digits@, rendered as zero-padded ASCII
-- decimal. Short MACs and out-of-range widths refuse.
hotpTruncate :: ByteString -> Int -> Maybe ByteString
hotpTruncate mac digits
  | digits < 6 || digits > 8 = Nothing
  | BS.length mac < 20 = Nothing
  | otherwise =
      let offset = fromIntegral (BS.last mac .&. 0x0f)
          slice = BS.take 4 (BS.drop offset mac)
          code = (fold31 slice `mod` 10 ^ digits) :: Int
          shown = show code
      in Just (BS.pack (map (fromIntegral . fromEnum) (replicate (digits - length shown) '0' ++ shown)))
  where
    fold31 :: ByteString -> Int
    fold31 = fromIntegral . (.&. 0x7fffffff) . BS.foldl' (\a b -> a `shiftL` 8 .|. fromIntegral b) (0 :: Word64)

-- | HOTP keygen floor: RFC 4226 section 4 demands at least 128-bit
-- secrets (160 recommended); the planner and the backends refuse
-- shorter lengths.
hotpKeygenMinBytes :: Int
hotpKeygenMinBytes = 16

-- | HOTP keygen ceiling: 512 bits. Longer keys add no HMAC-SHA1
-- strength past the 512-bit block; the planner and the backends
-- refuse longer lengths.
hotpKeygenMaxBytes :: Int
hotpKeygenMaxBytes = 64

-- | The covered mechanism.
hotpRecipes :: [OtpRecipe]
hotpRecipes =
  [ OtpRecipe "CKM_HOTP" "CKK_HOTP"
  ]

-- | Lay out a @CK_OTP_SIGNATURE_INFO@ with one @CK_OTP_VALUE@
-- entry for the digits: the 16-byte struct, the 24-byte entry,
-- then the digits (LP64, little-endian). The two pointers hold
-- relative offsets (16 and 40); the FFI rebases them onto the
-- caller's buffer after the copy (#94).
encodeOtpSignatureInfo :: ByteString -> ByteString
encodeOtpSignatureInfo digits = BL.toStrict (toLazyByteString
  (word64LE 16 -- pParams: offset of the entry
    <> word64LE 1 -- ulCount
    <> word64LE 0 -- CK_OTP_VALUE
    <> word64LE 40 -- pValue: offset of the digits
    <> word64LE (fromIntegral (BS.length digits)))) -- ulValueLen
  <> digits

-- | Resolve a mechanism id to its HOTP recipe, if covered.
hotpRecipeFor :: MechanismId -> Maybe OtpRecipe
hotpRecipeFor = recipeLookup mustGeneratedId otpName hotpRecipes
