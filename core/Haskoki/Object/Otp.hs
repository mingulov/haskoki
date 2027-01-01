{- | OTP keys (@CKO_OTP_KEY@, PKCS#11 v3.2 sections 6.53.2 and 6.53.7):
their attributes, and what a call of @CKM_HOTP@ means for one key.

The only OTP key type is @CKK_HOTP@. Its counter is the attribute
@CKA_OTP_COUNTER@: a signature without a counter of the caller takes that
value and leaves the next one.
-}
{-# LANGUAGE OverloadedStrings #-}
module Haskoki.Object.Otp
  ( otpDefaults
  , otpTemplateFault
  , otpValueFault
  , OtpUse (..)
  , otpUse
  ) where

import Control.Monad (guard)
import Data.Bits ((.&.), complement)
import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import Data.List (find)
import Data.Map.Strict (Map)
import qualified Data.Map.Strict as Map
import Data.Maybe (fromMaybe, listToMaybe, mapMaybe)
import Data.Word (Word64)

import Haskoki.Attribute
import Haskoki.Attribute.Generated (mustClassId, mustKeyTypeId)
import Haskoki.Bytes (foldBE)
import Haskoki.Recipe.Otp
import Haskoki.Types (ReturnCode (..))

-- | What an OTP key reports for an attribute it was made without. These
-- are all attributes of the class. HOTP takes no challenge, time or PIN,
-- and decimal digits are for people.
otpDefaults :: Map AttributeType AttributeValue
otpDefaults = Map.fromList
  [ (AttrOtpFormat, ValULong formatDecimal)
  , (AttrOtpLength, ValULong 6)
  , (AttrOtpUserFriendlyMode, ValBool True)
  , (AttrOtpChallengeRequirement, ValULong ignored)
  , (AttrOtpTimeRequirement, ValULong ignored)
  , (AttrOtpCounterRequirement, ValULong optional)
  , (AttrOtpPinRequirement, ValULong ignored)
  , (AttrOtpCounter, ValBytes (encodeHotpCounter 0))
  , (AttrOtpTime, ValBytes BS.empty)
  , (AttrOtpUserIdentifier, ValBytes BS.empty)
  , (AttrOtpServiceIdentifier, ValBytes BS.empty)
  , (AttrOtpServiceLogo, ValBytes BS.empty)
  , (AttrOtpServiceLogoType, ValBytes BS.empty)
  ]

formatDecimal, ignored, optional, mandatory :: Word64
formatDecimal = 0
ignored = 0
optional = 1
mandatory = 2

-- | Why a new object cannot have these attributes, if it cannot: an OTP
-- attribute on another object, an OTP key of another type, or a value
-- that the token does not serve.
otpTemplateFault :: Map AttributeType AttributeValue -> Maybe (ReturnCode, String)
otpTemplateFault attrs
  | Map.lookup AttrClass attrs /= Just (ValULong (mustClassId "CKO_OTP_KEY")) =
      (\t -> inconsistent ("only an OTP key has this attribute: " ++ show t))
        <$> find (`Map.member` otpDefaults) (Map.keys attrs)
  | maybe False (/= ValULong (mustKeyTypeId "CKK_HOTP")) (Map.lookup AttrKeyType attrs) =
      Just (inconsistent "an OTP key has the key type CKK_HOTP")
  | otherwise = listToMaybe (mapMaybe (uncurry otpValueFault) (Map.toList attrs))
  where inconsistent = (,) CKR_TEMPLATE_INCONSISTENT

-- | Why an OTP key cannot have this value, if it cannot.
otpValueFault :: AttributeType -> AttributeValue -> Maybe (ReturnCode, String)
otpValueFault t v
  | fits = Nothing
  | otherwise = Just (CKR_ATTRIBUTE_VALUE_INVALID, "no OTP key has this value: " ++ show t)
  where
    fits = case (t, v) of
      (AttrOtpFormat, ValULong n) -> n == formatDecimal
      (AttrOtpLength, ValULong n) -> n >= 6 && n <= 8
      (AttrOtpCounter, ValBytes c) -> BS.length c == 8
      (AttrOtpTime, ValBytes time) ->
        BS.null time || (BS.length time == 14 && BS.all (\b -> b >= 0x30 && b <= 0x39) time)
      (_, ValULong n) | t `elem` requirements -> n <= mandatory
      _ -> True
    requirements =
      [ AttrOtpChallengeRequirement, AttrOtpTimeRequirement
      , AttrOtpCounterRequirement, AttrOtpPinRequirement ]

-- | One operation: the parameters of the recipe, and the counter of the
-- key when the operation takes that one.
data OtpUse = OtpUse
  { ouParams :: !ByteString
  , ouCounter :: !(Maybe Word64)
  } deriving (Eq, Show)

-- | Read the parameters of a caller ('OtpRequest') against the attributes
-- of the key. The counter comes from the caller for a verification, and
-- for a signature when the key does not ignore it. A key without OTP
-- attributes (@CKO_SECRET_KEY@) has no counter, so the caller must give
-- one. Parameters that do not fit the key stay as they are, which the
-- recipe refuses.
otpUse :: Bool -> Map AttributeType AttributeValue -> ByteString -> OtpUse
otpUse verify key params = fromMaybe (OtpUse params Nothing) $ do
  req <- decodeOtpRequest params
  guard (and
    [ case Map.lookup t key of
        -- Nothing says that the key ignores it (@CKO_SECRET_KEY@).
        Nothing -> not (given req p)
        Just (ValULong n) | n == mandatory -> given req p && orFlags req .&. flag == 0
        _ -> True
    | (t, p, flag) <- others ])
  guard (orFlags req .&. complement harmless == 0)
  guard (orFlags req .&. flagUserFriendly == 0
    || Map.lookup AttrOtpUserFriendlyMode key == Just (ValBool True))
  guard (maybe True (== formatDecimal) (orFormat req))
  let digits = fromMaybe (number AttrOtpLength 6) (orDigits req)
      use c taken = OtpUse image taken <$ decodeHotpParams image
        where image = encodeHotpParams c (fromIntegral digits)
  case orCounter req of
    Just c | verify || counterRule /= ignored -> use c Nothing
    _ | verify || counterRule == mandatory -> Nothing
      | otherwise -> use kept (Just kept)
  where
    given req p = p `elem` orOthers req
    counterRule = number AttrOtpCounterRequirement mandatory
    others =
      [ (AttrOtpPinRequirement, otpParamPin, 0x10)
      , (AttrOtpChallengeRequirement, otpParamChallenge, 0x08)
      , (AttrOtpTimeRequirement, otpParamTime, 0x02) ]
    -- CKF_EXCLUDE_TIME, _CHALLENGE and _PIN leave out what HOTP never
    -- takes. It has no value without a counter and no "next" one.
    harmless = flagUserFriendly + 0x10 + 0x08 + 0x02
    flagUserFriendly = 0x20
    number t dflt = case Map.lookup t key of
      Just (ValULong n) -> n
      _ -> dflt
    kept = case Map.lookup AttrOtpCounter key of
      Just (ValBytes c) -> fromInteger (foldBE c)
      _ -> 0
