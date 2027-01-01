{- | Object template validation.
-}
{-# LANGUAGE OverloadedStrings #-}
module Haskoki.Object.TemplateValidation
  ( TemplateError (..)
  , checkDuplicates
  , wrongShape
  , validateTemplate
  , dropUnkept
  , ownsCheckValue
  , trustAttrs
  ) where

import Data.Map.Strict (Map)
import qualified Data.Map.Strict as Map
import Data.Maybe (isNothing)
import Data.Text (Text)
import Haskoki.Attribute
  ( AttributeType (..)
  , AttributeValue (..)
  , isSecretClass
  , shapeMatches
  )
import Haskoki.Attribute.Generated (classNameById, keyTypeNameById, mustClassId)
import Haskoki.Registry.Experimental.Generated (experimentalKeyTypeNameById)

-- | Why a template was rejected: two entries for one type with
-- different values, a value with the wrong shape for its type, a
-- class or key type that nothing defines, or a missing class.
data TemplateError
  = TemplateContradiction !AttributeType
  | TemplateWrongType !AttributeType
  | TemplateBadValue !AttributeType
  | TemplateIncomplete
  deriving (Eq, Show)

-- | Reject contradictory duplicates; repeated identical values merge
-- silently. The incoming template stays an ordered sequence until
-- this check runs so contradictions cannot hide in a map.
checkDuplicates
  :: [(AttributeType, AttributeValue)]
  -> Either AttributeType (Map AttributeType AttributeValue)
checkDuplicates = go Map.empty
  where
    go acc [] = Right acc
    go acc ((t, v) : rest) = case Map.lookup t acc of
      Nothing -> go (Map.insert t v acc) rest
      Just v'
        | v' == v -> go acc rest
        | otherwise -> Left t

-- | First wrongly shaped entry in a validated template list, if any.
-- Shared by the setter and the copy path so wrong shapes refuse
-- before any seal, immutable, or mutability rule.
wrongShape :: [(AttributeType, AttributeValue)] -> Maybe AttributeType
wrongShape [] = Nothing
wrongShape ((t, v) : rest)
  | shapeMatches t v && trustValue = wrongShape rest
  | otherwise = Just t
  where
    -- CK_TRUST has the values 0 (unknown) to 4 (must verify trust).
    trustValue = t `notElem` trustAttrs || v `elem` map ValULong [0 .. 4]

-- | The trust of a certificate for each purpose.
trustAttrs :: [AttributeType]
trustAttrs =
  [ AttrTrustServerAuth, AttrTrustClientAuth, AttrTrustCodeSigning
  , AttrTrustEmailProtection, AttrTrustIpsecIke, AttrTrustTimeStamping
  , AttrTrustOcspSigning ]

-- | Validate a creation template: no contradictions, every value
-- carrying its type's shape, and the class present (the one
-- required attribute in this inventory; class-specific required
-- sets arrive with the generated inventory). Malformedness
-- outranks incompleteness: contradictions and wrong shapes refuse
-- before the class check runs. A true @CKA_ALWAYS_AUTHENTICATE@
-- contradicts a public key and @CKA_PRIVATE@ FALSE: the context
-- login presupposes a private object. Without @CKA_PRIVATE@ (its
-- default is up to the token) such a key becomes private.
validateTemplate
  :: [(AttributeType, AttributeValue)]
  -> Either TemplateError (Map AttributeType AttributeValue)
validateTemplate entries = case checkDuplicates entries of
  Left t -> Left (TemplateContradiction t)
  Right m -> case wrongShape (Map.toList m) of
    Just t -> Left (TemplateWrongType t)
    Nothing
      | unknown classNameById AttrClass -> Left (TemplateBadValue AttrClass)
      | unknown keyTypeName AttrKeyType -> Left (TemplateBadValue AttrKeyType)
      | not (Map.member AttrClass m) -> Left TemplateIncomplete
      | secret m
      , t : _ <- filter (`Map.member` m) keyPairMaterial ->
          Left (TemplateContradiction t)
      -- Only a private or a secret key has it.
      | Map.lookup AttrWrapWithTrusted m == Just (ValBool True)
      , not (secret m), not (hasClass "CKO_PRIVATE_KEY" m) ->
          Left (TemplateContradiction AttrWrapWithTrusted)
      -- Only DH key pair generation takes it (and consumes it);
      -- no object stores it.
      | Map.member AttrValueBits m ->
          Left (TemplateContradiction AttrValueBits)
      | marked m
      , Map.lookup AttrClass m == Just (ValULong (mustClassId "CKO_PUBLIC_KEY"))
          || Map.lookup AttrPrivate m == Just (ValBool False) ->
          Left (TemplateContradiction AttrAlwaysAuthenticate)
      | marked m -> Right (dropUnkept m (Map.insert AttrPrivate (ValBool True) m))
      | otherwise -> Right (dropUnkept m m)
      where
        unknown nameOf t = case Map.lookup t m of
          Just (ValULong v) -> isNothing (nameOf v)
          _ -> False
  where
    -- Numbers from CKK_VENDOR_DEFINED up belong to vendors.
    -- Served experimental key types resolve through the
    -- experimental table; every other unknown id refuses.
    keyTypeName k
      | k >= 0x80000000 = Just "vendor"
      | otherwise = case keyTypeNameById k of
          Just n -> Just n
          Nothing -> experimentalKeyTypeNameById k
    marked m = Map.lookup AttrAlwaysAuthenticate m == Just (ValBool True)

-- | Key material that only public and private keys have. It
-- contradicts a secret key (PKCS#11 v3.2 section 4.1.1, item 5).
-- Not CKA_PARAMETER_SET: it is no key material, and pkcs11-check gives it
-- to an AES key that a token should take.
keyPairMaterial :: [AttributeType]
keyPairMaterial =
  [ AttrModulus, AttrModulusBits, AttrPublicExponent, AttrPrivateExponent
  , AttrPrime1, AttrPrime2, AttrExponent1, AttrExponent2, AttrCoefficient
  , AttrPrime, AttrSubprime, AttrBase
  , AttrEcParams, AttrEcPoint, AttrSeed
  ]

-- | Without @CKA_WRAP_WITH_TRUSTED=false@: no object keeps it, so the
-- class default answers and stores stay readable by releases that do
-- not know the attribute. On an object that has true it is left in, to
-- be refused. An object
-- (first argument) without a check value ignores one in a template
-- (PKCS#11 v3.2 section 4.11).
dropUnkept
  :: Map AttributeType AttributeValue -> Map AttributeType AttributeValue
  -> Map AttributeType AttributeValue
dropUnkept object = Map.filterWithKey
  (\t v -> ((t, v) /= (AttrWrapWithTrusted, ValBool False)
      || Map.lookup t object == Just (ValBool True))
    && (t /= AttrCheckValue || ownsCheckValue object))

-- | Secret keys and certificates have a @CKA_CHECK_VALUE@.
ownsCheckValue :: Map AttributeType AttributeValue -> Bool
ownsCheckValue attrs = secret attrs || hasClass "CKO_CERTIFICATE" attrs

hasClass :: Text -> Map AttributeType AttributeValue -> Bool
hasClass name attrs = Map.lookup AttrClass attrs == Just (ValULong (mustClassId name))

secret :: Map AttributeType AttributeValue -> Bool
secret attrs = case Map.lookup AttrClass attrs of
  Just (ValULong c) -> isSecretClass c
  _ -> False
