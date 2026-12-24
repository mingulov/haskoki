{- | Object template validation.
-}
{-# LANGUAGE OverloadedStrings #-}
module Haskoki.Object.TemplateValidation
  ( TemplateError (..)
  , checkDuplicates
  , wrongShape
  , validateTemplate
  , dropUnkept
  ) where

import Data.Map.Strict (Map)
import qualified Data.Map.Strict as Map
import Haskoki.Attribute
  ( AttributeType (..)
  , AttributeValue (..)
  , shapeMatches
  )
import Haskoki.Attribute.Generated (mustClassId)

-- | Why a template was rejected: two entries for one type with
-- different values, a value with the wrong shape for its type, or
-- a missing required class.
data TemplateError
  = TemplateContradiction !AttributeType
  | TemplateWrongType !AttributeType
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
  | shapeMatches t v = wrongShape rest
  | otherwise = Just t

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
      | not (Map.member AttrClass m) -> Left TemplateIncomplete
      -- Wrapping does not require a trusted key, so a template
      -- cannot ask for it.
      | Map.lookup AttrWrapWithTrusted m == Just (ValBool True) ->
          Left (TemplateContradiction AttrWrapWithTrusted)
      | marked m
      , Map.lookup AttrClass m == Just (ValULong (mustClassId "CKO_PUBLIC_KEY"))
          || Map.lookup AttrPrivate m == Just (ValBool False) ->
          Left (TemplateContradiction AttrAlwaysAuthenticate)
      | marked m -> Right (dropUnkept (Map.insert AttrPrivate (ValBool True) m))
      | otherwise -> Right (dropUnkept m)
  where
    marked m = Map.lookup AttrAlwaysAuthenticate m == Just (ValBool True)

-- | Without @CKA_WRAP_WITH_TRUSTED=false@: no object keeps it, so the
-- class default answers and stores stay readable by releases that do
-- not know the attribute. True is left in, to be refused.
dropUnkept :: Map AttributeType AttributeValue -> Map AttributeType AttributeValue
dropUnkept = Map.filterWithKey
  (\t v -> (t, v) /= (AttrWrapWithTrusted, ValBool False))
