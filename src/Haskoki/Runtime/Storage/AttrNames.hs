{-# LANGUAGE OverloadedStrings #-}
{- | Detached attribute names.
-}
module Haskoki.Runtime.Storage.AttrNames
  ( attrName
  , nameAttr
  , encodeAttrValue
  , decodeAttrValue
  ) where

import Data.Map.Strict (Map)
import qualified Data.Map.Strict as Map
import Data.Maybe (fromMaybe)
import qualified Data.Text as T

import Haskoki.Attribute (AttributeType (..), AttributeValue (..), Shape (..), attributeName, shapeOf)
import Haskoki.Runtime.Storage.Base64
import Haskoki.Runtime.Storage.Encoding
import Haskoki.Runtime.Storage.FixedHex

-- ---------------------------------------------------------------------------
-- Attribute names
-- ---------------------------------------------------------------------------

-- | The name of an attribute in stored documents: that of the standard in
-- lower case, without the prefix.
attrName :: AttributeType -> String
attrName t = T.unpack (T.toLower (fromMaybe name (T.stripPrefix "CKA_" name)))
  where name = attributeName t

-- | The attribute with this stored name. The value length in bits is never
-- stored, because reads derive it from the key.
nameAttr :: String -> Maybe AttributeType
nameAttr name = Map.lookup name storedNames

storedNames :: Map String AttributeType
storedNames = Map.fromList [(attrName t, t) | t <- [minBound ..], t /= AttrValueBits]

-- | Encode one attribute value: bools as JSON booleans, unsigned
-- longs as full-width 16-hex strings, byte arrays as base64
-- strings.
encodeAttrValue :: AttributeValue -> Json
encodeAttrValue v = case v of
  ValBool b -> JBool b
  ValULong n -> JString (encodeHexWord64 n)
  ValBytes bs -> JString (encodeBase64 bs)

-- | Decode one attribute value against its owning type's shape.
-- Cross-shape bytes fail.
decodeAttrValue :: AttributeType -> Json -> Maybe AttributeValue
decodeAttrValue t j = case (shapeOf t, j) of
  (ShapeBool, JBool b) -> Just (ValBool b)
  (ShapeULong, JString s) -> ValULong <$> decodeHexWord64 s
  (ShapeBytes, JString s) -> ValBytes <$> decodeBase64 s
  _ -> Nothing
