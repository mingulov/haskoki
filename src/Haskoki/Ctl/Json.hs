-- | The JSON that @haskoki-ctl --json@ prints.
module Haskoki.Ctl.Json
  ( Json (..)
  , renderJson
  ) where

import Data.ByteString (ByteString)
import qualified Data.ByteString.Char8 as BC8
import Data.List (intercalate)

import Haskoki.Runtime.Trace (escapeJson)

data Json
  = JNull
  | JBool !Bool
  | JNum !Integer
  | JStr !String
  | JArr ![Json]
  | JObj ![(String, Json)]
  deriving (Eq, Show)

-- | Canonical render (compact, no trailing NUL).
renderJson :: Json -> ByteString
renderJson = BC8.pack . go
  where
    go JNull = "null"
    go (JBool True) = "true"
    go (JBool False) = "false"
    go (JNum n) = show n
    go (JStr s) = "\"" ++ escapeJson s ++ "\""
    go (JArr xs) = "[" ++ intercalate "," (map go xs) ++ "]"
    go (JObj kvs) = "{" ++ intercalate "," (map field kvs) ++ "}"
    field (k, v) = "\"" ++ escapeJson k ++ "\":" ++ go v
