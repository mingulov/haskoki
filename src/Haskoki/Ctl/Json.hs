-- | The JSON that @haskoki-ctl --json@ prints.
module Haskoki.Ctl.Json
  ( Json (..)
  , renderJson
  ) where

import Data.ByteString (ByteString)
import qualified Data.ByteString.Char8 as BC8
import Data.List (intercalate)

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
    go (JStr s) = "\"" ++ concatMap esc s ++ "\""
    go (JArr xs) = "[" ++ intercalate "," (map go xs) ++ "]"
    go (JObj kvs) = "{" ++ intercalate "," (map field kvs) ++ "}"
    field (k, v) = "\"" ++ concatMap esc k ++ "\":" ++ go v
    esc '"' = "\\\""
    esc '\\' = "\\\\"
    esc '\n' = "\\n"
    esc '\r' = "\\r"
    esc '\t' = "\\t"
    esc c
      | c < ' ' = "\\u" ++ hex4 (fromEnum c)
      -- Non-ASCII is escaped: the output is packed into bytes, one per
      -- character. Characters past U+FFFF become a surrogate pair.
      | c > '\xFFFF' =
          let n = fromEnum c - 0x10000
              hi = 0xD800 + (n `div` 0x400)
              lo = 0xDC00 + (n `mod` 0x400)
          in "\\u" ++ hex4 hi ++ "\\u" ++ hex4 lo
      | c > '\DEL' = "\\u" ++ hex4 (fromEnum c)
      | otherwise = [c]
    hex4 n =
      let h = "0123456789abcdef"
      in [h !! ((n `div` 4096) `mod` 16), h !! ((n `div` 256) `mod` 16)
         , h !! ((n `div` 16) `mod` 16), h !! (n `mod` 16)]
