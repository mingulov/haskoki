{- | The part of TOML that the configuration and the control file use:
sections, strings in double or single quotes, integers, booleans, arrays
of strings and comments. An array can go over several lines and end with
a comma. A key or a section written twice is an error.

Errors name the line and the key, never the value: it can be a PIN.
-}
module Haskoki.Runtime.Toml
  ( TomlVal (..)
  , TomlKey
  , Toml (..)
  , parseTomlText
  , tomlText
  ) where

import Data.Char (isDigit, isSpace)
import Data.List (intercalate)
import qualified Data.Map.Strict as Map
import Data.Map.Strict (Map)

data TomlVal
  = TInt !Integer
  | TBool !Bool
  | TStr !String
  | TArr ![String]
  deriving (Eq, Show)

-- | Section and key: @("storage", "path")@. Above the first section it
-- is @""@.
type TomlKey = (String, String)

data Toml = Toml
  { tomlSections :: ![String]
    -- ^ In the order of the file, empty ones too.
  , tomlValues :: !(Map TomlKey TomlVal)
  } deriving (Eq, Show)

-- | A value as the file has it; 'parseTomlText' reads it back.
tomlText :: TomlVal -> String
tomlText v = case v of
  TInt n -> show n
  TBool b -> if b then "true" else "false"
  TStr s -> "\"" ++ concatMap escaped s ++ "\""
  TArr ss -> "[" ++ intercalate ", " (map (tomlText . TStr) ss) ++ "]"
  where
    escaped c = case c of
      '"' -> "\\\""
      '\\' -> "\\\\"
      '\n' -> "\\n"
      _ -> [c]

-- | The text from here on, and the number of its first line.
data Rest = Rest !Int String

parseTomlText :: String -> Either String Toml
parseTomlText body = items (Rest 1 body) "" Map.empty Map.empty

items :: Rest -> String -> Map String Int -> Map TomlKey (Int, TomlVal) -> Either String Toml
items rest section sections values = case skipBlank rest of
  Rest _ [] -> Right (Toml (Map.keys sections) (Map.map snd values))
  Rest n ('[' : s) -> case break (`elem` "]\n") s of
    (name, ']' : after) -> do
      let new = trim name
      case Map.lookup new sections of
        Just first -> twice n ("[" ++ new ++ "]") first
        Nothing -> Right ()
      next <- endOfLine ("[" ++ new ++ "]") (Rest n after)
      items next new (Map.insert new n sections) values
    _ -> failAt n "a section needs a closing ]"
  Rest n s -> case break (`elem` "=#\n") s of
    (name, '=' : after)
      | null key || any isSpace key -> failAt n "expected one name before the ="
      | otherwise -> do
          case Map.lookup (section, key) values of
            Just (first, _) -> twice n key first
            Nothing -> Right ()
          (val, next) <- value key (Rest n (dropWhile isBlank after))
          next' <- endOfLine key next
          items next' section sections (Map.insert (section, key) (n, val) values)
      where key = trim name
    _ -> failAt n "expected name = value"
  where
    twice n what first = failAt n (what ++ " is already in line " ++ show first)

value :: String -> Rest -> Either String (TomlVal, Rest)
value key (Rest n s) = case s of
  '[' : after -> array key (Rest n after) []
  q : _ | q `elem` "\"'" -> do
    (text, next) <- string key (Rest n s)
    Right (TStr text, next)
  _ -> let (word, after) = break (\c -> isSpace c || c == '#') s
       in case bare word of
            Just v -> Right (v, Rest n after)
            Nothing -> failAt n (key ++ " needs a number, true, false, a text in quotes or a list")
  where
    bare w = case w of
      "true" -> Just (TBool True)
      "false" -> Just (TBool False)
      '-' : ds | digits ds -> Just (TInt (negate (read ds)))
      ds | digits ds -> Just (TInt (read ds))
      _ -> Nothing
    digits ds = not (null ds) && all isDigit ds

-- | After the @[@ or a comma.
array :: String -> Rest -> [String] -> Either String (TomlVal, Rest)
array key rest acc = case skipBlank rest of
  Rest n (']' : after) -> Right (TArr (reverse acc), Rest n after)
  Rest n [] -> failAt n (key ++ ": the list needs a closing ]")
  start@(Rest n _) -> do
    (text, next) <- string key start
    case skipBlank next of
      Rest n' (',' : after) -> array key (Rest n' after) (text : acc)
      Rest n' (']' : after) -> Right (TArr (reverse (text : acc)), Rest n' after)
      _ -> failAt n (key ++ ": the list needs a comma or a closing ] after this entry")

string :: String -> Rest -> Either String (String, Rest)
string key (Rest n s) = case s of
  '"' : after -> go after []
  '\'' : after -> case break (`elem` "'\n") after of
    (text, '\'' : more) -> Right (text, Rest n more)
    _ -> open
  _ -> failAt n (key ++ ": a list has texts in quotes")
  where
    go ('"' : cs) acc = Right (reverse acc, Rest n cs)
    go ('\\' : '"' : cs) acc = go cs ('"' : acc)
    go ('\\' : '\\' : cs) acc = go cs ('\\' : acc)
    go ('\\' : 'n' : cs) acc = go cs ('\n' : acc)
    go (c : cs) acc | c /= '\n' = go cs (c : acc)
    go _ _ = open
    open = failAt n (key ++ ": no closing quote in this line")

-- | Only a comment can follow in the line.
endOfLine :: String -> Rest -> Either String Rest
endOfLine what (Rest n s) = case dropWhile isBlank s of
  [] -> Right (Rest n [])
  after@(c : _) | c `elem` "#\n" -> Right (Rest n after)
  _ -> failAt n (what ++ ": there is more text after it")

-- | Skip spaces, line ends and comments.
skipBlank :: Rest -> Rest
skipBlank (Rest n s) = case dropWhile isBlank s of
  '\n' : after -> skipBlank (Rest (n + 1) after)
  '#' : after -> skipBlank (Rest n (dropWhile (/= '\n') after))
  after -> Rest n after

isBlank :: Char -> Bool
isBlank c = isSpace c && c /= '\n'

trim :: String -> String
trim = f . f where f = reverse . dropWhile isSpace

failAt :: Int -> String -> Either String a
failAt n why = Left ("line " ++ show n ++ ": " ++ why)
