{- | The commands of @haskoki-ctl@ and their arguments: one parser and one
help for all of them. An argument that a command does not know is an
error, and so is one that is there twice.
-}
module Haskoki.Ctl.Args
  ( Command (..)
  , Option (..)
  , Given
  , Result
  , overview
  , runCommands
  , runCommand
  , given
  , givenAll
  , givenWords
  , refused
  , usageError
  , withConfigFile
  , withConfig
  ) where

import Control.Monad (when)
import Data.List (find, isPrefixOf, stripPrefix)
import qualified Data.Map.Strict as Map
import Data.Map.Strict (Map)
import Data.Maybe (listToMaybe)
import System.FilePath ((</>))

import Haskoki.Runtime.Config (Config, findConfig, loadConfigFile, renderConfigError)

-- | Exit code (0 done, 1 refused, 2 wrong arguments), output, errors.
type Result = (Int, String, String)

data Command = Command
  { cName :: [String]
  , cWords :: String       -- ^ The words after the name; empty: none.
  , cConfig :: Bool        -- ^ Works on a token: @--dir@, @--config@ or 'findConfig'.
  , cOptions :: [Option]
  , cAbout :: String       -- ^ One line for the list of commands.
  , cMore :: [String]      -- ^ More lines for its own help.
  , cRun :: Given -> IO Result
  }

data Option = Option
  { oName :: String
  , oValue :: String       -- ^ What the value is; empty: a switch.
  , oMust :: Bool
  , oMany :: Bool          -- ^ Takes several values, and more than once.
  , oAbout :: String
  }

-- | The arguments of one call.
data Given = Given (Map String [String]) [String]

given :: String -> Given -> Maybe String
given name = listToMaybe . givenAll name

-- | Every value of an option. A switch that is there has one empty value.
givenAll :: String -> Given -> [String]
givenAll name (Given os _) = Map.findWithDefault [] name os

givenWords :: Given -> [String]
givenWords (Given _ ws) = ws

-- ---------------------------------------------------------------------------
-- Results
-- ---------------------------------------------------------------------------

refused :: String -> String -> IO Result
refused tag why = pure (1, "", tag ++ ": " ++ why ++ "\n")

usageError :: Command -> String -> Result
usageError command why = (2, "", unwords (cName command) ++ ": " ++ why ++ "\n" ++ usage command)

-- ---------------------------------------------------------------------------
-- The configuration that a command works on
-- ---------------------------------------------------------------------------

configOptions :: [Option]
configOptions =
  [ Option "--dir" "DIR" False False "the token directory that token new made"
  , Option "--config" "FILE" False False "the configuration file"
  ]

-- | The named configuration, or the one that the module would read.
withConfigFile :: Command -> Given -> (FilePath -> IO Result) -> IO Result
withConfigFile command args act = case (given "--dir" args, given "--config" args) of
  (Just _, Just _) -> pure (usageError command "give --dir or --config, not both")
  (Just dir, _) -> act (dir </> "haskoki.toml")
  (_, Just file) -> act file
  _ -> findConfig >>= maybe (pure (usageError command
    "no configuration: give --dir or --config, or set HASKOKI_CONFIG")) act

withConfig :: Command -> Given -> (FilePath -> Config -> IO Result) -> IO Result
withConfig command args act = withConfigFile command args $ \path -> loadConfigFile path >>=
  either (refused "config-invalid" . renderConfigError path) (act path)

-- ---------------------------------------------------------------------------
-- Parser
-- ---------------------------------------------------------------------------

options :: Command -> [Option]
options command = [o | cConfig command, o <- configOptions] ++ cOptions command

parse :: Command -> [String] -> Either String Given
parse command = go (Given Map.empty [])
  where
    go (Given os ws) [] = case [oName o | o <- options command, oMust o, oName o `Map.notMember` os] of
      [] -> Right (Given os ws)
      missing : _ -> Left ("missing " ++ missing)
    go (Given os ws) (arg : rest)
      | not (isOption arg) =
          if null (cWords command) then Left ("unknown argument " ++ arg) else go (Given os (ws ++ [arg])) rest
      | otherwise = do
          let (name, inline) = break (== '=') arg
          o <- maybe (Left ("unknown argument " ++ name)) Right (find ((== name) . oName) (options command))
          when (name `Map.member` os && not (oMany o)) $ Left (name ++ " is there twice")
          (vs, rest') <- case inline of
            _ : v | null (oValue o) -> Left (name ++ " takes no value")
                  | otherwise -> Right ([v], rest)
            [] | null (oValue o) -> Right ([""], rest)
               | oMany o -> Right (break isOption rest)
               | otherwise -> let (vs, more) = splitAt 1 rest in Right (filter (not . isOption) vs, more)
          when (null vs || oValue o `elem` ["DIR", "FILE"] && "" `elem` vs) $ Left (name ++ " needs a value")
          go (Given (Map.insertWith (flip (++)) name vs os) ws) rest'
    isOption = ("--" `isPrefixOf`)

runCommand :: Command -> [String] -> IO Result
runCommand command args
  | any (`elem` ["--help", "-h"]) args = pure (0, help command, "")
  | otherwise = either (pure . usageError command) (cRun command) (parse command args)

runCommands :: [Command] -> [String] -> IO Result
runCommands commands args = case args of
  [] -> pure (2, "", overview commands)
  [word] | word `elem` ["help", "--help", "-h"] -> pure (0, overview commands, "")
  "help" : name -> about name
  _ -> case [(c, rest) | c <- commands, Just rest <- [stripPrefix (cName c) args]] of
    (c, rest) : _ -> runCommand c rest
    [] | any (`elem` ["--help", "-h"]) args -> about words'
       | otherwise -> unknown words'
  where
    words' = takeWhile (not . ("-" `isPrefixOf`)) args
    about name = case [c | c <- commands, name `isPrefixOf` cName c] of
      [] -> unknown name
      [c] -> pure (0, help c, "")
      some -> pure (0, list some, "")
    unknown name = pure (2, "", "unknown command: " ++ unwords (if null name then take 1 args else name)
      ++ "\n" ++ overview commands)

-- ---------------------------------------------------------------------------
-- Help
-- ---------------------------------------------------------------------------

usage :: Command -> String
usage command = "usage: haskoki-ctl " ++ unwords
  (cName command ++ ["[--dir DIR | --config FILE]" | cConfig command] ++ map one (cOptions command)
    ++ [cWords command | not (null (cWords command))]) ++ "\n"
  where
    one o = (if oMust o then id else \t -> "[" ++ t ++ "]")
      (unwords ([oName o] ++ [oValue o | not (null (oValue o))]) ++ (if oMany o then " ..." else ""))

help :: Command -> String
help command = usage command ++ "\n" ++ unlines (cAbout command : cMore command)
  ++ (if null shown then "" else "\n" ++ columns shown)
  where shown = [(unwords [oName o, oValue o], oAbout o) | o <- options command]

list :: [Command] -> String
list commands = columns [(unwords (cName c), cAbout c) | c <- commands]

columns :: [(String, String)] -> String
columns rows = unlines ["  " ++ a ++ replicate (width - length a) ' ' ++ b | (a, b) <- rows]
  where width = 2 + maximum (map (length . fst) rows)

overview :: [Command] -> String
overview commands = unlines
  [ "haskoki-ctl makes test tokens, looks at them and changes them."
  , ""
  ] ++ list commands ++ unlines
  [ ""
  , "haskoki-ctl COMMAND --help says more. A command that works on a token takes"
  , "--dir DIR (made by token new) or --config FILE. Without them it takes the"
  , "configuration that the module takes: the file that HASKOKI_CONFIG names, then"
  , "~/.config/haskoki/haskoki.toml, then /etc/haskoki/haskoki.toml."
  , "Exit codes: 0 done, 1 refused, 2 wrong arguments."
  ]
