{- | @config init@: starter config file.

Renders the resolved defaults ('defaultConfig') back to the TOML
subset the loader accepts, so the file loads through
'loadConfigFile'. The @[tokens]@ section stays absent for the
default catalog: absent means the home token only.
-}
module Haskoki.Ctl.Init
  ( initCommand
  , isOption
  , starterConfigFor
  ) where

import System.Directory (doesFileExist)
import System.IO.Error (tryIOError)

import Haskoki.Types (TokenId (..))

import Haskoki.Runtime.Config
  ( Config (..)
  , ControlCfg (..)
  , Limits (..)
  , StorageCfg (..)
  , StorageKind (..)
  , TokensCfg (..)
  , TraceCfg (..)
  , defaultConfig
  )

-- | Render a resolved config as starter TOML. The dispatch passes
-- 'defaultConfig'; the renderer stays total over any resolved
-- value (an explicit @storage.path@ renders only under
-- @storage.kind=sqlite@, which is the only spelling the loader
-- accepts with a path).
starterConfigFor :: Config -> String
starterConfigFor cfg = unlines $
  [ "# Every value here is the default; docs/configuration.md explains them."
  , "schema_version = " ++ show (cfgSchemaVersion cfg)
  , "write_protected = " ++ tomlBool (cfgWriteProtected cfg)
  , "pin_change_required = " ++ tomlBool (cfgPinChangeRequired cfg)
  , "protected_auth = " ++ tomlBool (cfgProtectedAuth cfg)
  , "pin_tries = " ++ show (cfgPinTries cfg)
  , "refuse_example_pins = " ++ tomlBool (cfgRefuseExamplePins cfg)
  , ""
  , "[storage]"
  , "kind = " ++ tomlStr (storageName (scKind storage))
  ] ++ pathLines ++
  [ ""
  , "[limits]"
  , "slots = " ++ show (limSlots lims)
  , "sessions = " ++ show (limSessions lims)
  , "objects = " ++ show (limObjects lims)
  , ""
  , "[trace]"
  , "enabled = " ++ tomlBool (tcEnabled trace_)
  , "path = " ++ tomlStr (tcPath trace_)
  , "queue_limit = " ++ show (tcQueueLimit trace_)
  ] ++ controlLines ++ tokensSection
  where
    storage = cfgStorage cfg
    trace_ = cfgTrace cfg
    lims = cfgLimits cfg
    pathLines = case (scKind storage, scPath storage) of
      (StorageSQLite, Just path) -> ["path = " ++ tomlStr path]
      _ -> []
    controlLines = case ccFile (cfgControl cfg) of
      Just path -> ["", "[control]", "file = " ++ tomlStr path]
      Nothing -> []
    tokensSection = case tcEntries (cfgTokens cfg) of
      [] -> ["", "# No [tokens] section: absent means the home token only."]
      entries ->
        ["", "[tokens]"
        , "labels = " ++ tomlArr [label | (label, _, _) <- entries]
        , "so_pins = " ++ tomlArr [so | (_, so, _) <- entries]
        , "user_pins = " ++ tomlArr [user | (_, _, user) <- entries]
        ] ++ tokenIdsLines
    tokenIdsLines = case cfgTokenIds cfg of
      Nothing -> []
      Just ids -> ["token_ids = " ++ tomlArr (map (show . unTokenId) ids)]

storageName :: StorageKind -> String
storageName StorageMemory = "memory"
storageName StorageSQLite = "sqlite"

tomlBool :: Bool -> String
tomlBool True = "true"
tomlBool False = "false"

tomlStr :: String -> String
tomlStr s = "\"" ++ concatMap esc s ++ "\""
  where
    esc '"' = "\\\""
    esc '\\' = "\\\\"
    esc '\n' = "\\n"
    esc c = [c]

tomlArr :: [String] -> String
tomlArr ss = "[" ++ concatSep ", " (map tomlStr ss) ++ "]"
  where
    concatSep _ [] = ""
    concatSep _ [x] = x
    concatSep sep (x : xs) = x ++ sep ++ concatSep sep xs

-- | Run @config init@ over its argument tail: @(exit, stdout,
-- stderr). Refuses to overwrite an existing file unless @--force@
-- is present; writes the starter rendering of 'defaultConfig'.
initCommand :: [String] -> IO (Int, String, String)
initCommand args = case outputPath args of
  Nothing -> pure (2, "", "config init needs --output FILE\n")
  Just path -> do
    exists <- doesFileExist path
    if exists && "--force" `notElem` args
      then pure (1, "", "init-refused: " ++ path ++ " exists (pass --force to overwrite)\n")
      else do
        eWrite <- tryIOError (writeFile path (starterConfigFor defaultConfig))
        case eWrite of
          Left err -> pure (1, "", "init-failed: cannot write " ++ path ++ ": " ++ show err ++ "\n")
          Right () -> pure (0, "config-init: wrote " ++ path ++ "\n", "")

-- | @--output VALUE@ lookup. An option-shaped token (@--...@)
-- is never a filename: @--output --force@ names no file (the old
-- lookup wrote a file literally named @--force@ and let the same
-- token grant overwrite permission), so the scan skips the flag
-- and keeps looking for a real operand.
outputPath :: [String] -> Maybe String
outputPath [] = Nothing
outputPath [_] = Nothing
outputPath (x : y : rest)
  | x == "--output", not (isOption y) = Just y
  | x == "--output" = outputPath rest
  | otherwise = outputPath (y : rest)

-- | Whether a token is option-shaped (@--...@, bare @--@
-- included): such tokens name flags, never files.
isOption :: String -> Bool
isOption ('-' : '-' : _) = True
isOption _ = False
