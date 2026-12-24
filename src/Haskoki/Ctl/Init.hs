{- | @config init@: starter config file.

Renders the resolved defaults ('defaultConfig') back to the TOML
subset the loader accepts, so the file loads through
'loadConfigFile'. The @[tokens]@ section stays absent for the
default catalog: absent means the home token only.
-}
module Haskoki.Ctl.Init
  ( configInit
  , starterConfigFor
  ) where

import System.Directory (doesFileExist)
import System.IO.Error (tryIOError)

import Haskoki.Ctl.Args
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

-- | Writes the starter rendering of 'defaultConfig'.
configInit :: Command
configInit = Command
  { cName = ["config", "init"]
  , cWords = ""
  , cConfig = False
  , cOptions =
      [ Option "--output" "FILE" True False "the file to write"
      , Option "--force" "" False False "replace a file that is there"
      ]
  , cAbout = "write a configuration file with the defaults"
  , cMore = []
  , cRun = \args -> maybe (pure (usageError configInit "missing --output"))
      (write (not (null (givenAll "--force" args)))) (given "--output" args)
  }
  where
    write force path = do
      exists <- doesFileExist path
      if exists && not force
        then refused "init-refused" (path ++ " exists (pass --force to overwrite)")
        else do
          eWrite <- tryIOError (writeFile path (starterConfigFor defaultConfig))
          case eWrite of
            Left err -> refused "init-failed" ("cannot write " ++ path ++ ": " ++ show err)
            Right () -> pure (0, "config-init: wrote " ++ path ++ "\n", "")
