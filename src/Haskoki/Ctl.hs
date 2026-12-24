{-# LANGUAGE CPP #-}
{- | The commands of @haskoki-ctl@. They run in-process for the tests
('runCtl'); @app\/Main.hs@ is a thin wrapper. No command reaches into
another process: @live@ only writes the control file, and a module that
has it configured looks at it by itself.
-}
module Haskoki.Ctl
  ( CtlExit (..)
  , ctlHelp
  , runCtl
  , runCtlWith
  ) where

import qualified Data.ByteString.Char8 as BC8
import Data.List (sort)
import qualified Data.Map.Strict as Map
import qualified Data.Text as T

import Haskoki.Attribute (maxAttributeBytes)
import Haskoki.Ctl.Args
import Haskoki.Ctl.Init (configInit)
import Haskoki.Ctl.Json (Json (..), renderJson)
import Haskoki.Ctl.Live (live)
import Haskoki.Ctl.Look (tokenReset, tokenShow)
import Haskoki.Ctl.Store (storeCheck, storeMigrate, storeProblem, storeUnlock)
import Haskoki.Ctl.Token (tokenNew)
import Haskoki.Object (maxTemplateEntries)
import Haskoki.Registry (MechanismId (..), behaviorIds, curatedRegistry)
import Haskoki.Registry.Generated (generatedInventory)
import Haskoki.Runtime.Catalog (effectiveCatalog)
import Haskoki.Runtime.Config

-- | What a CLI invocation reports (exit code + captured streams).
data CtlExit = CtlExit
  { ceCode :: !Int
  , ceOut :: !String
  , ceErr :: !String
  } deriving (Eq, Show)

-- | Run the CLI over an argument vector.
runCtl :: [String] -> IO CtlExit
runCtl = runCtlWith (pure (Right []))

-- | 'runCtl' with the action that starts the module for @config check@
-- ('Haskoki.Ctl.Token.startModule' in the program; a test has no module
-- to load).
runCtlWith :: IO (Either String [String]) -> [String] -> IO CtlExit
runCtlWith start args = do
  (code, out, err) <- case args of
    ["--version"] -> pure (0, "haskoki-ctl " ++ CURRENT_PACKAGE_VERSION ++ "\n", "")
    _ -> runCommands (commands start) args
  pure (CtlExit code out err)

ctlHelp :: String
ctlHelp = overview (commands (pure (Right [])))

commands :: IO (Either String [String]) -> [Command]
commands start =
  [ tokenNew, tokenShow, tokenReset, live, configCheck start, configInit, capabilities
  , storeCheck, storeMigrate, storeUnlock ]

-- ---------------------------------------------------------------------------
-- config check
-- ---------------------------------------------------------------------------

configCheck :: IO (Either String [String]) -> Command
configCheck start = command
  where
    command = Command
      { cName = ["config", "check"]
      , cWords = ""
      , cConfig = True
      , cOptions = []
      , cAbout = "say why a token would not open"
      , cMore = [ "Reads the configuration and the store, and starts the module that is next to"
                , "this program once with a token in memory. It changes nothing." ]
      , cRun = \args -> withConfigFile command args check
      }
    check path = loadConfigFileNoting path >>= \eCfg -> case eCfg of
      Left err -> refused "config-invalid" (renderConfigError path err)
      Right (cfg, notes) -> storeProblem cfg >>= \eStore -> case eStore of
        Left (tag, why) -> refused tag why
        Right more -> start >>= \started -> case started of
          Left why -> refused "module-does-not-start" why
          Right still -> pure (0, unlines ("config-ok" : notes ++ map ("note: " ++) (more ++ still)), "")

-- ---------------------------------------------------------------------------
-- capabilities
-- ---------------------------------------------------------------------------

capabilities :: Command
capabilities = Command
  { cName = ["capabilities"]
  , cWords = ""
  , cConfig = True
  , cOptions = [Option "--json" "" False False "the same as JSON"]
  , cAbout = "list the mechanisms and the limits"
  , cMore = []
  , cRun = \args -> withConfig capabilities args $ \_ cfg -> pure
      (0, if null (givenAll "--json" args) then capabilitiesReport cfg else capabilitiesJson cfg, "")
  }

-- | Full-baseline mechanism names from the generated header
-- inventory (464 canonical; labels, not a conformance claim).
baselineMechanisms :: [String]
baselineMechanisms = sort [T.unpack name | (_, name, _) <- generatedInventory]

-- | Tested-behavior mechanism names from the curated registry.
behaviorNames :: [String]
behaviorNames = sort
  [ T.unpack name
  | (w, name, _) <- generatedInventory
  , MechanismId w `elem` behaviorIds curatedRegistry
  ]

-- | What this binary serves and what the configuration sets.
fields :: Config -> [(String, Json)]
fields cfg =
  [ ("interfaces", names supportedInterfaces)
  , ("storage", JObj
      [ ("kind", JStr (if scKind storage == StorageSQLite then "sqlite" else "memory"))
      , ("path", maybe JNull JStr (scPath storage)) ])
  , ("limits", JObj
      [ ("sessions", number (limSessions (cfgLimits cfg)))
      , ("objects", number (limObjects (cfgLimits cfg)))
      , ("template_attributes", number maxTemplateEntries)
      , ("attribute_bytes", number maxAttributeBytes) ])
  , ("tokens", names [label | (label, _, _) <- Map.elems (effectiveCatalog cfg)])
  , ("mechanisms", names behaviorNames)
  , ("not_implemented", names (filter (`notElem` behaviorNames) baselineMechanisms))
  ]
  where
    storage = cfgStorage cfg
    names = JArr . map JStr
    number n = JNum (fromIntegral n)

capabilitiesReport :: Config -> String
capabilitiesReport cfg = unlines (concatMap (uncurry line) (fields cfg))
  where
    line name (JObj inner) = concat [line (name ++ "." ++ key) v | (key, v) <- inner]
    line _ JNull = []
    line name v = [name ++ ": " ++ text v]
    text (JStr s) = if ' ' `elem` s then show s else s
    text (JArr vs) = unwords (map text vs)
    text v = BC8.unpack (renderJson v)

-- | The same fields as one JSON object.
capabilitiesJson :: Config -> String
capabilitiesJson cfg = BC8.unpack (renderJson (JObj (fields cfg))) ++ "\n"
