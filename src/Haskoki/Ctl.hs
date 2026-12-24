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

import Data.Bifunctor (bimap)
import qualified Data.ByteString.Char8 as BC8
import Data.List (sort)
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

-- | What this binary serves and what the configuration sets, in report
-- order.
fields :: Config -> [(String, Json)]
fields cfg =
  [ ("interfaces", JStr "3.2 3.1 3.0 (C_GetInterface), 2.40 (C_GetFunctionList)")
  , ("storage", JStr (maybe "memory" ("sqlite " ++) (scPath (cfgStorage cfg))))
  , ("template-bounds", JStr ("entries=" ++ show maxTemplateEntries ++ " bytes=" ++ show maxAttributeBytes))
  , ("active-catalog", names behaviorNames)
  , ("gap-set", names (filter (`notElem` behaviorNames) baselineMechanisms))
  ] ++ map (bimap ("limit." ++) (JNum . fromIntegral)) (reportLimits cfg)
    ++ map (bimap ("tokens." ++) JStr) (reportTokens cfg)
  where names = JArr . map JStr

capabilitiesReport :: Config -> String
capabilitiesReport cfg = unlines [name ++ ": " ++ text v | (name, v) <- fields cfg]
  where
    text (JStr s) = s
    text (JNum n) = show n
    text (JArr vs) = unwords (map text vs)
    text v = BC8.unpack (renderJson v)

-- | The same fields as one JSON object.
capabilitiesJson :: Config -> String
capabilitiesJson cfg = BC8.unpack (renderJson (JObj (fields cfg))) ++ "\n"
