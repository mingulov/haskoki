{-# LANGUAGE CPP #-}
{- | @haskoki-ctl@ command logic.

Pure-ish dispatch over @[String]@ so the contract suite exercises the
real code in-process ('runCtl'); @app\/Main.hs@ is a thin wrapper.
Every command works offline:

* @config check@ validates a TOML file and names the settings in it
  that are no longer used;
* @config init@ writes a starter TOML (defaults, loads back);
* @capabilities@ reports the served interfaces and mechanisms and
  what a config sets (@--json@ renders the same fields as one object);
* @store check@ plans an open of a store read-only and reports what
  it would need (no database bytes written - WAL sidecars excepted);
* @store migrate@ upgrades a store from an earlier release, after a
  verified backup;
* @live@ edits the control file of a configuration.

No command reaches into another process. @live@ only writes the file; a
module that has it configured looks at it by itself, and the help text
says so.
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
import System.Posix.Files (fileExist)

import Haskoki.Attribute (maxAttributeBytes)
import Haskoki.Ctl.Init (initCommand, isOption)
import Haskoki.Ctl.Json (Json (..), renderJson)
import Haskoki.Ctl.Live (liveCommand)
import Haskoki.Ctl.Look (tokenResetCommand, tokenShowCommand)
import Haskoki.Ctl.Store (storeCheckCommand, storeMigrateCommand, storeProblem)
import Haskoki.Ctl.Token (tokenNewCommand)
import Haskoki.Object (maxTemplateEntries)
import Haskoki.Runtime.Config
import Haskoki.Runtime.Storage (StoreError (..))
import Haskoki.Runtime.Storage.SQLite (ownedDbMatches, resolveStoreSpelling, unlockOwned, withOwnedStoreFile)
import Haskoki.Registry (MechanismId (..), behaviorIds, curatedRegistry)
import Haskoki.Registry.Generated (generatedInventory)
import Haskoki.Runtime.Trace (renderSpellingRefusal)

-- ---------------------------------------------------------------------------
-- Exit + help
-- ---------------------------------------------------------------------------

-- | What a CLI invocation reports (exit code + captured streams).
data CtlExit = CtlExit
  { ceCode :: !Int
  , ceOut :: !String
  , ceErr :: !String
  } deriving (Eq, Show)

-- | Help text. It never claims to reach into another process.
ctlHelp :: String
ctlHelp = unlines
  [ "haskoki-ctl - offline operator tool"
  , ""
  , "Usage:"
  , "  haskoki-ctl config check --config FILE"
  , "  haskoki-ctl config init --output FILE [--force]"
  , "  haskoki-ctl token new --dir DIR [--label NAME] [--user-pin PIN] [--so-pin PIN]"
  , "                        [--slots N] [--seed-keys] [--import FILE.pem ...]"
  , "  haskoki-ctl token show [--dir DIR | --config FILE] [--json]"
  , "  haskoki-ctl token reset --dir DIR"
  , "  haskoki-ctl capabilities --config FILE [--json]"
  , "  haskoki-ctl store unlock --path FILE"
  , "  haskoki-ctl store check --path FILE --config FILE"
  , "  haskoki-ctl store migrate --path FILE --config FILE --backup-dir DIR"
  , "  haskoki-ctl live --config FILE show | set [--slot N] KEY VALUE | clear"
  , ""
  , "token show reads the store file, also while a client uses it, and"
  , "prints no key value; token reset needs every client stopped."
  , "store commands are offline: check writes no database bytes (WAL sidecars"
  , "excepted); unlock and migrate need every client stopped, and migrate"
  , "writes a verified backup first and a receipt last."
  , "live edits the file named by control.file, which a"
  , "module loaded with that configuration checks on every call (keys:"
  , "write_protected, token_present, fail, delay_ms, drop_sessions,"
  , "pin_change_required, protected_auth, max_sessions, max_objects,"
  , "attributes, hide_mechanisms, long_output)."
  , "There is no remote administration: this tool cannot reach into"
  , "another process."
  ]

-- ---------------------------------------------------------------------------
-- Dispatch
-- ---------------------------------------------------------------------------

-- | Run the CLI over an argument vector.
runCtl :: [String] -> IO CtlExit
runCtl = runCtlWith (pure (Right []))

-- | 'runCtl' with the action that starts the module for @config check@
-- ('startModule' in the program; a test has no module to load).
runCtlWith :: IO (Either String [String]) -> [String] -> IO CtlExit
runCtlWith _ ["--help"] = pure (CtlExit 0 ctlHelp "")
runCtlWith _ ["-h"] = pure (CtlExit 0 ctlHelp "")
runCtlWith _ ["--version"] = pure (CtlExit 0 ("haskoki-ctl " ++ CURRENT_PACKAGE_VERSION ++ "\n") "")
runCtlWith start ("config" : "check" : rest) = do
  case flag "--config" rest of
    Nothing -> pure (CtlExit 2 "" "config check needs --config FILE\n")
    Just path -> do
      eCfg <- loadConfigFileNoting path
      case eCfg of
        Left err -> refused ("config-invalid", renderConfigError path err)
        Right (cfg, notes) -> storeProblem cfg >>= \eStore -> case eStore of
          Left problem -> refused problem
          Right more -> start >>= \started -> pure $ case started of
            Left why -> CtlExit 1 "" ("module-does-not-start: " ++ why ++ "\n")
            Right rest' -> CtlExit 0 (unlines ("config-ok" : notes ++ map ("note: " ++) (more ++ rest'))) ""
  where refused (tag, why) = pure (CtlExit 1 "" (tag ++ ": " ++ why ++ "\n"))
runCtlWith _ ("config" : "init" : rest) = toCtlExit <$> initCommand rest
runCtlWith _ ("token" : "new" : rest) = toCtlExit <$> tokenNewCommand rest
runCtlWith _ ("token" : "show" : rest) = toCtlExit <$> tokenShowCommand rest
runCtlWith _ ("token" : "reset" : rest) = toCtlExit <$> tokenResetCommand rest
runCtlWith _ ("capabilities" : rest) = do
  case flag "--config" rest of
    Nothing -> pure (CtlExit 2 "" "capabilities needs --config FILE\n")
    Just path -> do
      eCfg <- loadConfigFile path
      case eCfg of
        Left err -> pure (CtlExit 1 "" ("config-invalid: " ++ renderConfigError path err ++ "\n"))
        Right cfg -> pure (CtlExit 0
          (if "--json" `elem` rest then capabilitiesJson cfg else capabilitiesReport cfg) "")
runCtlWith _ ("store" : "unlock" : rest) = do
  case flag "--path" rest of
    Nothing -> pure (CtlExit 2 "" "store unlock needs --path FILE\n")
    Just path -> unlockStore path
runCtlWith _ ("store" : "check" : rest) = toCtlExit <$> storeCheckCommand rest
runCtlWith _ ("store" : "migrate" : rest) = toCtlExit <$> storeMigrateCommand rest
runCtlWith _ ("live" : rest) = toCtlExit <$> liveCommand rest
runCtlWith _ [] = pure (CtlExit 2 "" ctlHelp)
runCtlWith _ unknown = pure (CtlExit 2 "" ("unknown command: " ++ unwords unknown ++ "\n" ++ ctlHelp))

toCtlExit :: (Int, String, String) -> CtlExit
toCtlExit (code, out, err) = CtlExit code out err

-- | @--flag VALUE@ lookup. An option-shaped token (@--...@) is never a
-- value (the @config init@ rule): a missing operand reports usage.
flag :: String -> [String] -> Maybe String
flag _ [] = Nothing
flag _ [_] = Nothing
flag name (x : y : rest)
  | x == name, not (isOption y) = Just y
  | x == name = flag name rest
  | otherwise = flag name (y : rest)

-- ---------------------------------------------------------------------------
-- Capabilities
-- ---------------------------------------------------------------------------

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
capabilities :: Config -> [(String, Json)]
capabilities cfg =
  [ ("interfaces", JStr "3.2 3.1 3.0 (C_GetInterface), 2.40 (C_GetFunctionList)")
  , ("storage", JStr (maybe "memory" ("sqlite " ++) (scPath (cfgStorage cfg))))
  , ("template-bounds", JStr ("entries=" ++ show maxTemplateEntries ++ " bytes=" ++ show maxAttributeBytes))
  , ("active-catalog", names behaviorNames)
  , ("gap-set", names (filter (`notElem` behaviorNames) baselineMechanisms))
  ] ++ map (bimap ("limit." ++) (JNum . fromIntegral)) (reportLimits cfg)
    ++ map (bimap ("tokens." ++) JStr) (reportTokens cfg)
  where names = JArr . map JStr

capabilitiesReport :: Config -> String
capabilitiesReport cfg = unlines [name ++ ": " ++ text v | (name, v) <- capabilities cfg]
  where
    text (JStr s) = s
    text (JNum n) = show n
    text (JArr vs) = unwords (map text vs)
    text v = BC8.unpack (renderJson v)

-- | The same fields as one JSON object.
capabilitiesJson :: Config -> String
capabilitiesJson cfg = BC8.unpack (renderJson (JObj (capabilities cfg))) ++ "\n"

-- ---------------------------------------------------------------------------
-- Offline store commands
-- ---------------------------------------------------------------------------

-- | Run a store subcommand on the normalized spelling: refusal
-- short-circuits with @store-invalid:@ before anything touches
-- the filesystem.
withStoreSpellingCtl :: FilePath -> (FilePath -> IO CtlExit) -> IO CtlExit
withStoreSpellingCtl path0 act = do
  ePath <- resolveStoreSpelling path0
  case ePath of
    Left r -> pure (CtlExit 1 "" ("store-invalid: " ++ renderSpellingRefusal r path0 ++ "\n"))
    Right path -> act path

-- | Offline unlock: refuse live stores; on an offline store
-- clear every token row's PIN retry counters and lock flags
-- while keeping objects, jobs, and credentials byte-identical
-- (the lockout repair when no live owner can serve
-- InitPIN/reinit). It works
-- under the exclusive lock, on the file that it checked; the
-- write itself is one idempotent transaction, so a failed run
-- simply reruns. The report names the path and the outcome
-- only.
unlockStore :: FilePath -> IO CtlExit
unlockStore path0 = withStoreSpellingCtl path0 $ \path -> do
  exists <- fileExist path
  if not exists
    then pure (CtlExit 1 "" ("store-missing: " ++ path ++ "\n"))
    else do
      eUnlock <- withOwnedStoreFile path $ \o -> do
        same <- ownedDbMatches o
        if not same
          then pure (CtlExit 1 "" ("unlock-failed: store database replaced during unlock: " ++ path ++ "\n"))
          else do
            eTxn <- unlockOwned o
            pure $ case eTxn of
              Left err -> CtlExit 1 "" ("unlock-failed: " ++ renderUnlockFailure err ++ "\n")
              Right () -> CtlExit 0 ("unlock: " ++ path ++ " locks cleared (offline)\n") ""
      pure $ case eUnlock of
        Left (StoreSecondWriter msg) ->
          CtlExit 1 "" ("unlock-refused: store is live (" ++ msg ++ ")\n")
        Left (StoreIO msg) ->
          CtlExit 1 "" ("unlock-refused: cannot confirm the store is offline (" ++ msg ++ ")\n")
        Left err ->
          CtlExit 1 "" ("unlock-refused: cannot confirm the store is offline (" ++ show err ++ ")\n")
        Right exit -> exit
  where
    -- A fixed redacted line per failure: raw SQLite detail can
    -- quote row bytes, so only the failure kind renders (the
    -- migrate-unexpected redaction precedent).
    renderUnlockFailure :: StoreError -> String
    renderUnlockFailure (StoreNeedsMigration found target) =
      "schema " ++ show found ++ " needs haskoki-ctl store migrate to reach schema " ++ show target
    renderUnlockFailure (StoreCorrupt _) = "the store content is damaged or inconsistent: restore a backup"
    renderUnlockFailure (StoreFull _) = "the store cannot grow: free disk space and retry"
    renderUnlockFailure (StoreIO _) = "the store cannot be unlocked (I/O or SQLite failure): run store check before retrying"
    renderUnlockFailure _ = "the store cannot be unlocked: run store check before retrying"
