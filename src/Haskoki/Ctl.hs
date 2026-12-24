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
* @doctor@ maps a symptom to cause+fix (unknown stays unknown);
* @store inspect@ reads a SQLite store offline (SELECT-only under
  @query_only@ - SQLite may still replay or checkpoint; never takes
  the ownership lock);
* @store check@ plans an open of a store read-only and reports what
  it would need (no database bytes written - WAL sidecars excepted;
  @--async-home@ plans a store the async open created);
* @store migrate@ upgrades a store from an earlier release, after a
  verified backup (@--async-home@ migrates a store the async open
  created);
* @store reset@ REFUSES a live (lock-held) store and resets an
  offline one only with @--confirm-demo-reset@;
* @live@ edits the control file of a configuration.

No command reaches into another process. @live@ only writes the file; a
module that has it configured looks at it by itself, and the help text
says so.
-}
module Haskoki.Ctl
  ( CtlExit (..)
  , ResetHooks (..)
  , ctlHelp
  , noResetHooks
  , resetStoreWith
  , runCtl
  , runCtlWith
  ) where

import Control.Exception (SomeException, try)
import Data.Bifunctor (bimap)
import qualified Data.ByteString.Char8 as BC8
import Data.List (sort)
import qualified Data.Text as T
import qualified Database.SQLite3 as S
import System.IO.Error (tryIOError)
import System.Posix.Files (fileExist, removeLink)

import Haskoki.Attribute (maxAttributeBytes)
import Haskoki.Ctl.Doctor (doctorCommand)
import Haskoki.Ctl.Init (initCommand, isOption)
import Haskoki.Ctl.Json (Json (..), renderJson)
import Haskoki.Ctl.Live (liveCommand)
import Haskoki.Ctl.Look (tokenResetCommand, tokenShowCommand)
import Haskoki.Ctl.Store (storeCheckCommand, storeMigrateCommand, storeProblem)
import Haskoki.Ctl.Token (tokenNewCommand)
import Haskoki.Object (maxTemplateEntries)
import Haskoki.Runtime.Config
import Haskoki.Runtime.Storage (StoreError (..))
import Haskoki.Runtime.Storage.SQLite (OwnerState (..), ownedDbMatches, probeOwner, resolveStoreSpelling, resolveStoreSpellingTracked, unlockOwned, withOwnedStoreFile)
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
  , "  haskoki-ctl doctor SYMPTOM"
  , "  haskoki-ctl store inspect --path FILE"
  , "  haskoki-ctl store reset --path FILE --confirm-demo-reset"
  , "  haskoki-ctl store unlock --path FILE"
  , "  haskoki-ctl store check --path FILE --config FILE [--async-home]"
  , "  haskoki-ctl store migrate --path FILE --config FILE --backup-dir DIR [--async-home]"
  , "  haskoki-ctl live --config FILE show | set [--slot N] KEY VALUE | clear"
  , ""
  , "token show reads the store file, also while a client uses it, and"
  , "prints no key value; token reset needs every client stopped."
  , "store commands are offline: check writes no database bytes (WAL sidecars"
  , "excepted); inspect may replay or checkpoint under query_only; reset,"
  , "unlock and migrate need the store owner stopped, and migrate writes a verified"
  , "backup first and a receipt last. --async-home makes check and"
  , "migrate use the async home catalog (a store created through"
  , "the async open). live edits the file named by control.file, which a"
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
runCtlWith _ ("doctor" : rest) = pure (toCtlExit (doctorCommand rest))
runCtlWith _ ("store" : "inspect" : rest) = do
  case flag "--path" rest of
    Nothing -> pure (CtlExit 2 "" "store inspect needs --path FILE\n")
    Just path -> inspectStore path
runCtlWith _ ("store" : "reset" : rest) = do
  case flag "--path" rest of
    Nothing -> pure (CtlExit 2 "" "store reset needs --path FILE\n")
    Just path -> resetStore path ("--confirm-demo-reset" `elem` rest)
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

-- | Inspect: report whether the store is in use + table counts over a
-- SELECT-only connection. Read-only at
-- the SQL layer, though opening can still replay a hot journal,
-- and closing the last connection can still checkpoint a WAL.
-- The spelling normalizes once up front (bare @file:@ URIs
-- decode; anything divergent refuses), then the path is resolved
-- once, so for POSIX spellings under a UTF-8 filesystem encoding
-- the lock read and the counts both name the real file.
-- Spellings that do not round-trip through UTF-8 are out of
-- scope (POSIX uses the original bytes while SQLite opens the
-- replacement spelling).
-- | Run a store subcommand on the normalized spelling: refusal
-- short-circuits with @store-invalid:@ before anything touches
-- the filesystem.
withStoreSpellingCtl :: FilePath -> (FilePath -> IO CtlExit) -> IO CtlExit
withStoreSpellingCtl path0 act = do
  ePath <- resolveStoreSpelling path0
  case ePath of
    Left r -> pure (CtlExit 1 "" ("store-invalid: " ++ renderSpellingRefusal r path0 ++ "\n"))
    Right path -> act path

-- | Like 'withStoreSpellingCtl', also reporting the final-link
-- flag (same contract as the tracked resolver).
withStoreSpellingTrackedCtl :: FilePath -> ((FilePath, Bool) -> IO CtlExit) -> IO CtlExit
withStoreSpellingTrackedCtl path0 act = do
  ePath <- resolveStoreSpellingTracked path0
  case ePath of
    Left r -> pure (CtlExit 1 "" ("store-invalid: " ++ renderSpellingRefusal r path0 ++ "\n"))
    Right resolved -> act resolved

inspectStore :: FilePath -> IO CtlExit
inspectStore path0 = withStoreSpellingCtl path0 $ \path -> do
  exists <- fileExist path
  if not exists
    then pure (CtlExit 1 "" ("store-missing: " ++ path ++ "\n"))
    else do
      owner <- probeOwner path
      eCounts <- try (readCounts path) :: IO (Either SomeException (Either String (Int, Int, Int)))
      case eCounts of
        Left ex -> pure (CtlExit 1 "" ("store-unreadable: " ++ show ex ++ "\n"))
        Right (Left err) -> pure (CtlExit 1 "" ("store-unreadable: " ++ err ++ "\n"))
        Right (Right (nt, no, nj)) -> pure (CtlExit 0 (unlines
          [ "store: " ++ path
          , "lock: " ++ lockWord owner
          , "tokens: " ++ show nt
          , "objects: " ++ show no
          , "detached_jobs: " ++ show nj
          ]) "")
  where
    lockWord OwnerAbsent = "offline"
    lockWord (OwnerLive why) = "in use (" ++ why ++ ")"

-- | SELECT-only counts (the connection is @query_only@; the schema
-- check doubles as the not-a-store detector).
readCounts :: FilePath -> IO (Either String (Int, Int, Int))
readCounts path = do
  eDb <- try (S.open (T.pack path)) :: IO (Either SomeException S.Database)
  case eDb of
    Left ex -> pure (Left (show ex))
    Right db -> do
      outcome <- try (do
        S.exec db (T.pack "PRAGMA query_only = ON")
        eNt <- countRows db "tokens"
        eNo <- countRows db "objects"
        eNj <- countRows db "detached_jobs"
        pure ((,,) <$> eNt <*> eNo <*> eNj)
        ) :: IO (Either SomeException (Either String (Int, Int, Int)))
      _ <- try (S.close db) :: IO (Either SomeException ())
      case outcome of
        Left ex -> pure (Left (show ex))
        Right val -> pure val
  where
    countRows :: S.Database -> String -> IO (Either String Int)
    countRows db table = do
      eRows <- try (do
        stmt <- S.prepare db (T.pack ("SELECT COUNT(*) FROM " ++ table))
        r <- S.step stmt
        cols <- case r of
          S.Row -> S.columns stmt
          S.Done -> pure []
        S.finalize stmt
        pure cols) :: IO (Either SomeException [S.SQLData])
      case eRows of
        Left ex -> pure (Left ("count failed in " ++ table ++ ": " ++ show ex))
        Right [S.SQLInteger n] -> pure (Right (fromIntegral n))
        Right other -> pure (Left ("unexpected count row in " ++ table ++ ": " ++ show other))

-- | Offline reset: refuse live stores; reset offline ones only with
-- the confirm flag (removes the db). The path is resolved
-- once up front, so the liveness check and the removal both name
-- the real file; the operator's symlink itself is left in place.
-- Through the operator's own path the next open recreates a fresh
-- store, but through a store symlink the link now dangles and the
-- next start refuses until the target is recreated or the link
-- removed. The success report keeps its stdout line and says so on
-- stderr; a plain reset stays silent there.
-- | Test seams of 'resetStoreWith'. 'noResetHooks' is production.
data ResetHooks = ResetHooks
  { rhBeforeRemove :: IO ()
    -- ^ after ownership is taken, before the database removal
  }

noResetHooks :: ResetHooks
noResetHooks = ResetHooks { rhBeforeRemove = pure () }

resetStore :: FilePath -> Bool -> IO CtlExit
resetStore = resetStoreWith noResetHooks

resetStoreWith :: ResetHooks -> FilePath -> Bool -> IO CtlExit
resetStoreWith hooks path0 confirmed =
  withStoreSpellingTrackedCtl path0 $ \(path, sawFinalLink) -> do
    exists <- fileExist path
    if not exists
      then pure (CtlExit 1 "" ("store-missing: " ++ path ++ "\n"))
      else if not confirmed
        then pure (CtlExit 1 "" "reset-refused: pass --confirm-demo-reset to reset an offline demo store\n")
        else do
          -- The removal runs under the exclusive lock, so a racing
          -- opener is refused until the file is gone, after which it
          -- starts a fresh store.
          eReset <- withOwnedStoreFile path $ \o -> do
            rhBeforeRemove hooks
            same <- ownedDbMatches o
            if not same
              then pure (CtlExit 1 "" ("reset-failed: store database replaced during reset: " ++ path ++ "\n"))
              else do
                eDb <- tryIOError (removeLink path)
                case eDb of
                  Left e -> pure (CtlExit 1 "" ("reset-failed: cannot remove " ++ path ++ ": " ++ show e ++ "\n"))
                  Right () -> do
                    stillThere <- fileExist path
                    -- Only a link at the store's own final component
                    -- dangles after its target is removed; a symlinked
                    -- ancestor directory is intact, and the next open
                    -- through it recreates the store.
                    if stillThere
                      then pure (CtlExit 1 "" ("reset-failed: cannot remove " ++ path ++ "\n"))
                      else do
                        -- Haskoki before 0.8 left one beside the store.
                        _ <- tryIOError (removeLink (path ++ ".lock"))
                        let danglingNote
                              | sawFinalLink = "reset-dangling-link: " ++ path0 ++ " now dangles;"
                                  ++ " the next start refuses until the target is recreated or the link removed\n"
                              | otherwise = ""
                        pure (CtlExit 0 ("reset: " ++ path ++ " removed (offline)\n") danglingNote)
          pure $ case eReset of
            Left (StoreSecondWriter msg) ->
              CtlExit 1 "" ("reset-refused: store is live (" ++ msg ++ ")\n")
            Left (StoreIO msg) ->
              CtlExit 1 "" ("reset-refused: cannot confirm the store is offline (" ++ msg ++ ")\n")
            Left err ->
              CtlExit 1 "" ("reset-refused: cannot confirm the store is offline (" ++ show err ++ ")\n")
            Right exit -> exit

-- | Offline unlock: refuse live stores; on an offline store
-- clear every token row's PIN retry counters and lock flags
-- while keeping objects, jobs, and credentials byte-identical
-- (the lockout repair when no live owner can serve
-- InitPIN/reinit). The ownership discipline mirrors reset
-- (refuse live, exclusive guard, same-file recheck); the
-- write itself is one idempotent transaction, so a failed run
-- simply reruns. The report names the path and the outcome
-- only (the reset/check disclosure shape: no owners, no
-- items, no counts).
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
