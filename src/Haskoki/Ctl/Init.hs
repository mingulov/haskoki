{- | @config init@: starter config file.

Renders the resolved defaults ('defaultConfig') back to the TOML
subset the loader accepts, section by section from the key catalog.
Every emitted value is an accepted value (keys that refuse
non-defaults keep their accepted value here), so the file loads
through 'loadConfigFile'. The @[tokens]@ section stays absent for
the default catalog: absent means the home token only.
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
  ( AsyncCfg (..)
  , Config (..)
  , ControlCfg (..)
  , EngineCfg (..)
  , EngineKind (..)
  , FixturesCfg (..)
  , Limits (..)
  , Profile (..)
  , SimCfg (..)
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
  [ "# Starter config: every value below is the built-in default."
  , "# Keys that refuse non-default values keep their accepted value"
  , "# here; docs/config-honesty.md carries the enforced/reserved table."
  , "schema_version = " ++ show (cfgSchemaVersion cfg)
  , "profile = " ++ tomlStr (profileName (cfgProfile cfg))
  , "interfaces = " ++ tomlArr (cfgInterfaces cfg)
  , "seed = " ++ show (cfgSeed cfg)
  , ""
  , "[storage]"
  , "kind = " ++ tomlStr (storageName (scKind storage))
  ] ++ pathLines ++
  [ "busy_timeout_ms = " ++ show (scBusyTimeoutMs storage)
  , "exclusive_provider_ownership = " ++ tomlBool (scExclusiveOwnership storage)
  , "allow_env_seams = " ++ tomlBool (scAllowEnvSeams storage)
  , ""
  , "[engine]"
  , "kind = " ++ tomlStr (engineName (ecKind engine))
  , "allow_synthetic_fallback = " ++ tomlBool (ecAllowSyntheticFallback engine)
  , "private_library_context = " ++ tomlBool (ecPrivateLibraryContext engine)
  , ""
  , "[scenario.async]"
  , "executor = " ++ tomlStr (acExecutor async_)
  , "enabled = " ++ tomlBool (acEnabled async_)
  , "pending_polls = " ++ show (acPendingPolls async_)
  , "persist_detached = " ++ tomlBool (acPersistDetached async_)
  , ""
  , "[trace]"
  , "enabled = " ++ tomlBool (tcEnabled trace_)
  , "path = " ++ tomlStr (tcPath trace_)
  , "redact_secrets = " ++ tomlBool (tcRedactSecrets trace_)
  , "queue_limit = " ++ show (tcQueueLimit trace_)
  , ""
  , "[control]"
  , "enabled = " ++ tomlBool (ccEnabled control_)
  , "max_request_bytes = " ++ show (ccMaxRequestBytes control_)
  , "response_budget_bytes = " ++ show (ccResponseBudgetBytes control_)
  , "test_enabled = " ++ tomlBool (ccTestEnabled control_)
  , ""
  , "[fixtures]"
  , "set = " ++ tomlStr (fcSet fixtures)
  , "apply = " ++ tomlStr (fcApply fixtures)
  , ""
  , "[limits]"
  , "slots = " ++ show (limSlots lims)
  , "sessions = " ++ show (limSessions lims)
  , "objects = " ++ show (limObjects lims)
  , "buffer_bytes = " ++ show (limBufferBytes lims)
  , "transcript_bytes = " ++ show (limTranscriptBytes lims)
  , "aggregate_payload_bytes = " ++ show (limAggregatePayloadBytes lims)
  , "attribute_entries = " ++ show (limAttributeEntries lims)
  , "attribute_depth = " ++ show (limAttributeDepth lims)
  , "jobs = " ++ show (limJobs lims)
  , "events = " ++ show (limEvents lims)
  , ""
  , "[sim]"
  , "enabled = " ++ tomlBool (scEnabled sim)
  , "delay_schedule = " ++ tomlArr [name ++ ":" ++ show ticks | (name, ticks) <- scDelaySchedule sim]
  , "token_script = " ++ tomlArr [op ++ " " ++ show slot | (op, slot) <- scTokenScript sim]
  , "fault_window_start = " ++ show (scFaultWindowStart sim)
  , "fault_window_ticks = " ++ show (scFaultWindowTicks sim)
  , "ckr_overrides = " ++ tomlArr [fn ++ ":" ++ code | (fn, code) <- scCkrOverrides sim]
  ] ++ tokensSection
  where
    storage = cfgStorage cfg
    engine = cfgEngine cfg
    async_ = cfgAsync cfg
    trace_ = cfgTrace cfg
    control_ = cfgControl cfg
    fixtures = cfgFixtures cfg
    lims = cfgLimits cfg
    sim = cfgSim cfg
    pathLines = case (scKind storage, scPath storage) of
      (StorageSQLite, Just path) -> ["path = " ++ tomlStr path]
      _ -> []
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

profileName :: Profile -> String
profileName ProfileDemoMaximal = "demo-maximal"
profileName ProfileRealCrypto = "real-crypto"
profileName ProfileScenario = "scenario"
profileName ProfileRestricted = "restricted"

storageName :: StorageKind -> String
storageName StorageMemory = "memory"
storageName StorageSQLite = "sqlite"

engineName :: EngineKind -> String
engineName EngineSynthetic = "synthetic"
engineName EngineOpenSSL = "openssl"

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
