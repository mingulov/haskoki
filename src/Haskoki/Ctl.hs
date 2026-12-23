{- | @haskoki-ctl@ command logic.

Pure-ish dispatch over @[String]@ so the contract suite exercises the
real code in-process ('runCtl'); @app\/Main.hs@ is a thin wrapper.
Every command owns its instance or works offline:

* @config check@ validates a TOML file (accepts the examples,
  rejects bad keys);
* @config init@ writes a starter TOML (defaults, loads back);
* @capabilities@ reports the active catalog + gap set for a config
  (@demo-maximal@ is a labeled target, never complete; @--json@
  renders the same fields as one object);
* @doctor@ maps a symptom to cause+fix (unknown stays unknown);
* @scenario run@ executes a declarative scenario against an OWNED
  in-memory instance, deterministically (no code execution; a sync
  session never pends; strict load: nonempty rules, unknown step
  fields, mistyped arguments, and misplaced save_as\/expect reject;
  each step's result is checked centrally against its expectation,
  and a step without one accepts only @CKR_OK@ and @CKR_PENDING@;
  value admission, expectable refusals, lifecycle; only the @note@
  field carries inert prose);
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
  , isLifecycleGated
  , lifecycleExempt
  , noResetHooks
  , resetStoreWith
  , runCtl
  ) where

import Control.Exception (SomeException, try)
import Data.Bifunctor (bimap)
import qualified Data.ByteString.Char8 as BC8
import Data.List (intercalate, sort)
import qualified Data.Map.Strict as Map
import Data.Map.Strict (Map)
import Data.Maybe (fromMaybe, isNothing)
import qualified Data.Text as T
import qualified Database.SQLite3 as S
import System.IO.Error (tryIOError)
import System.Posix.Files (fileExist, removeLink)
import Text.Read (readMaybe)

import Haskoki.Ctl.Doctor (doctorCommand)
import Haskoki.Ctl.Init (initCommand, isOption)
import Haskoki.Ctl.Live (liveCommand)
import Haskoki.Ctl.Store (storeCheckCommand, storeMigrateCommand)
import Haskoki.Ctl.Token (tokenNewCommand)
import Haskoki.Runtime.Async (newAsyncTable)
import Haskoki.Runtime.Config
import Haskoki.Runtime.SimCkr
import Haskoki.Runtime.Storage (StoreError (..))
import Haskoki.Runtime.Storage.SQLite (ownedDbMatches, resolveStoreSpelling, resolveStoreSpellingTracked, unlockOwned, withOwnedStoreFileKeep)
import Haskoki.Runtime.Control
  ( Json (..)
  , Scenario (..)
  , base64DecodedLength
  , parseJson
  , renderJson
  , validateScenario
  )
import Haskoki.Runtime.Events
  ( OverflowPolicy (DropOldest)
  , TokenRegistry
  , WaitOutcome (..)
  , insertToken
  , newEventQueue
  , newTokenRegistry
  , registerSessionSlot
  , registryEvents
  , removeToken
  , tryWaitSlotEvent
  , waitSlotEvent
  )
import Haskoki.Registry (MechanismId (..), Operation (..), behaviorIds, behaviorRoutes, curatedRegistry)
import Haskoki.Registry.Generated (generatedIdByName, generatedInventory)
import Haskoki.ReturnCode.Generated (returnCodeToRV)
import Haskoki.Session (ActiveLogin (..))
import Haskoki.Runtime.Trace
  ( DrainReport (..)
  , TraceEvent (..)
  , Tracer
  , drainTracer
  , emitTrace
  , newTracer
  , renderSpellingRefusal
  )
import Haskoki.Types (ReturnCode (..), SessionId (..), SlotId (..))

-- ---------------------------------------------------------------------------
-- Exit + help
-- ---------------------------------------------------------------------------

-- | What a CLI invocation reports (exit code + captured streams).
data CtlExit = CtlExit
  { ceCode :: !Int
  , ceOut :: !String
  , ceErr :: !String
  } deriving (Eq, Show)

-- | Help text. It names the owned-instance\/offline model and never
-- claims to reach into another process.
ctlHelp :: String
ctlHelp = unlines
  [ "haskoki-ctl - offline and owned-instance operator tool"
  , ""
  , "Usage:"
  , "  haskoki-ctl config check --config FILE"
  , "  haskoki-ctl config init --output FILE [--force]"
  , "  haskoki-ctl token new --dir DIR [--label NAME] [--user-pin PIN] [--so-pin PIN]"
  , "                        [--slots N] [--seed-keys] [--import FILE.pem ...]"
  , "  haskoki-ctl capabilities --config FILE [--json]"
  , "  haskoki-ctl doctor SYMPTOM"
  , "  haskoki-ctl scenario run --config FILE --scenario FILE"
  , "  haskoki-ctl store inspect --path FILE"
  , "  haskoki-ctl store reset --path FILE --confirm-demo-reset"
  , "  haskoki-ctl store unlock --path FILE"
  , "  haskoki-ctl store check --path FILE --config FILE [--async-home]"
  , "  haskoki-ctl store migrate --path FILE --config FILE --backup-dir DIR [--async-home]"
  , "  haskoki-ctl live --config FILE show | set KEY VALUE | clear"
  , ""
  , "Model: capabilities and scenario run own their module instance;"
  , "store commands are offline: check writes no database bytes (WAL sidecars"
  , "excepted); inspect may replay or checkpoint under query_only; reset,"
  , "unlock and migrate need the store owner stopped, and migrate writes a verified"
  , "backup first and a receipt last. --async-home makes check and"
  , "migrate use the async home catalog (a store created through"
  , "the async open). live edits the file named by control.file, which a"
  , "module loaded with that configuration checks on every call (keys:"
  , "write_protected, token_present, fail, delay_ms, drop_sessions)."
  , "There is no remote administration: this tool cannot reach into"
  , "another process."
  ]

-- ---------------------------------------------------------------------------
-- Dispatch
-- ---------------------------------------------------------------------------

-- | Run the CLI over an argument vector.
runCtl :: [String] -> IO CtlExit
runCtl ["--help"] = pure (CtlExit 0 ctlHelp "")
runCtl ["-h"] = pure (CtlExit 0 ctlHelp "")
runCtl ["--version"] = pure (CtlExit 0 "haskoki-ctl 0.7.2.0\n" "")
runCtl ("config" : "check" : rest) = do
  case flag "--config" rest of
    Nothing -> pure (CtlExit 2 "" "config check needs --config FILE\n")
    Just path -> do
      eCfg <- loadConfigFile path
      case eCfg of
        Left err -> pure (CtlExit 1 "" ("config-invalid: " ++ show err ++ "\n"))
        Right cfg -> pure (CtlExit 0
          ("config-ok: profile=" ++ show (cfgProfile cfg)
           ++ " interfaces=" ++ show (cfgInterfaces cfg)
           ++ " storage.allow_env_seams=" ++ show (scAllowEnvSeams (cfgStorage cfg)) ++ "\n") "")
runCtl ("config" : "init" : rest) = toCtlExit <$> initCommand rest
runCtl ("token" : "new" : rest) = toCtlExit <$> tokenNewCommand rest
runCtl ("capabilities" : rest) = do
  case flag "--config" rest of
    Nothing -> pure (CtlExit 2 "" "capabilities needs --config FILE\n")
    Just path -> do
      eCfg <- loadConfigFile path
      case eCfg of
        Left err -> pure (CtlExit 1 "" ("config-invalid: " ++ show err ++ "\n"))
        Right cfg -> pure (CtlExit 0
          (if "--json" `elem` rest then capabilitiesJson cfg else capabilitiesReport cfg) "")
runCtl ("doctor" : rest) = pure (toCtlExit (doctorCommand rest))
runCtl ("scenario" : "run" : rest) = do
  case (flag "--config" rest, flag "--scenario" rest) of
    (Just cfgPath, Just scPath) -> runScenario cfgPath scPath
    _ -> pure (CtlExit 2 "" "scenario run needs --config FILE --scenario FILE\n")
runCtl ("store" : "inspect" : rest) = do
  case flag "--path" rest of
    Nothing -> pure (CtlExit 2 "" "store inspect needs --path FILE\n")
    Just path -> inspectStore path
runCtl ("store" : "reset" : rest) = do
  case flag "--path" rest of
    Nothing -> pure (CtlExit 2 "" "store reset needs --path FILE\n")
    Just path -> resetStore path ("--confirm-demo-reset" `elem` rest)
runCtl ("store" : "unlock" : rest) = do
  case flag "--path" rest of
    Nothing -> pure (CtlExit 2 "" "store unlock needs --path FILE\n")
    Just path -> unlockStore path
runCtl ("store" : "check" : rest) = toCtlExit <$> storeCheckCommand rest
runCtl ("store" : "migrate" : rest) = toCtlExit <$> storeMigrateCommand rest
runCtl ("live" : rest) = toCtlExit <$> liveCommand rest
runCtl [] = pure (CtlExit 2 "" ctlHelp)
runCtl unknown = pure (CtlExit 2 "" ("unknown command: " ++ unwords unknown ++ "\n" ++ ctlHelp))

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

-- | Behaviors the real backend does not serve (real column not
-- tested in @spec/mechanisms.json@). Empty: every tested behavior
-- runs on real libcrypto (the KEM pair went real in slice 9b).
-- CtlSpec pins the per-engine counts, so a new synthetic-only
-- behavior fails loudly here until this list grows with it.
realGapNames :: [String]
realGapNames = []

-- | Active catalog per engine, derived from the registry:
-- synthetic serves every tested behavior; OpenSSL serves every
-- tested behavior except 'realGapNames'. This describes the
-- CONFIGURED engine only; native paths always bind OpenSSL4 (see
-- the @native-engine@ report line).
activeCatalog :: Config -> [String]
activeCatalog cfg = case ecKind (cfgEngine cfg) of
  EngineSynthetic -> behaviorNames
  EngineOpenSSL -> filter (`notElem` realGapNames) behaviorNames

-- | Deterministic capabilities report: profile, active catalog, gap
-- set, limits. @demo-maximal@ is marked a target profile. The
-- @native-engine@ line scopes the binding honestly: every native
-- open binds @BackendEnv OpenSSL4@ regardless of @engine.kind@.
capabilitiesReport :: Config -> String
capabilitiesReport cfg = unlines $
  [ "profile: " ++ profileLabel cfg
  , "engine: " ++ show (ecKind (cfgEngine cfg))
  , nativeEngineLine
  , templateBoundsLine
  , reservedAsyncLine
  , reservedLimitsLine
  , reservedProfileLine
  , reservedInterfacesLine
  , reservedEngineLine
  , "interfaces: " ++ interfacesText cfg
  , "active-catalog: " ++ unwords active
  , "gap-set: " ++ unwords gaps
  , "storage.allow_env_seams: " ++ show (scAllowEnvSeams (cfgStorage cfg))
  ] ++ map (\(k, v) -> "limit." ++ k ++ ": " ++ show v) (reportLimits cfg)
    ++ map (\(k, v) -> "sim." ++ k ++ ": " ++ v) (reportSim cfg)
    ++ map (\(k, v) -> "tokens." ++ k ++ ": " ++ v) (reportTokens cfg)
  where
    active = activeCatalog cfg
    gaps = filter (`notElem` active) baselineMechanisms

-- | The profile label both reports print (target mark included).
profileLabel :: Config -> String
profileLabel cfg = profileName (cfgProfile cfg) ++ targetMark
  where
    targetMark = case cfgProfile cfg of
      ProfileDemoMaximal -> " [target-profile: gaps remain, not a completeness claim]"
      _ -> ""
    profileName ProfileDemoMaximal = "demo-maximal"
    profileName ProfileRealCrypto = "real-crypto"
    profileName ProfileScenario = "scenario"
    profileName ProfileRestricted = "restricted"

-- | The configured-plus-effective interfaces sentence both reports print.
interfacesText :: Config -> String
interfacesText cfg = unwords (cfgInterfaces cfg)
    ++ " (configured set; effective native: 3.2 3.1 3.0 via C_GetInterface/C_GetInterfaceList, 2.40 via C_GetFunctionList)"

-- | The same fields as 'capabilitiesReport' as one JSON object in
-- report order (arrays for the catalogs, scalars elsewhere),
-- rendered through the shared codec so reruns diff cleanly.
capabilitiesJson :: Config -> String
capabilitiesJson cfg = BC8.unpack (renderJson (JObj fields)) ++ "\n"
  where
    active = activeCatalog cfg
    gaps = filter (`notElem` active) baselineMechanisms
    fields =
      [ ("profile", JStr (profileLabel cfg))
      , ("engine", JStr (show (ecKind (cfgEngine cfg))))
      , ("native-engine", JStr nativeEngineText)
      , ("template-bounds", JStr templateBoundsText)
      , ("reserved-async", JStr reservedAsyncText)
      , ("reserved-limits", JStr reservedLimitsText)
      , ("reserved-profile", JStr reservedProfileText)
      , ("reserved-interfaces", JStr reservedInterfacesText)
      , ("reserved-engine", JStr reservedEngineText)
      , ("interfaces", JStr (interfacesText cfg))
      , ("active-catalog", JArr (map JStr active))
      , ("gap-set", JArr (map JStr gaps))
      , ("storage.allow_env_seams", JBool (scAllowEnvSeams (cfgStorage cfg)))
      ] ++ map (bimap ("limit." ++) (JNum . fromIntegral)) (reportLimits cfg)
        ++ map (bimap ("sim." ++) JStr) (reportSim cfg)
        ++ map (bimap ("tokens." ++) JStr) (reportTokens cfg)

-- | The native binding scope sentence, pinned verbatim by CtlSpec:
-- table, attached-crypto, attached-async and detached paths all run
-- the OpenSSL4 backend; @engine.kind@ (and the catalog above)
-- describes the configured engine only.
nativeEngineLine :: String
nativeEngineLine = "native-engine: " ++ nativeEngineText

nativeEngineText :: String
nativeEngineText = "EngineOpenSSL (native paths always run OpenSSL4; engine/active-catalog describe the configured engine)"

-- | The template-bounds disclosure sentence, pinned verbatim by
-- ConfigSpec: effective bounds are the pinned constants; the
-- config keys are reserved and drive no enforcement.
templateBoundsLine :: String
templateBoundsLine = "template-bounds: " ++ templateBoundsText

templateBoundsText :: String
templateBoundsText = "entries=64 bytes=4194304 (pinned; limits.attribute_entries/buffer_bytes reserved, no enforcement effect)"

-- | The detached-durability disclosure sentence, pinned verbatim by
-- ConfigHonestySpec: detached records always commit to the store
-- (unconditional, durability follows storage.kind);
-- @scenario.async.persist_detached@ selects nothing.
reservedAsyncLine :: String
reservedAsyncLine = "reserved-async: " ++ reservedAsyncText

reservedAsyncText :: String
reservedAsyncText = "persist_detached reserved (detached records always commit to the store; durability follows storage.kind, no knob effect)"

-- | The reserved-limits disclosure sentence, pinned verbatim by
-- ConfigHonestySpec: the three found items
-- (@transcript_bytes@/@aggregate_payload_bytes@/@attribute_depth@)
-- parse + validate + report but drive no enforcement (the
-- reserved-knob shape; @buffer_bytes@/@attribute_entries@ stay on the
-- template-bounds line above).
reservedLimitsLine :: String
reservedLimitsLine = "reserved-limits: " ++ reservedLimitsText

reservedLimitsText :: String
reservedLimitsText = "transcript_bytes/aggregate_payload_bytes/attribute_depth reserved (parse+report, no enforcement effect; buffer_bytes/attribute_entries: see template-bounds)"

-- | The reserved top-level/engine disclosure sentences, pinned
-- verbatim by ConfigHonestySpec: @interfaces@ and @engine.kind@
-- parse, validate and report, but select no behavior
-- (read-site audit: Ctl reporting only); @profile@ is likewise
-- reserved except for the one selectable @restricted@ value,
-- which refuses demo-PIN seeds and freezes.
reservedProfileLine :: String
reservedProfileLine = "reserved-profile: " ++ reservedProfileText

reservedProfileText :: String
reservedProfileText = "profile reserved (validated label, reported only; only the restricted value selects behavior: demo-PIN seed/freeze refusal)"

reservedInterfacesLine :: String
reservedInterfacesLine = "reserved-interfaces: " ++ reservedInterfacesText

reservedInterfacesText :: String
reservedInterfacesText = "interfaces reserved (validated subset, reported only; native serves all interfaces regardless)"

reservedEngineLine :: String
reservedEngineLine = "reserved-engine: " ++ reservedEngineText

reservedEngineText :: String
reservedEngineText = "engine.kind reserved (validated selector, reported catalog only; native always binds OpenSSL4)"

-- ---------------------------------------------------------------------------
-- Scenario runner (owned instance, declarative, deterministic)
-- ---------------------------------------------------------------------------

-- | A validated expectation: the clause the action's result must
-- satisfy.
data StepExpect
  = ExpectReturn !String
  | ExpectEvent !String
  deriving (Eq, Show)

-- | An explicit step result for centralized expectation checking.
data StepResult
  = StepReturn !String
  | StepEvent !String
  deriving (Eq, Show)

-- | Render a result the way the run log prints it.
resultNote :: StepResult -> String
resultNote (StepReturn code) = code
resultNote (StepEvent name) = "event:" ++ name

-- | A runnable step: validated verb, arguments, and extras (save_as,
-- expect). Built only by 'runSteps', which refuses malformed input.
data RunStep = RunStep
  { rsAction :: !String
  , rsArgs :: ![(String, Json)]
  , rsSaveAs :: !(Maybe String)
  , rsExpect :: !(Maybe StepExpect)
  } deriving (Eq, Show)

-- | Logical session in the owned instance. 'lsArmed' carries the
-- arming pair @(mechanism, fixture key)@ once @sign.init@ runs.
data LogicalSession = LogicalSession
  { lsId :: !SessionId
  , lsAsync :: !Bool
  , lsArmed :: !(Maybe (String, String))
  , lsPendingLeft :: !Int
  , lsSignCalls :: !Int
  } deriving (Eq, Show)

-- | Runner state (all in-memory; nothing escapes the process).
-- 'rnFault' is the live fault window @(start-tick, length)@ over
-- step indices: sign\/async.complete steps inside it report
-- @CKR_DEVICE_ERROR@ instead of running (seeded from @[sim]@ when
-- sim is enabled; the @fault.window@ verb replaces it). 'rnOrder'
-- records session names in opening order, so the @"s1"@ alias
-- resolves to the first-opened session rather than the first by
-- name. 'rnInitialized' with 'rnFinalized' tracks the instance
-- lifecycle ('lifecycleRefusal' refuses non-live use).
-- 'rnLogin' is the token-level login (one role for the whole
-- instance, as in the native token auth): signing needs the
-- normal user, and a second login refuses. 'rnSlotZeroRemoved'
-- tracks the slot-0 removal the @token.remove@ verb seats: while
-- removed, opens and repeat removals refuse, and only
-- @token.insert@ of slot 0 or @fixture.load@ seats the token again
-- presence across re-initialize too). 'rnCkrSeed' is the
-- config-seeded override map, 'rnCkrLive' the verb-armed map
-- (@ckr.override@ writes it test-gated; initialize clears it).
-- Both default to empty, which behaves exactly un-overridden.
data Runner = Runner
  { rnTracer :: !Tracer
  , rnSessions :: !(Map String LogicalSession)
  , rnNextSession :: !Int
  , rnInitialized :: !Bool
  , rnFinalized :: !Bool
  , rnLogin :: !(Maybe ActiveLogin)
  , rnFault :: !(Maybe (Int, Int))
  , rnOrder :: ![String]
  , rnSlotZeroRemoved :: !Bool
  , rnCkrSeed :: !(Map String String)
  , rnCkrLive :: !(Map String String)
  }

-- | Run a scenario file against an owned instance.
runScenario :: FilePath -> FilePath -> IO CtlExit
runScenario cfgPath scPath = do
  eCfg <- loadConfigFile cfgPath
  case eCfg of
    Left err -> pure (CtlExit 1 "" ("config-invalid: " ++ show err ++ "\n"))
    Right cfg -> do
      eBody <- tryIOError (BC8.readFile scPath)
      case eBody of
        Left _ -> pure (CtlExit 1 "" ("scenario-missing: " ++ scPath ++ "\n"))
        Right body -> case parseJson body of
          Left err -> pure (CtlExit 1 "" ("scenario-malformed: " ++ err ++ "\n"))
          Right val -> case validateScenario val of
            Left err -> pure (CtlExit 1 "" ("scenario-rejected: " ++ show err ++ "\n"))
            Right sc -> case runSteps val of
              Nothing -> pure (CtlExit 1 "" "scenario-rejected: malformed steps\n")
              Just steps -> execScenario cfg sc steps

-- | Parse the raw steps into validated runner values (actions,
-- arguments, and per-action extras). A step 'note' is admitted and
-- dropped (validation owns its shape). Total: malformed input
-- refuses instead of degrading to defaults (unreachable after
-- 'validateScenario', which rejects first with detail).
runSteps :: Json -> Maybe [RunStep]
runSteps (JObj kvs) = case lookup "steps" kvs of
  Just (JArr ss) -> mapM toStep ss
  _ -> Nothing
  where
    toStep (JObj skvs) = do
      act <- case lookup "action" skvs of Just (JStr a) -> Just a; _ -> Nothing
      args <- case lookup "arguments" skvs of
        Nothing -> Just []
        Just (JObj ps) -> Just ps
        _ -> Nothing
      save <- case lookup "save_as" skvs of
        Nothing -> Just Nothing
        Just (JStr n) | not (null n) && act == "session.open" -> Just (Just n)
        _ -> Nothing
      expect <- case lookup "expect" skvs of
        Nothing -> Just Nothing
        Just (JObj ekvs) -> case act of
          "slot-event.wait" -> expectWait ekvs
          _ -> expectClause "return" ekvs
        _ -> Nothing
      if all (\(k, _) -> k `elem` ["action", "arguments", "save_as", "expect", "note"]) skvs
        then Just (RunStep act args save expect)
        else Nothing
    toStep _ = Nothing
    expectClause "event" [("event", JStr w)] = Just (Just (ExpectEvent w))
    expectClause "return" [("return", JStr w)] = Just (Just (ExpectReturn w))
    expectClause _ _ = Nothing
    -- | The slot wait admits either clause: 'event' for the observed
    -- token-state change, 'return' for the lifecycle refusal the
    -- gate answers before anything waits.
    expectWait [("event", JStr w)] = Just (Just (ExpectEvent w))
    expectWait [("return", JStr w)] = Just (Just (ExpectReturn w))
    expectWait _ = Nothing
runSteps _ = Nothing

-- | Execute validated steps in file order (deterministic). Each
-- step produces an explicit result, checked centrally against its
-- declared expectation before the run continues. When sim is
-- enabled, the @[sim]@ token script runs first (in file order) and
-- the configured fault window seeds the runner.
execScenario :: Config -> Scenario -> [RunStep] -> IO CtlExit
execScenario cfg sc steps = do
  eq <- newEventQueue (max 8 (limEvents (cfgLimits cfg))) DropOldest
  at <- newAsyncTable (max 8 (limJobs (cfgLimits cfg)))
  reg <- newTokenRegistry eq at
  tr <- newTracer (max 8 (tcQueueLimit (cfgTrace cfg))) (\_ -> pure (Right ())) False
  applyTokenScript reg (simScript cfg)
  let rn0 = Runner tr Map.empty 1 False False Nothing (seedFault cfg) [] False
        (seedCkrOverrides cfg) Map.empty
  eOut <- go rn0 reg tr (zip [0 :: Int ..] steps) []
  case eOut of
    Left err -> pure (CtlExit 1 "" ("scenario-failed: " ++ err ++ "\n"))
    Right (rnF, lines_) -> do
      rep <- drainTracer (rnTracer rnF)
      let out = unlines $
            [ "scenario: " ++ scName sc
              , "steps-executed: " ++ show (length lines_)
              ] ++ scriptLine ++ lines_ ++
            [ "trace-lines: " ++ show (drWritten rep + drFailed rep)
            , "scenario-ok (owned logical simulation, " ++ show (length lines_) ++ " steps)"
            ]
      pure (CtlExit 0 out "")
  where
    scriptLine = case simScript cfg of
      [] -> []
      script -> ["sim-script: " ++ intercalate "," [op ++ " " ++ show s | (op, s) <- script]]
    go rn _ _ [] acc = pure (Right (rn, reverse acc))
    go rn reg tr ((i, st) : rest) acc = do
      eLine <- execStep cfg reg tr rn i st
      case eLine of
        Left err -> pure (Left ("step[" ++ show i ++ "] " ++ rsAction st ++ ": " ++ err))
        Right (rn', res, detail) -> case checkStepExpect st res of
          Left err -> pure (Left ("step[" ++ show i ++ "] " ++ rsAction st ++ ": " ++ err))
          Right () -> go rn' reg tr rest
            (("step[" ++ show i ++ "] " ++ rsAction st ++ " -> " ++ resultNote res ++ detailSuffix detail) : acc)
    detailSuffix "" = ""
    detailSuffix d = " " ++ d

-- | Whether a step index falls in the live fault window.
inFault :: Runner -> Int -> Bool
inFault rn i = case rnFault rn of
  Just (s, t) -> s <= i && i < s + t
  Nothing -> False

-- | The lifecycle refusal for a step on a non-live instance: every
-- verb except @initialize@, @finalize@ and the sim test controls
-- refuses with @CKR_CRYPTOKI_NOT_INITIALIZED@ before anything else
-- when the runner is not initialized or already finalized.
lifecycleRefusal :: Runner -> Maybe StepResult
lifecycleRefusal rn
  | rnInitialized rn && not (rnFinalized rn) = Nothing
  | otherwise = Just (StepReturn "CKR_CRYPTOKI_NOT_INITIALIZED")

-- | Verbs the lifecycle gate skips: the lifecycle verbs
-- themselves plus the sim test controls (which run on any
-- instance state, subject to their own test-enabled gate).
-- Everything else is gated by default, so a verb added later is
-- covered without touching this list.
lifecycleExempt :: [String]
lifecycleExempt =
  [ "initialize", "finalize"
  , "token.insert", "async.delay", "fault.window", "ckr.override"
  ]

-- | Whether a verb refuses with 'lifecycleRefusal' when the
-- instance is not live. Default-deny over 'lifecycleExempt': any
-- verb outside the exempt list is gated.
isLifecycleGated :: String -> Bool
isLifecycleGated act = act `notElem` lifecycleExempt

-- | The traced call for a lifecycle refusal on a verb: each gated
-- verb reports the call it would have run. Unknown verbs cannot
-- arrive (validated), so the fallback names the verb itself.
-- Names are the scenario runner's traced calls, not an exact PKCS#11 mapping.
-- The mapping is the single override-vocabulary table: every gated
-- verb resolves exactly as before (initialize\/finalize never reach
-- this path, both being lifecycle-exempt).
refusalFunction :: String -> String
refusalFunction verb = fromMaybe verb (lookup verb simCkrVerbs)

-- | Fixture credentials (test-only, from the design section 6 fixture set).
fixtureUserPin, fixtureSoPin :: String
fixtureUserPin = "1234"
fixtureSoPin = "5678"

-- | The slot-0 token label of the config: the first @[tokens]@
-- catalog label, or the home-token default when the section is
-- absent (the slot-0 stability anchor keeps both spellings equal).
slotZeroLabel :: Config -> String
slotZeroLabel cfg = case tcEntries (cfgTokens cfg) of
  ((label, _, _) : _) -> label
  [] -> "haskoki-demo"

-- | Whether a mechanism name can arm the demo signing key: it
-- resolves in the generated inventory (canonical or alias, as in
-- validation) and its behavior descriptor carries a sign route.
-- Anything else (digests, key generation, unknown names) refuses
-- at arming time instead of signing with @CKR_OK@.
signCapable :: String -> Bool
signCapable mech = case generatedIdByName (T.pack mech) of
  Just w -> (MechanismId w, OpSign) `elem` behaviorRoutes curatedRegistry
  Nothing -> False

-- | Execute one step (@i@ is the step index for fault-window
-- checks), producing an explicit result for centralized
-- expectation checking plus a detail string echoing the consumed
-- values (@""@ when the action has nothing to echo). Unknown verbs
-- cannot arrive (validated), so the fallback is an internal error,
-- never code execution. @session.open@ honors @save_as@ (a
-- duplicate name refuses without mutation). Gate order per action:
-- lifecycle (except @initialize@, @finalize@ and the sim test
-- controls) -> session resolution -> login (signing ops) ->
-- armed -> capacity -> fault -> pending. Program errors
-- (unknown session, unarmed sign) precede device faults: an
-- in-window step reports @CKR_DEVICE_ERROR@ instead of running,
-- without consuming any pending poll.
execStep :: Config -> TokenRegistry -> Tracer -> Runner -> Int -> RunStep -> IO (Either String (Runner, StepResult, String))
execStep cfg reg tr rn i st = do
  eRes <- execStepInner cfg reg tr rn i st
  case eRes of
    Left err -> pure (Left err)
    -- The override boundary: the served StepReturn is rewritten
    -- after the served trace line is emitted, so the trace keeps
    -- the served code while the reported result carries the
    -- override. Empty maps and closed gates answer Nothing and
    -- the result passes through untouched.
    Right (rn', res, detail) -> pure (Right (rn', applyCkr cfg rn' st res, detail))
  where
    applyCkr c r s res@(StepReturn _) =
      maybe res (applyOverride c r res) (functionOfVerb (rsAction s))
    applyCkr _ _ _ ev = ev
    applyOverride cc rr res' fn =
      maybe res' StepReturn (lookupCkrOverride cc (rnCkrLive rr) (rnCkrSeed rr) fn)

execStepInner :: Config -> TokenRegistry -> Tracer -> Runner -> Int -> RunStep -> IO (Either String (Runner, StepResult, String))
execStepInner cfg reg tr rn i st
  | isLifecycleGated (rsAction st) = case lifecycleRefusal rn of
      Just refusal -> do
        emit tr (refusalFunction (rsAction st))
          (fromIntegral (returnCodeToRV CKR_CRYPTOKI_NOT_INITIALIZED)) (rsAction st)
        pure (Right (rn, refusal, ""))
      Nothing -> execVerb cfg reg tr rn i st
  | otherwise = execVerb cfg reg tr rn i st

-- | Run one step past the lifecycle gate: session resolution,
-- login (signing ops), arming, capacity, fault, pending. The
-- expectable refusals below emit their traced call, counted in
-- the run's trace-lines footer.
execVerb :: Config -> TokenRegistry -> Tracer -> Runner -> Int -> RunStep -> IO (Either String (Runner, StepResult, String))
execVerb cfg reg tr rn i st = case rsAction st of
  "initialize" -> do
    if rnInitialized rn && not (rnFinalized rn)
      then pure (Right (rn, StepReturn "CKR_CRYPTOKI_ALREADY_INITIALIZED", ""))
      else do
        emit tr "C_Initialize" 0 "initialized"
        let rn' = rn { rnInitialized = True, rnFinalized = False
                     , rnSessions = Map.empty, rnNextSession = 1
                     , rnLogin = Nothing
                     , rnOrder = [], rnFault = seedFault cfg
                     , rnCkrSeed = seedCkrOverrides cfg, rnCkrLive = Map.empty }
        pure (Right (rn', StepReturn "CKR_OK", ""))
  "fixture.load" -> do
    _ <- insertToken reg (SlotId 0)
    emit tr "C_InitToken" 0 "fixture-loaded"
    pure (Right (rn { rnSlotZeroRemoved = False }, StepReturn "CKR_OK", ""))
  "session.open" -> do
    let tok = fromMaybe (slotZeroLabel cfg) $ case lookup "token" (rsArgs st) of
          Just (JStr t) -> Just t
          _ -> Nothing
    -- A foreign label and a removed slot-0 token both refuse the
    -- same way (no trace: token-not-present is untraced, as the
    -- reference documents).
    if tok /= slotZeroLabel cfg || rnSlotZeroRemoved rn
      then pure (Right (rn, StepReturn "CKR_TOKEN_NOT_PRESENT", "token=" ++ tok))
      else do
        let name = case rsSaveAs st of
              Just saved -> saved
              Nothing -> saveName (rnNextSession rn)
            isAsync = case lookup "asynchronous" (rsArgs st) of
              Just (JBool b) -> b
              _ -> False
            sid = SessionId (rnNextSession rn)
        -- The effective namespace covers literal names plus the live
        -- "s1" alias (named sessions exist, no literal s1): binding
        -- that alias refuses, as validation already enforced.
        let aliasLive = not (Map.null (rnSessions rn)) && Map.notMember "s1" (rnSessions rn)
        if Map.member name (rnSessions rn) || (name == "s1" && aliasLive)
          then pure (Left ("duplicate session name: " ++ name))
          else do
            registerSessionSlot reg sid (SlotId 0)
            emit tr "C_OpenSession" 0 ("session=" ++ name)
            let ls = LogicalSession sid isAsync Nothing 0 0
                rn' = rn { rnSessions = Map.insert name ls (rnSessions rn)
                         , rnNextSession = rnNextSession rn + 1
                         , rnOrder = rnOrder rn ++ [name] }
            pure (Right (rn', StepReturn "CKR_OK", "token=" ++ tok))
  "session.login" -> do
    case sessionOf rn st of
      Left err -> pure (Left err)
      Right (name, _) -> do
        let pin = case lookup "pin" (rsArgs st) of Just (JStr p) -> p; _ -> ""
            role = case lookup "role" (rsArgs st) of Just (JStr r) -> r; _ -> ""
            okPin = (role == "USER" && pin == fixtureUserPin)
                 || (role == "SO" && pin == fixtureSoPin)
            wantSame = (role == "USER" && rnLogin rn == Just AuthUser)
                 || (role == "SO" && rnLogin rn == Just AuthSO)
            wantOther = (role == "USER" && rnLogin rn == Just AuthSO)
                 || (role == "SO" && rnLogin rn == Just AuthUser)
        -- State before credentials: an already-logged-in token
        -- refuses without consulting the PIN, as in the native
        -- login attempt.
        if wantSame
          then do
            emit tr "C_Login" 0x100 ("session=" ++ name)
            pure (Right (rn, StepReturn "CKR_USER_ALREADY_LOGGED_IN", "role=" ++ role))
          else if wantOther
            then do
              emit tr "C_Login" 0x104 ("session=" ++ name)
              pure (Right (rn, StepReturn "CKR_USER_ANOTHER_ALREADY_LOGGED_IN", "role=" ++ role))
            else do
              emit tr "C_Login" (if okPin then 0 else 0xA0) ("session=" ++ name)
              if okPin
                then pure (Right (rn { rnLogin = Just (if role == "SO" then AuthSO else AuthUser) }, StepReturn "CKR_OK", "role=" ++ role))
                else pure (Right (rn, StepReturn "CKR_PIN_INCORRECT", "role=" ++ role))
  "sign.init" -> do
    case sessionOf rn st of
      Left err -> pure (Left err)
      Right (name, ls)
        | rnLogin rn /= Just AuthUser -> do
            emit tr "C_SignInit" 0x101 ("session=" ++ name)
            pure (Right (rn, StepReturn "CKR_USER_NOT_LOGGED_IN", ""))
        | otherwise -> case (lookup "mechanism" (rsArgs st), lookup "fixture_key" (rsArgs st)) of
            (Just (JStr mech), Just (JStr key))
              | not (signCapable mech) -> do
                  emit tr "C_SignInit" 0x70 ("session=" ++ name)
                  pure (Right (rn, StepReturn "CKR_MECHANISM_INVALID", "mechanism=" ++ mech))
              | otherwise -> do
                  emit tr "C_SignInit" 0 ("session=" ++ name)
                  let ls' = ls { lsArmed = Just (mech, key) }
                      detail = "mechanism=" ++ mech ++ " key=" ++ key
                  pure (Right (rn { rnSessions = Map.insert name ls' (rnSessions rn) }, StepReturn "CKR_OK", detail))
            _ -> pure (Left "sign.init needs string 'mechanism' and 'fixture_key'")
  "sign" -> do
    case sessionOf rn st of
      Left err -> pure (Left err)
      Right (name, ls)
        | rnLogin rn /= Just AuthUser -> do
            emit tr "C_Sign" 0x101 ("session=" ++ name)
            pure (Right (rn, StepReturn "CKR_USER_NOT_LOGGED_IN", ""))
        | isNothing (lsArmed ls) -> pure (Left "sign without sign.init")
        | otherwise -> case signConsumption st of
            Left err -> pure (Left err)
            Right (len, cap)
              -- Model simplification: zero refuses, while any
              -- positive capacity is accepted without comparing
              -- it against the payload length.
              | cap == 0 -> do
                  emit tr "C_Sign"
                    (fromIntegral (returnCodeToRV CKR_BUFFER_TOO_SMALL)) ("session=" ++ name)
                  pure (Right (rn, StepReturn "CKR_BUFFER_TOO_SMALL", "bytes=" ++ show len ++ " capacity=0"))
              | inFault rn i -> do
                  -- CLI-only fault trace value (CKR_DEVICE_ERROR is
                  -- deliberately NOT a served code; see the
                  -- provider-authored scope note in
                  -- scripts/check-rv-generated.py).
                  emit tr "C_Sign" 0x30 ("session=" ++ name)
                  pure (Right (rn, StepReturn "CKR_DEVICE_ERROR", ""))
              | otherwise -> do
                  -- pending_polls applies ONLY to async-eligible ops in
                  -- async sessions: a sync session never pends, no matter
                  -- what the scenario file carries.
                  let polls = acPendingPolls (cfgAsync cfg)
                      wantPending = lsAsync ls && acEnabled (cfgAsync cfg) && polls > 0
                      calls' = lsSignCalls ls + 1
                      detail = "bytes=" ++ show len ++ " capacity=" ++ show cap
                  emit tr "C_Sign" (if wantPending then 0x204 else 0) ("session=" ++ name)
                  if wantPending
                    then do
                      let ls' = ls { lsSignCalls = calls', lsPendingLeft = polls }
                      pure (Right (rn { rnSessions = Map.insert name ls' (rnSessions rn) }, StepReturn "CKR_PENDING", detail))
                    else pure (Right (rn { rnSessions = Map.insert name (ls { lsSignCalls = calls' }) (rnSessions rn) }, StepReturn "CKR_OK", detail))
  "async.complete" -> do
    case sessionOf rn st of
      Left err -> pure (Left err)
      Right (name, ls)
        | rnLogin rn /= Just AuthUser -> do
            emit tr "C_Sign" 0x101 ("session=" ++ name)
            pure (Right (rn, StepReturn "CKR_USER_NOT_LOGGED_IN", ""))
        | otherwise -> do
            if inFault rn i
              then do
                emit tr "C_Sign" 0x30 ("session=" ++ name)
                pure (Right (rn, StepReturn "CKR_DEVICE_ERROR", ""))
              else do
                let left_ = lsPendingLeft ls
                -- polls = pending completes before the final OK.
                if left_ > 0
                  then do
                    emit tr "C_Sign" 0x204 ("session=" ++ name)
                    pure (Right (rn { rnSessions = Map.insert name (ls { lsPendingLeft = left_ - 1 }) (rnSessions rn) }, StepReturn "CKR_PENDING", ""))
                  else do
                    emit tr "C_Sign" 0 ("session=" ++ name)
                    pure (Right (rn { rnSessions = Map.insert name (ls { lsPendingLeft = 0 }) (rnSessions rn) }, StepReturn "CKR_OK", ""))
  "token.remove" -> do
    let tok = fromMaybe (slotZeroLabel cfg) $ case lookup "token" (rsArgs st) of
          Just (JStr t) -> Just t
          _ -> Nothing
    -- A foreign label and an already-removed token both refuse
    -- (no trace: token-not-present is untraced, as the reference
    -- documents). A live removal drops the token's sessions and
    -- clears the login; every runner session lives on slot 0.
    if tok /= slotZeroLabel cfg || rnSlotZeroRemoved rn
      then pure (Right (rn, StepReturn "CKR_TOKEN_NOT_PRESENT", "token=" ++ tok))
      else do
        _ <- removeToken reg (SlotId 0)
        emit tr "C_WaitForSlotEvent" 0 "token-removed"
        let rn' = rn { rnSessions = Map.empty, rnOrder = []
                     , rnLogin = Nothing, rnSlotZeroRemoved = True }
        pure (Right (rn', StepReturn "CKR_OK", "token=" ++ tok))
  "slot-event.wait" -> do
    let nonblocking = case lookup "nonblocking" (rsArgs st) of
          Just (JBool b) -> b
          _ -> True
    w <- if nonblocking then tryWaitSlotEvent (registryEvents reg) else waitSlotEvent (registryEvents reg)
    case w of
      WaitEvent _ -> do
        emit tr "C_WaitForSlotEvent" 0 "event"
        pure (Right (rn, StepEvent "token-state-change", ""))
      WaitNoEvent -> pure (Left "expected a slot event, queue empty")
      WaitFinalized -> pure (Left "instance finalized while waiting")
  "finalize" -> case lifecycleRefusal rn of
    Just refusal -> do
      emit tr "C_Finalize" 0x190 "finalize"
      pure (Right (rn, refusal, ""))
    Nothing -> do
      emit tr "C_Finalize" 0 "finalized"
      pure (Right (rn { rnFinalized = True }, StepReturn "CKR_OK", ""))
  -- Sim verbs: test-gated like scenario.load (the gate refuses
  -- without mutation when the instance is not test-enabled).
  "token.insert" -> withSimGate cfg $ do
    case lookup "slot" (rsArgs st) of
      Just (JNum n)
        | n >= 0 && n <= 0xFFFFFFFF -> do
            _ <- insertToken reg (SlotId (fromInteger n))
            emit tr "C_WaitForSlotEvent" 0 "token-inserted"
            -- Inserting slot 0 seats the token again after a
            -- @token.remove@; other slots only feed the event queue.
            let rn' = if n == 0 then rn { rnSlotZeroRemoved = False } else rn
            pure (Right (rn', StepReturn "CKR_OK", ""))
      _ -> pure (Left "token.insert needs an integer 'slot' in 0..2^32-1")
  "async.delay" -> withSimGate cfg $ do
    case sessionOf rn st of
      Left err -> pure (Left err)
      Right (name, ls) -> case lookup "polls" (rsArgs st) of
        Just (JNum p)
          | p >= 0 && p <= 1000000 -> do
              emit tr "C_Sign" 0x204 ("session=" ++ name)
              let ls' = ls { lsPendingLeft = lsPendingLeft ls + fromInteger p }
              pure (Right (rn { rnSessions = Map.insert name ls' (rnSessions rn) }, StepReturn "CKR_OK", ""))
        _ -> pure (Left "async.delay needs integer 'polls' in 0..1000000")
  "fault.window" -> withSimGate cfg $ do
    case (lookup "start" (rsArgs st), lookup "ticks" (rsArgs st)) of
      (Just (JNum s), Just (JNum t))
        | s >= 0 && t >= 0 && s <= 1000000 && t <= 1000000 -> do
            emit tr "C_Sign" 0 "fault-window"
            pure (Right (rn { rnFault = Just (fromInteger s, fromInteger t) }, StepReturn "CKR_OK", ""))
      _ -> pure (Left "fault.window needs integer 'start'/'ticks' in 0..1000000")
  "ckr.override" -> withSimGate cfg $ do
    case (lookup "function" (rsArgs st), lookup "code" (rsArgs st)) of
      (Just (JStr fn), Just (JStr code))
        | fn `elem` simCkrFunctions, isCkrCodeName code -> do
            emit tr "C_Sign" 0 "ckr-override"
            let live' = Map.insert fn code (rnCkrLive rn)
            pure (Right (rn { rnCkrLive = live' }, StepReturn "CKR_OK", "function=" ++ fn))
      _ -> pure (Left "ckr.override needs a traced 'function' and a CKR 'code'")
  other -> pure (Left ("unknown action (rejected, never executed): " ++ other))

-- | Session reference of a step (default save slot "s1").
sessionOf :: Runner -> RunStep -> Either String (String, LogicalSession)
sessionOf rn st =
  let want = case lookup "session" (rsArgs st) of
        Just (JStr n) -> n
        _ -> "s1"
      -- save_as on session.open names the slot (positional s1/s2/...
      -- without it); an explicit "s1" still aliases the
      -- first-opened session when no literal s1 exists.
      name = if want == "s1" && Map.notMember want (rnSessions rn)
        then case rnOrder rn of
          (k : _) -> k
          [] -> want
        else want
  in case Map.lookup name (rnSessions rn) of
    Just ls -> Right (name, ls)
    Nothing -> Left ("unknown session reference: " ++ want)

-- | Default save slot name (positional: first session is "s1").
saveName :: Int -> String
saveName n = "s" ++ show n

-- | The consumed sign inputs: decoded payload length and output
-- capacity. A 'Left' is unreachable after 'validateScenario',
-- which requires both keys with strict base64 and the admitted
-- range.
signConsumption :: RunStep -> Either String (Int, Integer)
signConsumption st = do
  payload <- case lookup "data_base64" (rsArgs st) of
    Just (JStr s) -> Right s
    _ -> Left "sign needs a string 'data_base64'"
  len <- case base64DecodedLength payload of
    Just n -> Right n
    Nothing -> Left "sign 'data_base64' must be strict base64"
  cap <- case lookup "output_capacity" (rsArgs st) of
    Just (JNum n) -> Right n
    _ -> Left "sign needs an integer 'output_capacity'"
  pure (len, cap)

-- | The one total expectation check, applied after every step's
-- explicit result. A mismatch fails the run (the caller prefixes
-- the step index and action). A step without @expect@ accepts only
-- @CKR_OK@ and @CKR_PENDING@: any other code fails the run, so a
-- refusal can never pass silently. Cross-clause arms are reachable
-- only when the clause disagrees with the produced result (an
-- @expect.event@ on a return, or an @expect.return@ on an event).
checkStepExpect :: RunStep -> StepResult -> Either String ()
checkStepExpect st (StepReturn got) = case rsExpect st of
  Just (ExpectReturn want)
    | want == got -> Right ()
    | otherwise -> Left ("expect.return mismatch: want " ++ want ++ ", got " ++ got)
  Just (ExpectEvent _) -> Left "expect.event does not apply to this action"
  Nothing
    | got == "CKR_OK" || got == "CKR_PENDING" -> Right ()
    | otherwise -> Left ("unexpected " ++ got ++ "; declare expect.return to assert a refusal")
checkStepExpect st (StepEvent got) = case rsExpect st of
  Just (ExpectEvent want)
    | want == got -> Right ()
    | otherwise -> Left ("expect.event mismatch: want " ++ want ++ ", got " ++ got)
  Just (ExpectReturn _) -> Left "expect.return does not apply to this action"
  Nothing -> Right ()

-- | Emit one section 7 line for the step (memory sink; counted, not printed).
emit :: Tracer -> String -> Int -> String -> IO ()
emit tr fn ckr reason = do
  _ <- emitTrace tr (TraceEvent fn "3.2" Nothing Nothing Nothing Nothing
      0 0 (fromIntegral ckr) "delivered" reason "scenario" Nothing) (fromIntegral ckr)
  pure ()

-- ---------------------------------------------------------------------------
-- Offline store commands
-- ---------------------------------------------------------------------------

-- | Ownership-lock state of a store path (mirrors the sidecar format:
-- @<db>.lock@ carrying the owner's pid; liveness via @\/proc@).
data LockState
  = LockAbsent
  | LockLive !Int
  | LockStale !Int
  deriving (Eq, Show)

-- | Read the lock state without taking anything.
readLockState :: FilePath -> IO LockState
readLockState dbPath = do
  let lockPath = dbPath ++ ".lock"
  exists <- fileExist lockPath
  if not exists
    then pure LockAbsent
    else do
      eContent <- tryIOError (readFile lockPath)
      case eContent of
        Left _ -> pure (LockLive (-1))
        Right content -> case readMaybe (takeWhile (/= '\n') content) of
          Just pid -> do
            alive <- fileExist ("/proc/" ++ show (pid :: Int))
            pure (if alive then LockLive pid else LockStale pid)
          Nothing -> pure (LockLive (-1))

-- | Offline inspect: report lock state + table counts over a
-- SELECT-only connection. Never creates the sidecar; read-only at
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
      lock <- readLockState path
      eCounts <- try (readCounts path) :: IO (Either SomeException (Either String (Int, Int, Int)))
      case eCounts of
        Left ex -> pure (CtlExit 1 "" ("store-unreadable: " ++ show ex ++ "\n"))
        Right (Left err) -> pure (CtlExit 1 "" ("store-unreadable: " ++ err ++ "\n"))
        Right (Right (nt, no, nj)) -> pure (CtlExit 0 (unlines
          [ "store: " ++ path
          , "lock: " ++ lockWord lock
          , "tokens: " ++ show nt
          , "objects: " ++ show no
          , "detached_jobs: " ++ show nj
          ]) "")
  where
    lockWord LockAbsent = "offline (no lock)"
    lockWord (LockLive pid) = "live (pid " ++ show pid ++ " holds the lock)"
    lockWord (LockStale pid) = "offline (stale lock, pid " ++ show pid ++ " dead)"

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
-- the confirm flag (removes the db + sidecar). The path is resolved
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
          -- Both removals run while the sidecar and database kernel
          -- locks are held, so a racing opener is refused until both
          -- files are gone, after which it starts a fresh store; a
          -- stale lock with no holder is taken over, like the open
          -- and migrate paths.
          -- Env seams stay off here (no config on the reset path):
          -- a masked @/proc@ must not make a live store look dead.
          eReset <- withOwnedStoreFileKeep False path $ \o -> do
            rhBeforeRemove hooks
            -- No opener can create the database while the guard is
            -- held, so absence here is conclusive. The sidecar is
            -- unlinked only after the database is confirmed gone, and
            -- never when the path no longer names the guarded inode;
            -- the release keeps the sidecar, so a failure below leaves
            -- it in place.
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
      eUnlock <- withOwnedStoreFileKeep False path $ \o -> do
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
