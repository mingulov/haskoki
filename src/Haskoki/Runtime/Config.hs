{- | Immutable provider configuration.

One TOML file selected by @HASKOKI_CONFIG@, resolved and validated
ONCE at init ('resolveOnce' \/ 'cellResolve'); unknown keys are
REJECTED ('CfgUnknownKey'); the resolved value is pure data and
immutable. The only environment overrides are the config path
(@HASKOKI_CONFIG@) and the trace destination (@HASKOKI_TRACE@).

TOML route (see @docs/operations-notes.md@): a minimal hand
parser covering exactly the subset the three example fixtures use
(top-level scalars, @[sections]@, strings, integers, booleans,
string arrays, @#@ comments). No new dependencies.
-}
module Haskoki.Runtime.Config
  ( Profile (..)
  , StorageKind (..)
  , EngineKind (..)
  , StorageCfg (..)
  , EngineCfg (..)
  , AsyncCfg (..)
  , TraceCfg (..)
  , ControlCfg (..)
  , FixturesCfg (..)
  , Limits (..)
  , SimCfg (..)
  , TokensCfg (..)
  , Config (..)
  , ConfigError (..)
  , KeyClass (..)
  , TomlKey
  , configKeyCatalog
  , defaultConfig
  , TomlVal (..)
  , parseToml
  , parseTomlWith
  , slotsRemovable
  , parseConfig
  , parseConfigWithProvenance
  , loadConfigFile
  , loadConfigFileWithProvenance
  , reportLimits
  , reportSim
  , reportTokens
  , simCkrVerbs
  , simCkrFunctions
  , isCkrCodeName
  , ConfigCell
  , newConfigCell
  , cellResolve
  , cellConfig
  , resolveFrom
  , resolveOnce
  ) where

import Control.Exception (try, IOException)
import qualified Data.ByteString as BS
import Data.Char (isAscii, isAsciiUpper, isDigit, isSpace)
import Data.IORef (IORef, newIORef, readIORef, writeIORef)
import Data.List (find, intercalate, nub)
import qualified Data.Map.Strict as Map
import Data.Map.Strict (Map)
import Data.Maybe (isJust)
import qualified Data.Text as T
import qualified Data.Text.Encoding as TE
import System.Environment (lookupEnv)

import Haskoki.Rules (defaultRules)
import Haskoki.Session
  ( PinLengthDeny (..)
  , checkPinLength
  , effectivePolicy
  , policyPinMaxLen
  , policyPinMinLen
  )
import Haskoki.Types (TokenId (..), redactShown)

-- ---------------------------------------------------------------------------
-- Types
-- ---------------------------------------------------------------------------

-- | Startup profile. 'ProfileDemoMaximal' is a target label, never a
-- completeness claim; gaps stay reported (see 'Haskoki.Ctl').
-- 'ProfileRestricted' is the one selectable value: it refuses
-- demo-PIN seeds and freezes, while every other value selects
-- no behavior (full profile enforcement is a later milestone).
data Profile
  = ProfileDemoMaximal
  | ProfileRealCrypto
  | ProfileScenario
  | ProfileRestricted
  deriving (Eq, Show)

-- | Storage backend selector.
data StorageKind
  = StorageMemory
  | StorageSQLite
  deriving (Eq, Show)

-- | Crypto engine selector.
data EngineKind
  = EngineSynthetic
  | EngineOpenSSL
  deriving (Eq, Show)

-- | @[storage]@ section. SQLite mode requires an explicit path: the
-- provider never silently shares a storage directory.
data StorageCfg = StorageCfg
  { scKind :: !StorageKind
  , scPath :: !(Maybe FilePath)
  , scBusyTimeoutMs :: !Int
  , scExclusiveOwnership :: !Bool
  } deriving (Eq, Show)

-- | @[engine]@ section.
data EngineCfg = EngineCfg
  { ecKind :: !EngineKind
  , ecAllowSyntheticFallback :: !Bool
  , ecPrivateLibraryContext :: !Bool
  } deriving (Eq, Show)

-- | @[scenario.async]@ section (scenario-runner knobs; native async
-- never reads them). Legacy @[async]@ headers migrate here on load.
data AsyncCfg = AsyncCfg
  { acExecutor :: !String
  , acEnabled :: !Bool
  , acPendingPolls :: !Int
  , acPersistDetached :: !Bool
  } deriving (Eq, Show)

-- | @[trace]@ section.
data TraceCfg = TraceCfg
  { tcEnabled :: !Bool
  , tcPath :: !FilePath
  , tcRedactSecrets :: !Bool
  , tcQueueLimit :: !Int
  } deriving (Eq, Show)

-- | @[control]@ section. The response budget is the fixed section 5.1
-- protocol value (65536); any other configured value is invalid.
-- 'ccTestEnabled' gates scenario\/mutation commands.
data ControlCfg = ControlCfg
  { ccEnabled :: !Bool
  , ccMaxRequestBytes :: !Int
  , ccResponseBudgetBytes :: !Int
  , ccTestEnabled :: !Bool
  , ccFile :: !(Maybe FilePath)
    -- ^ The live control file ("Haskoki.Runtime.Live").
  } deriving (Eq, Show)

-- | @[fixtures]@ section.
data FixturesCfg = FixturesCfg
  { fcSet :: !String
  , fcApply :: !String
  } deriving (Eq, Show)

-- | @[limits]@ section (section 3 project defaults, all configurable).
-- Slots\/sessions\/objects drive instance admission ('rulesFromConfig').
-- @buffer_bytes@ and @attribute_entries@ are RESERVED: they
-- parse, validate, and report, but drive no enforcement - template
-- bounds are the pinned constants (64 entries, 4194304 bytes),
-- disclosed in the capabilities @template-bounds@ line.
data Limits = Limits
  { limSlots :: !Int
  , limSessions :: !Int
  , limObjects :: !Int
  , limBufferBytes :: !Int
  , limTranscriptBytes :: !Int
  , limAggregatePayloadBytes :: !Int
  , limAttributeEntries :: !Int
  , limAttributeDepth :: !Int
  , limJobs :: !Int
  , limEvents :: !Int
  } deriving (Eq, Show)

-- | @[sim]@ section: operator-facing HSM simulation knobs.
-- Delay schedules pair a name (a CKM mechanism name, a
-- job-function tag @sign@\/@digest@\/@genkey@\/@genkeypair@, or @*@
-- for all jobs) with logical-tick delays; the token script lists
-- @("insert"\/"remove", slot)@ steps in file order; the fault window
-- is a bounded labeled tick range. All simulation: no real-time
-- guarantees, delays are logical ticks only.
data SimCfg = SimCfg
  { scEnabled :: !Bool
  , scDelaySchedule :: ![(String, Int)]
  , scTokenScript :: ![(String, Int)]
  , scFaultWindowStart :: !Int
  , scFaultWindowTicks :: !Int
  , scCkrOverrides :: ![(String, String)]
  } deriving (Eq, Show)

-- | Runner verbs whose @StepReturn@ codes a sim CKR override may
-- rewrite, with the traced C function each override entry names.
-- The single table behind the config entries, the @ckr.override@
-- verb validation, and the runner's traced-call names: an override
-- on @C_Sign@ covers both verbs that trace it (@sign@ and
-- @async.complete@). Sim test controls (@token.insert@,
-- @async.delay@, @fault.window@, @ckr.override@) trace no C
-- function and are never overridable.
simCkrVerbs :: [(String, String)]
simCkrVerbs =
  [ ("initialize", "C_Initialize")
  , ("fixture.load", "C_InitToken")
  , ("session.open", "C_OpenSession")
  , ("session.login", "C_Login")
  , ("sign.init", "C_SignInit")
  , ("sign", "C_Sign")
  , ("async.complete", "C_Sign")
  , ("token.remove", "C_WaitForSlotEvent")
  , ("slot-event.wait", "C_WaitForSlotEvent")
  , ("finalize", "C_Finalize")
  ]

-- | The C functions an override entry may name (each once).
simCkrFunctions :: [String]
simCkrFunctions = nub (map snd simCkrVerbs)

-- | Whether a string is shaped like a CKR code name: the same
-- @CKR_[A-Z0-9_]+@ rule @scripts/generate-return-codes.py@
-- enforces on the served spec names. Shape only: the override
-- replays the string at the result boundary, so a well-formed but
-- unserved name stays the operator's visible choice, asserted by
-- the scenario's own expectation.
isCkrCodeName :: String -> Bool
isCkrCodeName ('C' : 'K' : 'R' : '_' : rest) =
  not (null rest) && all codeChar rest
  where
    codeChar c = c == '_' || isDigit c || isAsciiUpper c
isCkrCodeName _ = False

-- | @[tokens]@ section: the declarative multi-token
-- catalog. Parallel string arrays (@labels@, @so_pins@,
-- @user_pins@, plus the optional @token_ids@ stable identities
-- held on 'cfgTokenIds' - the parser supports flat sections +
-- string arrays only, no @[[tables]]@); slot = catalog index,
-- labels unique. Catalog PINs are EXAMPLE-GRADE fixture
-- material ("Do not use production secrets", the same discipline
-- as the existing fixtures), and every configured PIN MUST
-- satisfy the effective PIN length policy (currently 4..32
-- bytes, the same bounds native metadata reports): out-of-range
-- bytes refuse the whole config at load, never truncate or pad
-- silently (see 'parseTokenCatalog' for the versioned decision).
data TokensCfg = TokensCfg
  { tcEntries :: ![(String, String, String)]
    -- ^ @(label, soPin, userPin)@ triples, slot = index. Empty
    -- when the section is absent (home token only).
  } deriving (Eq)

-- | 'Show' redacts catalog PINs: labels render, both PINs
-- render their kind and length only ('redactShown'). Explicit
-- inspection pattern-matches the exported record (never 'Show').
instance Show TokensCfg where
  show (TokensCfg entries) =
    "TokensCfg {tcEntries = " ++ show (map redactEntry entries) ++ "}"
    where
      redactEntry (label, so, user) =
        (label, redactShown "pin" (length so), redactShown "pin" (length user))

-- | The fully resolved, immutable configuration.
data Config = Config
  { cfgSchemaVersion :: !Int
  , cfgProfile :: !Profile
  , cfgInterfaces :: ![String]
  , cfgSeed :: !Int
  , cfgStorage :: !StorageCfg
  , cfgEngine :: !EngineCfg
  , cfgAsync :: !AsyncCfg
  , cfgTrace :: !TraceCfg
  , cfgControl :: !ControlCfg
  , cfgFixtures :: !FixturesCfg
  , cfgLimits :: !Limits
  , cfgSim :: !SimCfg
  , cfgTokens :: !TokensCfg
  , cfgTokenIds :: !(Maybe [TokenId])
    -- ^ Pinned stable identities for the @[tokens]@ catalog,
    -- positional with 'tcEntries'. 'Nothing' = the @token_ids@
    -- key is absent (legacy positional reading: slot @n@ owns
    -- @TokenId (n+1)@). 'Just' = the pinned ids, validated
    -- rectangular with the entries, unique, and home-anchored
    -- (slot 0 carries @TokenId 1@); see 'parseTokenIds'.
  , cfgWriteProtected :: !Bool
    -- ^ Serve every token write-protected.
  , cfgPinChangeRequired :: !Bool
    -- ^ The user PIN must be changed after login.
  , cfgProtectedAuth :: !Bool
    -- ^ Login with a NULL PIN, as on a token with its own PIN pad.
  , cfgPinTries :: !Int
    -- ^ Wrong PINs before a lock; 0 never locks.
  } deriving (Eq)

-- | 'Show' renders every section; the token catalog renders
-- through its redacted instance above (labels shown, PINs never).
-- Pinned identities render plainly (they are slot routing, not
-- secrets).
instance Show Config where
  show c = "Config {cfgSchemaVersion = " ++ show (cfgSchemaVersion c)
    ++ ", cfgProfile = " ++ show (cfgProfile c)
    ++ ", cfgInterfaces = " ++ show (cfgInterfaces c)
    ++ ", cfgSeed = " ++ show (cfgSeed c)
    ++ ", cfgStorage = " ++ show (cfgStorage c)
    ++ ", cfgEngine = " ++ show (cfgEngine c)
    ++ ", cfgAsync = " ++ show (cfgAsync c)
    ++ ", cfgTrace = " ++ show (cfgTrace c)
    ++ ", cfgControl = " ++ show (cfgControl c)
    ++ ", cfgFixtures = " ++ show (cfgFixtures c)
    ++ ", cfgLimits = " ++ show (cfgLimits c)
    ++ ", cfgSim = " ++ show (cfgSim c)
    ++ ", cfgTokens = " ++ show (cfgTokens c)
    ++ ", cfgTokenIds = " ++ show (cfgTokenIds c)
    ++ ", cfgWriteProtected = " ++ show (cfgWriteProtected c)
    ++ ", cfgPinChangeRequired = " ++ show (cfgPinChangeRequired c)
    ++ ", cfgProtectedAuth = " ++ show (cfgProtectedAuth c)
    ++ ", cfgPinTries = " ++ show (cfgPinTries c) ++ "}"

-- | Why configuration failed.
data ConfigError
  = CfgParseError !String
  | CfgUnknownKey !String
  | CfgInvalid !String
  | CfgAlreadyResolved
  | CfgMissingFile !FilePath
  deriving (Eq, Show)

-- ---------------------------------------------------------------------------
-- Defaults
-- ---------------------------------------------------------------------------

-- | The config schema version the loader defaults to and accepts.
-- Single source of truth shared by defaulting and validation (and
-- read textually by the compatibility-matrix generator - keep the
-- @configSchemaVersion = N@ shape on one line).
configSchemaVersion :: Int
configSchemaVersion = 1

-- | Interface versions this binary serves and accepts. Single source
-- shared by the default config and the validation gate (and read
-- textually by the compatibility-matrix generator - keep the list
-- literal on one line).
supportedInterfaces :: [String]
supportedInterfaces = ["2.40", "3.0", "3.1", "3.2"]

-- | Defaults: demo-maximal over memory + synthetic, section 3 limits, control
-- enabled but NOT test-enabled (mutations stay gated until a config
-- opts in).
defaultConfig :: Config
defaultConfig = Config
  { cfgSchemaVersion = configSchemaVersion
  , cfgProfile = ProfileDemoMaximal
  , cfgInterfaces = supportedInterfaces
  , cfgSeed = 1234
  , cfgStorage = StorageCfg StorageMemory Nothing 5000 True
  , cfgEngine = EngineCfg EngineSynthetic False True
  , cfgAsync = AsyncCfg "logical" True 2 False
  , cfgTrace = TraceCfg False "./haskoki-{pid}.jsonl" True 4096
  , cfgControl = ControlCfg True 1048576 65536 False Nothing
  , cfgFixtures = FixturesCfg "minimal-demo" "new-store-only"
  , cfgLimits = Limits 16 1024 100000 67108864 67108864 268435456 4096 8 1024 1024
  , cfgSim = SimCfg False [] [] 0 0 []
  , cfgTokens = TokensCfg []
  , cfgTokenIds = Nothing
  , cfgWriteProtected = False
  , cfgPinChangeRequired = False
  , cfgProtectedAuth = False
  , cfgPinTries = 3
  }

-- ---------------------------------------------------------------------------
-- Minimal TOML reader
-- ---------------------------------------------------------------------------

-- | Whether tokens can leave their slots in this instance: through a
-- control request or through the live control file.
slotsRemovable :: Config -> Bool
slotsRemovable cfg = ccTestEnabled ctl || isJust (ccFile ctl)
  where ctl = cfgControl cfg

-- | Parsed scalar values of the supported subset.
data TomlVal
  = TInt !Integer
  | TBool !Bool
  | TStr !String
  | TArr ![String]
  deriving (Eq, Show)

-- | Dotted key: @("storage", "path")@; top-level keys use @""@.
type TomlKey = (String, String)

-- | Behavior class of a key, as the documented table states it:
-- @E@ enforced, @R@ refused (non-default values), @E/R@ enforced with a
-- refused value, @D@ reserved (config-not-policy, disclosed).
data KeyClass = Enforced | Refused | EnforcedRefused | Reserved
  deriving (Eq, Show)

-- | Every key the provider understands with its documented class.
-- Anything else is rejected. @docs/config-honesty.md@ is compared to
-- this catalog mechanically by @ConfigHonestySpec@.
configKeyCatalog :: [(TomlKey, KeyClass)]
configKeyCatalog =
  [ (("", "schema_version"), Enforced)
  , (("", "profile"), Reserved)
  , (("", "interfaces"), Reserved)
  , (("", "seed"), Refused)
  , (("", "write_protected"), Enforced)
  , (("", "pin_change_required"), Enforced)
  , (("", "protected_auth"), Enforced)
  , (("", "pin_tries"), Enforced)
  , (("storage", "kind"), Enforced)
  , (("storage", "path"), EnforcedRefused)
  , (("storage", "busy_timeout_ms"), Refused)
  , (("storage", "exclusive_provider_ownership"), Refused)
  , (("storage", "allow_env_seams"), Reserved)
  , (("engine", "kind"), Reserved)
  , (("engine", "allow_synthetic_fallback"), Refused)
  , (("engine", "private_library_context"), Refused)
  , (("async", "executor"), Enforced)
  , (("async", "enabled"), Enforced)
  , (("async", "pending_polls"), Enforced)
  , (("async", "persist_detached"), Reserved)
  -- Canonical scenario-async spelling (legacy [async] migrates here).
  , (("scenario.async", "executor"), Enforced)
  , (("scenario.async", "enabled"), Enforced)
  , (("scenario.async", "pending_polls"), Enforced)
  , (("scenario.async", "persist_detached"), Reserved)
  , (("trace", "enabled"), Enforced)
  , (("trace", "path"), Enforced)
  , (("trace", "redact_secrets"), Refused)
  , (("trace", "queue_limit"), Enforced)
  , (("control", "enabled"), Refused)
  , (("control", "max_request_bytes"), Enforced)
  , (("control", "response_budget_bytes"), Enforced)
  , (("control", "test_enabled"), Enforced)
  , (("control", "file"), Enforced)
  , (("fixtures", "set"), Refused)
  , (("fixtures", "apply"), Refused)
  , (("limits", "slots"), Enforced)
  , (("limits", "sessions"), Enforced)
  , (("limits", "objects"), Enforced)
  , (("limits", "buffer_bytes"), Reserved)
  , (("limits", "transcript_bytes"), Reserved)
  , (("limits", "aggregate_payload_bytes"), Reserved)
  , (("limits", "attribute_entries"), Reserved)
  , (("limits", "attribute_depth"), Reserved)
  , (("limits", "jobs"), Enforced)
  , (("limits", "events"), Enforced)
  , (("sim", "enabled"), Enforced)
  , (("sim", "delay_schedule"), Enforced)
  , (("sim", "token_script"), Enforced)
  , (("sim", "fault_window_start"), Enforced)
  , (("sim", "fault_window_ticks"), Enforced)
  , (("sim", "ckr_overrides"), Enforced)
  , (("tokens", "labels"), Enforced)
  , (("tokens", "so_pins"), Enforced)
  , (("tokens", "user_pins"), Enforced)
  , (("tokens", "token_ids"), Enforced)
  ]

-- | Every key the provider understands. Anything else is rejected.
knownKeys :: [TomlKey]
knownKeys = map fst configKeyCatalog

knownSections :: [String]
knownSections = ["storage", "engine", "async", "scenario.async", "trace", "control", "fixtures", "limits", "sim", "tokens"]

-- | Strip a @#@ comment (outside string literals) and trim.
stripComment :: String -> String
stripComment = go False
  where
    go _ [] = []
    go True ('\\' : c : rest) = '\\' : c : go True rest
    go True ('"' : rest) = '"' : go False rest
    go True (c : rest) = c : go True rest
    go False ('#' : _) = []
    go False ('"' : rest) = '"' : go True rest
    go False (c : rest) = c : go False rest

trim :: String -> String
trim = reverse . dropWhile isSpace . reverse . dropWhile isSpace

-- | Parse the file into dotted-key assignments (bare; validation later).
parseToml :: String -> Either ConfigError (Map TomlKey TomlVal)
parseToml = parseTomlWith (`elem` knownSections)

-- | 'parseToml' for a file with sections of its own.
parseTomlWith :: (String -> Bool) -> String -> Either ConfigError (Map TomlKey TomlVal)
parseTomlWith known body = go (zip [1 :: Int ..] (lines body)) "" Map.empty
  where
    go [] _ acc = Right acc
    go ((n, raw) : rest) section acc =
      case trim (stripComment raw) of
        [] -> go rest section acc
        line@(c : _) | c == '[' -> case parseSection line of
          Nothing -> Left (CfgParseError ("line " ++ show n ++ ": bad section: " ++ line))
          Just sec
            | known sec -> go rest sec acc
            | otherwise -> Left (CfgUnknownKey sec)
        line -> case break (== '=') line of
          (k, '=' : v) ->
            let key = trim k
            in if null key || any isSpace key
              then Left (CfgParseError ("line " ++ show n ++ ": bad key: " ++ line))
              else case parseVal (trim v) of
                Nothing -> Left (CfgParseError ("line " ++ show n ++ ": bad value: " ++ line))
                Just val -> go rest section (Map.insert (section, key) val acc)
          _ -> Left (CfgParseError ("line " ++ show n ++ ": expected key = value: " ++ line))

    parseSection ('[' : rest) = case reverse rest of
      (']' : inner) -> Just (trim (reverse inner))
      _ -> Nothing
    parseSection _ = Nothing

-- | One scalar of the supported subset (single line only).
parseVal :: String -> Maybe TomlVal
parseVal v
  | v == "true" = Just (TBool True)
  | v == "false" = Just (TBool False)
  | Just n <- parseInt v = Just (TInt n)
  | Just s <- parseStr v = Just (TStr s)
  | Just ss <- parseArr v = Just (TArr ss)
  | otherwise = Nothing

parseInt :: String -> Maybe Integer
parseInt s = case s of
  ('-' : ds) | not (null ds) && all isDigit ds -> Just (negate (read ds))
  ds | not (null ds) && all isDigit ds -> Just (read ds)
  _ -> Nothing

parseStr :: String -> Maybe String
parseStr ('"' : rest) = go rest []
  where
    go ('"' : tail_) acc
      | all isSpace tail_ = Just (reverse acc)
      | otherwise = Nothing
    go ('\\' : '"' : cs) acc = go cs ('"' : acc)
    go ('\\' : '\\' : cs) acc = go cs ('\\' : acc)
    go ('\\' : 'n' : cs) acc = go cs ('\n' : acc)
    go (c : cs) acc = go cs (c : acc)
    go [] _ = Nothing
parseStr _ = Nothing

parseArr :: String -> Maybe [String]
parseArr s = do
  inner <- deBracket (trim s)
  if all isSpace inner
    then Just []
    else mapM (parseStr . trim) (splitTop inner)
  where
    deBracket ('[' : rest) = case reverse rest of
      (']' : inner) -> Just (reverse inner)
      _ -> Nothing
    deBracket _ = Nothing
    splitTop = go False "" []
      where
        go _ cur acc [] = reverse (reverse cur : acc)
        go True cur acc ('"' : cs) = go False ('"' : cur) acc cs
        go True cur acc ('\\' : c : cs) = go True (c : '\\' : cur) acc cs
        go True cur acc (c : cs) = go True (c : cur) acc cs
        go False cur acc (',' : cs) = go False "" (reverse cur : acc) cs
        go False cur acc ('"' : cs) = go True ('"' : cur) acc cs
        go False cur acc (c : cs) = go False (c : cur) acc cs

-- ---------------------------------------------------------------------------
-- Build + validate
-- ---------------------------------------------------------------------------

-- | Parse and validate a TOML document.
parseConfig :: String -> Either ConfigError Config
parseConfig body = fmap fst (parseConfigWithProvenance body)

-- | Parse and validate, reporting whether legacy @[async]@ keys were
-- migrated. The flag is provenance, not behavior: a migrated config
-- behaves identically to its canonical spelling.
parseConfigWithProvenance :: String -> Either ConfigError (Config, Bool)
parseConfigWithProvenance body = do
  kvs <- parseToml body
  mapM_ rejectUnknown (Map.keys kvs)
  (migrated, legacySeen) <- migrateLegacyAsync kvs
  cfg <- build migrated
  pure (cfg, legacySeen)
  where
    rejectUnknown k
      | k `elem` knownKeys = Right ()
      | otherwise = Left (CfgUnknownKey (dotted k))
    dotted (sec, key)
      | null sec = key
      | otherwise = sec ++ "." ++ key

-- | Migrate legacy @[async]@ keys to @[scenario.async]@: files using
-- only the legacy header behave identically to the canonical spelling;
-- files with keys under BOTH headers refuse (ambiguous source for the
-- same knobs must fail closed, never pick a winner). A legacy header
-- with no keys is vacuous (contributes nothing, migrates nothing).
-- Returns the rewritten assignments and whether legacy keys migrated.
migrateLegacyAsync :: Map TomlKey TomlVal -> Either ConfigError (Map TomlKey TomlVal, Bool)
migrateLegacyAsync kvs
  | hasLegacy && hasCanon = Left (CfgInvalid "async settings appear under both [async] and [scenario.async]: consolidate into [scenario.async]")
  | not hasLegacy = Right (kvs, False)
  | otherwise = Right (Map.mapKeys rewrite kvs, True)
  where
    hasLegacy = any (\(sec, _) -> sec == "async") (Map.keys kvs)
    hasCanon = any (\(sec, _) -> sec == "scenario.async") (Map.keys kvs)
    rewrite (sec, k) | sec == "async" = ("scenario.async", k)
    rewrite key = key

-- | Load, parse and validate a TOML file. The file is read
-- strictly as bytes and decoded explicitly as UTF-8, so the result
-- never depends on the process locale; undecodable bytes answer
-- 'CfgInvalid', never an exception.
loadConfigFile :: FilePath -> IO (Either ConfigError Config)
loadConfigFile path = fmap (fmap fst) (loadConfigFileWithProvenance path)

-- | 'loadConfigFile' reporting whether legacy @[async]@ keys migrated.
-- Single read, single parse: the flag comes from the same parse that
-- produced the config, never from re-scanning the file text.
loadConfigFileWithProvenance :: FilePath -> IO (Either ConfigError (Config, Bool))
loadConfigFileWithProvenance path = do
  eBytes <- try (BS.readFile path) :: IO (Either IOException BS.ByteString)
  case eBytes of
    Left _ -> pure (Left (CfgMissingFile path))
    Right bytes -> case TE.decodeUtf8' bytes of
      -- Fixed text, never the decode exception: `show` of it
      -- echoes one raw byte, which may belong to a PIN.
      Left _ -> pure (Left (CfgInvalid "config file is not valid UTF-8"))
      Right text -> pure (parseConfigWithProvenance (T.unpack text))

getInt :: Map TomlKey TomlVal -> TomlKey -> Integer -> Either ConfigError Int
getInt kvs k def = case Map.lookup k kvs of
  Nothing -> Right (fromInteger def)
  Just (TInt n)
    | n >= 0 && n <= 0x7FFFFFFFFFFFFFFF -> Right (fromInteger n)
    | otherwise -> Left (CfgInvalid ("out of range: " ++ show k))
  Just v -> Left (CfgInvalid ("expected integer at " ++ show k ++ ", got " ++ show v))

getBool :: Map TomlKey TomlVal -> TomlKey -> Bool -> Either ConfigError Bool
getBool kvs k def = case Map.lookup k kvs of
  Nothing -> Right def
  Just (TBool b) -> Right b
  Just v -> Left (CfgInvalid ("expected boolean at " ++ show k ++ ", got " ++ show v))

getStr :: Map TomlKey TomlVal -> TomlKey -> String -> Either ConfigError String
getStr kvs k def = case Map.lookup k kvs of
  Nothing -> Right def
  Just (TStr s) -> Right s
  Just v -> Left (CfgInvalid ("expected string at " ++ show k ++ ", got " ++ show v))

getStrArr :: Map TomlKey TomlVal -> TomlKey -> [String] -> Either ConfigError [String]
getStrArr kvs k def = case Map.lookup k kvs of
  Nothing -> Right def
  Just (TArr ss) -> Right ss
  Just v -> Left (CfgInvalid ("expected string array at " ++ show k ++ ", got " ++ show v))

getMaybeStr :: Map TomlKey TomlVal -> TomlKey -> Either ConfigError (Maybe String)
getMaybeStr kvs k = case Map.lookup k kvs of
  Nothing -> Right Nothing
  Just (TStr s) -> Right (Just s)
  Just v -> Left (CfgInvalid ("expected string at " ++ show k ++ ", got " ++ show v))

build :: Map TomlKey TomlVal -> Either ConfigError Config
build kvs = do
  let d = defaultConfig
      dl = cfgLimits d
      ds = cfgStorage d
      da = cfgAsync d
      dt = cfgTrace d
      df = cfgFixtures d
  schema <- getInt kvs ("", "schema_version") (toInteger configSchemaVersion)
  if schema /= configSchemaVersion
    then Left (CfgInvalid ("unsupported schema_version: " ++ show schema))
    else pure ()
  profileName <- getStr kvs ("", "profile") "demo-maximal"
  profile <- case profileName of
    "demo-maximal" -> Right ProfileDemoMaximal
    "real-crypto" -> Right ProfileRealCrypto
    "scenario" -> Right ProfileScenario
    "restricted" -> Right ProfileRestricted
    other -> Left (CfgInvalid ("unknown profile: " ++ other))
  ifaces <- getStrArr kvs ("", "interfaces") (cfgInterfaces d)
  if null ifaces || any (`notElem` supportedInterfaces) ifaces
    then Left (CfgInvalid ("interfaces must be a non-empty subset of 2.40/3.0/3.1/3.2: " ++ show ifaces))
    else pure ()
  seed <- getInt kvs ("", "seed") (fromIntegral (cfgSeed d))
  -- Config honesty: nothing reads cfgSeed (no determinism seeding
  -- consumes it), so only the documented default is accepted.
  if seed /= 1234
    then Left (CfgInvalid "seed is reserved (no determinism seeding reads it yet): the only accepted value is 1234")
    else pure ()
  writeProtected <- getBool kvs ("", "write_protected") False
  pinChange <- getBool kvs ("", "pin_change_required") False
  protectedAuth <- getBool kvs ("", "protected_auth") False
  pinTries <- getInt kvs ("", "pin_tries") 3
  if pinTries < 0 || pinTries > 1000000
    then Left (CfgInvalid "pin_tries must be 0 (never lock) to 1000000")
    else pure ()
  storageKindName <- getStr kvs ("storage", "kind") "memory"
  storageKind <- case storageKindName of
    "memory" -> Right StorageMemory
    "sqlite" -> Right StorageSQLite
    other -> Left (CfgInvalid ("unknown storage.kind: " ++ other))
  storagePath <- getMaybeStr kvs ("storage", "path")
  case (storageKind, storagePath) of
    (StorageSQLite, Nothing) ->
      Left (CfgInvalid "storage.kind=sqlite requires an explicit storage.path (never silently shared)")
    -- Config honesty: the memory arm ignores storage.path, so an
    -- explicit path with kind=memory refuses (never silently ignored).
    (StorageMemory, Just _) ->
      Left (CfgInvalid "storage.path is only meaningful with storage.kind=sqlite (memory ignores it; refusing rather than silently ignoring)")
    _ -> pure ()
  busyMs <- getInt kvs ("storage", "busy_timeout_ms") (fromIntegral (scBusyTimeoutMs ds))
  -- Config honesty: SQLite opens with the pinned 5000ms busy timeout
  -- (never reads this knob), so only the default is accepted.
  if busyMs /= 5000
    then Left (CfgInvalid "storage.busy_timeout_ms is not honored (SQLite opens with the pinned 5000ms busy timeout): the only accepted value is 5000")
    else pure ()
  excl <- getBool kvs ("storage", "exclusive_provider_ownership") True
  -- Haskoki processes share a store with each other, never with
  -- another program that writes to the file, so @false@ refuses.
  if not excl
    then Left (CfgInvalid "storage.exclusive_provider_ownership=false is not supported (haskoki processes share a store, other programs must not write to it): must be true")
    else pure ()
  -- Configs of earlier versions set it; there is nothing left to allow.
  _ <- getBool kvs ("storage", "allow_env_seams") False
  -- Unlike the knobs above, @true@ is honored, not refused: it opts
  -- the store open into consulting HASKOKI_PROC_ROOT (owner-liveness
  -- root) and HASKOKI_OPEN_PAUSE* (fresh-init pause handshake).
  -- Absent (the default) both seams are inert.
  engineKindName <- getStr kvs ("engine", "kind") "synthetic"
  engineKind <- case engineKindName of
    "synthetic" -> Right EngineSynthetic
    "openssl" -> Right EngineOpenSSL
    other -> Left (CfgInvalid ("unknown engine.kind: " ++ other))
  allowFallback <- getBool kvs ("engine", "allow_synthetic_fallback") False
  -- Config honesty: no synthetic fallback exists on any path, so
  -- @true@ (promised fallback) refuses.
  if allowFallback
    then Left (CfgInvalid "engine.allow_synthetic_fallback=true is not supported (no synthetic fallback exists on any path): must be false")
    else pure ()
  privCtx <- getBool kvs ("engine", "private_library_context") True
  -- Config honesty: native OpenSSL4 paths always open a private
  -- OSSL_LIB_CTX, so @false@ (promised sharing) refuses; the
  -- default is True to match.
  if not privCtx
    then Left (CfgInvalid "engine.private_library_context=false is not supported (native OpenSSL4 paths always open a private OSSL_LIB_CTX): must be true")
    else pure ()
  executor <- getStr kvs ("scenario.async", "executor") (acExecutor da)
  if executor /= "logical"
    then Left (CfgInvalid ("scenario.async.executor must be \"logical\": " ++ executor))
    else pure ()
  asyncOn <- getBool kvs ("scenario.async", "enabled") True
  pendingPolls <- getInt kvs ("scenario.async", "pending_polls") 2
  persistDet <- getBool kvs ("scenario.async", "persist_detached") False
  traceOn <- getBool kvs ("trace", "enabled") False
  tracePath <- getStr kvs ("trace", "path") (tcPath dt)
  redact <- getBool kvs ("trace", "redact_secrets") True
  -- Config honesty: secrets are always redacted (renderer + Show),
  -- so @false@ (promised visibility) refuses.
  if not redact
    then Left (CfgInvalid "trace.redact_secrets=false is not supported (secrets are always redacted): must be true")
    else pure ()
  traceQ <- getInt kvs ("trace", "queue_limit") 4096
  ctlOn <- getBool kvs ("control", "enabled") True
  -- Config honesty: the control plane is always on (nothing reads
  -- this knob), so @false@ refuses.
  if not ctlOn
    then Left (CfgInvalid "control.enabled=false is not supported (the control plane is always on): must be true")
    else pure ()
  maxReq <- getInt kvs ("control", "max_request_bytes") 1048576
  respBudget <- getInt kvs ("control", "response_budget_bytes") 65536
  if respBudget /= 65536
    then Left (CfgInvalid "control.response_budget_bytes is fixed at 65536 by the section 5.1 protocol")
    else pure ()
  testOn <- getBool kvs ("control", "test_enabled") False
  ctlFile <- getMaybeStr kvs ("control", "file")
  if ctlFile == Just ""
    then Left (CfgInvalid "control.file must not be empty (leave it out for no live control)")
    else pure ()
  fixSet <- getStr kvs ("fixtures", "set") (fcSet df)
  -- Config honesty: nothing reads the fixture selectors, so only the
  -- documented placeholders are accepted.
  if fixSet /= "minimal-demo"
    then Left (CfgInvalid "fixtures.set is reserved (no fixture application reads it yet): the only accepted value is \"minimal-demo\"")
    else pure ()
  fixApply <- getStr kvs ("fixtures", "apply") (fcApply df)
  if fixApply /= "new-store-only"
    then Left (CfgInvalid "fixtures.apply is reserved (no fixture application reads it yet): the only accepted value is \"new-store-only\"")
    else pure ()
  limSlots' <- getInt kvs ("limits", "slots") (fromIntegral (limSlots dl))
  limSessions' <- getInt kvs ("limits", "sessions") (fromIntegral (limSessions dl))
  limObjects' <- getInt kvs ("limits", "objects") (fromIntegral (limObjects dl))
  limBuffer' <- getInt kvs ("limits", "buffer_bytes") (fromIntegral (limBufferBytes dl))
  limTranscript' <- getInt kvs ("limits", "transcript_bytes") (fromIntegral (limTranscriptBytes dl))
  limAgg' <- getInt kvs ("limits", "aggregate_payload_bytes") (fromIntegral (limAggregatePayloadBytes dl))
  limAttrEntries' <- getInt kvs ("limits", "attribute_entries") (fromIntegral (limAttributeEntries dl))
  limAttrDepth' <- getInt kvs ("limits", "attribute_depth") (fromIntegral (limAttributeDepth dl))
  limJobs' <- getInt kvs ("limits", "jobs") (fromIntegral (limJobs dl))
  limEvents' <- getInt kvs ("limits", "events") (fromIntegral (limEvents dl))
  let lims = Limits limSlots' limSessions' limObjects' limBuffer' limTranscript'
        limAgg' limAttrEntries' limAttrDepth' limJobs' limEvents'
  if any (< 1) [limSlots', limSessions', limObjects', limBuffer', limTranscript'
               , limAgg', limAttrEntries', limAttrDepth', limJobs', limEvents']
    then Left (CfgInvalid "all [limits] values must be >= 1")
    else pure ()
  simOn <- getBool kvs ("sim", "enabled") False
  delayRaw <- getStrArr kvs ("sim", "delay_schedule") []
  delaySched <- mapM parseDelayEntry delayRaw
  scriptRaw <- getStrArr kvs ("sim", "token_script") []
  tokenScript <- mapM parseScriptEntry scriptRaw
  fwStart <- getInt kvs ("sim", "fault_window_start") 0
  fwTicks <- getInt kvs ("sim", "fault_window_ticks") 0
  if fwStart < 0 || fwStart > 1000000 || fwTicks < 0 || fwTicks > 1000000
    then Left (CfgInvalid "sim.fault_window_start/ticks must lie in 0..1000000")
    else pure ()
  ckrRaw <- getStrArr kvs ("sim", "ckr_overrides") []
  ckrOverrides <- mapM parseCkrOverrideEntry ckrRaw
  tokLabels <- getStrArr kvs ("tokens", "labels") []
  tokSo <- getStrArr kvs ("tokens", "so_pins") []
  tokUser <- getStrArr kvs ("tokens", "user_pins") []
  tokIdsRaw <- getStrArr kvs ("tokens", "token_ids") []
  tokEntries <- parseTokenCatalog kvs tokLabels tokSo tokUser
  tokIds <- parseTokenIds kvs tokLabels tokIdsRaw
  pure Config
    { cfgSchemaVersion = schema
    , cfgProfile = profile
    , cfgInterfaces = ifaces
    , cfgSeed = seed
    , cfgStorage = StorageCfg storageKind storagePath busyMs excl
    , cfgEngine = EngineCfg engineKind allowFallback privCtx
    , cfgAsync = AsyncCfg executor asyncOn pendingPolls persistDet
    , cfgTrace = TraceCfg traceOn tracePath redact traceQ
    , cfgControl = ControlCfg ctlOn maxReq respBudget testOn ctlFile
    , cfgFixtures = FixturesCfg fixSet fixApply
    , cfgLimits = lims
    , cfgSim = SimCfg simOn delaySched tokenScript fwStart fwTicks ckrOverrides
    , cfgTokens = TokensCfg tokEntries
    , cfgTokenIds = tokIds
    , cfgWriteProtected = writeProtected
    , cfgPinChangeRequired = pinChange
    , cfgProtectedAuth = protectedAuth
    , cfgPinTries = fromIntegral pinTries
    }

-- | Parse one @NAME:TICKS@ delay-schedule entry: a non-empty
-- whitespace-free name plus non-negative ticks bounded at 1000000
-- (the scheduler-advance ceiling).
parseDelayEntry :: String -> Either ConfigError (String, Int)
parseDelayEntry entry = case break (== ':') entry of
  (name, ':' : ticks)
    | not (null name)
    , all scheduleChar name
    , not (null ticks)
    , all isDigit ticks
    , length ticks <= 7 ->
        let n = read ticks
        in if n >= 0 && n <= 1000000
          then Right (name, n)
          else Left (CfgInvalid ("sim.delay_schedule ticks out of range 0..1000000: " ++ entry))
  _ -> Left (CfgInvalid ("bad sim.delay_schedule entry (want NAME:TICKS): " ++ entry))
  where
    scheduleChar c = not (isSpace c) && c /= ':'

-- | Parse one @insert N@ \/ @remove N@ token-script entry (slot
-- 0..2^32-1, the control slot range).
parseScriptEntry :: String -> Either ConfigError (String, Int)
parseScriptEntry entry = case words entry of
  [op, n] | op == "insert" || op == "remove" -> checkSlot op n
  _ -> Left (CfgInvalid ("bad sim.token_script entry (want 'insert N' / 'remove N'): " ++ entry))
  where
    checkSlot op n
      | not (null n), all isDigit n, length n <= 10 =
          let v = read n :: Integer
          in if v >= 0 && v <= 0xFFFFFFFF
            then Right (op, fromInteger v)
            else bad
      | otherwise = bad
    bad = Left (CfgInvalid ("sim.token_script slot out of range: " ++ entry))

-- | Parse one @FUNCTION:CODE@ CKR-override entry: the function must
-- be one of 'simCkrFunctions', the code must be shaped like a CKR
-- name ('isCkrCodeName'). A repeat entry for one function does not
-- refuse here; the seed map keeps the last file entry (the
-- delay-schedule precedence).
parseCkrOverrideEntry :: String -> Either ConfigError (String, String)
parseCkrOverrideEntry entry = case break (== ':') entry of
  (fn, ':' : code)
    | fn `elem` simCkrFunctions, isCkrCodeName code -> Right (fn, code)
    | otherwise -> bad
  _ -> bad
  where
    bad = Left (CfgInvalid ("bad sim.ckr_overrides entry (want FUNCTION:CODE): " ++ entry))

-- | Validate the @[tokens]@ parallel arrays into @(label, soPin,
-- userPin)@ triples (slot = index). An absent section (none of the
-- three keys present) is the home token only (@[]@); a present
-- section must be rectangular, non-empty, non-empty-labeled,
-- uniquely labeled, at most 16 entries (the seating bound:
-- 'Haskoki.Rules.rulesMaxTokens' via 'Haskoki.Session.admitToken'
-- - exceeding it refuses the open loudly, never truncates
-- silently), with labels fitting the
-- 32-byte @CK_TOKEN_INFO@ label field, and with EVERY configured
-- PIN satisfying the effective PIN length policy
-- ('Haskoki.Session.checkPinLength').
--
-- Versioned compatibility decision (policy v1, @schema_version =
-- 1@): configured PIN bytes outside the supported range refuse
-- the whole config at load with an actionable message naming
-- the token, the role, the observed length, and the supported
-- range. There is deliberately NO legacy carve-out, silent
-- truncation, padding, or migration of old short/long fixture
-- PINs: every in-repo fixture already satisfies 4..32, so a
-- refusal always names a real provisioning error and the
-- operator re-provisions (user-facing provisioning and any
-- future migration stay outside this policy check). The home
-- token's built-in PINs (4 bytes) satisfy the policy, so an
-- absent section is unaffected.
parseTokenCatalog
  :: Map TomlKey TomlVal -> [String] -> [String] -> [String]
  -> Either ConfigError [(String, String, String)]
parseTokenCatalog kvs labels soPins userPins
  | not tokensPresent = pure []
  | nL /= nS || nL /= nU = Left (CfgInvalid
      ("tokens.labels/so_pins/user_pins lengths must match (ragged catalog): "
        ++ show (nL, nS, nU)))
  | null labels = Left (CfgInvalid
      "tokens catalog must declare at least one token")
  | any null labels = Left (CfgInvalid "tokens.labels must all be non-empty")
  | nub labels /= labels = Left (CfgInvalid "tokens.labels must be unique")
  | nL > 16 = Left (CfgInvalid
      ("tokens catalog exceeds 16 entries (the seating bound): " ++ show nL))
  | any (\l -> length l > 32) labels = Left (CfgInvalid
      "tokens.labels must fit the 32-byte CK_TOKEN_INFO label field")
  | Just bad <- find (not . all isAscii) labels = Left (CfgInvalid
      ("tokens catalog label \"" ++ bad
        ++ "\" contains a non-ASCII character (labels must be ASCII: "
        ++ "the 32-byte CK_TOKEN_INFO field is filled one byte per Char)"))
  | otherwise = do
      mapM_ checkEntry (zip3 labels soPins userPins)
      pure (zip3 labels soPins userPins)
  where
    tokensPresent = any (`Map.member` kvs)
      [ ("tokens", "labels"), ("tokens", "so_pins"), ("tokens", "user_pins")
      , ("tokens", "token_ids")
      ]
    nL = length labels
    nS = length soPins
    nU = length userPins
    -- PIN bounds are rules-independent constants, so the default
    -- rules project the same policy any instance would report.
    policy = effectivePolicy defaultRules
    checkEntry :: (String, String, String) -> Either ConfigError ()
    checkEntry (label, so, user) = do
      checkRole label "so_pin" so
      checkRole label "user_pin" user
    checkRole :: String -> String -> String -> Either ConfigError ()
    checkRole label role pin
      -- Catalog PINs are Char8-packed at login, so non-ASCII is
      -- refused up front (naming the token and role); past this
      -- gate, character count is the byte length.
      | (not . all isAscii) pin = Left (CfgInvalid
          ("tokens catalog PIN for \"" ++ label ++ "\" (" ++ role
            ++ ") contains a non-ASCII character (PINs must be ASCII)"))
      | otherwise = case checkPinLength policy (length pin) of
        Nothing -> pure ()
        Just (PinTooShort got bound) -> Left (CfgInvalid
          ("tokens catalog PIN for \"" ++ label ++ "\" (" ++ role
            ++ ") is " ++ show got ++ " bytes, below the supported minimum "
            ++ show bound ++ " (policy v1: re-provision with a "
            ++ show policyPinMinLen ++ ".." ++ show policyPinMaxLen
            ++ " byte PIN)"))
        Just (PinTooLong got bound) -> Left (CfgInvalid
          ("tokens catalog PIN for \"" ++ label ++ "\" (" ++ role
            ++ ") is " ++ show got ++ " bytes, above the supported maximum "
            ++ show bound ++ " (policy v1: re-provision with a "
            ++ show policyPinMinLen ++ ".." ++ show policyPinMaxLen
            ++ " byte PIN)"))

-- | Validate the optional @[tokens] token_ids@ parallel array
-- into pinned stable identities, positional with the labels. An
-- absent key is 'Nothing' (legacy positional reading: slot @n@
-- owns @TokenId (n+1)@, which every existing file keeps). A
-- present key must be rectangular with @labels@, all decimal
-- ids in @1..2147483647@ (the portable 'Int' range the
-- 16-hex-character encoding decodes on any width), unique
-- (a duplicate identity refuses, naming the id), and
-- home-anchored (@token_ids[0]@ is 1: slot 0 is the home
-- token, unconditionally). Anything else refuses the whole
-- config at load with an actionable message, exactly like the
-- label and PIN checks above.
parseTokenIds
  :: Map TomlKey TomlVal -> [String] -> [String]
  -> Either ConfigError (Maybe [TokenId])
parseTokenIds kvs labels raw
  | not idsPresent = pure Nothing
  | length raw /= length labels = Left (CfgInvalid
      ("tokens.token_ids length must match tokens.labels (ragged catalog): "
        ++ show (length raw) ++ " ids for " ++ show (length labels) ++ " labels"))
  | otherwise = do
      ids <- mapM parseOne raw
      case dupId ids of
        Just tid -> Left (CfgInvalid
          ("tokens.token_ids must be unique (duplicate identity "
            ++ show (unTokenId tid) ++ ")"))
        Nothing -> case ids of
          (TokenId 1 : _) -> pure (Just ids)
          _ -> Left (CfgInvalid
            "tokens.token_ids[0] must be 1 (slot 0 is the home token)")
  where
    idsPresent = Map.member ("tokens", "token_ids") kvs
    parseOne :: String -> Either ConfigError TokenId
    parseOne s
      | not (null s), all isDigit s, length s <= 10 =
          let v = read s :: Integer
          in if v >= 1 && v <= 0x7FFFFFFF
            then Right (TokenId (fromInteger v))
            else bad
      | otherwise = bad
      where
        bad = Left (CfgInvalid
          ("tokens.token_ids must be decimal ids in 1..2147483647: " ++ show s))
    dupId :: [TokenId] -> Maybe TokenId
    dupId [] = Nothing
    dupId (x : xs)
      | x `elem` xs = Just x
      | otherwise = dupId xs

-- ---------------------------------------------------------------------------
-- Reporting
-- ---------------------------------------------------------------------------

-- | Report every section 3 limit plus the control/trace bounds as
-- @(name, value)@ pairs. Names are the contract the CLI prints.
reportLimits :: Config -> [(String, Int)]
reportLimits cfg =
  [ ("slots", limSlots lims)
  , ("sessions", limSessions lims)
  , ("objects", limObjects lims)
  , ("buffer", limBufferBytes lims)
  , ("transcript", limTranscriptBytes lims)
  , ("aggregate", limAggregatePayloadBytes lims)
  , ("template_entries", limAttributeEntries lims)
  , ("template_depth", limAttributeDepth lims)
  , ("jobs", limJobs lims)
  , ("events", limEvents lims)
  , ("control", ccResponseBudgetBytes (cfgControl cfg))
  , ("control_max_request", ccMaxRequestBytes (cfgControl cfg))
  , ("trace", tcQueueLimit (cfgTrace cfg))
  ]
  where lims = cfgLimits cfg

-- | Report the effective @[sim]@ knobs as @(name, value)@ pairs
-- (reportLimits-style; the CLI prints them under @sim.*@).
reportSim :: Config -> [(String, String)]
reportSim cfg =
  [ ("enabled", show (scEnabled sim))
  , ("delay_schedule", intercalate "," [name ++ ":" ++ show t | (name, t) <- scDelaySchedule sim])
  , ("token_script", intercalate "," [op ++ " " ++ show s | (op, s) <- scTokenScript sim])
  , ("fault_window_start", show (scFaultWindowStart sim))
  , ("fault_window_ticks", show (scFaultWindowTicks sim))
  , ("ckr_overrides", intercalate "," [fn ++ ":" ++ code | (fn, code) <- scCkrOverrides sim])
  ]
  where sim = cfgSim cfg

-- | Report the declared @[tokens]@ catalog as @(name, value)@
-- pairs (reportSim-style; the CLI prints them under @tokens.*@).
-- Count + labels only: catalog PINs are NEVER reported (they are
-- example-grade fixture secrets). An absent section reports count
-- 0 (the open serves the home token; see the walkthrough).
reportTokens :: Config -> [(String, String)]
reportTokens cfg =
  [ ("count", show (length entries))
  , ("labels", intercalate "," [label | (label, _, _) <- entries])
  ]
  where entries = tcEntries (cfgTokens cfg)

-- ---------------------------------------------------------------------------
-- Resolve once
-- ---------------------------------------------------------------------------

-- | The init cell: empty until resolved, immutable after.
newtype ConfigCell = ConfigCell (IORef (Maybe Config))

-- | A fresh, unresolved cell.
newConfigCell :: IO ConfigCell
newConfigCell = ConfigCell <$> newIORef Nothing

-- | Run the resolver exactly once. The first call stores the value;
-- every later call fails with 'CfgAlreadyResolved' and the stored
-- value is unchanged (attempted mutation fails).
cellResolve :: ConfigCell -> IO (Either ConfigError Config) -> IO (Either ConfigError Config)
cellResolve (ConfigCell ref) action = do
  cur <- readIORef ref
  case cur of
    Just _ -> pure (Left CfgAlreadyResolved)
    Nothing -> do
      eCfg <- action
      case eCfg of
        Left err -> pure (Left err)
        Right cfg -> writeIORef ref (Just cfg) >> pure (Right cfg)

-- | Read the resolved value, if any.
cellConfig :: ConfigCell -> IO (Maybe Config)
cellConfig (ConfigCell ref) = readIORef ref

-- | Resolve from explicit paths (no environment reads): 'Nothing'
-- selects 'defaultConfig'; the trace override swaps only the trace
-- path. Missing files report 'CfgMissingFile'.
resolveFrom :: Maybe FilePath -> Maybe FilePath -> IO (Either ConfigError Config)
resolveFrom mPath mTrace = do
  eBase <- case mPath of
    Nothing -> pure (Right defaultConfig)
    Just path -> loadConfigFile path
  case eBase of
    Left err -> pure (Left err)
    Right cfg -> case mTrace of
      Nothing -> pure (Right cfg)
      Just tp ->
        let tr = cfgTrace cfg
        in pure (Right cfg { cfgTrace = tr { tcPath = tp } })

-- | Resolve once from the environment: @HASKOKI_CONFIG@ selects the
-- file, @HASKOKI_TRACE@ overrides the trace destination. No other
-- environment reads, no live watch: later environment changes are
-- invisible to the resolved value.
resolveOnce :: ConfigCell -> IO (Either ConfigError Config)
resolveOnce cell = do
  mPath <- lookupEnv "HASKOKI_CONFIG"
  mTrace <- lookupEnv "HASKOKI_TRACE"
  cellResolve cell (resolveFrom mPath mTrace)
