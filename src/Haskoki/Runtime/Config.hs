{-# LANGUAGE ForeignFunctionInterface #-}
{- | Immutable provider configuration.

One TOML file, named by @HASKOKI_CONFIG@ or at a usual place
('findConfig'), resolved and validated ONCE at init ('resolveOnce' \/
'cellResolve'); unknown keys are REJECTED ('CfgUnknownKey'); the
resolved value is pure data and immutable. The only environment
overrides are the config path and the trace destination
(@HASKOKI_TRACE@).

"Haskoki.Runtime.Toml" reads the text.
-}
module Haskoki.Runtime.Config
  ( StorageKind (..)
  , storageKindName
  , StorageCfg (..)
  , TraceCfg (..)
  , ControlCfg (..)
  , Limits (..)
  , TokensCfg (..)
  , Config (..)
  , ConfigError (..)
  , renderConfigError
  , TomlKey
  , settings
  , renderConfig
  , removedSettings
  , supportedInterfaces
  , defaultConfig
  , TomlVal (..)
  , slotsRemovable
  , parseConfig
  , parseConfigNoting
  , loadConfigFile
  , loadConfigFileNoting
  , ConfigCell
  , newConfigCell
  , cellResolve
  , cellConfig
  , findConfig
  , findConfigWith
  , resolveFrom
  , resolveOnce
  , traceOverride
  ) where

import Control.Exception (try)
import Data.Bifunctor (first)
import qualified Data.ByteString as BS
import Data.Char (isAscii, isDigit)
import Data.IORef (IORef, newIORef, readIORef, writeIORef)
import Control.Monad (when)
import Data.List (find, intercalate, isPrefixOf, nub, (\\))
import qualified Data.Map.Strict as Map
import Data.Map.Strict (Map)
import Data.Maybe (fromMaybe, isJust)
import qualified Data.Text as T
import qualified Data.Text.Encoding as TE
import Foreign (nullPtr)
import Foreign.C (CString)
import GHC.IO.Exception (IOException (ioe_description))
import System.Directory (canonicalizePath)
import System.FilePath (isAbsolute, normalise, takeDirectory, (</>))
import System.Posix.Files (getFileStatus)
import System.Posix.Internals (peekFilePath, withFilePath)

import Haskoki.Rules (defaultRules)
import Haskoki.Session
  ( checkPinLength
  , effectivePolicy
  , policyPinMaxLen
  , policyPinMinLen
  )
import Haskoki.Runtime.Toml (Toml (..), TomlKey, TomlVal (..), parseTomlText, tomlText)
import Haskoki.Types (TokenId (..), paddedCollision, redactShown)

-- ---------------------------------------------------------------------------
-- Types
-- ---------------------------------------------------------------------------

-- | Storage backend selector.
data StorageKind
  = StorageMemory
  | StorageSQLite
  deriving (Eq, Show)

storageKindName :: StorageKind -> String
storageKindName StorageMemory = "memory"
storageKindName StorageSQLite = "sqlite"

-- | @[storage]@ section. SQLite mode requires an explicit path: the
-- provider never silently shares a storage directory.
data StorageCfg = StorageCfg
  { scKind :: !StorageKind
  , scPath :: !(Maybe FilePath)
  } deriving (Eq, Show)

-- | @[trace]@ section.
data TraceCfg = TraceCfg
  { tcEnabled :: !Bool
  , tcPath :: !FilePath
  } deriving (Eq, Show)

-- | @[control]@ section.
data ControlCfg = ControlCfg
  { ccTestEnabled :: !Bool
    -- ^ The setting of 0.8 and earlier that marked every slot
    -- removable. Still read, never written.
  , ccFile :: !(Maybe FilePath)
    -- ^ The live control file ("Haskoki.Runtime.Live").
  } deriving (Eq, Show)

-- | @[limits]@ section: instance admission ('rulesFromConfig').
-- The template bounds are constants (64 entries, 4194304 bytes).
data Limits = Limits
  { limSessions :: !Int
  , limObjects :: !Int
  } deriving (Eq, Show)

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
  , cfgStorage :: !StorageCfg
  , cfgTrace :: !TraceCfg
  , cfgControl :: !ControlCfg
  , cfgLimits :: !Limits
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
  , cfgExperimentalMechanisms :: !Bool
    -- ^ Serve the enabled experimental mechanisms (proposed 3.3).
  , cfgPinChangeRequired :: !Bool
    -- ^ The user PIN must be changed after login.
  , cfgProtectedAuth :: !Bool
    -- ^ Login with a NULL PIN, as on a token with its own PIN pad.
  , cfgPinTries :: !Int
    -- ^ Wrong PINs before a lock; 0 never locks.
  , cfgRefuseExamplePins :: !Bool
    -- ^ A store that has, or would get, the example PINs does not open.
  } deriving (Eq)

-- | 'Show' renders every section; the token catalog renders
-- through its redacted instance above (labels shown, PINs never).
-- Pinned identities render plainly (they are slot routing, not
-- secrets).
instance Show Config where
  show c = "Config {cfgSchemaVersion = " ++ show (cfgSchemaVersion c)
    ++ ", cfgStorage = " ++ show (cfgStorage c)
    ++ ", cfgTrace = " ++ show (cfgTrace c)
    ++ ", cfgControl = " ++ show (cfgControl c)
    ++ ", cfgLimits = " ++ show (cfgLimits c)
    ++ ", cfgTokens = " ++ show (cfgTokens c)
    ++ ", cfgTokenIds = " ++ show (cfgTokenIds c)
    ++ ", cfgWriteProtected = " ++ show (cfgWriteProtected c)
    ++ ", cfgExperimentalMechanisms = " ++ show (cfgExperimentalMechanisms c)
    ++ ", cfgPinChangeRequired = " ++ show (cfgPinChangeRequired c)
    ++ ", cfgProtectedAuth = " ++ show (cfgProtectedAuth c)
    ++ ", cfgPinTries = " ++ show (cfgPinTries c)
    ++ ", cfgRefuseExamplePins = " ++ show (cfgRefuseExamplePins c) ++ "}"

-- | Why configuration failed. No text in here has a PIN.
data ConfigError
  = CfgParseError !String
  | CfgUnknownKey !String
  | CfgInvalid !String
  | CfgAlreadyResolved
  | CfgMissingFile !String
    -- ^ The file cannot be read: the reason of the system.
  deriving (Eq, Show)

-- | The reason in words, after the name of the file.
renderConfigError :: FilePath -> ConfigError -> String
renderConfigError path err = path ++ ": " ++ case err of
  CfgParseError why -> why
  CfgUnknownKey name -> "there is no setting or section " ++ name
  CfgInvalid why -> why
  CfgAlreadyResolved -> "the configuration is already read"
  CfgMissingFile why -> "cannot be read: " ++ why

-- ---------------------------------------------------------------------------
-- Defaults
-- ---------------------------------------------------------------------------

-- | The config schema version the loader defaults to and accepts.
-- Single source of truth shared by defaulting and validation (and
-- read textually by the compatibility-matrix generator - keep the
-- @configSchemaVersion = N@ shape on one line).
configSchemaVersion :: Int
configSchemaVersion = 1

-- | Interface versions this binary serves (read textually by the
-- compatibility-matrix generator - keep the list literal on one line).
supportedInterfaces :: [String]
supportedInterfaces = ["2.40", "3.0", "3.1", "3.2"]

-- | What a file with @schema_version = 1@ alone gives.
defaultConfig :: Config
defaultConfig = Config
  { cfgSchemaVersion = configSchemaVersion
  , cfgStorage = StorageCfg StorageMemory Nothing
  , cfgTrace = TraceCfg False "./haskoki-{pid}.jsonl"
  , cfgControl = ControlCfg False Nothing
  , cfgLimits = Limits 1024 100000
  , cfgTokens = TokensCfg []
  , cfgTokenIds = Nothing
  , cfgWriteProtected = False
  , cfgExperimentalMechanisms = False
  , cfgPinChangeRequired = False
  , cfgProtectedAuth = False
  , cfgPinTries = 3
  , cfgRefuseExamplePins = False
  }

-- ---------------------------------------------------------------------------
-- Settings
-- ---------------------------------------------------------------------------

-- | Whether the slots are marked removable: with a live control file
-- tokens can leave them.
slotsRemovable :: Config -> Bool
slotsRemovable cfg = ccTestEnabled ctl || isJust (ccFile ctl)
  where ctl = cfgControl cfg

-- | Every setting, and how the file writes its value ('Nothing': the
-- file leaves it out). @docs/configuration.md@ has one table row for each.
settingTable :: [(TomlKey, Config -> Maybe TomlVal)]
settingTable =
  [ (("", "schema_version"), int . cfgSchemaVersion)
  , (("", "write_protected"), flag . cfgWriteProtected)
  , (("", "experimental_mechanisms"), flag . cfgExperimentalMechanisms)
  , (("", "pin_change_required"), flag . cfgPinChangeRequired)
  , (("", "protected_auth"), flag . cfgProtectedAuth)
  , (("", "pin_tries"), int . cfgPinTries)
  , (("", "refuse_example_pins"), flag . cfgRefuseExamplePins)
  , (("storage", "kind"), Just . TStr . storageKindName . scKind . cfgStorage)
  , (("storage", "path"), fmap TStr . scPath . cfgStorage)
  , (("tokens", "labels"), tokens (\(label, _, _) -> label))
  , (("tokens", "so_pins"), tokens (\(_, so, _) -> so))
  , (("tokens", "user_pins"), tokens (\(_, _, user) -> user))
  , (("tokens", "token_ids"), fmap (TArr . map (show . unTokenId)) . cfgTokenIds)
  , (("limits", "sessions"), int . limSessions . cfgLimits)
  , (("limits", "objects"), int . limObjects . cfgLimits)
  , (("control", "file"), fmap TStr . ccFile . cfgControl)
  , (("trace", "enabled"), flag . tcEnabled . cfgTrace)
  , (("trace", "path"), Just . TStr . tcPath . cfgTrace)
  ]
  where
    int = Just . TInt . toInteger
    flag = Just . TBool
    tokens field cfg = case tcEntries (cfgTokens cfg) of
      [] -> Nothing
      entries -> Just (TArr (map field entries))

settings :: [TomlKey]
settings = map fst settingTable

-- | The configuration as a file that 'parseConfig' reads back.
renderConfig :: Config -> String
renderConfig cfg = intercalate "\n"
  [ unlines (["[" ++ section ++ "]" | not (null section)] ++ rows)
  | section <- nub (map fst settings)
  , let rows = [ key ++ " = " ++ tomlText v
               | ((s, key), value) <- settingTable, s == section, Just v <- [value cfg] ]
  , not (null rows) ]

-- | Which values of a removed setting still load.
data Accepts = Anything | OneOf [TomlVal] | MembersOf [String]

accepts :: Accepts -> TomlVal -> Bool
accepts Anything _ = True
accepts (OneOf ok) v = v `elem` ok
accepts (MembersOf ok) (TArr vs) = all (`elem` ok) vs
accepts (MembersOf _) _ = False

-- | Settings of 0.8 and earlier. A file that has them still loads and
-- they do nothing, except @profile = "restricted"@ and
-- @control.test_enabled = true@ ('oldSpelling'). A value that asked
-- for something Haskoki does not have stays an error.
removed :: [(TomlKey, Accepts)]
removed =
  [ (("", "profile"), OneOf (map TStr ["demo-maximal", "real-crypto", "scenario", "restricted"]))
  , (("", "interfaces"), MembersOf supportedInterfaces)
  , (("", "seed"), OneOf [TInt 1234])
  , (("storage", "busy_timeout_ms"), OneOf [TInt 5000])
  , (("storage", "exclusive_provider_ownership"), OneOf [TBool True])
  , (("storage", "allow_env_seams"), Anything)
  , (("engine", "kind"), OneOf (map TStr ["synthetic", "openssl"]))
  , (("engine", "allow_synthetic_fallback"), OneOf [TBool False])
  , (("engine", "private_library_context"), OneOf [TBool True])
  , (("trace", "redact_secrets"), OneOf [TBool True])
  , (("control", "enabled"), Anything)
  , (("control", "test_enabled"), OneOf [TBool False, TBool True])
  , (("control", "max_request_bytes"), Anything)
  , (("control", "response_budget_bytes"), Anything)
  , (("async", "executor"), OneOf [TStr "logical"])
  , (("scenario.async", "executor"), OneOf [TStr "logical"])
  , (("fixtures", "set"), OneOf [TStr "minimal-demo"])
  , (("fixtures", "apply"), OneOf [TStr "new-store-only"])
  ] ++
  [ ((section, key), Anything)
  | (section, keys) <-
      [ ("async", async), ("scenario.async", async)
      , ("trace", ["queue_limit"])
      , ("limits", [ "slots", "buffer_bytes", "transcript_bytes", "aggregate_payload_bytes"
                   , "attribute_entries", "attribute_depth", "jobs", "events" ])
      , ("sim", [ "enabled", "delay_schedule", "token_script", "fault_window_start"
                , "fault_window_ticks", "ckr_overrides" ])
      ]
  , key <- keys
  ]
  where async = ["enabled", "pending_polls", "persist_detached"]

removedSettings :: [TomlKey]
removedSettings = map fst removed

-- | The two old spellings that still do something, with the new one.
oldSpelling :: TomlKey -> TomlVal -> Maybe String
oldSpelling ("", "profile") (TStr "restricted") = Just "refuse_example_pins = true"
oldSpelling ("control", "test_enabled") (TBool True) = Just "control.file"
oldSpelling _ _ = Nothing

-- | The assignments of a file that has only known sections.
parseToml :: String -> Either ConfigError (Map TomlKey TomlVal)
parseToml body = do
  toml <- either (Left . CfgParseError) Right (parseTomlText body)
  case filter (`notElem` map fst (settings ++ removedSettings)) (tomlSections toml) of
    section : _ -> Left (CfgUnknownKey section)
    [] -> Right (tomlValues toml)

-- ---------------------------------------------------------------------------
-- Build + validate
-- ---------------------------------------------------------------------------

-- | Parse and validate a TOML document.
parseConfig :: String -> Either ConfigError Config
parseConfig = fmap fst . parseConfigNoting

-- | The same, with one line for each removed setting in the file.
parseConfigNoting :: String -> Either ConfigError (Config, [String])
parseConfigNoting body = do
  kvs <- parseToml body
  notes <- concat <$> mapM note (Map.toList kvs)
  cfg <- build kvs
  pure (cfg, notes)
  where
    note :: (TomlKey, TomlVal) -> Either ConfigError [String]
    note (k, v)
      | k `elem` settings = Right []
      | otherwise = case lookup k removed of
          Nothing -> Left (CfgUnknownKey (dotted k))
          Just ok | not (accepts ok v) -> Left (CfgInvalid
            (dotted k ++ " = " ++ tomlText v ++ " is not supported; the setting is no longer used"))
          Just _ -> Right [case oldSpelling k v of
            Just new -> "old name: " ++ dotted k ++ " = " ++ tomlText v ++ ", now " ++ new
            Nothing -> "no longer used: " ++ dotted k]

-- | Load, parse and validate a TOML file. The file is read
-- strictly as bytes and decoded explicitly as UTF-8, so the result
-- never depends on the process locale; undecodable bytes answer
-- 'CfgInvalid', never an exception.
loadConfigFile :: FilePath -> IO (Either ConfigError Config)
loadConfigFile path = fmap (fmap fst) (loadConfigFileNoting path)

-- | 'loadConfigFile' with the notes of 'parseConfigNoting'. Relative
-- paths in the file count from its directory, so that a program can start
-- anywhere, and a directory that holds both can move.
loadConfigFileNoting :: FilePath -> IO (Either ConfigError (Config, [String]))
loadConfigFileNoting path = do
  eBytes <- try (BS.readFile path) :: IO (Either IOException BS.ByteString)
  case eBytes of
    Left e -> pure (Left (CfgMissingFile (ioe_description e)))
    Right bytes -> case TE.decodeUtf8' bytes of
      -- Fixed text, never the decode exception: `show` of it
      -- echoes one raw byte, which may belong to a PIN.
      Left _ -> pure (Left (CfgInvalid "not valid UTF-8"))
      Right text -> do
        eReal <- try (canonicalizePath path) :: IO (Either IOException FilePath)
        let dir = takeDirectory (either (const path) id eReal)
        pure (first (pathsFrom dir) <$> parseConfigNoting (T.unpack text))

pathsFrom :: FilePath -> Config -> Config
pathsFrom dir cfg = cfg
  { cfgStorage = storage { scPath = place <$> scPath storage }
  , cfgControl = control { ccFile = place <$> ccFile control }
  , cfgTrace = trace { tcPath = place (tcPath trace) }
  }
  where
    storage = cfgStorage cfg
    control = cfgControl cfg
    trace = cfgTrace cfg
    -- The store has its own rules for file: names and :memory:.
    place path
      | isAbsolute path || null path || "file:" `isPrefixOf` path || path == ":memory:" = path
      | otherwise = normalise (dir </> path)

dotted :: TomlKey -> String
dotted (section, key)
  | null section = key
  | otherwise = section ++ "." ++ key

-- | A setting of one type, or what it must be.
getting :: String -> (TomlVal -> Maybe a) -> Map TomlKey TomlVal -> TomlKey -> Either ConfigError (Maybe a)
getting what as kvs k = case Map.lookup k kvs of
  Nothing -> Right Nothing
  Just v -> maybe (Left (CfgInvalid (dotted k ++ " must be " ++ what))) (Right . Just) (as v)

getInt :: Map TomlKey TomlVal -> TomlKey -> (Integer, Integer) -> Int -> Either ConfigError Int
getInt kvs k (low, high) def = maybe def fromInteger
  <$> getting ("a whole number, " ++ range) as kvs k
  where
    range = if high == anyInt then show low ++ " or more" else show low ++ " to " ++ show high
    as (TInt n) | n >= low && n <= high = Just n
    as _ = Nothing

-- | The upper bound of a setting without one.
anyInt :: Integer
anyInt = toInteger (maxBound :: Int)

getBool :: Map TomlKey TomlVal -> TomlKey -> Bool -> Either ConfigError Bool
getBool kvs k def = fromMaybe def <$> getting "true or false" as kvs k
  where
    as (TBool b) = Just b
    as _ = Nothing

getStr :: Map TomlKey TomlVal -> TomlKey -> Either ConfigError (Maybe String)
getStr = getting "a text in quotes" as
  where
    as (TStr s) = Just s
    as _ = Nothing

-- | A path. Nothing here expands @~@, so one is a mistake.
getPath :: Map TomlKey TomlVal -> TomlKey -> Either ConfigError (Maybe FilePath)
getPath kvs k = getStr kvs k >>= \path -> case path of
  Just "" -> Left (CfgInvalid (dotted k ++ " is empty"))
  Just ('~' : rest) | null rest || take 1 rest == "/" ->
    Left (CfgInvalid (dotted k ++ ": ~ does not work here, write the whole path"))
  _ -> Right path

getStrArr :: Map TomlKey TomlVal -> TomlKey -> [String] -> Either ConfigError [String]
getStrArr kvs k def = fromMaybe def <$> getting "a list of texts in quotes" as kvs k
  where
    as (TArr ss) = Just ss
    as _ = Nothing

build :: Map TomlKey TomlVal -> Either ConfigError Config
build kvs = do
  let d = defaultConfig
      dl = cfgLimits d
      dt = cfgTrace d
  schema <- getInt kvs ("", "schema_version") (0, anyInt) configSchemaVersion
  when (schema /= configSchemaVersion) $
    Left (CfgInvalid ("schema_version must be " ++ show configSchemaVersion ++ ", not " ++ show schema))
  writeProtected <- getBool kvs ("", "write_protected") False
  experimentalMechanisms <- getBool kvs ("", "experimental_mechanisms") False
  pinChange <- getBool kvs ("", "pin_change_required") False
  protectedAuth <- getBool kvs ("", "protected_auth") False
  pinTries <- getInt kvs ("", "pin_tries") (0, 1000000) 3
  refuseExample <- getBool kvs ("", "refuse_example_pins") False
  storageKindName <- fromMaybe "memory" <$> getStr kvs ("storage", "kind")
  storageKind <- case storageKindName of
    "memory" -> Right StorageMemory
    "sqlite" -> Right StorageSQLite
    other -> Left (CfgInvalid ("storage.kind must be \"memory\" or \"sqlite\", not " ++ tomlText (TStr other)))
  storagePath <- getPath kvs ("storage", "path")
  case (storageKind, storagePath) of
    (StorageSQLite, Nothing) ->
      Left (CfgInvalid "storage.kind = \"sqlite\" needs storage.path, the file of the store")
    (StorageMemory, Just _) ->
      Left (CfgInvalid "storage.path needs storage.kind = \"sqlite\"")
    _ -> pure ()
  traceOn <- getBool kvs ("trace", "enabled") False
  tracePath <- fromMaybe (tcPath dt) <$> getPath kvs ("trace", "path")
  testOn <- getBool kvs ("control", "test_enabled") False
  ctlFile <- getPath kvs ("control", "file")
  limSessions' <- getInt kvs ("limits", "sessions") (1, anyInt) (limSessions dl)
  limObjects' <- getInt kvs ("limits", "objects") (1, anyInt) (limObjects dl)
  tokLabels <- getStrArr kvs ("tokens", "labels") ["haskoki-demo"]
  tokSo <- getStrArr kvs ("tokens", "so_pins") (map (unlessBlank "5678") tokLabels)
  tokUser <- getStrArr kvs ("tokens", "user_pins") (map (unlessBlank "1234") tokLabels)
  tokIdsRaw <- getStrArr kvs ("tokens", "token_ids") []
  tokEntries <- parseTokenCatalog kvs tokLabels tokSo tokUser
  tokIds <- parseTokenIds kvs tokLabels tokIdsRaw
  pure Config
    { cfgSchemaVersion = schema
    , cfgStorage = StorageCfg storageKind storagePath
    , cfgTrace = TraceCfg traceOn tracePath
    , cfgControl = ControlCfg testOn ctlFile
    , cfgLimits = Limits limSessions' limObjects'
    , cfgTokens = TokensCfg tokEntries
    , cfgTokenIds = tokIds
    , cfgWriteProtected = writeProtected
    , cfgExperimentalMechanisms = experimentalMechanisms
    , cfgPinChangeRequired = pinChange
    , cfgProtectedAuth = protectedAuth
    , cfgPinTries = pinTries
    , cfgRefuseExamplePins =
        refuseExample || Map.lookup ("", "profile") kvs == Just (TStr "restricted")
    }

-- | The default PIN of a token: a blank one has none.
unlessBlank :: String -> String -> String
unlessBlank pin label = if null label then "" else pin

-- | Validate the @[tokens]@ parallel arrays into @(label, soPin,
-- userPin)@ triples (slot = index). An absent section (none of the
-- keys present) is the home token only (@[]@); a key left out has
-- its default; the lists must be equally long, non-empty, uniquely
-- labeled (an empty label is a blank token, which has no PINs either), at most 16 entries (the seating bound:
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
  | (name, n) : _ <- [r | r@(_, n) <- [("so_pins", nS), ("user_pins", nU)], n /= nL] = Left (CfgInvalid
      ("tokens." ++ name ++ " has " ++ show n ++ " entries for " ++ show nL
        ++ " tokens; without it every token has the example PIN"))
  | null labels = wrong "tokens.labels is empty: name one token at least"
  | twice : _ <- named \\ nub named = wrong ("tokens.labels has " ++ shown twice ++ " twice")
  | nL > 16 = wrong ("tokens.labels has " ++ show nL ++ " entries, 16 are possible")
  | Just bad <- find ((> 32) . length) labels = wrong
      ("tokens.labels: " ++ shown bad ++ " has more than 32 characters")
  | Just bad <- find (not . all isAscii) labels = wrong
      ("tokens.labels: " ++ shown bad ++ " has a non-ASCII character")
  | Just (a, b) <- paddedCollision named = wrong
      ("tokens.labels " ++ shown a ++ " and " ++ shown b ++ " are the same once padded to 32 spaces")
  | otherwise = do
      mapM_ checkEntry (zip3 labels soPins userPins)
      pure (zip3 labels soPins userPins)
  where
    tokensPresent = any (`Map.member` kvs)
      [ ("tokens", "labels"), ("tokens", "so_pins"), ("tokens", "user_pins")
      , ("tokens", "token_ids")
      ]
    named = filter (not . null) labels
    nL = length labels
    nS = length soPins
    nU = length userPins
    -- PIN bounds are rules-independent constants, so the default
    -- rules project the same policy any instance would report.
    policy = effectivePolicy defaultRules
    checkEntry :: (String, String, String) -> Either ConfigError ()
    checkEntry ("", so, user)
      | null so && null user = pure ()
      | otherwise = wrong ("a token with the label \"\" is blank: C_InitToken gives it its PINs, so"
          ++ " write \"\" for it in tokens.so_pins and tokens.user_pins")
    checkEntry (label, so, user) = do
      checkRole label "tokens.so_pins" so
      checkRole label "tokens.user_pins" user
    checkRole :: String -> String -> String -> Either ConfigError ()
    checkRole label key pin
      -- Catalog PINs are Char8-packed at login; past this gate the
      -- character count is the byte length.
      | not (all isAscii pin) = wrong (whose ++ " has a non-ASCII character")
      | isJust (checkPinLength policy (length pin)) = wrong (whose ++ " has " ++ show (length pin)
          ++ " characters, it must have " ++ show policyPinMinLen ++ " to " ++ show policyPinMaxLen)
      | otherwise = pure ()
      where whose = key ++ ": the PIN of " ++ shown label
    shown = tomlText . TStr
    wrong :: String -> Either ConfigError a
    wrong = Left . CfgInvalid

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
      ("tokens.token_ids has " ++ show (length raw) ++ " entries for "
        ++ show (length labels) ++ " tokens"))
  | otherwise = do
      ids <- mapM parseOne raw
      case dupId ids of
        Just tid -> Left (CfgInvalid
          ("tokens.token_ids has " ++ show (unTokenId tid) ++ " twice"))
        Nothing -> case ids of
          (TokenId 1 : _) -> pure (Just ids)
          _ -> Left (CfgInvalid
            "tokens.token_ids must begin with \"1\"")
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
          ("tokens.token_ids: " ++ show s ++ " is not a number from 1 to 2147483647"))
    dupId :: [TokenId] -> Maybe TokenId
    dupId [] = Nothing
    dupId (x : xs)
      | x `elem` xs = Just x
      | otherwise = dupId xs

-- ---------------------------------------------------------------------------
-- Reporting
-- ---------------------------------------------------------------------------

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
-- selects 'defaultConfig'; a trace file turns the trace on and is where
-- it goes. Missing files report 'CfgMissingFile'.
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
        in pure (Right cfg { cfgTrace = tr { tcEnabled = True, tcPath = tp } })

foreign import ccall unsafe "secure_getenv" cSecureGetenv :: CString -> IO CString

-- | A variable of the environment; an empty one counts as not set. In a
-- set-uid or set-gid program nothing is set: its caller must not choose
-- the files that it reads.
secureEnv :: String -> IO (Maybe String)
secureEnv name = withFilePath name $ \cName -> do
  p <- cSecureGetenv cName
  if p == nullPtr then pure Nothing else do
    v <- peekFilePath p
    pure (if null v then Nothing else Just v)

-- | The configuration file: the one that @HASKOKI_CONFIG@ names, or the
-- first that is there of @$XDG_CONFIG_HOME/haskoki/haskoki.toml@ (without
-- the variable in @~/.config@) and @/etc/haskoki/haskoki.toml@. 'Nothing'
-- is the default configuration.
findConfig :: IO (Maybe FilePath)
findConfig = findConfigWith secureEnv "/etc"

findConfigWith :: (String -> IO (Maybe String)) -> FilePath -> IO (Maybe FilePath)
findConfigWith env etc = env "HASKOKI_CONFIG" >>= \named -> case named of
  Just path -> pure (Just path)
  Nothing -> do
    xdg <- env "XDG_CONFIG_HOME"
    home <- env "HOME"
    firstThere [dir </> "haskoki" </> "haskoki.toml" | dir <- user xdg home ++ [etc]]
  where
    user (Just xdg) _ | isAbsolute xdg = [xdg]
    user _ home = [h </> ".config" | Just h <- [home]]
    firstThere [] = pure Nothing
    firstThere (path : rest) = do
      there <- try (getFileStatus path)
      case there of
        Right _ -> pure (Just path)
        Left (_ :: IOException) -> firstThere rest

-- | Resolve once from the environment: 'findConfig' selects the file,
-- @HASKOKI_TRACE@ names a trace file. No other
-- environment reads, no live watch: later environment changes are
-- invisible to the resolved value. The error is in words.
resolveOnce :: ConfigCell -> IO (Either String Config)
resolveOnce cell = do
  mPath <- findConfig
  mTrace <- traceOverride
  first (renderConfigError (fromMaybe "the default configuration" mPath))
    <$> cellResolve cell (resolveFrom mPath mTrace)

-- | The trace file that @HASKOKI_TRACE@ names.
traceOverride :: IO (Maybe FilePath)
traceOverride = secureEnv "HASKOKI_TRACE"
