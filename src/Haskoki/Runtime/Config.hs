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
  , StorageCfg (..)
  , TraceCfg (..)
  , ControlCfg (..)
  , Limits (..)
  , TokensCfg (..)
  , Config (..)
  , ConfigError (..)
  , TomlKey
  , settings
  , removedSettings
  , supportedInterfaces
  , defaultConfig
  , TomlVal (..)
  , slotsRemovable
  , parseConfig
  , parseConfigNoting
  , loadConfigFile
  , loadConfigFileNoting
  , reportLimits
  , reportTokens
  , ConfigCell
  , newConfigCell
  , cellResolve
  , cellConfig
  , findConfig
  , findConfigWith
  , resolveFrom
  , resolveOnce
  ) where

import Control.Exception (try, IOException)
import Data.Bifunctor (first)
import qualified Data.ByteString as BS
import Data.Char (isAscii, isDigit)
import Data.IORef (IORef, newIORef, readIORef, writeIORef)
import Data.List (find, intercalate, isPrefixOf, nub)
import qualified Data.Map.Strict as Map
import Data.Map.Strict (Map)
import Data.Maybe (isJust)
import qualified Data.Text as T
import qualified Data.Text.Encoding as TE
import Foreign (nullPtr)
import Foreign.C (CString)
import System.Directory (canonicalizePath)
import System.FilePath (isAbsolute, normalise, takeDirectory, (</>))
import System.Posix.Files (getFileStatus)
import System.Posix.Internals (peekFilePath, withFilePath)

import Haskoki.Rules (defaultRules)
import Haskoki.Session
  ( PinLengthDeny (..)
  , checkPinLength
  , effectivePolicy
  , policyPinMaxLen
  , policyPinMinLen
  )
import Haskoki.Runtime.Toml (Toml (..), TomlKey, TomlVal (..), parseTomlText)
import Haskoki.Types (TokenId (..), redactShown)

-- ---------------------------------------------------------------------------
-- Types
-- ---------------------------------------------------------------------------

-- | Storage backend selector.
data StorageKind
  = StorageMemory
  | StorageSQLite
  deriving (Eq, Show)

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
  , tcQueueLimit :: !Int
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
  { limSlots :: !Int
  , limSessions :: !Int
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
    ++ ", cfgPinChangeRequired = " ++ show (cfgPinChangeRequired c)
    ++ ", cfgProtectedAuth = " ++ show (cfgProtectedAuth c)
    ++ ", cfgPinTries = " ++ show (cfgPinTries c)
    ++ ", cfgRefuseExamplePins = " ++ show (cfgRefuseExamplePins c) ++ "}"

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

-- | Interface versions this binary serves (read textually by the
-- compatibility-matrix generator - keep the list literal on one line).
supportedInterfaces :: [String]
supportedInterfaces = ["2.40", "3.0", "3.1", "3.2"]

-- | What a file with @schema_version = 1@ alone gives.
defaultConfig :: Config
defaultConfig = Config
  { cfgSchemaVersion = configSchemaVersion
  , cfgStorage = StorageCfg StorageMemory Nothing
  , cfgTrace = TraceCfg False "./haskoki-{pid}.jsonl" 4096
  , cfgControl = ControlCfg False Nothing
  , cfgLimits = Limits 16 1024 100000
  , cfgTokens = TokensCfg []
  , cfgTokenIds = Nothing
  , cfgWriteProtected = False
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

-- | Every setting. @docs/configuration.md@ has one table row for each.
settings :: [TomlKey]
settings =
  [ ("", "schema_version")
  , ("", "write_protected")
  , ("", "pin_change_required")
  , ("", "protected_auth")
  , ("", "pin_tries")
  , ("", "refuse_example_pins")
  , ("storage", "kind")
  , ("storage", "path")
  , ("tokens", "labels")
  , ("tokens", "so_pins")
  , ("tokens", "user_pins")
  , ("tokens", "token_ids")
  , ("limits", "slots")
  , ("limits", "sessions")
  , ("limits", "objects")
  , ("control", "file")
  , ("trace", "enabled")
  , ("trace", "path")
  , ("trace", "queue_limit")
  ]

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
      , ("limits", [ "buffer_bytes", "transcript_bytes", "aggregate_payload_bytes"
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

-- | A value as the file has it.
tomlText :: TomlVal -> String
tomlText v = case v of
  TInt n -> show n
  TBool b -> if b then "true" else "false"
  TStr s -> show s
  TArr ss -> show ss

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
    note (k, v)
      | k `elem` settings = Right []
      | otherwise = case lookup k removed of
          Nothing -> Left (CfgUnknownKey (dotted k))
          Just ok | not (accepts ok v) -> Left (CfgInvalid
            (dotted k ++ " = " ++ tomlText v ++ " is not supported; the setting is no longer used"))
          Just _ -> Right [case oldSpelling k v of
            Just new -> "old name: " ++ dotted k ++ " = " ++ tomlText v ++ ", now " ++ new
            Nothing -> "no longer used: " ++ dotted k]
    dotted (sec, key)
      | null sec = key
      | otherwise = sec ++ "." ++ key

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
    Left _ -> pure (Left (CfgMissingFile path))
    Right bytes -> case TE.decodeUtf8' bytes of
      -- Fixed text, never the decode exception: `show` of it
      -- echoes one raw byte, which may belong to a PIN.
      Left _ -> pure (Left (CfgInvalid "config file is not valid UTF-8"))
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
      dt = cfgTrace d
  schema <- getInt kvs ("", "schema_version") (toInteger configSchemaVersion)
  if schema /= configSchemaVersion
    then Left (CfgInvalid ("unsupported schema_version: " ++ show schema))
    else pure ()
  writeProtected <- getBool kvs ("", "write_protected") False
  pinChange <- getBool kvs ("", "pin_change_required") False
  protectedAuth <- getBool kvs ("", "protected_auth") False
  pinTries <- getInt kvs ("", "pin_tries") 3
  if pinTries < 0 || pinTries > 1000000
    then Left (CfgInvalid "pin_tries must be 0 (never lock) to 1000000")
    else pure ()
  refuseExample <- getBool kvs ("", "refuse_example_pins") False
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
  traceOn <- getBool kvs ("trace", "enabled") False
  tracePath <- getStr kvs ("trace", "path") (tcPath dt)
  traceQ <- getInt kvs ("trace", "queue_limit") 4096
  testOn <- getBool kvs ("control", "test_enabled") False
  ctlFile <- getMaybeStr kvs ("control", "file")
  if ctlFile == Just ""
    then Left (CfgInvalid "control.file must not be empty (leave it out for no live control)")
    else pure ()
  limSlots' <- getInt kvs ("limits", "slots") (fromIntegral (limSlots dl))
  limSessions' <- getInt kvs ("limits", "sessions") (fromIntegral (limSessions dl))
  limObjects' <- getInt kvs ("limits", "objects") (fromIntegral (limObjects dl))
  if any (< 1) [limSlots', limSessions', limObjects']
    then Left (CfgInvalid "all [limits] values must be >= 1")
    else pure ()
  tokLabels <- getStrArr kvs ("tokens", "labels") ["haskoki-demo"]
  tokSo <- getStrArr kvs ("tokens", "so_pins") ("5678" <$ tokLabels)
  tokUser <- getStrArr kvs ("tokens", "user_pins") ("1234" <$ tokLabels)
  tokIdsRaw <- getStrArr kvs ("tokens", "token_ids") []
  tokEntries <- parseTokenCatalog kvs tokLabels tokSo tokUser
  tokIds <- parseTokenIds kvs tokLabels tokIdsRaw
  pure Config
    { cfgSchemaVersion = schema
    , cfgStorage = StorageCfg storageKind storagePath
    , cfgTrace = TraceCfg traceOn tracePath traceQ
    , cfgControl = ControlCfg testOn ctlFile
    , cfgLimits = Limits limSlots' limSessions' limObjects'
    , cfgTokens = TokensCfg tokEntries
    , cfgTokenIds = tokIds
    , cfgWriteProtected = writeProtected
    , cfgPinChangeRequired = pinChange
    , cfgProtectedAuth = protectedAuth
    , cfgPinTries = fromIntegral pinTries
    , cfgRefuseExamplePins =
        refuseExample || Map.lookup ("", "profile") kvs == Just (TStr "restricted")
    }

-- | Validate the @[tokens]@ parallel arrays into @(label, soPin,
-- userPin)@ triples (slot = index). An absent section (none of the
-- keys present) is the home token only (@[]@); a key left out has
-- its default; the lists must be equally long, non-empty, non-empty-labeled,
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
  | (name, n) : _ <- [r | r@(_, n) <- [("so_pins", nS), ("user_pins", nU)], n /= nL] = Left (CfgInvalid
      ("tokens." ++ name ++ " has " ++ show n ++ " entries for " ++ show nL
        ++ " tokens; without it every token has the example PIN"))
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
      ("tokens.token_ids has " ++ show (length raw) ++ " entries for "
        ++ show (length labels) ++ " tokens"))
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

-- | The @[limits]@ values under the names the CLI prints.
reportLimits :: Config -> [(String, Int)]
reportLimits cfg =
  [ ("slots", limSlots lims)
  , ("sessions", limSessions lims)
  , ("objects", limObjects lims)
  ]
  where lims = cfgLimits cfg

-- | Report the declared @[tokens]@ catalog as @(name, value)@
-- pairs (the CLI prints them under @tokens.*@).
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
-- @HASKOKI_TRACE@ overrides the trace destination. No other
-- environment reads, no live watch: later environment changes are
-- invisible to the resolved value.
resolveOnce :: ConfigCell -> IO (Either ConfigError Config)
resolveOnce cell = do
  mPath <- findConfig
  mTrace <- secureEnv "HASKOKI_TRACE"
  cellResolve cell (resolveFrom mPath mTrace)
