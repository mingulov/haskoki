{- | What the settings do: the trace, the limits, names that never were
settings, a refused file at startup, and the encoding of the file.
Startup-NULL pins live in the engine suite ('FfiAcquireSpec', next to
'caseCryptoEnvGarbage') because this suite mutates @HASKOKI_CONFIG@
process-wide.
-}
{-# LANGUAGE OverloadedStrings #-}
module ConfigHonestySpec (spec) where

import Control.Exception (IOException, bracket, try)
import qualified Data.ByteString as BS
import qualified Data.ByteString.Char8 as BC8
import Data.List (isInfixOf, isPrefixOf, isSuffixOf, (\\))
import GHC.Clock (getMonotonicTimeNSec)
import System.Directory (createDirectory, doesFileExist, getTemporaryDirectory, listDirectory, removeDirectoryRecursive, removeFile)
import System.Environment (getEnvironment, getExecutablePath)
import System.Exit (ExitCode (..))
import System.FilePath ((</>), joinPath, splitDirectories)
import System.Process (CreateProcess (env), proc, readCreateProcessWithExitCode)
import System.Timeout (timeout)
import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (assertBool, assertEqual, assertFailure, testCase)

import Haskoki.Ctl (CtlExit (..), runCtl)
import Haskoki.FFI.Instance (Instance (..), buildInstance)
import Haskoki.Model (Model (..), addToken, emptyModel, lookupSession)
import Haskoki.Outcome (PlanResult (..), PreparedCommit (..), Rejection (..))
import Haskoki.Request (FunctionId (..), Request (..))
import Haskoki.Rules (Rules (..))
import Haskoki.Runtime.Config
import Haskoki.Runtime.Lifecycle (rulesFromConfig)
import Haskoki.Transition (planCall, publishDelta)
import Haskoki.Types (Pkcs11Version (..), ReturnCode (..), SessionId (..), SlotId (..))
import Haskoki.Runtime.Trace (DrainReport (..), TraceEvent (..), drainTracer, droppedTraces, emitTrace)

spec :: TestTree
spec = testGroup "Config honesty"
  [ testGroup "top-level"
    [ testCase "schema_version: non-1 refused" caseSchemaRefused
    ]
  , testGroup "storage"
    [ testCase "storage.kind: unknown refused" caseStorageKindBad
    , testCase "storage.path: memory-plus-path refused" caseStoragePathMemory
    ]
  , testGroup "trace"
    [ testCase "trace.enabled: false writes nothing" caseTraceDisabled
    , testCase "trace.path: enabled writes the file" caseTracePath
    , testCase "trace.queue_limit: bounds the queue" caseQueueLimit
    , testCase "trace.enabled: override alone writes nothing" caseTraceOverrideWritesNothing
    , testCase "trace.enabled: enabled override writes the override path" caseTraceOverrideWritesPath
    , testCase "trace.enabled: default instance writes no working-dir file" caseTraceDefaultWritesNothing
    ]
  , testGroup "limits"
    [ testCase "limits.sessions: tracks enforcement" caseSessionsTrack
    , testCase "limits: zero refused" caseLimitsZero
    ]
  , testGroup "never-knobs"
    [ testCase "seclevel refused as unknown" caseSeclevelUnknown
    , testCase "max-tls refused as unknown" caseMaxTlsUnknown
    , testCase "native-engine knob refused as unknown" caseNativeEngineUnknown
    , testCase "admission section refused as unknown" caseAdmissionUnknown
    , testCase "async.max-queue refused as unknown" caseMaxQueueUnknown
    , testCase "async.waiters refused as unknown" caseWaitersUnknown
    ]
  , testGroup "startup"
    [ testCase "refusal: dishonest file fails resolve" caseStartupRefusalResolve
    , testCase "refusal: config check rejects dishonesty" caseStartupRefusalCheck
    ]
  , testGroup "encoding"
    [ testCase "utf-8 comment loads" caseUtf8CommentLoads
    , testCase "utf-8 label is typed in every locale" caseUtf8LabelTyped
    , testCase "invalid utf-8 gives typed invalid" caseInvalidUtf8Typed
    , testCase "latin-1 pin refused without echo" caseLatin1PinRefusedSilent
    , testCase "non-ascii slot-1 label refused" caseNonAsciiLabelRefused
    , testCase "non-ascii pin refused" caseNonAsciiPinRefused
    , testCase "ascii catalog loads unchanged" caseAsciiCatalogLoads
    , testCase "config check accepts utf-8 under C locale" caseConfigCheckCSubprocess
    , testCase "ctl derivation follows the test exe version and kind" caseCtlBinDerivesVersionKind
    , testCase "ctl derivation never crosses versions or kinds" caseCtlBinNeverCrossesVersionKind
    , testCase "ctl derivation rejects non-cabal paths" caseCtlBinRejectsNonCabalPath
    ]
  ]

-- | 30s backstop for every IO case (no-wedge rule).
withTimeout :: String -> IO a -> IO a
withTimeout what action = do
  mR <- timeout 30000000 action
  case mR of
    Nothing -> assertFailure ("wedge detected: " ++ what) >> error "unreachable"
    Just r -> pure r

-- ---------------------------------------------------------------------------
-- Top-level
-- ---------------------------------------------------------------------------

-- | ENFORCED-by-validation: schema_version /= 1 errors.
caseSchemaRefused :: IO ()
caseSchemaRefused =
  case parseConfig "schema_version = 2\n" of
    Left (CfgInvalid msg) ->
      assertEqual "exact refusal" "unsupported schema_version: 2" msg
    other -> assertFailure ("schema_version=2 must be refused, got: " ++ show other)

-- ---------------------------------------------------------------------------
-- Storage
-- ---------------------------------------------------------------------------

-- | ENFORCED: kind routes the store ('openStdStore': memory opens
-- transient, sqlite opens the explicit path). Routing behavior is
-- pinned by FfiAsync.Open caseStdSuccess/caseStdBadSqlite; the
-- sqlite-requires-path half by ConfigSpec caseNoSilentShare.
caseStorageKindBad :: IO ()
caseStorageKindBad =
  case parseConfig "schema_version = 1\n[storage]\nkind = \"nfs\"\n" of
    Left (CfgInvalid msg) ->
      assertEqual "exact refusal" "unknown storage.kind: nfs" msg
    other -> assertFailure ("unknown storage.kind must be refused, got: " ++ show other)

-- | Memory ignores 'scPath' ('openStdStore' memory arm), so an
-- explicit path with kind=memory is a silent ignore.
-- Previously accepted silently.
caseStoragePathMemory :: IO ()
caseStoragePathMemory =
  case parseConfig (unlines ["schema_version = 1", "[storage]", "kind = \"memory\"", "path = \"./x.db\""]) of
    Left (CfgInvalid msg) -> assertEqual "exact refusal" pathMsg msg
    other -> assertFailure ("memory-plus-path must be refused, got: " ++ show other)
  where
    pathMsg = "storage.path is only meaningful with storage.kind=sqlite (memory ignores it; refusing rather than silently ignoring)"

-- | A fresh private directory under the temp root, removed on exit.
withPrivateDir :: (FilePath -> IO a) -> IO a
withPrivateDir = bracket create (\d -> try' (removeDirectoryRecursive d))
  where
    create = do
      base <- getTemporaryDirectory
      let go :: Int -> IO FilePath
          go n = do
            t <- getMonotonicTimeNSec
            let d = base </> ("haskoki-honesty-" ++ show t ++ "-" ++ show n)
            r <- try (createDirectory d)
            case r of
              Right () -> pure d
              Left (e :: IOException)
                | n < 100 -> go (n + 1)
                | otherwise -> ioError e
      go 0
    try' :: IO () -> IO ()
    try' act = do
      _ <- (try act :: IO (Either IOException ()))
      pure ()

-- ---------------------------------------------------------------------------
-- Trace
-- ---------------------------------------------------------------------------

honestyEvent :: TraceEvent
honestyEvent = TraceEvent
  { teFunction = "C_Sign"
  , teInterface = "3.2"
  , teMechanism = Just "CKM_RSA_PKCS"
  , teSession = Just "s1"
  , teObject = Just "demo-signing-key"
  , teJob = Nothing
  , teInputLen = 12
  , teOutputLen = 256
  , teCkr = 0
  , teDisposition = "delivered"
  , teReason = "rule:none"
  , teMode = "sync"
  , teSecret = Nothing
  }

withTraceCfg :: String -> Bool -> FilePath -> Config
withTraceCfg _tag enabled path =
  defaultConfig { cfgTrace = (cfgTrace defaultConfig) { tcEnabled = enabled, tcPath = path } }

-- | ENFORCED: enabled=false writes nothing ('fileSink' no-op arm).
caseTraceDisabled :: IO ()
caseTraceDisabled = withTimeout "trace disabled" $ withPrivateDir $ \tmp -> do
  let path = tmp </> "haskoki-trace-off.jsonl"
  before <- doesFileExist path
  inst <- buildInstance (withTraceCfg "off" False path)
  _ <- emitTrace (instTracer inst) honestyEvent 0
  _ <- drainTracer (instTracer inst)
  after <- doesFileExist path
  assertEqual "no file before" False before
  assertEqual "no file after" False after

-- | ENFORCED: path selects the sink file ('fileSink' append arm).
caseTracePath :: IO ()
caseTracePath = withTimeout "trace path" $ withPrivateDir $ \tmp -> do
  let path = tmp </> "haskoki-trace-on.jsonl"
  inst <- buildInstance (withTraceCfg "on" True path)
  _ <- emitTrace (instTracer inst) honestyEvent 0
  rep <- drainTracer (instTracer inst)
  assertEqual "one line written" 1 (drWritten rep)
  body <- readFile path
  removeFile path
  assertBool "call recorded" ("C_Sign" `isInfixOf` body)

-- | ENFORCED: queue_limit bounds the tracer queue (overflow drops +
-- counts; the floor is @max 8@ at both build sites).
caseQueueLimit :: IO ()
caseQueueLimit = withTimeout "queue limit" $ do
  let small = defaultConfig
        { cfgTrace = (cfgTrace defaultConfig) { tcQueueLimit = 1 }
        }
  inst <- buildInstance small
  mapM_ (\_ -> emitTrace (instTracer inst) honestyEvent 0) [1 .. 9 :: Int]
  drops <- droppedTraces (instTracer inst)
  assertEqual "9 emits over bound 8 drop 1" 1 drops
  inst2 <- buildInstance defaultConfig
  mapM_ (\_ -> emitTrace (instTracer inst2) honestyEvent 0) [1 .. 9 :: Int]
  drops2 <- droppedTraces (instTracer inst2)
  assertEqual "9 emits under 4096 drop 0" 0 drops2

-- | The trace override alone does not enable tracing: resolving
-- no config file with a path override ('resolveFrom', what every
-- native open calls), then emitting and draining, writes no file.
caseTraceOverrideWritesNothing :: IO ()
caseTraceOverrideWritesNothing = withTimeout "trace override off" $ withPrivateDir $ \tmp -> do
  let path = tmp </> "haskoki-override-off.jsonl"
  eCfg <- resolveFrom Nothing (Just path)
  case eCfg of
    Left err -> assertFailure ("override resolve must succeed: " ++ show err)
    Right cfg -> do
      inst <- buildInstance cfg
      _ <- emitTrace (instTracer inst) honestyEvent 0
      _ <- drainTracer (instTracer inst)
      after <- doesFileExist path
      assertEqual "no file written" False after

-- | ...while with tracing enabled, the override selects the sink
-- file (no write lands on the default path).
caseTraceOverrideWritesPath :: IO ()
caseTraceOverrideWritesPath = withTimeout "trace override on" $ withPrivateDir $ \tmp -> do
  let path = tmp </> "haskoki-override-on.jsonl"
      src = tmp </> "haskoki-trace-on.toml"
  writeFile src (unlines ["schema_version = 1", "[trace]", "enabled = true"])
  eCfg <- resolveFrom (Just src) (Just path)
  case eCfg of
    Left err -> assertFailure ("override resolve must succeed: " ++ show err)
    Right cfg -> do
      inst <- buildInstance cfg
      _ <- emitTrace (instTracer inst) honestyEvent 0
      rep <- drainTracer (instTracer inst)
      assertEqual "one line written" 1 (drWritten rep)
      body <- readFile path
      removeFile path
      assertBool "call recorded" ("C_Sign" `isInfixOf` body)

-- | End to end: the no-config resolution ('defaultConfig', what a
-- native open without @HASKOKI_CONFIG@ serves) emits no
-- @haskoki-*.jsonl@ into the working directory, even after calls
-- and a drain. Fresh strays are removed before asserting, so the
-- tree stays clean even when this case fails.
caseTraceDefaultWritesNothing :: IO ()
caseTraceDefaultWritesNothing = withTimeout "trace default off e2e" $ do
  before <- cwdTraceFiles
  inst <- buildInstance defaultConfig
  mapM_ (\_ -> emitTrace (instTracer inst) honestyEvent 0) [1 .. 3 :: Int]
  _ <- drainTracer (instTracer inst)
  after <- cwdTraceFiles
  let fresh = after \\ before
  mapM_ (\n -> try (removeFile n) :: IO (Either IOException ())) fresh
  assertEqual "no new haskoki-*.jsonl in the working directory" [] fresh
  where
    cwdTraceFiles = filter isTrace <$> listDirectory "."
    isTrace n = "haskoki-" `isPrefixOf` n && ".jsonl" `isSuffixOf` n

-- ---------------------------------------------------------------------------
-- Limits (knobs + never-knobs)
-- ---------------------------------------------------------------------------

honestySeeded :: Model
honestySeeded = addToken emptyModel (SlotId 0)

honestyOpenReq :: Request
honestyOpenReq = Request
  { reqVersion = Pkcs11_3_2
  , reqFunction = F_OpenSession
  , reqSession = Nothing
  , reqHandle = Nothing
  , reqInput = "slot=0,rw"
  , reqRegions = []
  }

honestyRunCommit :: Rules -> Model -> Request -> IO Model
honestyRunCommit rules model req =
  case planCall rules model req of
    Immediate pc -> case publishDelta model (pcDelta pc) of
      Left fault -> assertFailure ("delta fault: " ++ show fault)
      Right m' -> pure m'
    Reject rej -> assertFailure ("expected commit, rejected: " ++ show (rejCode rej))
    Execute _ _ -> assertFailure "expected commit, got Execute"

-- | ENFORCED (S2b pin): limits.sessions flows through
-- 'rulesFromConfig' into session admission (slots/objects halves
-- pinned by AdmissionSpec caseTracksConfig).
caseSessionsTrack :: IO ()
caseSessionsTrack = do
  let cfg = defaultConfig { cfgLimits = (cfgLimits defaultConfig) { limSessions = 1 } }
      rules = rulesFromConfig cfg
  assertEqual "sessions tracked" 1 (rulesMaxSessions rules)
  m1 <- honestyRunCommit rules honestySeeded honestyOpenReq
  case lookupSession m1 (SessionId 1) of
    Nothing -> assertFailure "opened session missing from model"
    Just _ -> pure ()
  case planCall rules m1 honestyOpenReq of
    Reject rej -> assertEqual "second open refused" CKR_SESSION_COUNT (rejCode rej)
    other -> assertFailure ("second open must refuse, got: " ++ show other)

-- | ENFORCED-by-validation: every [limits] value must be >= 1.
caseLimitsZero :: IO ()
caseLimitsZero =
  case parseConfig (unlines ["schema_version = 1", "[limits]", "slots = 0"]) of
    Left (CfgInvalid msg) ->
      assertEqual "exact refusal" "all [limits] values must be >= 1" msg
    other -> assertFailure ("zero limit must be refused, got: " ++ show other)

-- ---------------------------------------------------------------------------
-- Never-knobs (S2a + S2c): review-proposed names with no config
-- surface. Each must reject as unknown (never silently ignored).
-- ---------------------------------------------------------------------------

caseSeclevelUnknown :: IO ()
caseSeclevelUnknown =
  case parseConfig "schema_version = 1\nseclevel = 2\n" of
    Left (CfgUnknownKey k) -> assertEqual "named" "seclevel" k
    other -> assertFailure ("seclevel must be rejected as unknown, got: " ++ show other)

caseMaxTlsUnknown :: IO ()
caseMaxTlsUnknown =
  case parseConfig "schema_version = 1\nmax-tls = \"1.3\"\n" of
    Left (CfgUnknownKey k) -> assertEqual "named" "max-tls" k
    other -> assertFailure ("max-tls must be rejected as unknown, got: " ++ show other)

-- | @native-engine@ is a Ctl REPORT line ('Ctl.hs'), not a knob: a
-- user writing it as config gets an error, never silent ignorance.
caseNativeEngineUnknown :: IO ()
caseNativeEngineUnknown =
  case parseConfig "schema_version = 1\nnative-engine = \"openssl\"\n" of
    Left (CfgUnknownKey k) -> assertEqual "named" "native-engine" k
    other -> assertFailure ("native-engine knob must be rejected as unknown, got: " ++ show other)

caseAdmissionUnknown :: IO ()
caseAdmissionUnknown =
  case parseConfig "schema_version = 1\n[admission]\nslots = 1\n" of
    Left (CfgUnknownKey k) -> assertEqual "named" "admission" k
    other -> assertFailure ("[admission] must be rejected as unknown, got: " ++ show other)

caseMaxQueueUnknown :: IO ()
caseMaxQueueUnknown =
  case parseConfig (unlines ["schema_version = 1", "[async]", "max-queue = 4"]) of
    Left (CfgUnknownKey k) -> assertEqual "named" "async.max-queue" k
    other -> assertFailure ("async.max-queue must be rejected as unknown, got: " ++ show other)

caseWaitersUnknown :: IO ()
caseWaitersUnknown =
  case parseConfig (unlines ["schema_version = 1", "[async]", "waiters = 2"]) of
    Left (CfgUnknownKey k) -> assertEqual "named" "async.waiters" k
    other -> assertFailure ("async.waiters must be rejected as unknown, got: " ++ show other)

-- ---------------------------------------------------------------------------
-- Startup refusal
-- ---------------------------------------------------------------------------

dishonestToml :: String
dishonestToml = unlines
  [ "schema_version = 1"
  , "[trace]"
  , "redact_secrets = false"
  ]

-- | The startup path ('resolveFrom', what every native open calls)
-- answers Left with the exact honesty error on a dishonest file.
caseStartupRefusalResolve :: IO ()
caseStartupRefusalResolve = withTimeout "startup refusal" $ withPrivateDir $ \tmp ->
  bracket (writeTempDishonest tmp "haskoki-dishonest.toml") removeFile $ \path -> do
    eCfg <- resolveFrom (Just path) Nothing
    case eCfg of
      Left (CfgInvalid msg) -> assertEqual "exact error" ctlMsg msg
      other -> assertFailure ("dishonest file must fail resolve, got: " ++ show other)
  where
    ctlMsg = "trace.redact_secrets = false is not supported; the setting is no longer used"
    writeTempDishonest dir name = do
      let path = dir </> name
      writeFile path dishonestToml
      pure path

-- | @config check@ rejects a dishonest file loudly (exit /= 0,
-- naming the knob).
caseStartupRefusalCheck :: IO ()
caseStartupRefusalCheck = withTimeout "config check refusal" $ withPrivateDir $ \tmp ->
  bracket (writeTempDishonest tmp "haskoki-dishonest-check.toml") removeFile $ \path -> do
    r <- runCtl ["config", "check", "--config", path]
    assertBool "config check rejects dishonesty" (ceCode r /= 0)
    assertBool "names the knob" ("trace.redact_secrets" `isInfixOf` (ceOut r ++ ceErr r))
  where
    writeTempDishonest dir name = do
      let path = dir </> name
      writeFile path dishonestToml
      pure path

-- ---------------------------------------------------------------------------
-- Encoding: the config file is UTF-8 regardless of locale
-- ---------------------------------------------------------------------------

-- | Write exact bytes to a file in a fresh private directory,
-- load it, and remove the directory: no fixed shared names, so two
-- suite processes can never collide on one path.
withBytesFile :: String -> BS.ByteString -> (FilePath -> IO a) -> IO a
withBytesFile name bytes action = withPrivateDir $ \dir -> do
  let path = dir </> name
  BS.writeFile path bytes
  action path

-- | UTF-8 bytes for "e with acute" (U+00E9): C3 A9.
eAcute :: BS.ByteString
eAcute = BS.pack [0xC3, 0xA9]

-- A UTF-8 comment loads: comments carry no validation, so the file
-- behaves like its ASCII body in every locale.
caseUtf8CommentLoads :: IO ()
caseUtf8CommentLoads = withTimeout "utf-8 comment" $ do
  let body = BS.concat
        [ BC8.pack "schema_version = 1\n# caf"
        , eAcute
        , BC8.pack " comment\n"
        ]
  withBytesFile "haskoki-utf8-comment.toml" body $ \path -> do
    eCfg <- loadConfigFile path
    case eCfg of
      Right _ -> pure ()
      Left err -> assertFailure ("utf-8 comment must load, got: " ++ show err)

-- A UTF-8 label behaves the same in every locale: the ASCII gate
-- answers the same typed invalid, never an exception.
caseUtf8LabelTyped :: IO ()
caseUtf8LabelTyped = withTimeout "utf-8 label" $ do
  let body = BS.concat
        [ BC8.pack "[tokens]\nlabels = [\"haskoki-d"
        , eAcute
        , BC8.pack "mo\"]\nso_pins = [\"5678\"]\nuser_pins = [\"1234\"]\n"
        ]
  withBytesFile "haskoki-utf8-label.toml" body $ \path -> do
    eCfg <- loadConfigFile path
    case eCfg of
      Left (CfgInvalid _) -> pure ()
      other -> assertFailure ("utf-8 label must be typed invalid, got: " ++ show other)

-- An undecodable byte gives typed invalid, never an exception, in
-- every locale.
caseInvalidUtf8Typed :: IO ()
caseInvalidUtf8Typed = withTimeout "invalid utf-8" $ do
  let body = BS.concat
        [ BC8.pack "schema_version = 1\n# "
        , BS.pack [0xFF]
        , BC8.pack "\n"
        ]
  withBytesFile "haskoki-invalid-utf8.toml" body $ \path -> do
    eCfg <- loadConfigFile path
    case eCfg of
      Left (CfgInvalid _) -> pure ()
      other -> assertFailure ("0xFF must be typed invalid, got: " ++ show other)

-- A PIN saved in Latin-1 is refused without echoing any byte of
-- it: the refusal carries a fixed message, never the raw byte nor
-- its escaped form (what `show` of the decode exception prints,
-- and what `haskoki-ctl config check` would print via `show`).
caseLatin1PinRefusedSilent :: IO ()
caseLatin1PinRefusedSilent = withTimeout "latin-1 pin silent" $ do
  let body = BS.concat
        [ BC8.pack "[tokens]\nlabels = [\"haskoki-demo\"]\nso_pins = [\"5678\"]\nuser_pins = [\"p"
        , BS.pack [0xE4]
        , BC8.pack "ss\"]\n"
        ]
  withBytesFile "haskoki-latin1-pin.toml" body $ \path -> do
    eCfg <- loadConfigFile path
    case eCfg of
      Left err@(CfgInvalid msg) -> do
        assertBool "refusal carries no PIN byte" (not ("\xe4" `isInfixOf` msg))
        assertBool "refusal carries no escaped byte" (not ("\\xe4" `isInfixOf` msg))
        assertBool "shown refusal carries no escaped byte"
          (not ("\\xe4" `isInfixOf` show err))
      other -> assertFailure ("latin-1 PIN must refuse, got: " ++ show other)

-- | UTF-8 bytes for "a with diaeresis" (U+00E4): C3 A4.
aUmlaut :: BS.ByteString
aUmlaut = BS.pack [0xC3, 0xA4]

-- | UTF-8 bytes for "o with diaeresis" (U+00F6): C3 B6.
oUmlaut :: BS.ByteString
oUmlaut = BS.pack [0xC3, 0xB6]

-- A non-ASCII slot-1 label is refused at load by the ASCII gate,
-- naming the token.
caseNonAsciiLabelRefused :: IO ()
caseNonAsciiLabelRefused = withTimeout "non-ascii label" $ do
  let body = BS.concat
        [ BC8.pack "[tokens]\nlabels = [\"haskoki-demo\", \"Kass"
        , eAcute
        , BC8.pack "\"]\nso_pins = [\"5678\", \"6789\"]\nuser_pins = [\"1234\", \"2345\"]\n"
        ]
  withBytesFile "haskoki-nonascii-label.toml" body $ \path -> do
    eCfg <- loadConfigFile path
    case eCfg of
      Left (CfgInvalid msg) -> do
        assertBool "names the token" ("Kass" `isInfixOf` msg)
        assertBool "says non-ASCII" ("non-ASCII" `isInfixOf` msg)
      other -> assertFailure ("non-ASCII label must refuse, got: " ++ show other)

-- A non-ASCII PIN is refused at load in both roles, naming the
-- token and the role. Both PINs are length-valid, so only the ASCII
-- gate can answer.
caseNonAsciiPinRefused :: IO ()
caseNonAsciiPinRefused = withTimeout "non-ascii pin" $ do
  let mkBody so user = BS.concat
        [ BC8.pack "[tokens]\nlabels = [\"haskoki-demo\"]\nso_pins = [\""
        , so
        , BC8.pack "\"]\nuser_pins = [\""
        , user
        , BC8.pack "\"]\n"
        ]
      expectRole file role pin body = withBytesFile file body $ \path -> do
        eCfg <- loadConfigFile path
        case eCfg of
          Left (CfgInvalid msg) -> do
            assertBool "names the token" ("haskoki-demo" `isInfixOf` msg)
            assertBool ("names the role " ++ role) (role `isInfixOf` msg)
            assertBool ("hides the PIN text " ++ role) (not (pin `isInfixOf` msg))
          other -> assertFailure ("non-ASCII " ++ role ++ " must refuse, got: " ++ show other)
  expectRole "haskoki-nonascii-so.toml" "so_pin" "p\228ss"
    (mkBody (BS.concat [BC8.pack "p", aUmlaut, BC8.pack "ss"]) (BC8.pack "1234"))
  expectRole "haskoki-nonascii-user.toml" "user_pin" "w\246rd"
    (mkBody (BC8.pack "5678") (BS.concat [BC8.pack "w", oUmlaut, BC8.pack "rd"]))

-- An ASCII catalog loads exactly as before: the ASCII gate changes
-- nothing for ASCII material.
caseAsciiCatalogLoads :: IO ()
caseAsciiCatalogLoads = withTimeout "ascii catalog" $ do
  let body = BC8.pack $ unlines
        [ "[tokens]"
        , "labels = [\"haskoki-demo\", \"tok-1\"]"
        , "so_pins = [\"5678\", \"6789\"]"
        , "user_pins = [\"1234\", \"2345\"]"
        ]
  withBytesFile "haskoki-ascii-catalog.toml" body $ \path -> do
    eCfg <- loadConfigFile path
    case eCfg of
      Right cfg -> assertEqual "catalog entries"
        [("haskoki-demo", "5678", "1234"), ("tok-1", "6789", "2345")]
        (tcEntries (cfgTokens cfg))
      Left err -> assertFailure ("ascii catalog must load, got: " ++ show err)

-- The CLI config path accepts a UTF-8 file in a fresh process
-- started under LANG=C LC_ALL=C: locale-independent decoding,
-- pinned outside this process's own locale. The env-plumbing check
-- proves the C locale actually reached the child (without it a
-- UTF-8 child locale would pass vacuously).
caseConfigCheckCSubprocess :: IO ()
caseConfigCheckCSubprocess = withTimeout "C-locale subprocess" $ withPrivateDir $ \tmp -> do
  ctl <- resolveCtlBin
  let file = tmp </> "haskoki-utf8-subprocess.toml"
  BS.writeFile file $ BS.concat
    [ BC8.pack "schema_version = 1\n# caf"
    , eAcute
    , BC8.pack " comment\n"
    ]
  baseEnv <- getEnvironment
  let childEnv =
        ("LANG", "C") : ("LC_ALL", "C")
          : filter (\(k, _) -> k /= "LANG" && k /= "LC_ALL") baseEnv
      runChild exe args = readCreateProcessWithExitCode
        ((proc exe args) { env = Just childEnv }) ""
  (envCode, envOut, _) <- runChild "/usr/bin/env" []
  assertEqual "env probe exits 0" ExitSuccess envCode
  assertBool "LANG=C reached the child" ("LANG=C\n" `isInfixOf` envOut)
  assertBool "LC_ALL=C reached the child" ("LC_ALL=C\n" `isInfixOf` envOut)
  (code, out, err) <- runChild ctl ["config", "check", "--config", file]
  assertEqual ("config check exits 0 under C locale: " ++ err) ExitSuccess code
  assertBool "reports config-ok" ("config-ok" `isInfixOf` out)

-- | A synthetic cabal test-exe path under a custom build
-- directory (deliberately not @dist-newstyle@: the derivation
-- must work under any @--builddir@).
synthTestExe :: String -> String -> FilePath
synthTestExe pkgdir kind =
  "/tmp/synth-hpc-build/build/x86_64-linux/ghc-9.10.3"
    </> pkgdir </> "t" </> "model-tests" </> kind
    </> "model-tests" </> "model-tests"

-- | The ctl binary for the same package version and build kind
-- as a synthetic test exe.
synthCtlBin :: String -> String -> FilePath
synthCtlBin pkgdir kind =
  "/tmp/synth-hpc-build/build/x86_64-linux/ghc-9.10.3"
    </> pkgdir </> "x" </> "haskoki-ctl" </> kind
    </> "haskoki-ctl" </> "haskoki-ctl"

-- The ctl for the running test executable's own package version
-- and build kind is derived from the exe path - never a sorted
-- search over the build tree (which can hand back a stale
-- older-version binary). Pure: synthetic paths only, no
-- filesystem writes.
caseCtlBinDerivesVersionKind :: IO ()
caseCtlBinDerivesVersionKind =
  assertEqual "same version and kind"
    (Just (synthCtlBin "haskoki-0.5.0.0" "build"))
    (ctlBinForTestExe (synthTestExe "haskoki-0.5.0.0" "build"))

-- A different version directory or build kind can never be
-- returned: each exe maps exactly to its own ctl.
caseCtlBinNeverCrossesVersionKind :: IO ()
caseCtlBinNeverCrossesVersionKind = do
  assertEqual "stale version maps to its own ctl"
    (Just (synthCtlBin "haskoki-0.4.0.0" "build"))
    (ctlBinForTestExe (synthTestExe "haskoki-0.4.0.0" "build"))
  assertEqual "other kind maps to its own ctl"
    (Just (synthCtlBin "haskoki-0.5.0.0" "prof"))
    (ctlBinForTestExe (synthTestExe "haskoki-0.5.0.0" "prof"))
  case ctlBinForTestExe (synthTestExe "haskoki-0.5.0.0" "build") of
    Just ctl -> do
      assertBool "not the stale-version ctl"
        (ctl /= synthCtlBin "haskoki-0.4.0.0" "build")
      assertBool "not the other-kind ctl"
        (ctl /= synthCtlBin "haskoki-0.5.0.0" "prof")
    Nothing -> assertFailure "current-version exe must derive a ctl"

-- Paths that are not cabal test-exe paths give Nothing: the
-- caller fails loudly instead of guessing a binary.
caseCtlBinRejectsNonCabalPath :: IO ()
caseCtlBinRejectsNonCabalPath = do
  assertEqual "installed ctl path" Nothing
    (ctlBinForTestExe "/usr/bin/haskoki-ctl")
  assertEqual "ctl build path (no /t/ segment)" Nothing
    (ctlBinForTestExe (synthCtlBin "haskoki-0.5.0.0" "build"))
  assertEqual "short path" Nothing
    (ctlBinForTestExe "model-tests")
  assertEqual "non-haskoki package dir" Nothing
    (ctlBinForTestExe
      "/b/out/x86_64-linux/ghc-9.10.3/otherpkg-1.0/t/foo/build/foo/foo")

-- | The built @haskoki-ctl@ binary for the same package version
-- and build kind as the running test executable, derived from the
-- test exe path - never a sorted search over the build tree
-- (which can hand back a stale older-version binary). A full
-- build precedes every suite run, so the binary is present and
-- fresh; absence fails loudly, never skips.
resolveCtlBin :: IO FilePath
resolveCtlBin = do
  exe <- getExecutablePath
  case ctlBinForTestExe exe of
    Nothing -> assertFailure
      ("cannot derive haskoki-ctl from the test exe path: " ++ exe)
    Just ctl -> do
      ok <- doesFileExist ctl
      if ok
        then pure ctl
        else assertFailure
          ("haskoki-ctl binary missing for this test build"
            ++ " (run `cabal build all` first): " ++ ctl)

-- | Derive the ctl path from a test executable path. The exe sits
-- at @...\/haskoki-\<ver\>\/t\/\<test\>\/\<kind\>\/...@; the ctl
-- for the same version and kind sits at
-- @...\/haskoki-\<ver\>\/x\/haskoki-ctl\/\<kind\>\/haskoki-ctl\/haskoki-ctl@.
-- 'Nothing' when the path is not a cabal test-exe path.
ctlBinForTestExe :: FilePath -> Maybe FilePath
ctlBinForTestExe exe = case reverse (splitDirectories exe) of
  (_exename : _bindir : kind : _testname : "t" : pkgdir : rest)
    | "haskoki-" `isPrefixOf` pkgdir ->
        Just (joinPath (reverse rest) </> pkgdir </> "x" </> "haskoki-ctl"
          </> kind </> "haskoki-ctl" </> "haskoki-ctl")
  _ -> Nothing
