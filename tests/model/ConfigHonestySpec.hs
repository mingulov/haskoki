{- | Config-honesty contracts: every known knob is ENFORCED
(validated or behavior-selecting, with a behavior contract test),
refused with an exact error (parseable-but-dishonest values fail
loudly at parse, hence at startup), or CONFIG-NOT-POLICY
(documented reserved, with a doc-claim test proving the doc).

Layout: one group per knob family, review-proposed never-knobs,
dogfood + startup refusal, catalog audit. Startup-NULL pins live
in the engine suite ('FfiAcquireSpec', next to
'caseCryptoEnvGarbage') because
this suite mutates @HASKOKI_CONFIG@ process-wide.
-}
{-# LANGUAGE OverloadedStrings #-}
module ConfigHonestySpec (spec) where

import Control.Exception (IOException, bracket, try)
import qualified Data.ByteString as BS
import qualified Data.ByteString.Char8 as BC8
import Data.List (isInfixOf, isPrefixOf, isSuffixOf, sort, (\\))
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
import Haskoki.CallWork (mkFixtureCallWork)
import Haskoki.FFI.Instance (Instance (..), buildInstance)
import Haskoki.Model (Model (..), addToken, emptyModel, lookupSession)
import Haskoki.Operation (CryptoEffect (..))
import Haskoki.Outcome (EffectRequest (..), PlanResult (..), PreparedCommit (..), Rejection (..), Reservation (..))
import Haskoki.Registry (MechanismId (..))
import Haskoki.Request (FunctionId (..), Request (..))
import Haskoki.Rules (Rules (..))
import Haskoki.Runtime.Config
import Haskoki.Runtime.Async
  ( AsyncWork (..)
  , JobFunction (..)
  , JobRequest (..)
  , StartDeny (..)
  , enableAsyncSession
  , newAsyncTable
  , startFixtureJob
  )
import Haskoki.FFI.Exports (returnCodeToRV)
import Haskoki.Runtime.Control (ControlState, Json (..), dispatchControl, newControlState, bindPrivatePresenceOwner, renderJson)
import Haskoki.Runtime.Events
  ( OverflowPolicy (DropOldest)
  , droppedEvents
  , insertToken
  , newEventQueue
  , newTokenRegistry
  )
import Haskoki.Runtime.Lifecycle (rulesFromConfig)
import Haskoki.Transition (planCall, publishDelta)
import Haskoki.Types (Pkcs11Version (..), ReturnCode (..), SessionId (..), SlotId (..))
import Haskoki.Runtime.Trace (DrainReport (..), TraceEvent (..), drainTracer, droppedTraces, emitTrace)

spec :: TestTree
spec = testGroup "Config honesty"
  [ testGroup "top-level"
    [ testCase "seed: non-default refused" caseSeedRefused
    , testCase "seed: default accepted" caseSeedDefault
    , testCase "schema_version: non-1 refused" caseSchemaRefused
    , testCase "profile: unknown refused" caseProfileRefused
    , testCase "profile: restricted parses" caseProfileRestricted
    , testCase "profile: catalog class Reserved" caseProfileReserved
    , testCase "profile: disclosed as reserved" caseProfileDisclosed
    , testCase "interfaces: bad member refused" caseInterfacesBad
    , testCase "interfaces: empty refused" caseInterfacesEmpty
    , testCase "interfaces: declared set reported" caseInterfacesReported
    , testCase "interfaces: catalog class Reserved" caseInterfacesReserved
    , testCase "interfaces: disclosed as reserved" caseInterfacesDisclosed
    ]
  , testGroup "storage"
    [ testCase "storage.kind: unknown refused" caseStorageKindBad
    , testCase "storage.path: memory-plus-path refused" caseStoragePathMemory
    , testCase "storage.busy_timeout_ms: non-default refused" caseBusyRefused
    , testCase "storage.busy_timeout_ms: default accepted" caseBusyDefault
    , testCase "storage.exclusive_provider_ownership: false refused" caseExclRefused
    , testCase "storage.exclusive_provider_ownership: true accepted" caseExclTrue
    , testCase "storage.allow_env_seams: default false, true accepted" caseAllowEnvSeams
    ]
  , testGroup "engine"
    [ testCase "engine.kind: unknown refused" caseEngineKindBad
    , testCase "engine.kind: catalog class Reserved" caseEngineKindReserved
    , testCase "engine.kind: disclosed as reserved" caseEngineKindDisclosed
    , testCase "engine.allow_synthetic_fallback: true refused" caseFallbackRefused
    , testCase "engine.allow_synthetic_fallback: false accepted" caseFallbackFalse
    , testCase "engine.private_library_context: false refused" casePrivCtxRefused
    , testCase "engine.private_library_context: default is true" casePrivCtxDefault
    , testCase "engine.private_library_context: true accepted" casePrivCtxTrue
    ]
  , testGroup "async"
    [ testCase "async.executor: non-logical refused" caseExecutorBad
    , testCase "async.enabled: false never pends" caseAsyncDisabled
    , testCase "async.enabled: true pends" caseAsyncEnabled
    , testCase "async.pending_polls: counts pending completes" casePendingPolls
    , testCase "async.persist_detached: both values parse (reserved)" casePersistParses
    , testCase "async.persist_detached: disclosed in capabilities" casePersistDisclosed
    ]
  , testGroup "trace"
    [ testCase "trace.enabled: false writes nothing" caseTraceDisabled
    , testCase "trace.path: enabled writes the file" caseTracePath
    , testCase "trace.queue_limit: bounds the queue" caseQueueLimit
    , testCase "trace.redact_secrets: false refused" caseRedactRefused
    , testCase "trace.redact_secrets: true accepted" caseRedactTrue
    , testCase "trace.enabled: override alone writes nothing" caseTraceOverrideWritesNothing
    , testCase "trace.enabled: enabled override writes the override path" caseTraceOverrideWritesPath
    , testCase "trace.enabled: default instance writes no working-dir file" caseTraceDefaultWritesNothing
    ]
  , testGroup "control"
    [ testCase "control.enabled: false refused" caseCtlEnabledRefused
    , testCase "control.enabled: true accepted" caseCtlEnabledTrue
    , testCase "control.max_request_bytes: oversize refused" caseMaxRequest
    , testCase "control.response_budget_bytes: non-65536 refused" caseBudgetRefused
    ]
  , testGroup "fixtures"
    [ testCase "fixtures.set: non-default refused" caseFixSetRefused
    , testCase "fixtures.apply: non-default refused" caseFixApplyRefused
    , testCase "fixtures: defaults accepted" caseFixDefaults
    ]
  , testGroup "limits"
    [ testCase "limits.sessions: tracks enforcement" caseSessionsTrack
    , testCase "limits.jobs: bounds the async table" caseJobsBound
    , testCase "limits.events: bounds the event queue" caseEventsBound
    , testCase "limits: zero refused" caseLimitsZero
    , testCase "limits.reserved: parse (no enforcement)" caseReservedParse
    , testCase "limits.reserved: disclosed in capabilities" caseReservedDisclosed
    ]
  , testGroup "never-knobs"
    [ testCase "seclevel refused as unknown" caseSeclevelUnknown
    , testCase "max-tls refused as unknown" caseMaxTlsUnknown
    , testCase "native-engine knob refused as unknown" caseNativeEngineUnknown
    , testCase "admission section refused as unknown" caseAdmissionUnknown
    , testCase "async.max-queue refused as unknown" caseMaxQueueUnknown
    , testCase "async.waiters refused as unknown" caseWaitersUnknown
    ]
  , testGroup "dogfood"
    [ testCase "dogfood: defaultConfig is honest" caseDogfoodDefault
    , testCase "dogfood: all fixtures honest" caseDogfoodFixtures
    , testCase "refusal: dishonest file fails resolve" caseStartupRefusalResolve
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
  , testGroup "audit"
    [ testCase "key table matches the parser catalog" caseKeyTableMatches
    , testCase "key table: missing key is caught (negative control)" caseKeyTableMissing
    , testCase "key table: wrong class is caught (negative control)" caseKeyTableWrongClass
    , testCase "key table: extra key is caught (negative control)" caseKeyTableExtra
    , testCase "every reserved key is on a reserved-*/template-bounds line" caseReservedOnLines
    , testCase "reserved disclosure: dropped line is caught (negative control)" caseReservedLineMissing
    , testCase "reserved disclosure: dropped limits lines are caught (negative control)" caseReservedLimitsLineMissing
    , testCase "reserved disclosure: dropped top-level lines are caught (negative control)" caseReservedTopLineMissing
    , testCase "every key carries an effective record" caseEffectiveComplete
    , testCase "every reserved key is disclosed in capabilities" caseReservedDisclosedComplete
    , testCase "resource inventory names the open dimensions" caseResourceInventory
    , testCase "catalog names every reserved knob" caseAuditReserved
    , testCase "catalog names every never-knob" caseAuditNeverKnobs
    , testCase "catalog names every refusal rule" caseAuditRefusals
    , testCase "catalog carries the dogfood matrix" caseAuditDogfood
    , testCase "token identity rows state the durable rule" caseIdentityRows
    ]
  ]

-- | 30s backstop for every IO case (no-wedge rule).
withTimeout :: String -> IO a -> IO a
withTimeout what action = do
  mR <- timeout 30000000 action
  case mR of
    Nothing -> assertFailure ("wedge detected: " ++ what) >> error "unreachable"
    Just r -> pure r

fixture :: FilePath -> FilePath
fixture name = "tests/ops/fixtures/" ++ name

-- ---------------------------------------------------------------------------
-- Top-level
-- ---------------------------------------------------------------------------

-- | @seed@ has no reader (repo-wide grep: only 'Config.hs'
-- defines/stores it; nothing selects behavior by it), so any
-- non-default value promises determinism control that does not
-- exist. Previously parsed fine (Right).
caseSeedRefused :: IO ()
caseSeedRefused =
  case parseConfig "schema_version = 1\nseed = 42\n" of
    Left (CfgInvalid msg) -> assertEqual "exact refusal" seedMsg msg
    other -> assertFailure ("non-default seed must be refused, got: " ++ show other)
  where
    seedMsg = "seed is reserved (no determinism seeding reads it yet): the only accepted value is 1234"

caseSeedDefault :: IO ()
caseSeedDefault =
  case parseConfig "schema_version = 1\nseed = 1234\n" of
    Right cfg -> assertEqual "seed default" 1234 (cfgSeed cfg)
    other -> assertFailure ("default seed must parse, got: " ++ show other)

-- | ENFORCED-by-validation: schema_version /= 1 errors.
caseSchemaRefused :: IO ()
caseSchemaRefused =
  case parseConfig "schema_version = 2\n" of
    Left (CfgInvalid msg) ->
      assertEqual "exact refusal" "unsupported schema_version: 2" msg
    other -> assertFailure ("schema_version=2 must be refused, got: " ++ show other)

-- | Reserved but validated: unknown profile errors (reported half
-- is pinned by CtlSpec caseCapabilities "names the profile").
caseProfileRefused :: IO ()
caseProfileRefused =
  case parseConfig "schema_version = 1\nprofile = \"prod\"\n" of
    Left (CfgInvalid msg) ->
      assertEqual "exact refusal" "unknown profile: prod" msg
    other -> assertFailure ("unknown profile must be refused, got: " ++ show other)

-- | The restricted profile value parses (the one selectable
-- value: it refuses demo-PIN seeds and freezes).
caseProfileRestricted :: IO ()
caseProfileRestricted =
  case parseConfig "schema_version = 1\nprofile = \"restricted\"\n" of
    Right cfg -> assertEqual "restricted profile" ProfileRestricted (cfgProfile cfg)
    other -> assertFailure ("restricted must parse, got: " ++ show other)

-- | CONFIG-NOT-POLICY, except the one selectable value: only
-- Ctl reporting reads 'cfgProfile' for every value (the label
-- plus the demo-maximal target mark), while the serving open
-- and the store tools read it for the 'ProfileRestricted'
-- demo-PIN refusal alone (repo-wide audit), so the catalog
-- class stays Reserved, disclosed loudly like the other
-- reserved knobs, with the selectable value named.
caseProfileReserved :: IO ()
caseProfileReserved =
  assertEqual "profile class" (Just Reserved)
    (lookup ("", "profile") configKeyCatalog)

caseProfileDisclosed :: IO ()
caseProfileDisclosed = withTimeout "capabilities run" $ do
  r <- runCtl ["capabilities", "--config", fixture "maximal-demo.toml"]
  assertEqual "exit 0" 0 (ceCode r)
  assertBool "reserved-profile line present" (reservedProfileLine `isInfixOf` ceOut r)
  where
    reservedProfileLine = "reserved-profile: profile reserved (validated label, reported only; only the restricted value selects behavior: demo-PIN seed/freeze refusal)"

-- | Reserved but validated: interfaces must be a non-empty subset
-- of 2.40/3.0/3.1/3.2. Scope note (S2b): the declared set is
-- validated + reported, but no native path gates behavior on it
-- (repo-wide grep: only Ctl reporting reads 'cfgInterfaces');
-- see docs/config-honesty.md.
caseInterfacesBad :: IO ()
caseInterfacesBad =
  case parseConfig "schema_version = 1\ninterfaces = [\"9.9\"]\n" of
    Left (CfgInvalid _) -> pure ()
    other -> assertFailure ("bad interfaces member must be refused, got: " ++ show other)

caseInterfacesEmpty :: IO ()
caseInterfacesEmpty =
  case parseConfig "schema_version = 1\ninterfaces = []\n" of
    Left (CfgInvalid _) -> pure ()
    other -> assertFailure ("empty interfaces must be refused, got: " ++ show other)

caseInterfacesReported :: IO ()
caseInterfacesReported = withTimeout "capabilities run" $ do
  r <- runCtl ["capabilities", "--config", fixture "maximal-demo.toml"]
  assertEqual "exit 0" 0 (ceCode r)
  assertBool "declared set reported"
    ("interfaces: 2.40 3.0 3.1 3.2" `isInfixOf` ceOut r)

-- | CONFIG-NOT-POLICY: no native path gates behavior on the
-- declared set (repo-wide audit: only Ctl reporting reads
-- 'cfgInterfaces'), so the catalog class is Reserved, disclosed
-- loudly like the other reserved knobs.
caseInterfacesReserved :: IO ()
caseInterfacesReserved =
  assertEqual "interfaces class" (Just Reserved)
    (lookup ("", "interfaces") configKeyCatalog)

caseInterfacesDisclosed :: IO ()
caseInterfacesDisclosed = withTimeout "capabilities run" $ do
  r <- runCtl ["capabilities", "--config", fixture "maximal-demo.toml"]
  assertEqual "exit 0" 0 (ceCode r)
  assertBool "reserved-interfaces line present" (reservedInterfacesLine `isInfixOf` ceOut r)
  where
    reservedInterfacesLine = "reserved-interfaces: interfaces reserved (validated subset, reported only; native serves all interfaces regardless)"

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

-- | SQLite opens with a pinned @PRAGMA busy_timeout = 5000@
-- ('Storage.SQLite', no knob read), so any other value is a false
-- tuning promise. Previously parsed fine.
caseBusyRefused :: IO ()
caseBusyRefused =
  case parseConfig (unlines ["schema_version = 1", "[storage]", "busy_timeout_ms = 100"]) of
    Left (CfgInvalid msg) -> assertEqual "exact refusal" busyMsg msg
    other -> assertFailure ("non-default busy_timeout_ms must be refused, got: " ++ show other)
  where
    busyMsg = "storage.busy_timeout_ms is not honored (SQLite opens with the pinned 5000ms busy timeout): the only accepted value is 5000"

caseBusyDefault :: IO ()
caseBusyDefault =
  case parseConfig (unlines ["schema_version = 1", "[storage]", "busy_timeout_ms = 5000"]) of
    Right cfg -> assertEqual "busy default" 5000 (scBusyTimeoutMs (cfgStorage cfg))
    other -> assertFailure ("default busy_timeout_ms must parse, got: " ++ show other)

-- | The store is always single-writer with O_EXCL create
-- ('Storage.SQLite' exclusive flags + the Standard "second open
-- fails loudly" rule), so @false@ promises sharing that never
-- happens. Previously parsed fine.
caseExclRefused :: IO ()
caseExclRefused =
  case parseConfig (unlines ["schema_version = 1", "[storage]", "exclusive_provider_ownership = false"]) of
    Left (CfgInvalid msg) -> assertEqual "exact refusal" exclMsg msg
    other -> assertFailure ("exclusive=false must be refused, got: " ++ show other)
  where
    exclMsg = "storage.exclusive_provider_ownership=false is not supported (the store is always single-writer with O_EXCL create): must be true"

caseExclTrue :: IO ()
caseExclTrue =
  case parseConfig (unlines ["schema_version = 1", "[storage]", "exclusive_provider_ownership = true"]) of
    Right cfg -> assertEqual "exclusive true" True (scExclusiveOwnership (cfgStorage cfg))
    other -> assertFailure ("exclusive=true must parse, got: " ++ show other)

-- | Env seams default off: absent key parses to False (opens ignore
-- the environment). Explicit @true@ opts in and parses.
caseAllowEnvSeams :: IO ()
caseAllowEnvSeams = do
  assertEqual "defaultConfig allow_env_seams" False (scAllowEnvSeams (cfgStorage defaultConfig))
  case parseConfig (unlines ["schema_version = 1"]) of
    Right cfg -> assertEqual "allow_env_seams default" False (scAllowEnvSeams (cfgStorage cfg))
    other -> assertFailure ("minimal config must parse, got: " ++ show other)
  case parseConfig (unlines ["schema_version = 1", "[storage]", "allow_env_seams = true"]) of
    Right cfg -> assertEqual "allow_env_seams true" True (scAllowEnvSeams (cfgStorage cfg))
    other -> assertFailure ("allow_env_seams=true must parse, got: " ++ show other)

-- ---------------------------------------------------------------------------
-- Engine (knobs + never-knobs)
-- ---------------------------------------------------------------------------

-- | Reserved but validated: kind validates + observably selects
-- the reported active catalog (CtlSpec caseCapabilities).
-- Headline answer (S2a): NOTHING routes native backends by
-- engine.kind - all four native opens bind @BackendEnv OpenSSL4@
-- ('Standard.hs' engine-policy doc, CtlSpec caseNativeScope);
-- kind describes the configured engine only, disclosed by the
-- native-engine report line.
caseEngineKindBad :: IO ()
caseEngineKindBad =
  case parseConfig (unlines ["schema_version = 1", "[engine]", "kind = \"boringssl\""]) of
    Left (CfgInvalid msg) ->
      assertEqual "exact refusal" "unknown engine.kind: boringssl" msg
    other -> assertFailure ("unknown engine.kind must be refused, got: " ++ show other)

-- | CONFIG-NOT-POLICY: nothing routes native backends by
-- engine.kind (repo-wide audit: only Ctl reporting reads
-- 'ecKind', for the reported catalog plus the engine line; all
-- four native opens bind BackendEnv OpenSSL4 regardless), so the
-- catalog class is Reserved, disclosed loudly like the other
-- reserved knobs.
caseEngineKindReserved :: IO ()
caseEngineKindReserved =
  assertEqual "engine.kind class" (Just Reserved)
    (lookup ("engine", "kind") configKeyCatalog)

caseEngineKindDisclosed :: IO ()
caseEngineKindDisclosed = withTimeout "capabilities run" $ do
  r <- runCtl ["capabilities", "--config", fixture "maximal-demo.toml"]
  assertEqual "exit 0" 0 (ceCode r)
  assertBool "reserved-engine line present" (reservedEngineLine `isInfixOf` ceOut r)
  where
    reservedEngineLine = "reserved-engine: engine.kind reserved (validated selector, reported catalog only; native always binds OpenSSL4)"

-- | No synthetic-fallback logic exists on any path (repo-wide
-- grep: the accessor is never read), so @true@ promises a crypto
-- fallback that cannot happen. Previously parsed fine.
caseFallbackRefused :: IO ()
caseFallbackRefused =
  case parseConfig (unlines ["schema_version = 1", "[engine]", "allow_synthetic_fallback = true"]) of
    Left (CfgInvalid msg) -> assertEqual "exact refusal" fallbackMsg msg
    other -> assertFailure ("fallback=true must be refused, got: " ++ show other)
  where
    fallbackMsg = "engine.allow_synthetic_fallback=true is not supported (no synthetic fallback exists on any path): must be false"

caseFallbackFalse :: IO ()
caseFallbackFalse =
  case parseConfig (unlines ["schema_version = 1", "[engine]", "allow_synthetic_fallback = false"]) of
    Right cfg -> assertEqual "fallback false" False (ecAllowSyntheticFallback (cfgEngine cfg))
    other -> assertFailure ("fallback=false must parse, got: " ++ show other)

-- | Native OpenSSL4 paths ALWAYS open a private OSSL_LIB_CTX
-- ('OpenSSL4.hs': one private libctx per 'BackendEnv'), so @false@
-- promises a shared context that never happens - and the old
-- default (@False@) was the dishonest value. The default is now
-- @True@ and @false@ is refused. Previously parsed fine (both).
casePrivCtxRefused :: IO ()
casePrivCtxRefused =
  case parseConfig (unlines ["schema_version = 1", "[engine]", "private_library_context = false"]) of
    Left (CfgInvalid msg) -> assertEqual "exact refusal" privMsg msg
    other -> assertFailure ("private_library_context=false must be refused, got: " ++ show other)
  where
    privMsg = "engine.private_library_context=false is not supported (native OpenSSL4 paths always open a private OSSL_LIB_CTX): must be true"

casePrivCtxDefault :: IO ()
casePrivCtxDefault =
  assertEqual "default is private" True (ecPrivateLibraryContext (cfgEngine defaultConfig))

casePrivCtxTrue :: IO ()
casePrivCtxTrue =
  case parseConfig (unlines ["schema_version = 1", "[engine]", "private_library_context = true"]) of
    Right cfg -> assertEqual "private true" True (ecPrivateLibraryContext (cfgEngine cfg))
    other -> assertFailure ("private_library_context=true must parse, got: " ++ show other)

-- ---------------------------------------------------------------------------
-- Async
-- ---------------------------------------------------------------------------

-- | ENFORCED-by-validation: only the logical executor exists.
caseExecutorBad :: IO ()
caseExecutorBad = mapM_ refusal ["[async]", "[scenario.async]"]
  where
    refusal header =
      case parseConfig (unlines ["schema_version = 1", header, "executor = \"threads\""]) of
        Left (CfgInvalid msg) ->
          assertEqual ("exact refusal (" ++ header ++ ")") "scenario.async.executor must be \"logical\": threads" msg
        other -> assertFailure ("non-logical executor must be refused, got: " ++ show other)

-- | Temp config + temp scenario runners (unique tag per case; the
-- scenario path mirrors SimBridgeSpec, the config is minimal).
runTempAsync :: String -> Bool -> Int -> Int -> IO CtlExit
runTempAsync tag enabled polls completes = withTimeout ("scenario " ++ tag) $ withPrivateDir $ \tmp ->
  bracket (writeTemp tmp (tag ++ ".toml") cfg) removeFile $ \cfgPath ->
    bracket (writeTemp tmp (tag ++ ".json") scn) removeFile $ \scnPath ->
      runCtl ["scenario", "run", "--config", cfgPath, "--scenario", scnPath]
  where
    cfg = unlines
      [ "schema_version = 1"
      , "[async]"
      , "enabled = " ++ (if enabled then "true" else "false")
      , "pending_polls = " ++ show polls
      ]
    scn = BC8.unpack (renderJson (JObj [("name", JStr ("honesty-" ++ tag)), ("steps", JArr steps)]))
    steps =
      [ step "initialize" []
      , step "fixture.load" []
      , step "session.open"
          [ ("token", JStr "haskoki-demo"), ("read_write", JBool True)
          , ("asynchronous", JBool True)
          ]
      , step "session.login" [("session", JStr "s1")
          , ("role", JStr "USER"), ("pin", JStr "1234")]
      , step "sign.init" [("session", JStr "s1")
          , ("fixture_key", JStr "demo-signing-key")
          , ("mechanism", JStr "CKM_RSA_PKCS")]
      , step "sign" [("session", JStr "s1")
          , ("data_base64", JStr "eA=="), ("output_capacity", JNum 256)]
      ]
      ++ replicate completes (step "async.complete" [("session", JStr "s1"), ("function", JStr "C_Sign")])
    step action args = JObj [("action", JStr action), ("arguments", JObj args)]
    writeTemp dir name content = do
      let path = dir </> ("haskoki-" ++ name)
      writeFile path content
      pure path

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

pendingLines :: String -> [String]
pendingLines out = [ln | ln <- lines out, "CKR_PENDING" `isInfixOf` ln]

-- | ENFORCED: enabled=false never pends, even in an async session
-- ('Ctl.hs' wantPending). Scope note: the scenario runner reads
-- these knobs; native async paths do not consult them
-- (repo-wide grep); see docs/config-honesty.md.
caseAsyncDisabled :: IO ()
caseAsyncDisabled = do
  r <- runTempAsync "async-off" False 2 3
  assertEqual ("run exit 0: " ++ ceErr r) 0 (ceCode r)
  assertEqual "nothing pends" [] (pendingLines (ceOut r))

caseAsyncEnabled :: IO ()
caseAsyncEnabled = do
  r <- runTempAsync "async-on" True 2 3
  assertEqual ("run exit 0: " ++ ceErr r) 0 (ceCode r)
  assertEqual "sign + 2 completes pend" 3 (length (pendingLines (ceOut r)))

-- | ENFORCED: pending_polls counts the PENDING completes (polls+1
-- PENDING lines: the sign plus each complete).
casePendingPolls :: IO ()
casePendingPolls = do
  r <- runTempAsync "async-polls" True 5 7
  assertEqual ("run exit 0: " ++ ceErr r) 0 (ceCode r)
  assertEqual "sign + 5 completes pend" 6 (length (pendingLines (ceOut r)))

-- | CONFIG-NOT-POLICY: detached records always commit to the store
-- ('Detached/Detach.hs' detach path, unconditional 'storeCommit';
-- durability follows storage.kind), so the knob selects nothing -
-- but both values stay parseable (fixtures use both) with a loud
-- capabilities disclosure (reserved-knob shape).
casePersistParses :: IO ()
casePersistParses = do
  case parseConfig (unlines ["schema_version = 1", "[async]", "persist_detached = true"]) of
    Right _ -> pure ()
    other -> assertFailure ("persist=true must parse, got: " ++ show other)
  case parseConfig (unlines ["schema_version = 1", "[async]", "persist_detached = false"]) of
    Right _ -> pure ()
    other -> assertFailure ("persist=false must parse, got: " ++ show other)

casePersistDisclosed :: IO ()
casePersistDisclosed = withTimeout "capabilities run" $ do
  r <- runCtl ["capabilities", "--config", fixture "maximal-demo.toml"]
  assertEqual "exit 0" 0 (ceCode r)
  assertBool "reserved-async line present" (reservedAsyncLine `isInfixOf` ceOut r)
  where
    reservedAsyncLine = "reserved-async: persist_detached reserved (detached records always commit to the store; durability follows storage.kind, no knob effect)"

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
        { cfgLimits = (cfgLimits defaultConfig) { limEvents = 8, limJobs = 8 }
        , cfgTrace = (cfgTrace defaultConfig) { tcQueueLimit = 1 }
        }
  inst <- buildInstance small
  mapM_ (\_ -> emitTrace (instTracer inst) honestyEvent 0) [1 .. 9 :: Int]
  drops <- droppedTraces (instTracer inst)
  assertEqual "9 emits over bound 8 drop 1" 1 drops
  inst2 <- buildInstance defaultConfig
  mapM_ (\_ -> emitTrace (instTracer inst2) honestyEvent 0) [1 .. 9 :: Int]
  drops2 <- droppedTraces (instTracer inst2)
  assertEqual "9 emits under 4096 drop 0" 0 drops2

-- | Redaction is unconditional (the renderer + 'Show'
-- instances always redact; no knob read), so @false@ promises
-- visible secrets that never appear. Previously parsed fine.
caseRedactRefused :: IO ()
caseRedactRefused =
  case parseConfig (unlines ["schema_version = 1", "[trace]", "redact_secrets = false"]) of
    Left (CfgInvalid msg) -> assertEqual "exact refusal" redactMsg msg
    other -> assertFailure ("redact=false must be refused, got: " ++ show other)
  where
    redactMsg = "trace.redact_secrets=false is not supported (secrets are always redacted): must be true"

caseRedactTrue :: IO ()
caseRedactTrue =
  case parseConfig (unlines ["schema_version = 1", "[trace]", "redact_secrets = true"]) of
    Right cfg -> assertEqual "redact true" True (tcRedactSecrets (cfgTrace cfg))
    other -> assertFailure ("redact=true must parse, got: " ++ show other)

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
-- Control
-- ---------------------------------------------------------------------------

-- | The control plane is always on (nothing reads
-- 'ccEnabled'; dispatch has no disabled arm), so @false@ promises
-- a closed control plane that stays open. Previously parsed fine.
caseCtlEnabledRefused :: IO ()
caseCtlEnabledRefused =
  case parseConfig (unlines ["schema_version = 1", "[control]", "enabled = false"]) of
    Left (CfgInvalid msg) -> assertEqual "exact refusal" ctlMsg msg
    other -> assertFailure ("control.enabled=false must be refused, got: " ++ show other)
  where
    ctlMsg = "control.enabled=false is not supported (the control plane is always on): must be true"

caseCtlEnabledTrue :: IO ()
caseCtlEnabledTrue =
  case parseConfig (unlines ["schema_version = 1", "[control]", "enabled = true"]) of
    Right cfg -> assertEqual "control on" True (ccEnabled (cfgControl cfg))
    other -> assertFailure ("control.enabled=true must parse, got: " ++ show other)

mkCtlState :: Config -> IO ControlState
mkCtlState cfg = withTimeout "control state" $ do
  eq <- newEventQueue 64 DropOldest
  at <- newAsyncTable 16
  reg <- newTokenRegistry eq at
  st <- newControlState cfg reg at False False
  bindPrivatePresenceOwner st reg
  pure st

-- | ENFORCED: requests past max_request_bytes refuse with
-- request_too_large ('dispatchControl'); smaller ones execute.
-- (@test_enabled@ enforcement is pinned by ControlSpec
-- caseTestGate + SimBridgeSpec caseVerbsGated.)
caseMaxRequest :: IO ()
caseMaxRequest = withTimeout "max request" $ do
  let tiny = defaultConfig
        { cfgControl = (cfgControl defaultConfig) { ccMaxRequestBytes = 64 } }
  st <- mkCtlState tiny
  let big = BC8.pack ("{\"schema_version\":1,\"command\":\"status\",\"arguments\":{},\"pad\":\"" ++ replicate 200 'x' ++ "\"}")
      small = BC8.pack "{\"schema_version\":1,\"command\":\"status\",\"arguments\":{}}"
  (codeBig, bodyBig, _) <- dispatchControl st big (Just 65536)
  assertEqual "oversize code" (fromIntegral (returnCodeToRV CKR_ARGUMENTS_BAD)) codeBig
  assertBool "oversize named" ("request_too_large" `isInfixOf` BC8.unpack bodyBig)
  (codeSmall, _, _) <- dispatchControl st small (Just 65536)
  assertEqual "small executes" (fromIntegral (returnCodeToRV CKR_OK)) codeSmall

-- | ENFORCED-by-validation: the section 5.1 budget is fixed at 65536.
caseBudgetRefused :: IO ()
caseBudgetRefused =
  case parseConfig (unlines ["schema_version = 1", "[control]", "response_budget_bytes = 100"]) of
    Left (CfgInvalid msg) ->
      assertEqual "exact refusal" "control.response_budget_bytes is fixed at 65536 by the section 5.1 protocol" msg
    other -> assertFailure ("non-65536 budget must be refused, got: " ++ show other)

-- ---------------------------------------------------------------------------
-- Fixtures
-- ---------------------------------------------------------------------------

-- | No fixture application reads these knobs (repo-wide grep:
-- only defaults + fixtures mention the values), so only the
-- documented placeholders are accepted. Previously parsed fine (both).
caseFixSetRefused :: IO ()
caseFixSetRefused =
  case parseConfig (unlines ["schema_version = 1", "[fixtures]", "set = \"full-demo\""]) of
    Left (CfgInvalid msg) -> assertEqual "exact refusal" fixSetMsg msg
    other -> assertFailure ("non-default fixtures.set must be refused, got: " ++ show other)
  where
    fixSetMsg = "fixtures.set is reserved (no fixture application reads it yet): the only accepted value is \"minimal-demo\""

caseFixApplyRefused :: IO ()
caseFixApplyRefused =
  case parseConfig (unlines ["schema_version = 1", "[fixtures]", "apply = \"always\""]) of
    Left (CfgInvalid msg) -> assertEqual "exact refusal" fixApplyMsg msg
    other -> assertFailure ("non-default fixtures.apply must be refused, got: " ++ show other)
  where
    fixApplyMsg = "fixtures.apply is reserved (no fixture application reads it yet): the only accepted value is \"new-store-only\""

caseFixDefaults :: IO ()
caseFixDefaults =
  case parseConfig (unlines ["schema_version = 1", "[fixtures]", "set = \"minimal-demo\"", "apply = \"new-store-only\""]) of
    Right cfg -> do
      assertEqual "set default" "minimal-demo" (fcSet (cfgFixtures cfg))
      assertEqual "apply default" "new-store-only" (fcApply (cfgFixtures cfg))
    other -> assertFailure ("fixture defaults must parse, got: " ++ show other)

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

honestySignRequest :: SessionId -> Int -> JobRequest
honestySignRequest sid ticks = JobRequest
  { jrSession = sid
  , jrFunction = JobSign
  , jrWork = WorkCall (mkFixtureCallWork sid
      (Reservation "jobs-test" [] Nothing Nothing)
      (EffectCrypto (FxSign (MechanismId 0x251) Nothing BC8.empty "hello")))
  , jrTicks = ticks
  , jrCapacity = 64
  }

-- | ENFORCED: limits.jobs sizes the async table (9th submit over a
-- bound-8 table refuses with StartOverCapacity).
caseJobsBound :: IO ()
caseJobsBound = withTimeout "jobs bound" $ do
  let cfg = defaultConfig { cfgLimits = (cfgLimits defaultConfig) { limJobs = 8 } }
  inst <- buildInstance cfg
  let table = instAsync inst
      sid = SessionId 7
  enableAsyncSession table sid
  results <- mapM (\_ -> startFixtureJob table (honestySignRequest sid 2)) [1 .. 9 :: Int]
  let oks = [j | Right j <- results]
  assertEqual "8 submits accepted" 8 (length oks)
  case reverse results of
    Left StartOverCapacity : _ -> pure ()
    other : _ -> assertFailure ("9th submit must refuse over-capacity, got: " ++ show other)
    [] -> assertFailure "9 submits expected, got none"

-- | PRIVATE FIFO evidence only (not serving capacity): limits.events sizes the slot-event queue (9 arrivals
-- over a bound-8 queue drop exactly 1).
caseEventsBound :: IO ()
caseEventsBound = withTimeout "events bound" $ do
  let cfg = defaultConfig { cfgLimits = (cfgLimits defaultConfig) { limEvents = 8 } }
  inst <- buildInstance cfg
  mapM_ (\i -> insertToken (instRegistry inst) (SlotId i)) [1 .. 9 :: Int]
  drops <- droppedEvents (instEvents inst)
  assertEqual "private FIFO: 9 arrivals over bound 8 drop 1" 1 drops

-- | ENFORCED-by-validation: every [limits] value must be >= 1.
caseLimitsZero :: IO ()
caseLimitsZero =
  case parseConfig (unlines ["schema_version = 1", "[limits]", "slots = 0"]) of
    Left (CfgInvalid msg) ->
      assertEqual "exact refusal" "all [limits] values must be >= 1" msg
    other -> assertFailure ("zero limit must be refused, got: " ++ show other)

-- | CONFIG-NOT-POLICY (found items): transcript_bytes,
-- aggregate_payload_bytes and attribute_depth have no reader and
-- no dedicated disclosure line - same treatment as the
-- reserved knobs: parse + validate + report, disclosed reserved
-- (never silently ignored again).
caseReservedParse :: IO ()
caseReservedParse =
  case parseConfig (unlines ["schema_version = 1", "[limits]"
                            , "transcript_bytes = 11", "aggregate_payload_bytes = 12", "attribute_depth = 3"]) of
    Right cfg -> do
      assertEqual "transcript" 11 (limTranscriptBytes (cfgLimits cfg))
      assertEqual "aggregate" 12 (limAggregatePayloadBytes (cfgLimits cfg))
      assertEqual "depth" 3 (limAttributeDepth (cfgLimits cfg))
    other -> assertFailure ("reserved limits must parse, got: " ++ show other)

caseReservedDisclosed :: IO ()
caseReservedDisclosed = withTimeout "capabilities run" $ do
  r <- runCtl ["capabilities", "--config", fixture "maximal-demo.toml"]
  assertEqual "exit 0" 0 (ceCode r)
  assertBool "reserved-limits line present" (reservedLimitsLine `isInfixOf` ceOut r)
  where
    reservedLimitsLine = "reserved-limits: transcript_bytes/aggregate_payload_bytes/attribute_depth reserved (parse+report, no enforcement effect; buffer_bytes/attribute_entries: see template-bounds)"

-- ---------------------------------------------------------------------------
-- Never-knobs (S2a + S2c): review-proposed names with no config
-- surface. Each must reject as unknown (never silently ignored);
-- docs/config-honesty.md lists them as explicitly non-config.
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
-- Dogfood + startup refusal
-- ---------------------------------------------------------------------------

-- | Every refusal-prone knob of 'defaultConfig' sits on its honest
-- value (regression pin: a default flipped back to a dishonest
-- value fails here, not silently in production).
caseDogfoodDefault :: IO ()
caseDogfoodDefault = do
  let cfg = defaultConfig
  assertEqual "seed" 1234 (cfgSeed cfg)
  assertEqual "busy" 5000 (scBusyTimeoutMs (cfgStorage cfg))
  assertEqual "exclusive" True (scExclusiveOwnership (cfgStorage cfg))
  assertBool "memory has no path" (scPath (cfgStorage cfg) == Nothing)
  assertEqual "no fallback" False (ecAllowSyntheticFallback (cfgEngine cfg))
  assertEqual "private libctx" True (ecPrivateLibraryContext (cfgEngine cfg))
  assertEqual "redact" True (tcRedactSecrets (cfgTrace cfg))
  assertEqual "control on" True (ccEnabled (cfgControl cfg))
  assertEqual "fixture set" "minimal-demo" (fcSet (cfgFixtures cfg))
  assertEqual "fixture apply" "new-store-only" (fcApply (cfgFixtures cfg))

-- | All six shipped fixtures satisfy the honesty rules (parse under
-- the refusing parser); zero exemptions.
caseDogfoodFixtures :: IO ()
caseDogfoodFixtures = withTimeout "fixture dogfood" $ do
  results <- mapM loadConfigFile fixtures
  case sequence results of
    Left err -> assertFailure ("all fixtures must be honest: " ++ show err)
    Right cfgs -> do
      assertEqual "six fixtures" 6 (length cfgs)
      -- The reserved knobs keep their disclosed values (maximal sets
      -- persist=true, real-crypto sets persist=false + private
      -- libctx=true): both parse, both disclosed.
      case cfgs of
        maximal : _ -> assertEqual "maximal persist" True (acPersistDetached (cfgAsync maximal))
        [] -> assertFailure "six fixtures expected, got none"
  where
    fixtures =
      [ fixture "maximal-demo.toml", fixture "persistent-demo.toml"
      , fixture "real-crypto.toml", fixture "small-limits.toml"
      , fixture "sim-demo.toml", fixture "multi-token.toml"
      ]

dishonestToml :: String
dishonestToml = unlines
  [ "schema_version = 1"
  , "profile = \"demo-maximal\""
  , "[control]"
  , "enabled = false"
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
    ctlMsg = "control.enabled=false is not supported (the control plane is always on): must be true"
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
    assertBool "names the knob" ("control.enabled" `isInfixOf` (ceOut r ++ ceErr r))
  where
    writeTempDishonest dir name = do
      let path = dir </> name
      writeFile path dishonestToml
      pure path

-- ---------------------------------------------------------------------------
-- Catalog audit: docs/config-honesty.md is complete 1:1 against
-- the knob table - every reserved knob, every never-knob, every
-- refusal rule, and the dogfood matrix must be named there.
-- ---------------------------------------------------------------------------

honestyCatalog :: IO String
honestyCatalog = withTimeout "read catalog" (readFile "docs/config-honesty.md")

caseAuditReserved :: IO ()
caseAuditReserved = do
  doc <- honestyCatalog
  mapM_ (\k -> assertBool ("reserved named: " ++ k) (k `isInfixOf` doc))
    [ "buffer_bytes", "attribute_entries"
    , "transcript_bytes", "aggregate_payload_bytes", "attribute_depth"
    , "persist_detached", "template-bounds"
    , "reserved-profile", "reserved-interfaces", "reserved-engine"
    ]

caseAuditNeverKnobs :: IO ()
caseAuditNeverKnobs = do
  doc <- honestyCatalog
  mapM_ (\k -> assertBool ("never-knob named: " ++ k) (k `isInfixOf` doc))
    [ "seclevel", "max-tls", "native-engine"
    , "admission", "max-queue", "waiters"
    ]

caseAuditRefusals :: IO ()
caseAuditRefusals = do
  doc <- honestyCatalog
  mapM_ (\k -> assertBool ("refusal named: " ++ k) (k `isInfixOf` doc))
    [ "seed", "storage.path", "busy_timeout_ms"
    , "exclusive_provider_ownership", "allow_synthetic_fallback"
    , "private_library_context", "redact_secrets", "control.enabled"
    , "fixtures.set", "fixtures.apply"
    ]

caseAuditDogfood :: IO ()
caseAuditDogfood = do
  doc <- honestyCatalog
  mapM_ (\k -> assertBool ("dogfood named: " ++ k) (k `isInfixOf` doc))
    [ "maximal-demo.toml", "persistent-demo.toml", "real-crypto.toml"
    , "small-limits.toml", "sim-demo.toml", "multi-token.toml"
    , "defaultConfig"
    ]

-- ---------------------------------------------------------------------------
-- Mechanical comparison: documented key table vs the parser catalog
-- ---------------------------------------------------------------------------

classToken :: KeyClass -> String
classToken Enforced = "E"
classToken Refused = "R"
classToken EnforcedRefused = "E/R"
classToken Reserved = "D"

dotted :: TomlKey -> String
dotted ("", k) = k
dotted (sec, k) = sec ++ "." ++ k

-- | Rows of the "Accepted settings" table: @| `key` | CLASS | ...@.
docKeyRows :: String -> [(String, String)]
docKeyRows doc = concatMap row (lines section)
  where
    afterHead = drop 1 (dropWhile (not . ("## Accepted settings" `isPrefixOf`)) (lines doc))
    section = unlines (takeWhile (not . ("## " `isPrefixOf`)) afterHead)
    row ln = case splitCells ln of
      (kc : cc : _)
        | ('`' : k) <- kc, not (null k), last k == '`'
        , cc `elem` ["E", "R", "E/R", "D"] -> [(init k, cc)]
      _ -> []
    splitCells ln = case ln of
      ('|' : rest) -> map trimSp (splitBar rest)
      _ -> []
    splitBar str = case break (== '|') str of
      (c, []) -> [c]
      (c, _ : more) -> c : splitBar more
    trimSp = reverse . dropWhile (== ' ') . reverse . dropWhile (== ' ')

-- | Empty when the table and the catalog are set-equal with equal class.
compareKeyTable :: String -> [String]
compareKeyTable doc =
  [ "documented but not in parser: " ++ k | k <- docKeys \\ catKeys ]
  ++ [ "in parser but not documented: " ++ k | k <- catKeys \\ docKeys ]
  ++ [ "duplicate documented key: " ++ k | k <- docKeys \\ uniq docKeys ]
  ++ [ "class mismatch for " ++ k ++ ": doc " ++ c ++ ", parser " ++ classToken pc
     | (k, c) <- rows, Just pc <- [lookup k cat], classToken pc /= c ]
  where
    rows = docRows
    docRows = docKeyRows doc
    docKeys = sort (map fst docRows)
    cat = [ (dotted k, c) | (k, c) <- configKeyCatalog ]
    catKeys = sort (map fst cat)
    uniq = foldr (\x acc -> if x `elem` acc then acc else x : acc) []

caseKeyTableMatches :: IO ()
caseKeyTableMatches = do
  doc <- honestyCatalog
  assertEqual "50 catalog keys" 50 (length configKeyCatalog)
  assertEqual "doc table vs parser catalog" [] (compareKeyTable doc)

dropRow :: String -> String -> String
dropRow key = unlines . filter (not . (("| `" ++ key ++ "` |") `isPrefixOf`)) . lines

caseKeyTableMissing :: IO ()
caseKeyTableMissing = do
  doc <- honestyCatalog
  assertEqual "scratch doc without tokens.token_ids"
    ["in parser but not documented: tokens.token_ids"]
    (compareKeyTable (dropRow "tokens.token_ids" doc))

caseKeyTableWrongClass :: IO ()
caseKeyTableWrongClass = do
  doc <- honestyCatalog
  let from = "| `limits.attribute_depth` | D |" :: String
      to = "| `limits.attribute_depth` | E |" :: String
      mutate ln
        | from `isPrefixOf` ln = to ++ drop (length from) ln
        | otherwise = ln
  assertEqual "scratch doc with a flipped class"
    ["class mismatch for limits.attribute_depth: doc E, parser D"]
    (compareKeyTable (unlines (map mutate (lines doc))))

caseKeyTableExtra :: IO ()
caseKeyTableExtra = do
  doc <- honestyCatalog
  let extra = "| `trace.level` | E | invented | none |"
      ls = lines doc
      (pre, post) = break ("| `trace.enabled`" `isPrefixOf`) ls
  assertEqual "scratch doc with an invented key"
    ["documented but not in parser: trace.level"]
    (compareKeyTable (unlines (pre ++ [extra] ++ post)))

-- | Lines of the capabilities report that disclose reserved knobs.
reservedLines :: String -> [String]
reservedLines out =
  [ ln | ln <- lines out
       , "reserved-" `isPrefixOf` ln || "template-bounds" `isPrefixOf` ln ]

-- | Reserved (class D) keys whose bare name appears on no such line.
undisclosedReserved :: String -> [String]
undisclosedReserved out =
  [ dotted k | (k@(_, leaf), Reserved) <- configKeyCatalog
             , not (any (leaf `isInfixOf`) (reservedLines out)) ]

caseReservedOnLines :: IO ()
caseReservedOnLines = withTimeout "capabilities run" $ do
  r <- runCtl ["capabilities", "--config", fixture "maximal-demo.toml"]
  assertEqual "reserved keys in the catalog" 10
    (length [ () | (_, Reserved) <- configKeyCatalog ])
  assertEqual "undisclosed reserved keys" [] (undisclosedReserved (ceOut r))

caseReservedLineMissing :: IO ()
caseReservedLineMissing = withTimeout "capabilities run" $ do
  r <- runCtl ["capabilities", "--config", fixture "maximal-demo.toml"]
  let without = unlines (filter (not . ("reserved-async" `isPrefixOf`)) (lines (ceOut r)))
  assertEqual "capabilities without the reserved-async line"
    ["async.persist_detached", "scenario.async.persist_detached"] (undisclosedReserved without)

-- ---------------------------------------------------------------------------
-- Effective inventory: every catalog key carries a non-empty Effective
-- record, every reserved key is named by a capabilities disclosure line,
-- and the resource section names the open dimensions.
-- ---------------------------------------------------------------------------

-- | Effective cells of the "Accepted settings" table: @| `key` | CLASS | ... | Effective |@.
docEffectiveCells :: String -> [(String, String)]
docEffectiveCells doc = concatMap row (lines section)
  where
    afterHead = drop 1 (dropWhile (not . ("## Accepted settings" `isPrefixOf`)) (lines doc))
    section = unlines (takeWhile (not . ("## " `isPrefixOf`)) afterHead)
    row ln = case splitCells ln of
      (kc : cc : _ : _ : eff : _)
        | ('`' : k) <- kc, not (null k), last k == '`'
        , cc `elem` ["E", "R", "E/R", "D"] -> [(init k, eff)]
      _ -> []
    splitCells ln = case ln of
      ('|' : rest) -> map trimSp (splitBar rest)
      _ -> []
    splitBar str = case break (== '|') str of
      (c, []) -> [c]
      (c, _ : more) -> c : splitBar more
    trimSp = reverse . dropWhile (== ' ') . reverse . dropWhile (== ' ')

caseEffectiveComplete :: IO ()
caseEffectiveComplete = do
  doc <- honestyCatalog
  let cells = docEffectiveCells doc
      catKeys = sort [dotted k | (k, _) <- configKeyCatalog]
  assertEqual "every key carries a non-empty effective record" []
    ([k | k <- catKeys, k `notElem` map fst cells]
     ++ [k | (k, v) <- cells, null v])

caseReservedDisclosedComplete :: IO ()
caseReservedDisclosedComplete = withTimeout "capabilities run" $ do
  r <- runCtl ["capabilities", "--config", fixture "real-crypto.toml"]
  assertEqual "exit 0" 0 (ceCode r)
  assertEqual "every reserved key named by a disclosure line" []
    (undisclosedReserved (ceOut r))

-- | Negative control for the limits leaves: dropping the
-- @reserved-limits@ line must surface the three unbounded leaves,
-- and dropping both limits disclosure lines must surface all five,
-- so the disclosure check cannot pass on a report that lost them.
caseReservedLimitsLineMissing :: IO ()
caseReservedLimitsLineMissing = withTimeout "capabilities run" $ do
  r <- runCtl ["capabilities", "--config", fixture "real-crypto.toml"]
  let out = ceOut r
      without tags = unlines
        [ ln | ln <- lines out
             , not (any (`isPrefixOf` ln) tags) ]
  assertEqual "capabilities without the reserved-limits line"
    (sort ["limits.transcript_bytes", "limits.aggregate_payload_bytes"
          , "limits.attribute_depth"])
    (sort (undisclosedReserved (without ["reserved-limits"])))
  assertEqual "capabilities without both limits disclosure lines"
    (sort ["limits.buffer_bytes", "limits.transcript_bytes"
          , "limits.aggregate_payload_bytes", "limits.attribute_entries"
          , "limits.attribute_depth"])
    (sort (undisclosedReserved (without ["reserved-limits", "template-bounds"])))

-- | Negative control for the reserved top-level/engine leaves:
-- dropping the three new disclosure lines (plus reserved-async,
-- whose storage.kind mention also covers the "kind" leaf) must
-- surface exactly profile, interfaces, engine.kind and both
-- persist_detached spellings.
caseReservedTopLineMissing :: IO ()
caseReservedTopLineMissing = withTimeout "capabilities run" $ do
  r <- runCtl ["capabilities", "--config", fixture "real-crypto.toml"]
  let without tags = unlines
        [ ln | ln <- lines (ceOut r)
             , not (any (`isPrefixOf` ln) tags) ]
  assertEqual "capabilities without the new disclosure lines"
    (sort ["async.persist_detached", "scenario.async.persist_detached"
          , "engine.kind", "interfaces", "profile"])
    (sort (undisclosedReserved
            (without ["reserved-async", "reserved-profile"
                     , "reserved-interfaces", "reserved-engine"])))

caseResourceInventory :: IO ()
caseResourceInventory = do
  doc <- honestyCatalog
  assertBool "resource section present"
    ("## Resource bounds and aggregate costs" `isInfixOf` doc)
  -- Scoped to the section body: the dimension names also occur in
  -- the settings table, so whole-document matching is vacuous.
  let section = sectionBody "## Resource bounds and aggregate costs" doc
  mapM_ (\dim -> assertBool ("open dimension named: " ++ dim) (dim `isInfixOf` section))
    ["limits.transcript_bytes", "limits.aggregate_payload_bytes"
    , "limits.attribute_depth", "R32", "A44"]
  mapM_ (\ref -> assertBool ("measurement outcome named: " ++ ref) (ref `isInfixOf` section))
    ["buffered-updates", "appendBuffered"]

-- | The body of a @## @ section: the lines after its heading up to
-- the next @## @ heading or the end of the document.
sectionBody :: String -> String -> String
sectionBody heading doc =
  unlines (takeWhile (not . isSection) (drop 1 (dropWhile (/= heading) (lines doc))))
  where isSection ln = "## " `isPrefixOf` ln

-- | The identity rows state the durable rule against the landed
-- storage truth: the serial is the 16-character TokenId, and
-- config PINs only seed fresh stores.
caseIdentityRows :: IO ()
caseIdentityRows = do
  doc <- honestyCatalog
  assertBool "token_ids row states the durable serial rule"
    ("serial is the 16-character TokenId" `isInfixOf` doc)
  assertBool "PIN authority states durable-first"
    ("durable credentials win" `isInfixOf` doc)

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

-- A UTF-8 label behaves the same in every locale: here the slot-0
-- anchor fails (the label is not haskoki-demo), so both locales
-- answer the same typed invalid, never an exception.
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

-- A non-ASCII slot-1 label is refused at load: the slot-0 anchor
-- passes, so only the ASCII gate can answer, naming the token.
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
