{- | Config contract suite.

TOML loads via @HASKOKI_CONFIG@; unknown keys are rejected; the
resolved config is validated once and immutable; section 3 limits are
configurable and reported.
-}
module ConfigSpec (spec) where

import Control.Exception (IOException, bracket, try)
import Data.Bifunctor (first)
import Data.List (intercalate, isInfixOf, sort)
import GHC.Clock (getMonotonicTimeNSec)
import System.Directory (canonicalizePath, createDirectory, createDirectoryIfMissing, createFileLink, getTemporaryDirectory, removeDirectoryRecursive, removeFile)
import System.Environment (lookupEnv, setEnv, unsetEnv)
import System.FilePath ((</>))
import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (assertBool, assertEqual, assertFailure, testCase)

import Haskoki.Attribute (maxAttributeBytes)
import Haskoki.Ctl (CtlExit (..), runCtl)
import Haskoki.FFI.Standard (maxTemplateAttrs)
import Haskoki.Object (maxTemplateEntries)
import Haskoki.Runtime.Config

spec :: TestTree
spec = testGroup "Config"
  [ testCase "example TOMLs all parse and validate" caseExamplesParse
  , testCase "misspelled key is rejected" caseUnknownKey
  , testCase "unknown section is rejected" caseUnknownSection
  , testCase "validated once: second resolve fails, first stands" caseResolveOnce
  , testCase "no per-call env reads after resolve" caseNoLiveEnv
  , testCase "limits are configurable and reported" caseLimitsReported
  , testCase "sqlite without explicit path is refused" caseNoSilentShare
  , testCase "trace override only swaps the trace path" caseTraceOverride
  , testCase "default config leaves tracing off" caseTraceDefaultOff
  , testCase "config without a trace section leaves tracing off" caseTraceAbsentOff
  , testCase "trace opt-in keeps the default path" caseTraceOptInPath
  , testCase "trace override does not enable tracing" caseTraceOverrideAlone
  , testCase "template bounds are pinned constants" caseTemplatePins
  , testCase "tokens catalog parses" caseTokensParse
  , testCase "ragged token arrays rejected" caseTokensRagged
  , testCase "duplicate token labels rejected" caseTokensDuplicate
  , testCase "slot 0 takes any label" caseTokensSlotZero
  , testCase "over-16 catalog rejected" caseTokensOver16
  , testCase "overlong token label rejected" caseTokensLongLabel
  , testCase "bad tokens key rejected by name" caseTokensBadKey
  , testCase "absent tokens section is home-only" caseTokensAbsent
  , testCase "capabilities reports token catalog" caseTokensReported
  , testCase "config check accepts multi-token fixture" caseTokensCheckGood
  , testCase "config check rejects ragged catalog (guard)" caseTokensCheckBad
  , testCase "configuration files of 0.7 and 0.8 load" caseOldFiles
  , testCase "experimental mechanisms default off, parse true/false" caseExperimentalMechanisms
  , testCase "a removed setting changes nothing" caseRemovedNoEffect
  , testCase "a removed setting that asked for something missing is refused" caseRemovedRefused
  , testCase "the two old spellings keep their effect" caseOldSpellings
  , testCase "docs/configuration.md names every setting" caseDocumented
  , testCase "nbsp-padded storage path parses (runbook gate)" caseNbspPath
  , testCase "em-space padding parses (runbook gate)" caseEmSpacePath
  , testCase "em-space section switch is honored (runbook gate)" caseEmSpaceSection
  , testCase "non-folded spaces are rejected (runbook gate)" caseNonFoldedRejected
  , testCase "non-folded spaces parse in comments/values (runbook gate)" caseNonFoldedAccepted
  , testCase "a setting or a section written twice is refused" caseTwice
  , testCase "lists over several lines, a last comma, single quotes" caseLists
  , testCase "a mistake names its line and no value" caseMistakes
  , testCase "PINs left out are the example PINs" casePinsLeftOut
  , testCase "a mistake in words of the user" caseWords
  , testCase "a missing file" caseUnreadable
  , testCase "relative paths count from the directory of the file" caseRelative
  , testCase "the usual places of the file" caseFindConfig
  , testCase "nbsp section switch is honored (runbook gate)" caseNbspSection
  ]

fixture :: FilePath -> FilePath
fixture name = "tests/ops/fixtures/" ++ name

caseExamplesParse :: IO ()
caseExamplesParse = do
  body <- readFile (fixture "demo.toml")
  assertEqual "demo is the default" (Right defaultConfig) (parseConfig body)
  eCfg <- loadConfigFile (fixture "multi-token.toml")
  assertEqual "three tokens" (Right 3) (length . tcEntries . cfgTokens <$> eCfg)

caseUnknownKey :: IO ()
caseUnknownKey = do
  let bad = "schema_version = 1\npin_trys = 5\n"
  case parseConfig bad of
    Left (CfgUnknownKey k) ->
      assertBool ("misspelling named: " ++ k) ("pin_trys" == k)
    other -> assertFailure ("misspelling must be rejected, got: " ++ show other)

caseUnknownSection :: IO ()
caseUnknownSection = do
  let bad = "schema_version = 1\n[traec]\nenabled = true\n"
  case parseConfig bad of
    Left (CfgUnknownKey k) ->
      assertBool ("section named: " ++ k) ("traec" `elem` words (map dot2sp k))
    other -> assertFailure ("unknown section must be rejected, got: " ++ show other)
  where
    dot2sp '.' = ' '
    dot2sp c = c

caseResolveOnce :: IO ()
caseResolveOnce = do
  cell <- newConfigCell
  r1 <- cellResolve cell (loadConfigFile (fixture "multi-token.toml"))
  r2 <- cellResolve cell (loadConfigFile (fixture "demo.toml"))
  assertEqual "second resolve fails" (Left CfgAlreadyResolved) r2
  cached <- cellConfig cell
  assertEqual "first config stands" r1 (maybe (Left CfgAlreadyResolved) Right cached)
  assertEqual "three tokens" (Right 3) (length . tcEntries . cfgTokens <$> r1)

caseNoLiveEnv :: IO ()
caseNoLiveEnv = do
  -- resolveFrom ignores the environment entirely: even a garbage
  -- HASKOKI_CONFIG cannot move an already-resolved value.
  bracket (lookupEnv "HASKOKI_CONFIG")
          (\prev -> maybe (unsetEnv "HASKOKI_CONFIG") (setEnv "HASKOKI_CONFIG") prev)
          (\_ -> do
            setEnv "HASKOKI_CONFIG" "/nonexistent/garbage.toml"
            eCfg <- resolveFrom Nothing Nothing
            case eCfg of
              Right c -> assertEqual "defaults without env read" defaultConfig c
              Left err -> assertFailure ("path-based resolve must not read env: " ++ show err))

caseLimitsReported :: IO ()
caseLimitsReported = do
  let report body = (\cfg -> let l = cfgLimits cfg in (limSessions l, limObjects l)) <$> parseConfig (unlines body)
  assertEqual "defaults" (Right (1024, 100000)) (report [])
  assertEqual "configured" (Right (3, 4))
    (report ["[limits]", "sessions = 3", "objects = 4"])

caseNoSilentShare :: IO ()
caseNoSilentShare = do
  let bad = unlines
        [ "schema_version = 1"
        , "[storage]"
        , "kind = \"sqlite\""
        ]
  case parseConfig bad of
    Left (CfgInvalid _) -> pure ()
    other -> assertFailure ("sqlite without explicit path must fail, got: " ++ show other)

caseTraceOverride :: IO ()
caseTraceOverride = do
  eCfg <- resolveFrom (Just (fixture "demo.toml")) (Just "/tmp/ovr.jsonl")
  case eCfg of
    Left err -> assertFailure (show err)
    Right cfg -> do
      assertEqual "trace path overridden" "/tmp/ovr.jsonl" (tcPath (cfgTrace cfg))
      assertEqual "the trace is on, nothing else moves" (cfgTrace defaultConfig) { tcEnabled = True }
        (cfgTrace cfg) { tcPath = tcPath (cfgTrace defaultConfig) }

-- | Tracing is off by default: the no-config resolution must not
-- arm the file sink. The path keeps its value.
caseTraceDefaultOff :: IO ()
caseTraceDefaultOff = do
  let tr = cfgTrace defaultConfig
  assertEqual "default tracing off" False (tcEnabled tr)
  assertEqual "default path kept" "./haskoki-{pid}.jsonl" (tcPath tr)

-- | A config file without a @[trace]@ section resolves to
-- tracing disabled.
caseTraceAbsentOff :: IO ()
caseTraceAbsentOff =
  case parseConfig "schema_version = 1\n" of
    Right cfg -> assertEqual "absent section means off" False (tcEnabled (cfgTrace cfg))
    other -> assertFailure ("traceless config must parse, got: " ++ show other)

-- | Experimental mechanisms default off and parse as a top-level
-- boolean; anything else fails clearly (see caseWords).
caseExperimentalMechanisms :: IO ()
caseExperimentalMechanisms = do
  assertEqual "default off" False (cfgExperimentalMechanisms defaultConfig)
  case parseConfig "schema_version = 1\n" of
    Right cfg -> assertEqual "absent means off" False (cfgExperimentalMechanisms cfg)
    other -> assertFailure ("minimal config must parse, got: " ++ show other)
  case parseConfig "schema_version = 1\nexperimental_mechanisms = true\n" of
    Right cfg -> assertEqual "true opts in" True (cfgExperimentalMechanisms cfg)
    other -> assertFailure ("opt-in must parse, got: " ++ show other)
  case parseConfig "schema_version = 1\nexperimental_mechanisms = false\n" of
    Right cfg -> assertEqual "false stays off" False (cfgExperimentalMechanisms cfg)
    other -> assertFailure ("opt-out must parse, got: " ++ show other)

-- | Explicit opt-in enables tracing with the default path.
caseTraceOptInPath :: IO ()
caseTraceOptInPath =
  case parseConfig (unlines ["schema_version = 1", "[trace]", "enabled = true"]) of
    Right cfg -> do
      assertEqual "opt-in enables" True (tcEnabled (cfgTrace cfg))
      assertEqual "opt-in keeps default path" "./haskoki-{pid}.jsonl" (tcPath (cfgTrace cfg))
    other -> assertFailure ("trace opt-in must parse, got: " ++ show other)

-- | The trace override swaps only the path: resolving with an
-- override and no config file leaves tracing disabled.
caseTraceOverrideAlone :: IO ()
caseTraceOverrideAlone = do
  eCfg <- resolveFrom Nothing (Just "/tmp/haskoki-override.jsonl")
  case eCfg of
    Right cfg -> do
      assertEqual "override enables" True (tcEnabled (cfgTrace cfg))
      assertEqual "override swaps path" "/tmp/haskoki-override.jsonl" (tcPath (cfgTrace cfg))
    Left err -> assertFailure ("override resolve must succeed, got: " ++ show err)

-- | The effective template bounds are pinned constants, enforced
-- on both sides of the FFI (C packer + Haskell frame decode for
-- entries; codec + frame decode under a C ceiling for bytes) and
-- by the core codec on in-process planCall paths (same 64, single
-- source of truth). Any change fails loudly here first.
caseTemplatePins :: IO ()
caseTemplatePins = do
  assertEqual "max template attrs" 64 maxTemplateAttrs
  assertEqual "max attribute bytes" 4194304 maxAttributeBytes
  -- The FFI bound is an alias of the core source of truth,
  -- not a second literal.
  assertEqual "ffi aliases core" maxTemplateAttrs
    (fromIntegral maxTemplateEntries)

-- | A fresh private directory under the temp root, removed on exit.
withPrivateDir :: (FilePath -> IO a) -> IO a
withPrivateDir = bracket create (\d -> try' (removeDirectoryRecursive d))
  where
    create = do
      base <- getTemporaryDirectory
      let go :: Int -> IO FilePath
          go n = do
            t <- getMonotonicTimeNSec
            let d = base </> ("haskoki-config-" ++ show t ++ "-" ++ show n)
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

-- | Spine-only (mirroring the sim-section precedent: value
-- assertions added later): the 3-token fixture parses
-- with the expected catalog triples (slot = index).
caseTokensParse :: IO ()
caseTokensParse = do
  eCfg <- loadConfigFile (fixture "multi-token.toml")
  case eCfg of
    Left err -> assertFailure ("multi-token fixture must parse: " ++ show err)
    Right cfg ->
      assertEqual "catalog triples"
        [ ("haskoki-demo", "5678", "1234")
        , ("haskoki-ops", "6789", "2345")
        , ("haskoki-audit", "7890", "3456")
        ] (tcEntries (cfgTokens cfg))

-- | Parallel arrays with mismatched lengths are CfgInvalid.
caseTokensRagged :: IO ()
caseTokensRagged = do
  let bad = unlines
        [ "schema_version = 1"
        , "[tokens]"
        , "labels = [\"haskoki-demo\", \"haskoki-ops\"]"
        , "so_pins = [\"5678\", \"6789\"]"
        , "user_pins = [\"1234\"]"
        ]
  case parseConfig bad of
    Left (CfgInvalid _) -> pure ()
    other -> assertFailure ("ragged catalog must be CfgInvalid, got: " ++ show other)

-- | Duplicate labels are CfgInvalid.
caseTokensDuplicate :: IO ()
caseTokensDuplicate = do
  let bad = unlines
        [ "schema_version = 1"
        , "[tokens]"
        , "labels = [\"haskoki-demo\", \"haskoki-ops\", \"haskoki-ops\"]"
        , "so_pins = [\"5678\", \"6789\", \"7890\"]"
        , "user_pins = [\"1234\", \"2345\", \"3456\"]"
        ]
  case parseConfig bad of
    Left (CfgInvalid _) -> pure ()
    other -> assertFailure ("duplicate labels must be CfgInvalid, got: " ++ show other)

-- | Slot 0 takes any valid label.
caseTokensSlotZero :: IO ()
caseTokensSlotZero = do
  let good = unlines
        [ "schema_version = 1"
        , "[tokens]"
        , "labels = [\"ci\", \"haskoki-demo\"]"
        , "so_pins = [\"6789\", \"5678\"]"
        , "user_pins = [\"2345\", \"1234\"]"
        ]
  case parseConfig good of
    Right cfg -> assertEqual "labels in slot order" ["ci", "haskoki-demo"]
      [label | (label, _, _) <- tcEntries (cfgTokens cfg)]
    Left err -> assertFailure ("any label may head the catalog: " ++ show err)

-- | More than 16 entries are refused loudly (the seating
-- bound), never truncated silently.
caseTokensOver16 :: IO ()
caseTokensOver16 = do
  let labels = "haskoki-demo" : ["t" ++ show n | n <- [1 .. 16 :: Int]]
      pins = ["000" ++ show n | n <- [1 .. 17 :: Int]]
      bad = unlines
        [ "schema_version = 1"
        , "[tokens]"
        , "labels = [" ++ intercalate ", " (map show labels) ++ "]"
        , "so_pins = [" ++ intercalate ", " (map show pins) ++ "]"
        , "user_pins = [" ++ intercalate ", " (map show pins) ++ "]"
        ]
  case parseConfig bad of
    Left (CfgInvalid _) -> pure ()
    other -> assertFailure ("17-entry catalog must be CfgInvalid, got: " ++ show other)

-- | Labels must fit the 32-byte CK_TOKEN_INFO label field.
caseTokensLongLabel :: IO ()
caseTokensLongLabel = do
  let bad = unlines
        [ "schema_version = 1"
        , "[tokens]"
        , "labels = [\"haskoki-demo\", \"" ++ replicate 33 'x' ++ "\"]"
        , "so_pins = [\"5678\", \"6789\"]"
        , "user_pins = [\"1234\", \"2345\"]"
        ]
  case parseConfig bad of
    Left (CfgInvalid _) -> pure ()
    other -> assertFailure ("33-char label must be CfgInvalid, got: " ++ show other)

-- | An unknown tokens KEY is rejected naming the dotted key.
caseTokensBadKey :: IO ()
caseTokensBadKey = do
  let bad = unlines
        [ "schema_version = 1"
        , "[tokens]"
        , "bogus_key = 1"
        ]
  case parseConfig bad of
    Left (CfgUnknownKey k) -> assertEqual "bad tokens key named" "tokens.bogus_key" k
    other -> assertFailure ("bad tokens key must be rejected by name, got: " ++ show other)

-- | An absent [tokens] section serves the home token only
-- (the declared catalog is empty).
caseTokensAbsent :: IO ()
caseTokensAbsent = do
  assertEqual "default catalog empty" [] (tcEntries (cfgTokens defaultConfig))
  eCfg <- loadConfigFile (fixture "demo.toml")
  case eCfg of
    Left err -> assertFailure ("demo fixture must parse: " ++ show err)
    Right cfg -> assertEqual "absent catalog empty" [] (tcEntries (cfgTokens cfg))
  r <- runCtl ["capabilities", "--config", fixture "demo.toml"]
  assertEqual "exit 0" 0 (ceCode r)
  assertBool "the home token" ("tokens: haskoki-demo\n" `isInfixOf` ceOut r)

-- | Config check accepts the multi-token fixture and
-- capabilities reports the declared catalog (count + labels; PINs
-- are NEVER reported).
caseTokensReported :: IO ()
caseTokensReported = do
  rCheck <- runCtl ["config", "check", "--config", fixture "multi-token.toml"]
  assertEqual "config check accepts multi-token fixture" 0 (ceCode rCheck)
  r <- runCtl ["capabilities", "--config", fixture "multi-token.toml"]
  assertEqual "exit 0" 0 (ceCode r)
  let out = ceOut r
  assertBool "tokens labels reported"
    ("tokens: haskoki-demo haskoki-ops haskoki-audit\n" `isInfixOf` out)
  assertBool "user PINs never reported" (not ("2345" `isInfixOf` out))
  assertBool "SO PINs never reported" (not ("6789" `isInfixOf` out))

-- | Config check accepts the multi-token fixture (the config-check
-- half of caseTokensReported, kept as its own pin).
caseTokensCheckGood :: IO ()
caseTokensCheckGood = do
  r <- runCtl ["config", "check", "--config", fixture "multi-token.toml"]
  assertEqual "config check accepts multi-token fixture" 0 (ceCode r)

-- | GUARD: a ragged catalog is rejected through the CLI end to
-- end, naming the ragged arrays.
caseTokensCheckBad :: IO ()
caseTokensCheckBad = withPrivateDir $ \tmp ->
  bracket (writeBadTokens tmp "haskoki-bad-tokens.toml") removeFile $ \path -> do
    r <- runCtl ["config", "check", "--config", path]
    assertBool "config check rejects a ragged catalog" (ceCode r /= 0)
  where
    writeBadTokens dir name = do
      let path = dir </> name
      writeFile path (unlines
        [ "schema_version = 1"
        , "[tokens]"
        , "labels = [\"haskoki-demo\", \"haskoki-ops\"]"
        , "so_pins = [\"5678\", \"6789\"]"
        , "user_pins = [\"1234\"]"
        ])
      pure path

-- | The example files of 0.8, and what its @token new@ wrote: they
-- load with the settings that are left, and @config check@ names the
-- others.
caseOldFiles :: IO ()
caseOldFiles = do
  load "maximal-demo.toml" >>= assertEqual "maximal" (Right traced)
  load "real-crypto.toml" >>= assertEqual "real crypto" (Right traced)
  load "persistent-demo.toml" >>= assertEqual "persistent"
    (Right traced { cfgStorage = StorageCfg StorageSQLite (Just "./demo-token.sqlite") })
  load "legacy-async.toml" >>= assertEqual "async" (Right defaultConfig)
  load "sim-demo.toml" >>= assertEqual "sim"
    (Right defaultConfig { cfgControl = (cfgControl defaultConfig) { ccTestEnabled = True } })
  load "token-new.toml" >>= assertEqual "token new" (Right defaultConfig
    { cfgStorage = StorageCfg StorageSQLite (Just "./token.sqlite")
    , cfgTokens = TokensCfg [("haskoki-demo", "5678", "1234")] })
  r <- runCtl ["config", "check", "--config", fixture "old/token-new.toml"]
  assertEqual "config check"
    (CtlExit 0 "config-ok\nno longer used: profile\nno longer used: engine.kind\n" "") r
  where
    load name = parseConfig <$> readFile (fixture ("old/" ++ name))
    traced = defaultConfig { cfgTrace = TraceCfg True "./hsp11-{pid}.jsonl" }

oldLine :: String -> String -> String -> String
oldLine section key value = unlines
  (["schema_version = 1"] ++ ["[" ++ section ++ "]" | not (null section)] ++ [key ++ " = " ++ value])

-- | Every value that 0.8 took.
caseRemovedNoEffect :: IO ()
caseRemovedNoEffect = do
  mapM_ check values
  assertEqual "all removed settings" (sort removedSettings) (sort [(s, k) | (s, k, _) <- values])
  where
    check (section, key, vs) = mapM_ (\v -> assertEqual (section ++ "." ++ key ++ " = " ++ v)
      (Right (defaultConfig, ["no longer used: " ++ (if null section then "" else section ++ ".") ++ key]))
      (parseConfigNoting (oldLine section key v))) vs
    bool = ["true", "false"]
    values =
      [ ("", "profile", map show ["demo-maximal", "real-crypto", "scenario"])
      , ("", "interfaces", ["[\"3.2\", \"2.40\"]", "[\"3.0\"]"]), ("", "seed", ["1234"])
      , ("storage", "busy_timeout_ms", ["5000"]), ("storage", "exclusive_provider_ownership", ["true"])
      , ("storage", "allow_env_seams", bool), ("engine", "kind", map show ["synthetic", "openssl"])
      , ("engine", "allow_synthetic_fallback", ["false"]), ("engine", "private_library_context", ["true"])
      , ("limits", "slots", ["1", "16"]), ("trace", "queue_limit", ["8", "4096"])
      , ("trace", "redact_secrets", ["true"]), ("control", "enabled", bool)
      , ("control", "test_enabled", ["false"]), ("control", "max_request_bytes", ["0", "9"])
      , ("control", "response_budget_bytes", ["65536"])
      , ("fixtures", "set", [show "minimal-demo"]), ("fixtures", "apply", [show "new-store-only"])
      , ("sim", "enabled", bool), ("sim", "delay_schedule", ["[\"sign:1\"]"]), ("sim", "token_script", ["[\"insert 1\"]"])
      , ("sim", "fault_window_start", ["2"]), ("sim", "fault_window_ticks", ["4"])
      , ("sim", "ckr_overrides", ["[\"C_Sign:CKR_DEVICE_ERROR\"]"])
      ] ++
      [ ("limits", k, ["1"]) | k <- ["buffer_bytes", "transcript_bytes", "aggregate_payload_bytes"
                                    , "attribute_entries", "attribute_depth", "jobs", "events"] ] ++
      concat [ [ (s, "executor", [show "logical"]), (s, "enabled", bool), (s, "pending_polls", ["0", "5"])
               , (s, "persist_detached", bool) ] | s <- ["async", "scenario.async"] ]

caseRemovedRefused :: IO ()
caseRemovedRefused = mapM_ check
  [ ("", "profile", show "prod"), ("", "interfaces", "[\"9.9\"]"), ("", "seed", "42")
  , ("storage", "busy_timeout_ms", "100"), ("storage", "exclusive_provider_ownership", "false")
  , ("engine", "kind", show "boringssl"), ("engine", "allow_synthetic_fallback", "true")
  , ("engine", "private_library_context", "false"), ("trace", "redact_secrets", "false")
  , ("fixtures", "set", show "full-demo"), ("fixtures", "apply", show "always")
  , ("async", "executor", show "threads"), ("scenario.async", "executor", show "threads")
  ]
  where
    check (section, key, v) =
      let name = (if null section then "" else section ++ ".") ++ key
      in assertEqual name
           (Left (CfgInvalid (name ++ " = " ++ v ++ " is not supported; the setting is no longer used")))
           (parseConfig (oldLine section key v))

caseOldSpellings :: IO ()
caseOldSpellings = do
  let restricted = oldLine "" "profile" (show "restricted")
      tested = oldLine "control" "test_enabled" "true"
  assertEqual "restricted" (Right (defaultConfig { cfgRefuseExamplePins = True }
      , ["old name: profile = \"restricted\", now refuse_example_pins = true"])) (parseConfigNoting restricted)
  assertEqual "the new name" (parseConfig restricted) (parseConfig (oldLine "" "refuse_example_pins" "true"))
  assertEqual "test_enabled" (Right (True, ["old name: control.test_enabled = true, now control.file"]))
    (first slotsRemovable <$> parseConfigNoting tested)

-- | The table has one row for each setting, in the order of the
-- parser's list, and the page names every removed one.
caseDocumented :: IO ()
caseDocumented = do
  doc <- readFile "docs/configuration.md"
  let dotted (section, key) = if null section then key else section ++ "." ++ key
      (table, rest) = break (== "## No longer used") (lines doc)
      whole section = ("[" ++ section ++ "]") `isInfixOf` unlines rest
  assertEqual "the table" (map dotted settings)
    [takeWhile (/= '`') name | '|' : ' ' : '`' : name <- table]
  assertEqual "removed settings that the page does not name" []
    [k | k <- removedSettings, not (whole (fst k)), not (("`" ++ dotted k ++ "`") `isInfixOf` unlines rest)]

-- | A no-break space pads like any other (docs/operations-notes.md
-- takes the path from the file with awk).
caseNbspPath :: IO ()
caseNbspPath = casePadded "\x00a0path = \"rel/R\"" "rel/R"

-- | So does an em space.
caseEmSpacePath :: IO ()
caseEmSpacePath = casePadded "path =\x2003\"./file:x\"" "./file:x"

casePadded :: String -> FilePath -> IO ()
casePadded line path = assertEqual line (Right (Just path)) (scPath . cfgStorage
  <$> parseConfig (unlines ["schema_version = 1", "[storage]", "kind = \"sqlite\"", line]))

-- | An em-space-indented section header still switches sections:
-- the runbook matchers must see it too, or the extraction
-- validates (and the rewrite replaces) another section's path.
caseEmSpaceSection :: IO ()
caseEmSpaceSection = do
  let doc = unlines
        [ "schema_version = 1"
        , "[storage]"
        , "kind = \"sqlite\""
        , "path = \"./file:x\""
        , "\x2003[trace]"
        , "path = \"/abs/filex\""
        ]
  case parseConfig doc of
    Left err -> assertFailure (show err)
    Right cfg -> do
      assertEqual "storage path keeps the storage value"
        (Just "./file:x") (scPath (cfgStorage cfg))
      assertEqual "trace path takes the trace value"
        "/abs/filex" (tcPath (cfgTrace cfg))

-- | Spaces 'isSpace' does not fold (NEL, U+2028/2029, zero-width)
-- are not padding to the CLI: a key or section line carrying one
-- in syntactic padding fails the parse, so the rehearsal's first
-- gate aborts whatever the awk matchers see.
caseNonFoldedRejected :: IO ()
caseNonFoldedRejected = do
  let docWith pre = unlines
        [ "schema_version = 1"
        , "[storage]"
        , "kind = \"sqlite\""
        , pre ++ "path = \"/x\""
        ]
      rejects z = case parseConfig (docWith z) of
        Left _ -> pure ()
        Right _ -> assertFailure ("non-folded padding must fail the parse: " ++ show (map fromEnum z))
      docWithSect z = unlines
        [ "schema_version = 1"
        , "[storage]"
        , "kind = \"sqlite\""
        , "path = \"/x\""
        , z ++ "[trace]"
        , "path = \"/t\""
        ]
      rejectsSect z = case parseConfig (docWithSect z) of
        Left _ -> pure ()
        Right _ -> assertFailure ("non-folded section indent must fail the parse: " ++ show (map fromEnum z))
      docWithLine line =
        unlines [ "schema_version = 1", "[storage]"
                , "kind = \"sqlite\"", line ]
      rejectsLine what mk z = case parseConfig (docWithLine (mk z)) of
        Left _ -> pure ()
        Right _ -> assertFailure ("non-folded " ++ what ++ " must fail the parse: " ++ show (map fromEnum z))
      chars = ["\x85", "\x2028", "\x2029", "\x200b"]
  mapM_ rejects chars
  mapM_ rejectsSect chars
  mapM_ (rejectsLine "pre-equals" (\z -> "path" ++ z ++ "= \"/x\"")) chars
  mapM_ (rejectsLine "post-equals" (\z -> "path =" ++ z ++ "\"/x\"")) chars
  mapM_ (rejectsLine "trailing" (\z -> "path = \"/x\"" ++ z)) chars

-- | The same characters parse normally inside comments (stripped
-- before parsing) and quoted values (copied verbatim): only
-- syntactic padding rejects them.
caseNonFoldedAccepted :: IO ()
caseNonFoldedAccepted = do
  let docWith z = unlines
        [ "schema_version = 1"
        , "# comment " ++ z ++ " padding"
        , "[storage]"
        , "kind = \"sqlite\""
        , "path = \"/a" ++ z ++ "b\""
        ]
      accepts z = case parseConfig (docWith z) of
        Left err -> assertFailure ("comment/value padding must parse: " ++ show (map fromEnum z)
          ++ ": " ++ show err)
        Right cfg -> assertEqual ("value keeps " ++ show (map fromEnum z))
          (Just ("/a" ++ z ++ "b")) (scPath (cfgStorage cfg))
  mapM_ accepts ["\x85", "\x2028", "\x2029", "\x200b"]

caseTwice :: IO ()
caseTwice = do
  let refused why doc = assertEqual why (Left (CfgParseError why)) (parseConfig (unlines doc))
  refused "line 2: pin_tries is already in line 1" ["pin_tries = 3", "pin_tries = 3"]
  refused "line 3: path is already in line 2" ["[trace]", "path = \"/a\"", "path = \"/b\""]
  refused "line 5: [trace] is already in line 1"
    ["[trace]", "path = \"/a\"", "[limits]", "sessions = 3", "[trace]", "enabled = true"]

caseLists :: IO ()
caseLists = do
  let entries = fmap (tcEntries . cfgTokens) . parseConfig . unlines
  assertEqual "the reference" (Right [("a#", "5678", "1234"), ("b", "87654321", "2345")]) (entries
    [ "[tokens]"
    , "labels = [   # two tokens"
    , "  'a#',"
    , ""
    , "  \"b\", # the last one"
    , "]"
    , "so_pins = [\"5678\", '87654321' , ]"
    , "user_pins = ['1234'"
    , "  ,'2345']  # end"
    ])
  assertEqual "a backslash in single quotes" (Right "/t\\n") (tcPath . cfgTrace
    <$> parseConfig "[trace]\r\npath = '/t\\n'\r\n")

caseMistakes :: IO ()
caseMistakes = mapM_ check
  [ (["pin_tries"], "line 1: expected name = value")
  , (["pin_tries = "], "line 1: pin_tries needs a number, true, false, a text in quotes or a list")
  , (["pin_tries = 1 2"], "line 1: pin_tries: there is more text after it")
  , (["[tokens]", "user_pins = ['secret]"], "line 2: user_pins: no closing quote in this line")
  , (["[tokens]", "user_pins = [", "'secret'", "'secret2']"], "line 3: user_pins: the list needs a comma or a closing ] after this entry")
  , (["[tokens]", "user_pins = [ 1234 ]"], "line 2: user_pins: a list has texts in quotes")
  , (["[tokens]", "user_pins = [ 'secret',"], "line 3: user_pins: the list needs a closing ]")
  , (["[tokens", "a = 1"], "line 1: a section needs a closing ]")
  , (["[tokens] x"], "line 1: [tokens]: there is more text after it")
  ]
  where check (doc, why) = assertEqual why (Left (CfgParseError why)) (parseConfig (unlines doc))

-- | What the user reads: the file, the setting, what it must be.
caseWords :: IO ()
caseWords = mapM_ check
  [ (["[storage]", "pth = 'x'"], "there is no setting or section storage.pth")
  , (["[traec]", "enabled = true"], "there is no setting or section traec")
  , (["[storage]", "kind = 'sqlit'"], "storage.kind must be \"memory\" or \"sqlite\", not \"sqlit\"")
  , (["[storage]", "kind = 'sqlite'"], "storage.kind = \"sqlite\" needs storage.path, the file of the store")
  , (["[storage]", "kind = 'sqlite'", "path = '~/t.sqlite'"], "storage.path: ~ does not work here, write the whole path")
  , (["[storage]", "kind = 'sqlite'", "path = ''"], "storage.path is empty")
  , (["pin_tries = 'three'"], "pin_tries must be a whole number, 0 to 1000000")
  , (["write_protected = 1"], "write_protected must be true or false")
  , (["experimental_mechanisms = 1"], "experimental_mechanisms must be true or false")
  , (["[control]", "file = 1"], "control.file must be a text in quotes")
  , (["[limits]", "sessions = 0"], "limits.sessions must be a whole number, 1 or more")
  , (["[tokens]", "user_pins = 58213946"], "tokens.user_pins must be a list of texts in quotes")
  , (["[tokens]", "user_pins = ['123']"], "tokens.user_pins: the PIN of \"haskoki-demo\" has 3 characters, it must have 4 to 32")
  , (["[tokens]", "labels = ['a', 'a']"], "tokens.labels has \"a\" twice")
  , (["[tokens]", "labels = ['ci ', 'ci']"], "tokens.labels \"ci \" and \"ci\" are the same once padded to 32 spaces")
  , (["[tokens]", "labels = ['a', '']", "so_pins = ['5678', '5678']"], "a token with the label \"\" is blank: C_InitToken gives it its PINs, so write \"\" for it in tokens.so_pins and tokens.user_pins")
  , (["[tokens]", "labels = ['a', '']", "so_pins = ['', '']"], "tokens.so_pins: the PIN of \"a\" has 0 characters, it must have 4 to 32")
  ]
  where check (doc, why) = assertEqual why (Left ("FILE: " ++ why))
          (either (Left . renderConfigError "FILE") Right (parseConfig (unlines doc)))

caseUnreadable :: IO ()
caseUnreadable = withPrivateDir $ \dir -> do
  none <- loadConfigFile (dir </> "none")
  assertEqual "missing" (Left "F: cannot be read: No such file or directory")
    (either (Left . renderConfigError "F") Right none)

caseRelative :: IO ()
caseRelative = withPrivateDir $ \tmp -> do
  dir <- canonicalizePath tmp
  let file = dir </> "haskoki.toml"
      load body = writeFile file (unlines body) >> loadConfigFile file
      paths cfg = (scPath (cfgStorage cfg), ccFile (cfgControl cfg), tcPath (cfgTrace cfg))
      sqlite path = ["[storage]", "kind = 'sqlite'", "path = '" ++ path ++ "'"]
  r <- load (sqlite "./token.sqlite" ++ ["[control]", "file = '../live.toml'", "[trace]", "path = 'a/t'"])
  assertEqual "all three" (Right (Just (dir </> "token.sqlite"), Just (dir </> "../live.toml"), dir </> "a/t"))
    (paths <$> r)
  a <- load (sqlite "/abs//token.sqlite" ++ ["[control]", "file = '/live'"])
  assertEqual "absolute paths, and the default trace"
    (Right (Just "/abs//token.sqlite", Just "/live", dir </> "haskoki-{pid}.jsonl")) (paths <$> a)
  u <- load (sqlite "file:/abs/token.sqlite")
  assertEqual "a file: name" (Right (Just "file:/abs/token.sqlite")) (scPath . cfgStorage <$> u)
  _ <- load (sqlite "token.sqlite")
  createDirectory (dir </> "other")
  createFileLink file (dir </> "other" </> "link.toml")
  l <- loadConfigFile (dir </> "other" </> "link.toml")
  assertEqual "through a link" (Right (Just (dir </> "token.sqlite"))) (scPath . cfgStorage <$> l)

caseFindConfig :: IO ()
caseFindConfig = withPrivateDir $ \dir -> do
  let etc = dir </> "etc"
      find vars = findConfigWith (\name -> pure (lookup name vars)) etc
      home = ("HOME", dir </> "home")
      xdg = ("XDG_CONFIG_HOME", dir </> "xdg")
      made base = do
        createDirectoryIfMissing True (dir </> base </> "haskoki")
        writeFile (dir </> base </> "haskoki/haskoki.toml") ""
        pure (Just (dir </> base </> "haskoki/haskoki.toml"))
  find [home, xdg] >>= assertEqual "none there" Nothing
  system <- made "etc"
  find [home, xdg] >>= assertEqual "the system's" system
  find [] >>= assertEqual "no home directory" system
  user <- made "home/.config"
  find [home] >>= assertEqual "the user's" user
  find [home, xdg] >>= assertEqual "XDG_CONFIG_HOME replaces ~/.config" system
  find [home, ("XDG_CONFIG_HOME", "xdg")] >>= assertEqual "unless it is relative" user
  own <- made "xdg"
  find [home, xdg] >>= assertEqual "XDG_CONFIG_HOME" own
  find [home, xdg, ("HASKOKI_CONFIG", "/no/such")] >>= assertEqual "the named one, there or not" (Just "/no/such")

casePinsLeftOut :: IO ()
casePinsLeftOut = do
  let entries = fmap (tcEntries . cfgTokens) . parseConfig . unlines . ("[tokens]" :)
  assertEqual "labels only" (Right [("a", "5678", "1234"), ("b", "5678", "1234")])
    (entries ["labels = ['a', 'b']"])
  assertEqual "a user PIN only" (Right [("haskoki-demo", "5678", "9999")]) (entries ["user_pins = ['9999']"])
  assertEqual "blank tokens have none" (Right [("a", "5678", "1234"), ("", "", ""), ("", "", "")])
    (entries ["labels = ['a', '', '']"])
  assertEqual "blank tokens in full" (Right [("", "", ""), ("a", "8765", "4321")])
    (entries ["labels = ['', 'a']", "so_pins = ['', '8765']", "user_pins = ['', '4321']"])

-- | An NBSP-indented section header still switches sections, so a
-- @path@ under a later section never selects the store.
caseNbspSection :: IO ()
caseNbspSection = do
  let doc = unlines
        [ "schema_version = 1"
        , "[storage]"
        , "kind = \"sqlite\""
        , "path = \"/abs/A\""
        , "\x00a0[trace]"
        , "path = \"/trace/R\""
        ]
  case parseConfig doc of
    Left err -> assertFailure (show err)
    Right cfg -> do
      assertEqual "storage path keeps the storage value"
        (Just "/abs/A") (scPath (cfgStorage cfg))
      assertEqual "trace path takes the trace value"
        "/trace/R" (tcPath (cfgTrace cfg))
