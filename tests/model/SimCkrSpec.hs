{- | Sim-gated declarative CKR overrides.

Per-function CKR overrides for the owned-instance scenario runner,
armed through exactly two gates and inert everywhere else:

* config activation: @sim.ckr_overrides@ entries seed the runner,
  consulted only while @sim.enabled@ holds;
* verb activation: @ckr.override@ steps arm the runner live,
  accepted only on a test-enabled instance
  (@control.test_enabled@, the @withSimGate@ discipline).

The result boundary is the runner's @StepReturn@ codes: the served
trace keeps the served code while the reported step result carries
the override, so the scenario file stays the record of what was
injected. Empty maps and closed gates behave byte-identically to
the un-overridden runner; checker lanes run a release config with
both gates closed.
-}
module SimCkrSpec (spec) where

import Control.Exception (IOException, bracket, try)
import qualified Data.ByteString.Char8 as BC8
import Data.List (isInfixOf)
import GHC.Clock (getMonotonicTimeNSec)
import System.Directory (createDirectory, getTemporaryDirectory, removeDirectoryRecursive, removeFile)
import System.FilePath ((</>))
import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (assertBool, assertEqual, assertFailure, testCase)

import Haskoki.Ctl (CtlExit (..), runCtl)
import Haskoki.Runtime.Config
  ( Config (..)
  , ControlCfg (..)
  , SimCfg (..)
  , loadConfigFile
  )
import Haskoki.Runtime.Control (Json (..), renderJson)

spec :: TestTree
spec = testGroup "Sim CKR overrides"
  [ testCase "config seed applies on a test-enabled instance" caseSeedApplies
  , testCase "verb override applies without sim.enabled" caseVerbApplies
  , testCase "override refused on a non-test instance" caseVerbRefused
  , testCase "present-but-disabled overrides leave output identical" caseDisabledIdentical
  , testCase "checker lane config disarms the overrides" caseLaneDisarmed
  , testCase "sim gate guards every config-gated verb" caseGateGuardsVerbs
  , testCase "verb entries win, initialize re-seeds" caseVerbWinsReseed
  , testCase "capabilities discloses the override map" caseCapabilitiesDiscloses
  , testCase "trigger matrix names every arming input" caseTriggerMatrix
  , testCase "unknown override function and code refuse loudly" caseUnknownRefuses
  ]

fixture :: FilePath -> FilePath
fixture name = "tests/ops/fixtures/" ++ name

-- | One scenario step builder: action + object args + optional
-- return expectation.
step :: String -> [(String, Json)] -> Maybe String -> Json
step action args mExpect = JObj $
  [("action", JStr action), ("arguments", JObj args)] ++
  maybe [] (\w -> [("expect", JObj [("return", JStr w)])]) mExpect

-- | A scenario object with a name and built steps.
scenarioWith :: String -> [Json] -> Json
scenarioWith name steps = JObj
  [("name", JStr name), ("steps", JArr steps)]

openArgs :: [(String, Json)]
openArgs =
  [ ("token", JStr "haskoki-demo"), ("read_write", JBool True)
  , ("asynchronous", JBool False)
  ]

loginArgs :: [(String, Json)]
loginArgs = [("session", JStr "s1"), ("role", JStr "USER"), ("pin", JStr "1234")]

armingArgs :: [(String, Json)]
armingArgs =
  [ ("session", JStr "s1"), ("fixture_key", JStr "demo-signing-key")
  , ("mechanism", JStr "CKM_RSA_PKCS")
  ]

signArgs :: [(String, Json)]
signArgs =
  [ ("session", JStr "s1"), ("data_base64", JStr "eA==")
  , ("output_capacity", JNum 256)
  ]

-- | The signing prefix every override case shares: initialize,
-- fixture, sync open, login, arming. The sign itself sits at the
-- index the caller computes from this prefix length.
signPrefix :: [Json]
signPrefix =
  [ step "initialize" [] Nothing
  , step "fixture.load" [] Nothing
  , step "session.open" openArgs Nothing
  , step "session.login" loginArgs Nothing
  , step "sign.init" armingArgs Nothing
  ]

-- | A minimal TOML config with the sim/override surface set
-- explicitly. Empty overrides render as @[]@ (the default).
tempConfig :: Bool -> Bool -> [String] -> String
tempConfig testOn simOn overrides = unlines
  [ "schema_version = 1"
  , "profile = \"demo-maximal\""
  , ""
  , "[storage]"
  , "kind = \"memory\""
  , ""
  , "[control]"
  , "enabled = true"
  , "test_enabled = " ++ tomlBool testOn
  , ""
  , "[sim]"
  , "enabled = " ++ tomlBool simOn
  , "ckr_overrides = [" ++ renderEntries overrides ++ "]"
  ]
  where
    tomlBool True = "true"
    tomlBool False = "false"
    renderEntries [] = ""
    renderEntries es = concatSep ", " (map (\e -> "\"" ++ e ++ "\"") es)
    concatSep _ [] = ""
    concatSep _ [x] = x
    concatSep sep (x : xs) = x ++ sep ++ concatSep sep xs

-- | Run a built scenario under a temp-written config: both files
-- are temp, both removed afterwards.
runTempConfigScenario :: String -> String -> [Json] -> IO CtlExit
runTempConfigScenario tag cfgBody steps = withPrivateDir $ \tmp ->
  bracket (writeTemp tmp (tag ++ "-cfg") cfgBody ".toml") removeFile $ \cfgPath ->
    bracket (writeTemp tmp (tag ++ "-scn") scnBody ".json") removeFile $ \scnPath ->
      runCtl ["scenario", "run", "--config", cfgPath, "--scenario", scnPath]
  where
    scnBody = BC8.unpack (renderJson (scenarioWith ("scenario-" ++ tag) steps))
    writeTemp dir name content ext = do
      let path = dir </> ("haskoki-ckr-" ++ name ++ ext)
      writeFile path content
      pure path

-- | Run one built scenario under a fixture config.
runTempScenario :: FilePath -> String -> [Json] -> IO CtlExit
runTempScenario cfg tag steps = withPrivateDir $ \tmp ->
  bracket (writeTemp tmp tag body) removeFile $ \path ->
    runCtl ["scenario", "run", "--config", cfg, "--scenario", path]
  where
    body = BC8.unpack (renderJson (scenarioWith ("scenario-" ++ tag) steps))
    writeTemp dir t content = do
      let path = dir </> ("haskoki-ckr-" ++ t ++ ".json")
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
            let d = base </> ("haskoki-ckr-" ++ show t ++ "-" ++ show n)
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

-- | Config activation: seeded @C_Sign@ override rewrites the served
-- @CKR_OK@ while @sim.enabled@ holds on a test-enabled instance.
caseSeedApplies :: IO ()
caseSeedApplies = do
  r <- runTempConfigScenario "seed"
    (tempConfig True True ["C_Sign:CKR_DEVICE_ERROR"])
    (signPrefix ++ [step "sign" signArgs (Just "CKR_DEVICE_ERROR")])
  assertEqual ("seed run exit 0: " ++ ceErr r) 0 (ceCode r)
  assertBool "seeded override rewrites the sign"
    ("step[5] sign -> CKR_DEVICE_ERROR" `isInfixOf` ceOut r)

-- | Verb activation: @ckr.override@ arms the runner live on a
-- test-enabled instance even with @sim.enabled@ off (distinct
-- gates: the verb path never consults the config gate).
caseVerbApplies :: IO ()
caseVerbApplies = do
  r <- runTempConfigScenario "verb"
    (tempConfig True False [])
    (signPrefix
      ++ [ step "ckr.override"
              [("function", JStr "C_Sign"), ("code", JStr "CKR_GENERAL_ERROR")] Nothing
           , step "sign" signArgs (Just "CKR_GENERAL_ERROR")
           ])
  assertEqual ("verb run exit 0: " ++ ceErr r) 0 (ceCode r)
  assertBool "verb override rewrites the sign"
    ("step[6] sign -> CKR_GENERAL_ERROR" `isInfixOf` ceOut r)

-- | The verb refuses without mutation when the instance is not
-- test-enabled, naming the gate (never a silent pass, never an
-- unknown-action rejection once the verb exists).
caseVerbRefused :: IO ()
caseVerbRefused = do
  r <- runTempScenario (fixture "maximal-demo.toml") "refused"
    [ step "initialize" [] Nothing
    , step "ckr.override"
        [("function", JStr "C_Sign"), ("code", JStr "CKR_GENERAL_ERROR")] Nothing
    ]
  assertEqual "refused" 1 (ceCode r)
  assertBool "gate named" ("test_instance_required" `isInfixOf` ceErr r)

-- | Overrides present in the file but with both gates closed behave
-- byte-identically to the same config without them: the IRON result
-- cells cannot tell the map was there.
caseDisabledIdentical :: IO ()
caseDisabledIdentical = do
  let steps = signPrefix ++ [step "sign" signArgs (Just "CKR_OK")]
  -- Same tag both runs: each run owns a private directory, so the
  -- file names cannot collide while the scenario names compare
  -- equal, keeping the byte-identical claim exact.
  rWith <- runTempConfigScenario "disabled"
    (tempConfig False False ["C_Sign:CKR_DEVICE_ERROR", "C_Login:CKR_PIN_LOCKED"]) steps
  rWithout <- runTempConfigScenario "disabled"
    (tempConfig False False []) steps
  assertEqual ("with-overrides exit 0: " ++ ceErr rWith) 0 (ceCode rWith)
  assertEqual ("without-overrides exit 0: " ++ ceErr rWithout) 0 (ceCode rWithout)
  assertEqual "byte-identical output" (ceOut rWithout) (ceOut rWith)

-- | The checker lane backend config arms nothing: both gates read
-- off, and a sim verb refuses under it.
caseLaneDisarmed :: IO ()
caseLaneDisarmed = do
  eCfg <- loadConfigFile "scripts/ci-backend.toml"
  cfg <- case eCfg of
    Left err -> assertFailure ("lane config must load: " ++ show err)
    Right c -> pure c
  assertEqual "lane sim.enabled off" False (scEnabled (cfgSim cfg))
  assertEqual "lane test_enabled off" False (ccTestEnabled (cfgControl cfg))
  rCaps <- runCtl ["capabilities", "--config", "scripts/ci-backend.toml"]
  assertEqual "lane capabilities exit 0" 0 (ceCode rCaps)
  assertBool "lane carries no overrides"
    ("sim.ckr_overrides: \n" `isInfixOf` ceOut rCaps)
  r <- runTempScenario "scripts/ci-backend.toml" "lane"
    [ step "initialize" [] Nothing
    , step "ckr.override"
        [("function", JStr "C_Sign"), ("code", JStr "CKR_GENERAL_ERROR")] Nothing
    ]
  assertEqual "refused" 1 (ceCode r)
  assertBool "gate named" ("test_instance_required" `isInfixOf` ceErr r)

-- | Every config-gated runner verb refuses on a non-test instance:
-- the release nm gate only sees symbols, so this case guards the
-- verbs it cannot see.
caseGateGuardsVerbs :: IO ()
caseGateGuardsVerbs = mapM_ check
  [ ("token.insert", [("slot", JNum 5)])
  , ("async.delay", [("session", JStr "s1"), ("polls", JNum 1)])
  , ("fault.window", [("start", JNum 0), ("ticks", JNum 1)])
  , ("ckr.override", [("function", JStr "C_Sign"), ("code", JStr "CKR_GENERAL_ERROR")])
  ]
  where
    check (verb, args) = do
      r <- runTempScenario (fixture "maximal-demo.toml") ("gate-" ++ verb)
        [step "initialize" [] Nothing, step verb args Nothing]
      assertEqual ("refused: " ++ verb) 1 (ceCode r)
      assertBool ("gate named: " ++ verb)
        ("test_instance_required" `isInfixOf` ceErr r)

-- | A verb entry wins over a seeded entry for the same function;
-- a fresh @initialize@ (after @finalize@) clears verb entries and
-- re-seeds from the config.
caseVerbWinsReseed :: IO ()
caseVerbWinsReseed = do
  r <- runTempConfigScenario "precedence"
    (tempConfig True True ["C_Sign:CKR_DEVICE_ERROR"])
    (signPrefix
      ++ [ step "ckr.override"
              [("function", JStr "C_Sign"), ("code", JStr "CKR_GENERAL_ERROR")] Nothing
           , step "sign" signArgs (Just "CKR_GENERAL_ERROR")
           , step "finalize" [] Nothing
           , step "initialize" [] Nothing
           , step "fixture.load" [] Nothing
           , step "session.open" openArgs Nothing
           , step "session.login" loginArgs Nothing
           , step "sign.init" armingArgs Nothing
           , step "sign" signArgs (Just "CKR_DEVICE_ERROR")
           ])
  assertEqual ("precedence run exit 0: " ++ ceErr r) 0 (ceCode r)
  assertBool "verb entry wins"
    ("step[6] sign -> CKR_GENERAL_ERROR" `isInfixOf` ceOut r)
  assertBool "initialize re-seeds from the config"
    ("step[13] sign -> CKR_DEVICE_ERROR" `isInfixOf` ceOut r)

-- | The capabilities report discloses the effective override map
-- (Enforced keys report their values).
caseCapabilitiesDiscloses :: IO ()
caseCapabilitiesDiscloses = withPrivateDir $ \tmp ->
  bracket (writeTemp tmp "caps" cfgBody) removeFile $ \cfgPath -> do
    r <- runCtl ["capabilities", "--config", cfgPath]
    assertEqual "exit 0" 0 (ceCode r)
    assertBool "override map disclosed"
      ("sim.ckr_overrides: C_Sign:CKR_DEVICE_ERROR" `isInfixOf` ceOut r)
  where
    cfgBody = tempConfig True True ["C_Sign:CKR_DEVICE_ERROR"]
    writeTemp dir name content = do
      let path = dir </> ("haskoki-ckr-" ++ name ++ ".toml")
      writeFile path content
      pure path

-- | The trigger matrix doc exists and names every input that can
-- arm the overrides, so a release-path leak stays enumerable.
caseTriggerMatrix :: IO ()
caseTriggerMatrix = do
  doc <- readFile "docs/sim-ckr-overrides.md"
  mapM_ (\k -> assertBool ("trigger named: " ++ k) (k `isInfixOf` doc))
    [ "sim.enabled"
    , "sim.ckr_overrides"
    , "control.test_enabled"
    , "ckr.override"
    , "--config"
    , "--scenario"
    , "HASKOKI_CONFIG"
    , "scripts/ci-backend.toml"
    ]

-- | Unknown override functions and malformed codes refuse loudly at
-- load: the config names the entry, the scenario names the argument.
caseUnknownRefuses :: IO ()
caseUnknownRefuses = do
  rCfg <- runTempConfigScenario "badentry"
    (tempConfig True True ["C_Nope:CKR_DEVICE_ERROR"]) signPrefix
  assertEqual "bad function refuses" 1 (ceCode rCfg)
  assertBool "entry named" ("C_Nope" `isInfixOf` ceErr rCfg)
  rCode <- runTempConfigScenario "badcode"
    (tempConfig True True ["C_Sign:NOT_A_CODE"]) signPrefix
  assertEqual "bad code refuses" 1 (ceCode rCode)
  assertBool "code named" ("NOT_A_CODE" `isInfixOf` ceErr rCode)
  rVerb <- runTempConfigScenario "badverb"
    (tempConfig True False [])
    [ step "initialize" [] Nothing
    , step "ckr.override"
        [("function", JStr "C_Nope"), ("code", JStr "CKR_DEVICE_ERROR")] Nothing
    ]
  assertEqual "bad verb function refuses" 1 (ceCode rVerb)
  assertBool "argument named" ("C_Nope" `isInfixOf` ceErr rVerb)
