{- | CLI contract suite (hermetic).

@config check@, @capabilities@, @scenario run@ against an owned
instance, the control file editor, and help text that never claims to
reach into another process. Store
subcommands live in the storage suite (needs file/SQLite deps).
-}
module CtlSpec (spec) where

import qualified Data.ByteString.Char8 as BC8
import qualified Data.ByteString as BS
import Control.Exception (bracket, finally)
import Control.Monad (when)
import Data.List (isInfixOf, isPrefixOf)
import qualified Data.Text as T
import qualified Data.Text.Encoding as TE
import Data.Unique (hashUnique, newUnique)
import System.Directory (createDirectory, doesFileExist, getTemporaryDirectory, removeDirectoryRecursive, removeFile)
import GHC.Clock (getMonotonicTimeNSec)
import System.FilePath ((</>))
import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (assertBool, assertEqual, assertFailure, testCase)

import Haskoki.Ctl (CtlExit (..), ctlHelp, runCtl)
import Haskoki.Runtime.Config (defaultConfig, loadConfigFile)
import Haskoki.Runtime.Control
  ( Json (..)
  , Scenario (..)
  , parseJson
  , validateScenario
  )

spec :: TestTree
spec = testGroup "Haskoki-ctl"
  [ testCase "config check accepts the example TOMLs" caseConfigAccept
  , testCase "config check rejects a bad key" caseConfigReject
  , testCase "config check surfaces the env-seam flag" caseConfigCheckSeams
  , testCase "capabilities reports catalog + gaps" caseCapabilities
  , testCase "capabilities scopes the native engine binding" caseNativeScope
  , testCase "scenario run executes deterministically" caseScenario
  , testCase "scenario fixture carries no ignored rules" caseScenarioRulesEmpty
  , testCase "scenario file keeps a non-ASCII name" caseScenarioUtf8Name
  , testCase "help never claims to reach into another process" caseHelpHonest
  , testCase "live edits the control file and refuses bad values" caseLive
  , testCase "openssl catalog serves CKM_SHA256" caseSha256Served
  , testCase "interfaces line names configured and effective values" caseInterfacesEffective
  , testCase "scenario result names the simulator scope" caseScenarioScope
  , testCase "version prints complete cabal stdout" caseVersionExact
  , testCase "store inspect refuses query URIs" caseInspectQueryRefused
  , testCase "doctor maps a NULL case to cause and fix" caseDoctorNull
  , testCase "doctor maps a kept GENERAL_ERROR cause" caseDoctorGeneralError
  , testCase "doctor renders unknown symptoms as unknown" caseDoctorUnknown
  , testCase "doctor grounds invalid-state in backend reasons" caseDoctorInvalidState
  , testCase "doctor qualifies null-output by call shape" caseDoctorNullOutput
  , testCase "config init emits a file that loads" caseConfigInit
  , testCase "capabilities --json parses with the report keys" caseCapabilitiesJson
  , testCase "capabilities --json keeps an accepted unicode schedule name" caseCapabilitiesJsonUnicode
  , testCase "config init refuses a missing output operand" caseConfigInitMissingOperand
  , testCase "config init keeps --force overwrite positions" caseConfigInitForcePositions
  , testCase "option-shaped flag values report usage" caseFlagOptionShaped
  ]

fixture :: FilePath -> FilePath
fixture name = "tests/ops/fixtures/" ++ name

caseConfigAccept :: IO ()
caseConfigAccept = do
  r1 <- runCtl ["config", "check", "--config", fixture "maximal-demo.toml"]
  r2 <- runCtl ["config", "check", "--config", fixture "persistent-demo.toml"]
  r3 <- runCtl ["config", "check", "--config", fixture "real-crypto.toml"]
  assertEqual "maximal ok" 0 (ceCode r1)
  assertEqual "persistent ok" 0 (ceCode r2)
  assertEqual "real-crypto ok" 0 (ceCode r3)

caseConfigReject :: IO ()
caseConfigReject = do
  r <- runCtl ["config", "check", "--config", fixture "scenario.json"]
  assertBool "scenario.json is not a config" (ceCode r /= 0)

caseConfigCheckSeams :: IO ()
caseConfigCheckSeams = do
  r1 <- runCtl ["config", "check", "--config", fixture "maximal-demo.toml"]
  assertEqual "maximal exit 0" 0 (ceCode r1)
  assertBool "default False surfaced" ("storage.allow_env_seams=False" `isInfixOf` ceOut r1)
  bracket (do tmp <- getTemporaryDirectory
              u <- newUnique
              let dir = tmp </> ("haskoki-seamcheck-" ++ show (hashUnique u))
              createDirectory dir
              pure dir) removeDirectoryRecursive $ \dir -> do
    let cfgPath = dir </> "seams-on.toml"
    writeFile cfgPath (unlines ["schema_version = 1", "[storage]", "allow_env_seams = true"])
    r2 <- runCtl ["config", "check", "--config", cfgPath]
    assertEqual "seams-on exit 0" 0 (ceCode r2)
    assertBool "opt-in True surfaced" ("storage.allow_env_seams=True" `isInfixOf` ceOut r2)

caseCapabilities :: IO ()
caseCapabilities = do
  r <- runCtl ["capabilities", "--config", fixture "real-crypto.toml"]
  assertEqual "exit 0" 0 (ceCode r)
  let out = ceOut r
  assertBool "names the profile" ("real-crypto" `isInfixOf` out)
  assertBool "reports the active catalog" ("active-catalog" `isInfixOf` out)
  assertBool "reports the gap set" ("gap-set" `isInfixOf` out)
  r2 <- runCtl ["capabilities", "--config", fixture "maximal-demo.toml"]
  assertBool "demo-maximal labeled as target" ("target-profile" `isInfixOf` ceOut r2)
  -- The catalogs derive from the registry (no stale gaps,
  -- no phantom routes). Both engines serve all 338 tested
  -- behaviors (OpenSSL included: every behavior runs on real
  -- libcrypto since the KEM pair went real); both cover the
  -- 464-mechanism baseline exactly once.
  checkCatalog (ceOut r2) 338 126 "synthetic"
  checkCatalog out 338 126 "openssl"
  where
    reportLine prefix text =
      case [drop (length prefix) ln | ln <- lines text, prefix `isInfixOf` ln] of
        (l : _) -> words l
        [] -> []
    checkCatalog text wantActive wantGaps engine = do
      let active = reportLine "active-catalog:" text
          gaps = reportLine "gap-set:" text
      assertEqual (engine ++ " active count") wantActive (length active)
      assertEqual (engine ++ " gap count") wantGaps (length gaps)
      assertEqual (engine ++ " covers baseline") 464 (length active + length gaps)
      assertBool (engine ++ " active/gaps disjoint")
        (null [n | n <- active, n `elem` gaps])
      assertBool (engine ++ " serves HOTP") ("CKM_HOTP" `elem` active)
      assertBool (engine ++ " serves raw RSA") ("CKM_RSA_PKCS" `elem` active)
      assertBool (engine ++ " serves GCM") ("CKM_AES_GCM" `elem` active)
      assertBool (engine ++ " gaps XMSS") ("CKM_XMSS" `elem` gaps)
      assertBool (engine ++ " no bare HMAC phantom")
        (not ("CKM_HMAC " `isInfixOf` text))
      case engine of
        "synthetic" -> assertBool "synthetic mints HOTP keys"
          ("CKM_HOTP_KEY_GEN" `elem` active)
        _ -> do
          assertBool "real mints HOTP keys"
            ("CKM_HOTP_KEY_GEN" `elem` active)
          assertBool "real mints AES keys"
            ("CKM_AES_KEY_GEN" `elem` active)
          assertBool "real serves KEM"
            ("CKM_ML_KEM" `elem` active)
          assertBool "real mints KEM pairs"
            ("CKM_ML_KEM_KEY_PAIR_GEN" `elem` active)

-- | The report pins the native binding scope. All four
-- native opens ('haskoki_std_open', 'haskokiCryptoOpen',
-- 'haskokiAsyncOpen', 'haskokiAsyncOpenOn') bind @BackendEnv
-- OpenSSL4@ regardless of @engine.kind@; the exact scope sentence
-- below must appear for BOTH engine selections.
caseNativeScope :: IO ()
caseNativeScope = do
  r <- runCtl ["capabilities", "--config", fixture "maximal-demo.toml"]
  assertEqual "exit 0 (synthetic)" 0 (ceCode r)
  assertBool "synthetic config states the native binding"
    (nativeScopeLine `isInfixOf` ceOut r)
  r2 <- runCtl ["capabilities", "--config", fixture "real-crypto.toml"]
  assertEqual "exit 0 (openssl)" 0 (ceCode r2)
  assertBool "openssl config states the same binding"
    (nativeScopeLine `isInfixOf` ceOut r2)
  where
    nativeScopeLine = "native-engine: EngineOpenSSL (native paths always run OpenSSL4; engine/active-catalog describe the configured engine)"

caseScenario :: IO ()
caseScenario = do
  r1 <- runCtl ["scenario", "run", "--config", fixture "maximal-demo.toml"
               , "--scenario", fixture "scenario.json"]
  r2 <- runCtl ["scenario", "run", "--config", fixture "maximal-demo.toml"
               , "--scenario", fixture "scenario.json"]
  assertEqual "first run exits 0" 0 (ceCode r1)
  assertEqual "deterministic rerun" (ceOut r1) (ceOut r2)
  assertBool "steps executed" ("steps-executed" `isInfixOf` ceOut r1)
  assertBool "pending honored for async" ("CKR_PENDING" `isInfixOf` ceOut r1)

-- | The shared scenario fixture satisfies the strict loader: it
-- validates, and it carries no rules (nonempty rules reject at load
-- because the runner never executes them).
caseScenarioRulesEmpty :: IO ()
caseScenarioRulesEmpty = do
  body <- BC8.readFile (fixture "scenario.json")
  case parseJson body >>= validateScenario of
    Left err -> assertFailure ("scenario.json must validate: " ++ err)
    Right sc -> do
      assertEqual "no rules carried" [] (scRules sc)
      assertBool "steps present" (not (null (scSteps sc)))

-- | Mirrors the install smoke's membership leg in-process.
-- The smoke asserts CKM_SHA256 over the C-served catalog; this case
-- asserts the same name over the configured-engine catalog behind
-- @capabilities@ (guard pin: serving already provides it).
caseSha256Served :: IO ()
caseSha256Served = do
  r <- runCtl ["capabilities", "--config", fixture "real-crypto.toml"]
  assertEqual "exit 0" 0 (ceCode r)
  let active = case [words (drop (length prefix) ln)
                    | ln <- lines (ceOut r), prefix `isInfixOf` ln] of
        (l : _) -> l
        [] -> []
      prefix = "active-catalog:"
  assertBool "CKM_SHA256 served" ("CKM_SHA256" `elem` active)

-- | The @interfaces:@ line names the configured set plus the
-- effective native set the module actually serves (3.2/3.1/3.0
-- via C_GetInterface/C_GetInterfaceList, 2.40 via
-- C_GetFunctionList): configured values stay distinct from the
-- served set.
caseInterfacesEffective :: IO ()
caseInterfacesEffective = do
  r <- runCtl ["capabilities", "--config", fixture "maximal-demo.toml"]
  assertEqual "exit 0" 0 (ceCode r)
  assertBool "configured set marked plus effective native set"
    ("(configured set; effective native: 3.2 3.1 3.0 via C_GetInterface/C_GetInterfaceList, 2.40 via C_GetFunctionList)" `isInfixOf` ceOut r)

-- | The final @scenario-ok@ line states the simulator scope and
-- the step count in full: the owned logical simulation over the
-- fixture's 12 steps, never native serving.
caseScenarioScope :: IO ()
caseScenarioScope = do
  r <- runCtl ["scenario", "run", "--config", fixture "maximal-demo.toml"
              , "--scenario", fixture "scenario.json"]
  assertEqual "exit 0" 0 (ceCode r)
  assertEqual "simulator scope and step count stated"
    ["scenario-ok (owned logical simulation, 12 steps)"]
    (filter ("scenario-ok" `isPrefixOf`) (lines (ceOut r)))

-- | --version prints the complete cabal version stdout, byte-exact:
-- derivation must not append, truncate, or reformat it. Update the
-- literal on every release bump (check-version.py pins the same).
caseVersionExact :: IO ()
caseVersionExact = do
  r <- runCtl ["--version"]
  assertEqual "version exits 0" 0 (ceCode r)
  assertEqual "complete version stdout" "haskoki-ctl 0.7.2.0\n" (ceOut r)
  assertEqual "no stderr" "" (ceErr r)

-- | The inspect entry normalizes spellings like the open: a query
-- URI refuses as store-invalid (not store-missing).
caseInspectQueryRefused :: IO ()
caseInspectQueryRefused = do
  let q = "file:/definitely/missing.db?mode=memory"
  r <- runCtl ["store", "inspect", "--path", q]
  assertEqual "inspect exits 1" 1 (ceCode r)
  assertEqual "exact refusal" "" (ceOut r)
  assertEqual "exact stderr"
    ("store-invalid: file: URI with query/fragment refused (bare paths only): " ++ q ++ "\n")
    (ceErr r)

-- | The NULL leg: a null input pointer with a nonzero length is
-- refused before any dereference, and the diagnosis names the code
-- plus the repair.
caseDoctorNull :: IO ()
caseDoctorNull = do
  r <- runCtl ["doctor", "null-input"]
  assertEqual "doctor exits 0" 0 (ceCode r)
  assertBool "names a cause" ("cause:" `isInfixOf` ceOut r)
  assertBool "names a fix" ("fix:" `isInfixOf` ceOut r)
  assertBool "names the served code" ("CKR_ARGUMENTS_BAD" `isInfixOf` ceOut r)

-- | The GENERAL_ERROR leg: an unclassified driver failure keeps the
-- general code deliberately, and the diagnosis names the code plus
-- the trace row that carries the typed cause.
caseDoctorGeneralError :: IO ()
caseDoctorGeneralError = do
  r <- runCtl ["doctor", "driver-failure"]
  assertEqual "doctor exits 0" 0 (ceCode r)
  assertBool "names a cause" ("cause:" `isInfixOf` ceOut r)
  assertBool "names a fix" ("fix:" `isInfixOf` ceOut r)
  assertBool "names the served code" ("CKR_GENERAL_ERROR" `isInfixOf` ceOut r)

-- | A symptom outside the inventory renders as unknown (never an
-- invented mapping) and names the known symptoms.
caseDoctorUnknown :: IO ()
caseDoctorUnknown = do
  r <- runCtl ["doctor", "no-such-symptom"]
  assertBool "doctor refuses" (ceCode r /= 0)
  let combined = ceOut r ++ ceErr r
  assertBool "renders as unknown" ("unknown symptom:" `isInfixOf` combined)
  assertBool "names the inventory" ("null-input" `isInfixOf` combined)

-- | The invalid-state leg names the backends' two reasons (a
-- closed backend, a nested key reference), never the
-- one-operation-per-session claim the model refutes (per-session
-- op slots plus dual operations). The nested-key advice says
-- what the reason identifies (the failure class, not the
-- entry: the reason carries no entry id).
caseDoctorInvalidState :: IO ()
caseDoctorInvalidState = do
  r <- runCtl ["doctor", "invalid-state"]
  assertEqual "doctor exits 0" 0 (ceCode r)
  assertBool "names the closed backend" ("closed backend" `isInfixOf` ceOut r)
  assertBool "names the nested key reference" ("nested key reference" `isInfixOf` ceOut r)
  assertBool "drops the one-op claim" (not ("one active" `isInfixOf` ceOut r))
  assertBool "says the reason carries no entry id" ("carries no entry id" `isInfixOf` ceOut r)
  assertBool "drops the names-the-entry promise" (not ("names the key-registry entry" `isInfixOf` ceOut r))

-- | The null-output leg qualifies by call shape: a size query
-- where the output is optional, a refusal where the entry
-- mandates the pointer (C_GetObjectSize with null pulSize).
caseDoctorNullOutput :: IO ()
caseDoctorNullOutput = do
  r <- runCtl ["doctor", "null-output"]
  assertEqual "doctor exits 0" 0 (ceCode r)
  assertBool "names the size query" ("size-query" `isInfixOf` ceOut r)
  assertBool "names the mandatory refusal" ("C_GetObjectSize" `isInfixOf` ceOut r)
  assertBool "names the served code" ("CKR_ARGUMENTS_BAD" `isInfixOf` ceOut r)

-- | @config init@ writes a starter file that loads back to the
-- defaults through the real loader.
caseConfigInit :: IO ()
caseConfigInit = do
  bracket (do tmp <- getTemporaryDirectory
              u <- newUnique
              let dir = tmp </> ("haskoki-configinit-" ++ show (hashUnique u))
              createDirectory dir
              pure dir) removeDirectoryRecursive $ \dir -> do
    let outPath = dir </> "starter.toml"
    r <- runCtl ["config", "init", "--output", outPath]
    assertEqual "init exits 0" 0 (ceCode r)
    eCfg <- loadConfigFile outPath
    case eCfg of
      Left err -> assertFailure ("starter file must load: " ++ show err)
      Right cfg -> assertEqual "starter loads to the defaults" defaultConfig cfg

-- | @capabilities --json@ renders the same fields as the text report
-- as one JSON object (stable key order, byte-identical reruns).
caseCapabilitiesJson :: IO ()
caseCapabilitiesJson = do
  r1 <- runCtl ["capabilities", "--config", fixture "real-crypto.toml", "--json"]
  assertEqual "json exits 0" 0 (ceCode r1)
  r2 <- runCtl ["capabilities", "--config", fixture "real-crypto.toml", "--json"]
  assertEqual "reruns are byte-identical" (ceOut r1) (ceOut r2)
  case parseJson (BC8.pack (ceOut r1)) of
    Left err -> assertFailure ("--json must parse: " ++ err)
    Right (JObj kvs) -> do
      let keys = map fst kvs
      mapM_ (\k -> assertBool ("key present: " ++ k) (k `elem` keys))
        [ "profile", "engine", "native-engine", "template-bounds"
        , "reserved-async", "reserved-limits", "reserved-profile"
        , "reserved-interfaces", "reserved-engine", "interfaces"
        , "active-catalog", "gap-set", "storage.allow_env_seams"
        , "limit.slots", "sim.enabled", "tokens.count"
        ]
      case lookup "active-catalog" kvs of
        Just (JArr names) ->
          assertBool "catalog serves CKM_SHA256" (JStr "CKM_SHA256" `elem` names)
        other -> assertFailure ("active-catalog must be an array, got: " ++ show other)
    Right other -> assertFailure ("top level must be an object, got: " ++ show other)

-- | @capabilities --json@ over a config the loader accepts with a
-- non-ASCII schedule name (an en-dash pasted from rendered docs)
-- stays parser-valid JSON and preserves the name: non-ASCII escapes
-- as @\uXXXX@ before any byte packing, so no narrowed byte (raw
-- 0x13 for U+2013) can reach the output.
caseCapabilitiesJsonUnicode :: IO ()
caseCapabilitiesJsonUnicode = do
  bracket (do tmp <- getTemporaryDirectory
              u <- newUnique
              let dir = tmp </> ("haskoki-jsonunicode-" ++ show (hashUnique u))
              createDirectory dir
              pure dir) removeDirectoryRecursive $ \dir -> do
    let cfgPath = dir </> "unicode-sim.toml"
    -- UTF-8 bytes for @QA@ + U+2013 + @sign:2@ and @caf@ +
    -- U+00E9 + @:1@ (the loader decodes UTF-8; @scheduleChar@
    -- accepts any non-space non-colon name).
    BS.writeFile cfgPath (BC8.pack
      "schema_version = 1\n[sim]\nenabled = true\ndelay_schedule = [\"QA\xe2\x80\x93sign:2\", \"caf\xc3\xa9:1\"]\n")
    chk <- runCtl ["config", "check", "--config", cfgPath]
    assertEqual "unicode schedule config is accepted" 0 (ceCode chk)
    r <- runCtl ["capabilities", "--config", cfgPath, "--json"]
    assertEqual "json exits 0" 0 (ceCode r)
    let out = ceOut r
    assertBool "no narrowed 0x13 byte in output" ('\x13' `notElem` out)
    assertBool "json output is plain ASCII" (all (\c -> c >= ' ' && c < '\DEL' || c == '\n') out)
    case parseJson (BC8.pack out) of
      Left err -> assertFailure ("--json must parse: " ++ err)
      Right (JObj kvs) ->
        assertEqual "schedule names survive the round trip"
          (Just (JStr ("QA" ++ ['\x2013'] ++ "sign:2,caf" ++ ['\xE9'] ++ ":1")))
          (lookup "sim.delay_schedule" kvs)
      Right other -> assertFailure ("top level must be an object, got: " ++ show other)

-- | @config init --output --force@ names no file: the option-shaped
-- token is the missing operand, not a filename, and it must not
-- grant overwrite permission either. Refusal happens before any
-- file is opened.
caseConfigInitMissingOperand :: IO ()
caseConfigInitMissingOperand = do
  hadForceFile <- doesFileExist "--force"
  (do r <- runCtl ["config", "init", "--output", "--force"]
      assertBool "--output --force exits nonzero" (ceCode r /= 0)
      created <- doesFileExist "--force"
      assertBool "no file named --force is written" (created == hadForceFile)
      r2 <- runCtl ["config", "init", "--output"]
      assertBool "bare --output exits nonzero" (ceCode r2 /= 0)
      r3 <- runCtl ["config", "init", "--output", "--output"]
      assertBool "--output --output exits nonzero" (ceCode r3 /= 0)
   ) `finally` (do now <- doesFileExist "--force"
                   when (now && not hadForceFile) (removeFile "--force"))

-- | @config init --output f@ writes, refuses to overwrite without
-- @--force@, and honors @--force@ in either position.
caseConfigInitForcePositions :: IO ()
caseConfigInitForcePositions = do
  bracket (do tmp <- getTemporaryDirectory
              u <- newUnique
              let dir = tmp </> ("haskoki-configinitforce-" ++ show (hashUnique u))
              createDirectory dir
              pure dir) removeDirectoryRecursive $ \dir -> do
    let outPath = dir </> "starter.toml"
    r1 <- runCtl ["config", "init", "--output", outPath]
    assertEqual "first write exits 0" 0 (ceCode r1)
    r2 <- runCtl ["config", "init", "--output", outPath]
    assertEqual "overwrite without --force refused" 1 (ceCode r2)
    r3 <- runCtl ["config", "init", "--output", outPath, "--force"]
    assertEqual "--force after output overwrites" 0 (ceCode r3)
    r4 <- runCtl ["config", "init", "--force", "--output", outPath]
    assertEqual "--force before output overwrites" 0 (ceCode r4)

-- | The shared flag lookup applies the @config init@ rule: an
-- option-shaped token in a value position is a missing operand
-- (usage, exit 2), never a filename to open.
caseFlagOptionShaped :: IO ()
caseFlagOptionShaped = do
  r1 <- runCtl ["capabilities", "--config", "--json"]
  assertEqual "option-shaped --config reports usage" 2 (ceCode r1)
  assertBool "usage names --config" ("--config FILE" `isInfixOf` ceErr r1)
  assertEqual "nothing on stdout" "" (ceOut r1)
  r2 <- runCtl ["config", "check", "--config", "--bogus"]
  assertEqual "option-shaped check reports usage" 2 (ceCode r2)
  r3 <- runCtl ["capabilities", "--json", "--config", fixture "real-crypto.toml"]
  assertEqual "flag order still resolves" 0 (ceCode r3)

caseHelpHonest :: IO ()
caseHelpHonest = do
  r <- runCtl ["--help"]
  assertEqual "help exits 0" 0 (ceCode r)
  let h = ctlHelp ++ ceOut r
  assertBool "mentions owned instance" ("owned" `isInfixOf` h)
  assertBool "no remote-control claim" (not ("remote live control" `isInfixOf` h))
  assertBool "says so" ("cannot reach into" `isInfixOf` h)

-- | The editor round trip on the file a configuration names, and what
-- it refuses: bad values leave the file alone, a file the module would
-- ignore is an error until it is cleared.
caseLive :: IO ()
caseLive = bracket create removeDirectoryRecursive $ \dir -> do
  let cfg = dir </> "haskoki.toml"
      file = dir </> "live.toml"
      live args = runCtl (["live", "--config", cfg] ++ args)
      ok label args want = do
        r <- live args
        assertEqual (label ++ ": " ++ ceErr r) 0 (ceCode r)
        assertBool (label ++ ": " ++ ceOut r) (want `isInfixOf` ceOut r)
      refused label args want = do
        r <- live args
        assertEqual label 1 (ceCode r)
        assertBool (label ++ ": " ++ ceErr r) (want `isInfixOf` ceErr r)
  writeFile cfg "schema_version = 1\n"
  refused "no control.file" ["show"] "no control file"
  writeFile cfg ("[control]\nfile = \"" ++ file ++ "\"\n")
  ok "no file yet" ["show"] "# no effects"
  ok "set" ["set", "write_protected", "true"] "write_protected = true"
  ok "set a list" ["set", "fail", "C_Sign:3:CKR_DEVICE_ERROR,C_Login:*:CKR_HOST_MEMORY"]
    "fail = [\"C_Sign:3:CKR_DEVICE_ERROR\", \"C_Login:*:CKR_HOST_MEMORY\"]"
  text <- BC8.unpack <$> BS.readFile file
  assertBool "both settings are in the file"
    ("write_protected = true" `isInfixOf` text && "C_Login" `isInfixOf` text)
  refused "a misspelled function" ["set", "delay_ms", "C_Sing:5"] "C_Sing"
  refused "an unknown key" ["set", "delays", "C_Sign:5"] "delays"
  after <- BC8.unpack <$> BS.readFile file
  assertEqual "a refused value leaves the file alone" text after
  writeFile file "write_protected = perhaps\n"
  refused "a bad file" ["show"] "bad value"
  ok "clear" ["clear"] "# no effects"
  gone <- doesFileExist file
  assertBool "clear removes the file" (not gone)
  ok "clear twice" ["clear"] "# no effects"
  mapM_ (\args -> runCtl args >>= assertEqual (unwords args) 2 . ceCode)
    [["live"], ["live", "show"], ["live", "--config", cfg], ["live", "--config", "--x", "show"]]
  where
    create = do
      base <- getTemporaryDirectory
      unique <- hashUnique <$> newUnique
      now <- getMonotonicTimeNSec
      let dir = base </> ("haskoki-ctl-live-" ++ show now ++ "-" ++ show unique)
      createDirectory dir
      pure dir

-- | The scenario-file loader shares the control parser: a raw UTF-8
-- scenario name parses to the same code points (control).
caseScenarioUtf8Name :: IO ()
caseScenarioUtf8Name = do
  let body = TE.encodeUtf8 (T.pack
        "{\"schema_version\":1,\"name\":\"d\\u00e9mo-\\ud83d\\ude00-démo\",\"rules\":[],\"steps\":[{\"action\":\"initialize\"}]}")
  case parseJson body >>= validateScenario of
    Left err -> assertFailure ("non-ASCII scenario must validate: " ++ err)
    Right sc -> assertEqual "name code points" "d\233mo-\128512-d\233mo" (scName sc)
