{-# LANGUAGE CPP #-}
{- | CLI contract suite (hermetic).

@config check@, @capabilities@, the control file editor, and help text
that never claims to reach into another process. Store
subcommands live in the storage suite (needs file/SQLite deps).
-}
module CtlSpec (spec) where

import qualified Data.ByteString.Char8 as BC8
import qualified Data.ByteString as BS
import Control.Concurrent (forkIO, newEmptyMVar, putMVar, takeMVar)
import Control.Exception (SomeException, bracket, finally, try)
import Control.Monad (when)
import Data.List (isInfixOf, isPrefixOf)
import Data.Unique (hashUnique, newUnique)
import System.Directory (createDirectory, doesFileExist, getTemporaryDirectory, removeDirectoryRecursive, removeFile)
import GHC.Clock (getMonotonicTimeNSec)
import System.FilePath ((</>))
import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (assertBool, assertEqual, assertFailure, testCase)

import Haskoki.Ctl (CtlExit (..), ctlHelp, runCtl)
import Haskoki.Ctl.Json (Json (..), renderJson)
import Haskoki.Runtime.Config (Config (..), TraceCfg (..), defaultConfig, loadConfigFile, settings)

spec :: TestTree
spec = testGroup "Haskoki-ctl"
  [ testCase "config check accepts the example TOMLs" caseConfigAccept
  , testCase "config check rejects a bad key" caseConfigReject
  , testCase "capabilities reports catalog + gaps" caseCapabilities
  , testCase "help never claims to reach into another process" caseHelpHonest
  , testCase "live edits the control file and refuses bad values" caseLive
  , testCase "live refuses a control file over 64 KiB" caseLiveSize
  , testCase "concurrent live sets of distinct slots keep both" caseLiveConcurrent
  , testCase "openssl catalog serves CKM_SHA256" caseSha256Served
  , testCase "version prints complete cabal stdout" caseVersionExact
  , testCase "store inspect refuses query URIs" caseUnlockQueryRefused
  , testCase "arguments and help of every command" caseArguments
  , testCase "config init emits a file that loads" caseConfigInit
  , testCase "capabilities --json has the report keys" caseCapabilitiesJson
  , testCase "json text is escaped" caseJsonEscapes
  , testCase "config init refuses a missing output operand" caseConfigInitMissingOperand
  , testCase "config init keeps --force overwrite positions" caseConfigInitForcePositions
  , testCase "option-shaped flag values report usage" caseFlagOptionShaped
  , testCase "seed-token targets are validated before writes" caseSeedTokenValidation
  ]

fixture :: FilePath -> FilePath
fixture name = "tests/ops/fixtures/" ++ name

caseConfigAccept :: IO ()
caseConfigAccept = do
  r1 <- runCtl ["config", "check", "--config", fixture "demo.toml"]
  r2 <- runCtl ["config", "check", "--config", fixture "multi-token.toml"]
  assertEqual "demo ok" (CtlExit 0 "config-ok\n" "") r1
  assertEqual "multi-token ok" (CtlExit 0 "config-ok\n" "") r2

caseConfigReject :: IO ()
caseConfigReject = do
  r <- runCtl ["config", "check", "--config", fixture "PROVENANCE.md"]
  assertBool "a text file is not a config" (ceCode r /= 0)

caseCapabilities :: IO ()
caseCapabilities = do
  r <- runCtl ["capabilities", "--config", fixture "demo.toml"]
  assertEqual "exit 0" 0 (ceCode r)
  let out = lines (ceOut r)
      active = reportLine "mechanisms:" out
      gaps = reportLine "not_implemented:" out
  assertEqual "the report"
    [ "interfaces: 2.40 3.0 3.1 3.2", "storage.kind: memory", "limits.sessions: 1024", "limits.objects: 100000"
    , "limits.template_attributes: 64", "limits.attribute_bytes: 4194304", "tokens: haskoki-demo" ]
    (take 7 out)
  assertEqual "and two lists" 9 (length out)
  -- The catalogs derive from the registry: every tested behavior is
  -- served, and both together are the 465-mechanism baseline.
  assertEqual "active count, 6 of them of the 3.3 draft" 335 (length active)
  assertEqual "gap count" 136 (length gaps)
  assertBool "active/gaps disjoint" (null [n | n <- active, n `elem` gaps])
  mapM_ (\n -> assertBool ("serves " ++ n) (n `elem` active))
    [ "CKM_HOTP", "CKM_RSA_PKCS", "CKM_AES_GCM", "CKM_HOTP_KEY_GEN", "CKM_AES_KEY_GEN"
    , "CKM_ML_KEM", "CKM_ML_KEM_KEY_PAIR_GEN", "CKM_KMAC128", "CKM_HASKOKI_SSH_KDF" ]
  assertBool "gaps XMSS" ("CKM_XMSS" `elem` gaps)
  assertBool "no bare HMAC phantom" ("CKM_HMAC" `notElem` active ++ gaps)
  withTempDir $ \dir -> do
    let conf = dir </> "plain.toml"
    writeFile conf "experimental_mechanisms = false\n"
    plain <- lines . ceOut <$> runCtl ["capabilities", "--config", conf]
    assertEqual "without the draft" 329 (length (reportLine "mechanisms:" plain))
    assertEqual "the same gaps" gaps (reportLine "not_implemented:" plain)
  where
    reportLine prefix out =
      case [drop (length prefix) ln | ln <- out, prefix `isPrefixOf` ln] of
        (l : _) -> words l
        [] -> []

-- | Mirrors the install smoke's membership leg in-process.
-- The smoke asserts CKM_SHA256 over the C-served catalog; this case
-- asserts the same name over the catalog behind
-- @capabilities@ (guard pin: serving already provides it).
caseSha256Served :: IO ()
caseSha256Served = do
  r <- runCtl ["capabilities", "--config", fixture "demo.toml"]
  assertEqual "exit 0" 0 (ceCode r)
  let active = case [words (drop (length prefix) ln)
                    | ln <- lines (ceOut r), prefix `isPrefixOf` ln] of
        (l : _) -> l
        [] -> []
      prefix = "mechanisms:"
  assertBool "CKM_SHA256 served" ("CKM_SHA256" `elem` active)

-- | --version prints the complete cabal version stdout, byte-exact:
-- derivation must not append, truncate, or reformat it. Update the
-- literal on every release bump (check-version.py pins the same).
caseVersionExact :: IO ()
caseVersionExact = do
  r <- runCtl ["--version"]
  assertEqual "version exits 0" 0 (ceCode r)
  assertEqual "complete version stdout" ("haskoki-ctl " ++ CURRENT_PACKAGE_VERSION ++ "\n") (ceOut r)
  assertEqual "no stderr" "" (ceErr r)

-- | The unlock entry normalizes spellings like the open: a query
-- URI refuses as store-spelling (not store-missing).
caseUnlockQueryRefused :: IO ()
caseUnlockQueryRefused = do
  let q = "file:/definitely/missing.db?mode=memory"
  r <- runCtl ["store", "unlock", "--path", q]
  assertEqual "unlock exits 1" 1 (ceCode r)
  assertEqual "exact refusal" "" (ceOut r)
  assertEqual "exact stderr"
    ("store-spelling: file: URI with query/fragment refused (bare paths only): " ++ q ++ "\n")
    (ceErr r)

withTempDir :: (FilePath -> IO a) -> IO a
withTempDir = bracket create removeDirectoryRecursive
  where
    create = do
      tmp <- getTemporaryDirectory
      u <- newUnique
      let dir = tmp </> ("haskoki-ctl-" ++ show (hashUnique u))
      createDirectory dir
      pure dir

-- | @config init@ writes a starter file that loads back to the
-- defaults through the real loader.
caseConfigInit :: IO ()
caseConfigInit = do
  withTempDir $ \dir -> do
    let outPath = dir </> "starter.toml"
    r <- runCtl ["config", "init", "--output", outPath]
    assertEqual "init exits 0" 0 (ceCode r)
    eCfg <- loadConfigFile outPath
    case eCfg of
      Left err -> assertFailure ("starter file must load: " ++ show err)
      Right cfg -> assertEqual "starter loads to the defaults"
        defaultConfig { cfgTrace = (cfgTrace defaultConfig) { tcPath = dir </> "haskoki-{pid}.jsonl" } } cfg
    -- Loading cannot tell a setting that the file leaves out.
    body <- readFile outPath
    assertEqual "top-level settings that the file does not show" []
      [key | ("", key) <- settings, not (any ((key ++ " = ") `isPrefixOf`) (lines body))]

-- | @capabilities --json@ renders the same fields as the text report
-- as one JSON object (stable key order, byte-identical reruns).
caseCapabilitiesJson :: IO ()
caseCapabilitiesJson = do
  r1 <- runCtl ["capabilities", "--config", fixture "demo.toml", "--json"]
  assertEqual "json exits 0" 0 (ceCode r1)
  r2 <- runCtl ["capabilities", "--config", fixture "demo.toml", "--json"]
  assertEqual "reruns are byte-identical" (ceOut r1) (ceOut r2)
  assertBool "the fields" (("{\"interfaces\":[\"2.40\",\"3.0\",\"3.1\",\"3.2\"],\"storage\":{\"kind\":\"memory\",\"path\":null},"
    ++ "\"limits\":{\"sessions\":1024,\"objects\":100000,\"template_attributes\":64,\"attribute_bytes\":4194304},"
    ++ "\"tokens\":[\"haskoki-demo\"],\"mechanisms\":[\"CKM_") `isPrefixOf` ceOut r1)
  assertBool "and what is missing" (",\"not_implemented\":[\"CKM_" `isInfixOf` ceOut r1)
  assertBool "catalog serves CKM_SHA256" ("\"CKM_SHA256\"" `isInfixOf` ceOut r1)

-- | Labels and paths may hold any character: the output stays ASCII.
caseJsonEscapes :: IO ()
caseJsonEscapes = mapM_ check
  [ (JStr "a\"b\\c\n\SOH", "\"a\\\"b\\\\c\\n\\u0001\"")
  , (JStr "caf\xe9 \x2013", "\"caf\\u00e9 \\u2013\"")
  , (JStr "\x1F600", "\"\\ud83d\\ude00\"")
  , (JObj [("k\xe9", JArr [JNull, JBool True, JBool False, JNum (-3)])], "{\"k\\u00e9\":[null,true,false,-3]}")
  ]
  where check (value, text) = assertEqual (show value) (BC8.pack text) (renderJson value)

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

-- | Repeated @--seed-token@ (#125): unknown, repeated and blank
-- targets and the combination with @--seed-keys@ refuse with exit 1
-- before the directory is touched. The option itself is new: without
-- it the parser reports exit 2.
caseSeedTokenValidation :: IO ()
caseSeedTokenValidation = do
  let dir = "/tmp/haskoki-125-no-such-dir-xyz"
      new args = runCtl (["token", "new", "--dir", dir] ++ args)
      refused label args want = do
        r <- new args
        assertEqual (label ++ ": exit 1, got " ++ show r) 1 (ceCode r)
        assertEqual (label ++ ": nothing on stdout") "" (ceOut r)
        assertBool (label ++ ": " ++ ceErr r) (want `isInfixOf` ceErr r)
  refused "seed-keys with seed-token"
    ["--label", "a", "--label", "b", "--seed-keys", "--seed-token", "a"] "--seed-token"
  refused "unknown target"
    ["--label", "a", "--seed-token", "b"] "\"b\""
  refused "repeated target"
    ["--label", "a", "--label", "b", "--seed-token", "a", "--seed-token", "a"] "\"a\""
  refused "blank target"
    ["--label", "a", "--seed-token", ""] "blank"
  refused "spaces target"
    ["--label", "a", "--seed-token", "   "] "blank"
  missing <- doesFileExist dir
  assertBool "no file left behind" (not missing)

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
  r3 <- runCtl ["capabilities", "--json", "--config", fixture "demo.toml"]
  assertEqual "flag order still resolves" 0 (ceCode r3)

caseHelpHonest :: IO ()
caseHelpHonest = do
  r <- runCtl ["--help"]
  assertEqual "help exits 0" 0 (ceCode r)
  assertEqual "the same text" ctlHelp (ceOut r)
  assertBool "no remote-control claim" (not ("remote live control" `isInfixOf` ctlHelp))

-- | One parser for every command: unknown and repeated arguments are
-- errors, and each command explains itself.
caseArguments :: IO ()
caseArguments = do
  mapM_ (wrong "unknown argument --bogus") [c ++ ["--bogus"] | c <- names]
  mapM_ (wrong "unknown argument extra") [c ++ ["extra"] | c <- names, c /= ["live"]]
  mapM_ (wrong "is there twice") [["token", "show", "--dir", "a", "--dir", "b"], ["capabilities", "--json", "--json"]]
  mapM_ (wrong "not both") [c ++ ["--dir", "a", "--config", "b"] | c <- [["token", "show"], ["config", "check"]]]
  mapM_ (wrong "needs a value") [["token", "show", "--dir"], ["token", "show", "--config="], ["token", "new", "--dir", "--seed-keys"]]
  mapM_ (wrong "takes no value") [["token", "show", "--json=yes"]]
  mapM_ (wrong "missing --dir") [["token", "new"]]
  mapM_ (wrong "unknown command") [["tokn"], ["token"], ["help", "tokn"], ["doctor", "x"], ["store", "inspect", "--path", "a"]]
  viaWord <- runCtl ["help"]
  assertEqual "help" (CtlExit 0 ctlHelp "") viaWord
  mapM_ explains names
  group <- runCtl ["help", "token"]
  assertEqual "a group" (0, 3) (ceCode group, length (lines (ceOut group)))
  where
    names = [ ["token", "new"], ["token", "show"], ["token", "reset"], ["live"], ["config", "check"], ["config", "init"]
            , ["capabilities"], ["store", "check"], ["store", "migrate"], ["store", "unlock"] ]
    wrong why args = do
      r <- runCtl args
      assertEqual (unwords args) (2, "") (ceCode r, ceOut r)
      assertBool (unwords args ++ ": " ++ ceErr r) (why `isInfixOf` ceErr r)
    explains name = do
      r <- runCtl (name ++ ["--help"])
      viaHelp <- runCtl ("help" : name)
      assertEqual (unwords name ++ ": both ways") r viaHelp
      assertEqual (unwords name) (0, "") (ceCode r, ceErr r)
      assertBool (unwords name ++ ": usage") (("usage: haskoki-ctl " ++ unwords name) `isPrefixOf` ceOut r)
      assertBool (unwords name ++ " in the list") (("  " ++ unwords name ++ " ") `isInfixOf` ctlHelp)

-- | The editor round trip on the file a configuration names, and what
-- it refuses: bad values leave the file alone, a file the module would
-- ignore is an error until it is cleared, and without the directory
-- every edit refuses, clear too.
caseLive :: IO ()
caseLive = bracket freshDir removeDirectoryRecursive $ \dir -> do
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
  ok "set pending polls" ["set", "async_pending_polls", "3"] "async_pending_polls = 3"
  refused "too many pending polls" ["set", "async_pending_polls", "1001"] "0 to 1000"
  refused "negative pending polls" ["set", "async_pending_polls", "-1"] "needs a number"
  ok "set for one slot" ["set", "--slot", "0", "output", "C_Sign:longer:8"]
    "[slot.0]\noutput = [\"C_Sign:longer:8\"]"
  ok "drop sessions" ["drop-sessions"] "\ndrop_sessions = "
  dropped <- BC8.unpack <$> BS.readFile file
  ok "drop them again" ["drop-sessions"] "\ndrop_sessions = "
  ok "of one slot" ["drop-sessions", "--slot", "0"] "[slot.0]\noutput = [\"C_Sign:longer:8\"]\ndrop_sessions = "
  droppedMore <- BC8.unpack <$> BS.readFile file
  let values = filter ("drop_sessions" `isInfixOf`) . lines
  assertBool "other values" (all (`notElem` values droppedMore) (values dropped) && length (values droppedMore) == 2)
  refused "drop sessions of no slot" ["drop-sessions", "--slot", "1"] "no such slot"
  refused "a slot the module does not have" ["set", "--slot", "1", "write_protected", "true"]
    "no such slot"
  refused "a bound for one slot" ["set", "--slot", "0", "max_objects", "5"] "whole module"
  writeFile file "[slot.0]\nattributes = [\"CKA_LABLE:stop\"]\n"
  refused "a mistake in a slot table" ["show"] "CKA_LABLE"
  writeFile file "write_protected = perhaps\n"
  refused "a bad file" ["show"] "write_protected needs"
  ok "clear" ["clear"] "# no effects"
  gone <- doesFileExist file
  assertBool "clear removes the file" (not gone)
  ok "clear twice" ["clear"] "# no effects"
  writeFile cfg ("[control]\nfile = \"" ++ dir </> "gone" </> "live.toml" ++ "\"\n")
  refused "a set where the directory is missing" ["set", "write_protected", "true"] "live.toml.lock"
  refused "a clear where the directory is missing" ["clear"] "live.toml.lock"
  mapM_ (\args -> runCtl args >>= assertEqual (unwords args) 2 . ceCode)
    [["live"], ["live", "show"], ["live", "--config", cfg, "set", "--slot", "x", "fail", ""], ["live", "--config", cfg], ["live", "--config", "--x", "show"]]

freshDir :: IO FilePath
freshDir = do
  base <- getTemporaryDirectory
  unique <- hashUnique <$> newUnique
  now <- getMonotonicTimeNSec
  let dir = base </> ("haskoki-ctl-live-" ++ show now ++ "-" ++ show unique)
  createDirectory dir
  pure dir

-- | The file-size contract (#104): the module ignores a control file
-- over 64 KiB, so @live set@ refuses to write one and @live show@
-- reports one it finds. Both boundaries, through the real command.
caseLiveSize :: IO ()
caseLiveSize = bracket freshDir removeDirectoryRecursive $ \dir -> do
  let cfg = dir </> "haskoki.toml"
      file = dir </> "live.toml"
      live args = runCtl (["live", "--config", cfg] ++ args)
      ok label args = do
        r <- live args
        assertEqual (label ++ ": " ++ ceErr r) 0 (ceCode r)
      refused label args want = do
        r <- live args
        assertEqual label 1 (ceCode r)
        assertBool (label ++ ": " ++ ceErr r) (want `isInfixOf` ceErr r)
      huge n = "CKA_LABEL:value:" ++ replicate n '4'
  writeFile cfg ("[control]\nfile = \"" ++ file ++ "\"\n")
  -- `token_present = false` is 22 bytes with its newline; the
  -- attributes line adds 34 plus the hex digits. 65480 digits land
  -- exactly on 65536.
  ok "one setting" ["set", "token_present", "false"]
  ok "exactly 64 KiB" ["set", "attributes", huge 65480]
  fit <- BS.readFile file
  assertEqual "the file is 65536 bytes" 65536 (BS.length fit)
  ok "show of a file at the limit" ["show"]
  refused "two bytes over" ["set", "attributes", huge 65482] "64 KiB"
  kept <- BS.readFile file
  assertEqual "a refused set leaves the file alone" fit kept
  -- `write_protected = true` is 23 bytes: 65480 digits land exactly
  -- on 65537, one byte over.
  ok "clear" ["clear"]
  ok "one setting" ["set", "write_protected", "true"]
  refused "one byte over" ["set", "attributes", huge 65480] "64 KiB"
  small <- BS.readFile file
  assertEqual "the good file stays" "write_protected = true\n" (BC8.unpack small)
  -- An oversized file on disk: show reports it, set refuses it, clear
  -- still removes it.
  writeFile file ("token_present = false  # " ++ replicate 65511 'x' ++ "\n")
  big <- BS.readFile file
  assertEqual "the file is 65537 bytes" 65537 (BS.length big)
  refused "show of an oversized file" ["show"] "64 KiB"
  refused "set onto an oversized file" ["set", "write_protected", "true"] "64 KiB"
  keptBig <- BS.readFile file
  assertEqual "a refused set leaves the bad file alone" big keptBig
  ok "clear removes it" ["clear"]
  gone <- doesFileExist file
  assertBool "clear removes the file" (not gone)

-- | Two editors at once (#117): each @live set@ writes its own slot
-- table, both commands succeed, and both tables are in the file. No
-- timing: the test only joins the two threads and reads the file.
caseLiveConcurrent :: IO ()
caseLiveConcurrent = bracket freshDir removeDirectoryRecursive $ \dir -> do
  let cfg = dir </> "haskoki.toml"
      file = dir </> "live.toml"
      live args = runCtl (["live", "--config", cfg] ++ args)
  writeFile cfg ("schema_version = 1\n[control]\nfile = \"" ++ file
    ++ "\"\n[tokens]\nlabels = [\"app\", \"backup\"]\n")
  mapM_ (\_ -> once live file) [1 .. rounds]
  where
    rounds = 20 :: Int
    once live file = do
      cleared <- live ["clear"]
      assertEqual ("clear: " ++ ceErr cleared) 0 (ceCode cleared)
      ma <- newEmptyMVar
      mb <- newEmptyMVar
      _ <- forkIO (try (live ["set", "--slot", "0", "token_present", "false"]) >>= putMVar ma)
      _ <- forkIO (try (live ["set", "--slot", "1", "token_present", "false"]) >>= putMVar mb)
      ea <- takeMVar ma
      eb <- takeMVar mb
      ra <- either (assertFailure . show) pure (ea :: Either SomeException CtlExit)
      rb <- either (assertFailure . show) pure (eb :: Either SomeException CtlExit)
      assertEqual ("slot 0: " ++ ceErr ra) 0 (ceCode ra)
      assertEqual ("slot 1: " ++ ceErr rb) 0 (ceCode rb)
      text <- BC8.unpack <$> BS.readFile file
      assertBool ("both slots kept:\n" ++ text)
        ("[slot.0]" `isInfixOf` text && "[slot.1]" `isInfixOf` text)
