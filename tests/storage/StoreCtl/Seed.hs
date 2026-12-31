{- | Store-command seed/demo-PIN cases.
-}
{-# LANGUAGE OverloadedStrings #-}
module StoreCtl.Seed
  ( caseSeedDemoPinsWarns
  , caseMigrateDemoPinsWarns
  , caseMigratePinDigitsInRunTokens
  , casePinBytesCheckStrict
  , caseRestrictedSeedRefuses
  , caseRestrictedFreezeRefuses
  ) where

import qualified Data.ByteString as BS
import Data.List (isInfixOf, isPrefixOf)
import System.Directory (createDirectory)
import System.FilePath ((</>))
import Test.Tasty.HUnit (assertBool, assertEqual, assertFailure)

import Haskoki.Ctl (CtlExit (..), runCtl)
import Haskoki.Ctl.Store (storeMigrateCommandWith)
import Haskoki.Runtime.Storage.Preflight (MigrateHooks (..), noMigrateHooks)
import Haskoki.FFI.Standard (StdStoreError (..))
import Haskoki.Types (TokenId (..))

import StoreFixtures
import StoreCtl.Fixtures

-- | 'writeStoreConfig' with one more top-level line.
writeStoreConfigWith :: FilePath -> FilePath -> String -> [String] -> [String] -> [String] -> IO FilePath
writeStoreConfigWith cfgPath store line labels sos users = do
  writeFile cfgPath $ unlines
    [ "schema_version = 1", line
    , "[storage]", "kind = \"sqlite\"", "path = " ++ show store
    , "[trace]", "enabled = false"
    , "[tokens]", "labels = " ++ show labels, "so_pins = " ++ show sos
    , "user_pins = " ++ show users
    ]
  pure cfgPath

-- | Seeding a fresh persistent store with the catalog's example
-- PINs warns on stderr, naming no PIN bytes; a catalog with
-- private PINs stays silent.
caseSeedDemoPinsWarns :: IO ()
caseSeedDemoPinsWarns = withScratch "ctl-seed-warn" $ \dir -> do
  let store = dir </> "seed.sqlite"; capture = dir </> "stderr.log"
  cfgPath <- writeStoreConfig (dir </> "c.toml") store
    ["haskoki-demo"] ["5678"] ["1234"]
  cfg <- loadConfigOrFail cfgPath
  withStderrToFile capture $
    openReconciled store cfg >>= either (assertFailure . show) closeAcquired
  warned <- readFile capture
  assertBool "seed warns" ("demo-pins:" `isInfixOf` warned)
  assertNoPins "seed warning" warned
  assertNoDemoPinBytes dir warned
  let store2 = dir </> "seed2.sqlite"; capture2 = dir </> "stderr2.log"
  cfgPath2 <- writeStoreConfig (dir </> "c2.toml") store2
    ["haskoki-demo"] ["58213946"] ["12873465"]
  cfg2 <- loadConfigOrFail cfgPath2
  withStderrToFile capture2 $
    openReconciled store2 cfg2 >>= either (assertFailure . show) closeAcquired
  silent <- readFile capture2
  assertBool "private PINs stay silent" (not ("demo-pins:" `isInfixOf` silent))

-- | Migrating a store whose frozen credentials carry the
-- example PINs warns on stdout, naming no PIN bytes.
caseMigrateDemoPinsWarns :: IO ()
caseMigrateDemoPinsWarns = withScratch "ctl-migrate-warn" $ \dir -> do
  let store = dir </> "legacy.sqlite"; backups = dir </> "backups"
  createDirectory backups
  makeSchemaStore 2 store [fixtureToken 1 0 "haskoki-demo"] []
  cfgPath <- writeStoreConfig (dir </> "c.toml") store
    ["haskoki-demo"] ["5678"] ["1234"]
  r <- runCtl ["store", "migrate", "--path", store, "--config", cfgPath, "--backup-dir", backups]
  assertEqual ("migrate exits 0; stderr: " ++ ceErr r) 0 (ceCode r)
  assertBool "freeze warns" ("demo-pins:" `isInfixOf` ceOut r)
  assertBool "done" ("migrate-done" `elem` lines (ceOut r))
  assertNoPins "migrate warning" (ceOut r ++ ceErr r)
  assertNoDemoPinBytes dir (ceOut r ++ ceErr r)

-- | The example-PIN byte check holds when the scratch path and the
-- clock both carry the PINs' digits: the scratch prefix holds 1234
-- and the clock reads an epoch holding 5678, so both appear in the
-- receipt's paths and epoch lines, yet no PIN counts as printed.
caseMigratePinDigitsInRunTokens :: IO ()
caseMigratePinDigitsInRunTokens = withScratch "ctl-migrate-1234" $ \dir -> do
  let store = dir </> "legacy.sqlite"; backups = dir </> "backups"
      clock = noMigrateHooks { mhClock = pure 1797567873 }
  createDirectory backups
  makeSchemaStore 2 store [fixtureToken 1 0 "haskoki-demo"] []
  cfgPath <- writeStoreConfig (dir </> "c.toml") store
    ["haskoki-demo"] ["5678"] ["1234"]
  (code, out, err) <- storeMigrateCommandWith clock
    ["--path", store, "--config", cfgPath, "--backup-dir", backups]
  assertEqual ("migrate exits 0; stderr: " ++ err) 0 code
  assertBool "freeze warns" ("demo-pins:" `isInfixOf` out)
  assertBool "the path carries 1234" ((dir </> "legacy.sqlite") `isInfixOf` out && "1234" `isInfixOf` dir)
  assertBool "the epoch carries 5678" ("backup-epoch-seconds: 1797567873" `elem` lines out)
  assertNoDemoPinBytes dir (out ++ err)

-- | The byte check stays strict: digits inside cut tokens pass, a
-- PIN printed anywhere else fails, a cut never joins two digit runs
-- into a PIN, and a token no longer than the PIN is never cut. The
-- scratch stem pads the pid, so a pid equal to a 4-digit PIN never
-- stands as a whole number in a path.
casePinBytesCheckStrict :: IO ()
casePinBytesCheckStrict = do
  let dir = "/tmp/ctl-migrate-warn-5678-0"
      epoch = "1797567873"
      out = "store: " ++ dir ++ "/legacy.sqlite\nbackup-epoch-seconds: " ++ epoch ++ "\n"
  assertBool "a raw scan trips on the run tokens" ("5678" `isInfixOf` out)
  assertBool "digits inside cut tokens pass" (not (carriesPinBytes [dir, epoch] "5678" out))
  assertBool "a printed PIN fails" (carriesPinBytes [dir, epoch] "5678" (out ++ "pin 5678\n"))
  assertBool "a PIN glued to a cut token fails" (carriesPinBytes [dir] "5678" (dir ++ "5678"))
  assertBool "a cut never joins digits" (not (carriesPinBytes ["abcde"] "1234" "12abcde34"))
  assertBool "a PIN-length token is never cut" (carriesPinBytes ["5678"] "5678" "pin 5678")
  assertEqual "receipt run tokens" ["ab12", "1797567873", "1797567874"]
    (receiptRunTokens "store: /x\nbackup-sha256: ab12\nbackup-epoch-seconds: 1797567873\ncompleted-epoch-seconds: 1797567874\n")
  assertNoPins "padded scratch stem" (scratchStem "ctl" 5678 ++ "0/store.sqlite")
  assertNoPins "padded scratch stem" (scratchStem "ctl" 1234 ++ "0/store.sqlite")

-- | The run-dependent values of a migrate receipt in an output: the
-- backup digest and the two epochs (the backup epoch also names the
-- backup and receipt files).
receiptRunTokens :: String -> [String]
receiptRunTokens out =
  [ v | l <- lines out, (k, ':' : ' ' : v) <- [break (== ':') l], k `elem` keys ]
  where keys = ["backup-sha256", "backup-epoch-seconds", "completed-epoch-seconds"]

-- | No example PIN's bytes appear in a store command's output once
-- the scratch path and the receipt's run tokens are cut out.
assertNoDemoPinBytes :: FilePath -> String -> IO ()
assertNoDemoPinBytes dir text = do
  let cut = dir : receiptRunTokens text
  assertBool "no SO PIN bytes" (not (carriesPinBytes cut "5678" text))
  assertBool "no user PIN bytes" (not (carriesPinBytes cut "1234" text))

-- | With @refuse_example_pins@, seeding a persistent store
-- with the example PINs refuses instead of warning: the open
-- fails, no token or credential rows land, and a catalog with
-- private PINs still opens.
caseRestrictedSeedRefuses :: IO ()
caseRestrictedSeedRefuses = withScratch "ctl-restricted" $ \dir -> do
  let store = dir </> "seed.sqlite"
  cfgPath <- writeStoreConfigWith (dir </> "c.toml") store
    "refuse_example_pins = true" ["haskoki-demo"] ["5678"] ["1234"]
  cfg <- loadConfigOrFail cfgPath
  r <- openReconciled store cfg
  case r of
    Left err -> assertEqual "demo refusal" (StdStoreDemoPinsRefused [TokenId 1]) err
    Right acq -> closeAcquired acq >> assertFailure "restricted seed must refuse"
  roTexts store "SELECT token_id FROM tokens ORDER BY token_id"
    >>= assertEqual "no token rows land" []
  roTexts store "SELECT token_id FROM credentials ORDER BY token_id"
    >>= assertEqual "no credential rows land" []
  let store2 = dir </> "seed2.sqlite"
  cfgPath2 <- writeStoreConfigWith (dir </> "c2.toml") store2
    "refuse_example_pins = true" ["haskoki-demo"] ["58213946"] ["12873465"]
  cfg2 <- loadConfigOrFail cfgPath2
  openReconciled store2 cfg2 >>= either (assertFailure . show) closeAcquired

-- | With @refuse_example_pins@, a store that would freeze
-- example PINs refuses in both tools (the last config has the
-- spelling of 0.8): migrate exits 1 with
-- the demo refusal and writes nothing, and check reports the
-- same refusal with the plan on stdout.
caseRestrictedFreezeRefuses :: IO ()
caseRestrictedFreezeRefuses = withScratch "ctl-restricted" $ \dir -> do
  let store = dir </> "legacy.sqlite"; backups = dir </> "backups"
  createDirectory backups
  makeSchemaStore 2 store [fixtureToken 1 0 "haskoki-demo"] []
  cfgPath <- writeStoreConfigWith (dir </> "c.toml") store
    "refuse_example_pins = true" ["haskoki-demo"] ["5678"] ["1234"]
  before <- captureState store
  m <- runCtl ["store", "migrate", "--path", store, "--config", cfgPath, "--backup-dir", backups]
  assertEqual "migrate exits 1" 1 (ceCode m)
  assertBool "demo refusal tag" ("store-demo-pins-refused:" `isPrefixOf` ceErr m)
  assertUnchanged "refused migrate" before store
  c <- runCtl ["store", "check", "--path", store, "--config", cfgPath]
  assertEqual "check exits 1" 1 (ceCode c)
  assertBool "check names the refusal" ("store-demo-pins-refused:" `isPrefixOf` ceErr c)
  assertBool "check prints the plan" ("actions: freeze-credentials 0000000000000001" `isInfixOf` ceOut c)
  let coldStore = dir </> "cold.sqlite"; journal = coldStore ++ "-journal"
  makeSchemaStore 2 coldStore [fixtureToken 1 0 "haskoki-demo"] []
  cfgCold <- writeStoreConfigWith (dir </> "cc.toml") coldStore
    "refuse_example_pins = true" ["haskoki-demo"] ["5678"] ["1234"]
  BS.writeFile journal (BS.replicate 512 0)
  cc <- runCtl ["store", "check", "--path", coldStore, "--config", cfgCold]
  assertEqual "cold check exits 1" 1 (ceCode cc)
  assertBool "cold check names the refusal" ("store-demo-pins-refused:" `isPrefixOf` ceErr cc)
  let driftStore = dir </> "drift.sqlite"
  makeSchemaStore 2 driftStore
    [fixtureToken 1 0 "haskoki-demo", fixtureToken 2 1 "haskoki-ops"] []
  driftCfg <- writeStoreConfigWith (dir </> "dd.toml") driftStore
    "profile = \"restricted\"" ["haskoki-demo", "haskoki-ops-renamed"] ["5678", "5678"] ["1234", "1234"]
  dc <- runCtl ["store", "check", "--path", driftStore, "--config", driftCfg]
  assertEqual "drift check exits 1" 1 (ceCode dc)
  assertBool "identity keeps precedence" ("store-identity-refused:" `isPrefixOf` ceErr dc)
