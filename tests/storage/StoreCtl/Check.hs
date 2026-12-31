{- | Store-command check cases.
-}
{-# LANGUAGE OverloadedStrings #-}
module StoreCtl.Check
  ( caseCheckOk
  , caseLiveOverrideReopens
  , caseReadOnlySeeds
  , caseCheckMigrationRequired
  , caseShArgvQuotedWord
  , caseCheckHintReplays
  , caseCheckIdentityRefused
  , caseCheckLive
  , caseCheckMissing
  , caseCheckConfigMismatch
  , caseCheckSpellingFirst
  , caseCheckUriDotDot
  , caseCheckJournal
  , caseCheckJournalCold
  , caseCheckUnsupported
  , caseNewerAttribute
  , caseConfigCheckStore
  , caseCheckUsage
  , caseCheckConfigNoPins
  , caseCheckNoPins
  , caseCheckWalShm
  , caseCheckSymlinkWal
  , caseCheckSymlinkHotJournal
  , caseCheckFifoStore
  , caseCheckNonRegularJournal
  , caseCheckUnexpectedTagged
  , caseCheckInterrupt130
  , caseCheckColdJournalIdentityRefused
  ) where

import Control.Concurrent (forkIO, isEmptyMVar, newEmptyMVar, putMVar, takeMVar, threadDelay, throwTo)
import Control.Exception (AsyncException (..), IOException, catch, throwIO, toException, try)
import Control.Monad (unless)
import qualified Data.ByteString as BS
import Data.List (find, isInfixOf, isPrefixOf)
import System.Directory (createDirectory, doesFileExist, listDirectory, removeFile, renameFile)
import System.FilePath ((</>))
import System.Posix.Files (createNamedPipe, createSymbolicLink)
import System.Posix.User (getEffectiveUserID)
import System.Process (readProcess)
import System.Timeout (timeout)
import Test.Tasty.HUnit (assertBool, assertEqual, assertFailure)

import Haskoki.Ctl (CtlExit (..), runCtl)
import Haskoki.Ctl.Args (runCommand)
import Haskoki.Ctl.Store (renderCheckUnexpectedFailure, storeCheck)
import Haskoki.FFI.Standard (StdStoreError (..))
import Haskoki.Runtime.Storage (CommitResult (..), CredentialRecord (..), Store (..), StoreDelta (..), emptyDelta)
import Haskoki.Runtime.Storage.SQLite (openSQLiteStore)
import Haskoki.Session (AdmitDeny (..))
import Haskoki.Types (TokenId (..))

import StoreFixtures
import StoreCtl.Fixtures

caseCheckOk :: IO ()
caseCheckOk = withScratch "ctl-check" $ \dir -> do
  let store = dir </> "store.sqlite"
  cfgPath <- writeStoreConfig (dir </> "c.toml") store fixtureLabels fixtureSo fixtureUser
  cfg <- loadConfigOrFail cfgPath
  openReconciled store cfg >>= either (assertFailure . show) closeAcquired
  r <- check store cfgPath
  assertEqual "exit 0" 0 (ceCode r)
  assertBool "verdict ok" ("verdict: ok" `isInfixOf` ceOut r)
  assertEqual "quiet stderr" "" (ceErr r)

-- | A store written under a live max-objects override stays openable
-- under it, by the module and by config check; lowering the override
-- refuses both without touching the store (#118).
caseLiveOverrideReopens :: IO ()
caseLiveOverrideReopens = withScratch "ctl-live-override" $ \dir -> do
  seedTokenDir dir
  let db = dir </> "token.sqlite"
  eSt <- openSQLiteStore db
  st <- either (assertFailure . show) pure eSt
  addKey st
  rCred <- storeCommit st emptyDelta
    { sdPutCredentials = [CredentialRecord (TokenId 1) "58213946" (Just "12873465")]
    }
  storeClose st
  assertEqual "credential commit" Committed rCred
  let live = dir </> "live.ctl"
  writeFile live "max_objects = 3\n"
  cfgPath <- writeStoreConfig (dir </> "haskoki.toml") db ["haskoki-demo"] ["58213946"] ["12873465"]
  appendFile cfgPath ("[limits]\nobjects = 1\n[control]\nfile = " ++ show live ++ "\n")
  cfg <- loadConfigOrFail cfgPath
  openReconciled db cfg >>= either (assertFailure . show) closeAcquired
  cc <- runCtl ["config", "check", "--config", cfgPath]
  assertEqual ("config check exits 0: " ++ ceErr cc) (0, "config-ok\n", "") (ceCode cc, ceOut cc, ceErr cc)
  before <- captureState db
  writeFile live "max_objects = 1\n"
  eLow <- openReconciled db cfg
  case eLow of
    Left (StdStoreReload AdmitObjectsFull) -> pure ()
    _ -> assertFailure "lowered open must refuse with reload-objects-full"
  cc2 <- runCtl ["config", "check", "--config", cfgPath]
  assertEqual "lowered config check exits 1" (1, "") (ceCode cc2, ceOut cc2)
  assertBool ("lowered tag: " ++ ceErr cc2) ("store-reload-refused" `isInfixOf` ceErr cc2)
  assertUnchanged "lowered" before db
  removeFile live
  cc3 <- runCtl ["config", "check", "--config", cfgPath]
  assertEqual "absent control exits 1" (1, "") (ceCode cc3, ceOut cc3)

-- | A read-only store that still needs token seeds: config check
-- reports the pending write and fails without touching the store,
-- store check stays green but points at a writable copy, and a
-- complete read-only fixture still passes (#121).
caseReadOnlySeeds :: IO ()
caseReadOnlySeeds = withScratch "ctl-readonly-seeds" $ \dir -> do
  seedTokenDir dir
  let db = dir </> "token.sqlite"
  eSt <- openSQLiteStore db
  st <- either (assertFailure . show) pure eSt
  rCred <- storeCommit st emptyDelta
    { sdPutCredentials = [CredentialRecord (TokenId 1) "58213946" (Just "12873465")]
    }
  storeClose st
  assertEqual "credential commit" Committed rCred
  cfgPath <- writeStoreConfig (dir </> "haskoki.toml") db ["haskoki-demo", "backup"]
    ["58213946", "69324057"] ["12873465", "23984576"]
  cc <- runCtl ["config", "check", "--config", cfgPath]
  assertEqual ("writable seeds ok: " ++ ceErr cc) (0, "config-ok\n", "") (ceCode cc, ceOut cc, ceErr cc)
  euid <- getEffectiveUserID
  if euid == 0
    then putStrLn "skipped the read-only seeds: mode 0444 does not deny root"
    else do
      withFileMode db 0o444 $ do
        before <- captureState db
        cc2 <- runCtl ["config", "check", "--config", cfgPath]
        assertEqual "read-only file exits 1" (1, "") (ceCode cc2, ceOut cc2)
        assertBool ("pending-write tag: " ++ ceErr cc2)
          ("store-not-writable" `isInfixOf` ceErr cc2 && "writable copy" `isInfixOf` ceErr cc2)
        sc <- runCtl ["store", "check", "--path", db, "--config", cfgPath]
        assertEqual "store check stays 0" (0, "") (ceCode sc, ceErr sc)
        assertBool ("store check directs: " ++ ceOut sc) ("writable copy" `isInfixOf` ceOut sc)
        assertUnchanged "read-only seeds" before db
      withFileMode dir 0o555 $ do
        cc3 <- runCtl ["config", "check", "--config", cfgPath]
        assertEqual "read-only dir exits 1" 1 (ceCode cc3)
      cfgFull <- writeStoreConfig (dir </> "full.toml") db ["haskoki-demo"] ["58213946"] ["12873465"]
      withFileMode db 0o444 $ do
        cc4 <- runCtl ["config", "check", "--config", cfgFull]
        assertEqual ("complete ro fixture ok: " ++ ceErr cc4) 0 (ceCode cc4)

caseCheckMigrationRequired :: IO ()
caseCheckMigrationRequired = withScratch "ctl-check" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  before <- captureState store
  r <- check store cfgPath
  assertEqual "exit 1" 1 (ceCode r)
  assertBool "plan printed" ("credentials-absent: 0000000000000001" `isInfixOf` ceOut r)
  assertBool "verdict" ("verdict: migration-required" `isInfixOf` ceOut r)
  assertBool "tag" ("store-migration-required:" `isPrefixOf` ceErr r)
  assertUnchanged "check" before store

-- | The hint's one-liner (setup assignments, if any, plus the
-- @haskoki-ctl@ command), if the diagnostic carries the hint.
hintLine :: String -> Maybe String
hintLine err = do
  l <- find ("haskoki-ctl " `isInfixOf`) (lines err)
  stripMarker "run " l
  where
    stripMarker _ [] = Nothing
    stripMarker m s@(_ : cs)
      | m `isPrefixOf` s = Just (drop (length m) s)
      | otherwise = stripMarker m cs

-- | Run the hint's one-liner through a real POSIX sh with an
-- argv-printing alias for the program on a preceding line, and
-- deliver the arguments the shell would pass: the shell (not
-- a hand splitter) identifies the command token, so quoted
-- occurrences of the program word cannot divert the capture,
-- and every expansion is verified end to end.
shArgv :: String -> IO [String]
shArgv oneLiner = do
  eOut <- try (readProcess "/bin/sh" ["-c", "alias haskoki-ctl=\"printf '%s\\0'\"\n" ++ oneLiner] "") :: IO (Either IOException String)
  case eOut of
    Left e -> assertFailure ("sh argv capture failed: " ++ show e) >> pure []
    Right out -> pure (splitNul out)
  where
    splitNul s = case break (== '\0') s of
      (w, '\0' : rest) -> w : splitNul rest
      (w, _) -> [w | not (null w)]

-- | The argv capture lets the SHELL identify the command
-- token: a @haskoki-ctl@ occurrence inside a quoted setup
-- value must not divert the capture.
caseShArgvQuotedWord :: IO ()
caseShArgvQuotedWord = do
  argv <- shArgv "__haskoki_x='a haskoki-ctl b'; haskoki-ctl store --path \"$__haskoki_x\""
  assertEqual "quoted command word untouched" ["store", "--path", "a haskoki-ctl b"] argv

-- | The migration hint replays: check prints the OPERATOR's
-- --path (not the resolved one), shell-quoted on one physical
-- line, so the printed command passes the select exactly as
-- the checked one did - including dot-dot spellings that only
-- match raw and names with newlines, spaces, comment
-- characters, and quotes.
caseCheckHintReplays :: IO ()
caseCheckHintReplays = withScratch "ctl-check" $ \dir -> do
  (store, _) <- copyReleasedFixture "v0.4.0.0" dir
  let dotdot = dir </> "missing\n1# '2x" </> ".." </> "store.sqlite"
  cfgPath <- writeStoreConfig (dir </> "c'2\nfg.toml") dotdot fixtureLabels fixtureSo fixtureUser
  let backups = dir </> "backups"
  createDirectory backups
  before <- captureState store
  r <- check dotdot cfgPath
  assertEqual "check exit 1" 1 (ceCode r)
  assertBool "tag" ("store-migration-required:" `isPrefixOf` ceErr r)
  assertEqual "hint is one line" 1 (length (lines (ceErr r)))
  assertUnchanged "check" before store
  case hintLine (ceErr r) of
    Nothing -> assertFailure ("no hint command: " ++ ceErr r)
    Just oneLiner -> do
      argv <- shArgv oneLiner
      case argv of
        ["store", "migrate", "--path", hinted, "--config", hcfg, "--backup-dir", "DIR"] -> do
          assertEqual "hint delivers the operator spelling" dotdot hinted
          assertEqual "hint delivers the config" cfgPath hcfg
          m <- migrateCli hinted hcfg backups
          assertEqual "migrate exit 0" 0 (ceCode m)
          assertBool "done" ("migrate-done" `elem` lines (ceOut m))
        other -> assertFailure ("hint argv: " ++ show other)
  -- A trailing newline is the sentinel's whole purpose:
  -- command substitution eats it, so the hint must carry it
  -- inside a variable. A store file ending in a newline gets
  -- a one-line hint whose argv preserves it exactly.
  (store3, _) <- copyReleasedFixture "v0.4.0.0" dir
  let nlStore = store3 ++ "\n"
  renameFile store3 nlStore
  nlCfgPath <- writeStoreConfig (dir </> "n.toml") nlStore fixtureLabels fixtureSo fixtureUser
  r3 <- check nlStore nlCfgPath
  assertEqual "newline check exit 1" 1 (ceCode r3)
  assertBool "newline tag" ("store-migration-required:" `isPrefixOf` ceErr r3)
  assertEqual "newline hint is one line" 1 (length (lines (ceErr r3)))
  case hintLine (ceErr r3) of
    Nothing -> assertFailure ("no newline hint command: " ++ ceErr r3)
    Just oneLiner3 -> do
      argv3 <- shArgv oneLiner3
      case argv3 of
        ["store", "migrate", "--path", hinted3, "--config", hcfg3, "--backup-dir", "DIR"] -> do
          assertEqual "hint preserves the trailing newline" nlStore hinted3
          assertEqual "hint delivers the config" nlCfgPath hcfg3
        other3 -> assertFailure ("newline hint argv: " ++ show other3)

caseCheckIdentityRefused :: IO ()
caseCheckIdentityRefused = withScratch "ctl-check" $ \dir -> do
  (store, _) <- copyReleasedFixture "v0.4.0.0" dir
  cfgPath <- writeStoreConfig (dir </> "d.toml") store ["haskoki-renamed", "haskoki-ops"] fixtureSo fixtureUser
  before <- captureState store
  r <- check store cfgPath
  assertEqual "exit 1" 1 (ceCode r)
  assertBool "tag" ("store-identity-refused:" `isPrefixOf` ceErr r)
  assertBool "names both labels" ("haskoki-renamed" `isInfixOf` ceErr r && "\"haskoki-demo\"" `isInfixOf` ceErr r)
  assertUnchanged "check" before store

caseCheckLive :: IO ()
caseCheckLive = withScratch "ctl-check" $ \dir -> do
  let store = dir </> "store.sqlite"
  cfgPath <- writeStoreConfig (dir </> "c.toml") store fixtureLabels fixtureSo fixtureUser
  e <- openSQLiteStore store
  s <- either (assertFailure . show) pure e
  r <- check store cfgPath
  c <- storeCommit s emptyDelta
  storeClose s
  assertEqual "exit 1" 1 (ceCode r)
  assertBool "tag" ("store-live:" `isPrefixOf` ceErr r)
  assertEqual "owner kept serving" Committed c

caseCheckMissing :: IO ()
caseCheckMissing = withScratch "ctl-check" $ \dir -> do
  let store = dir </> "absent.sqlite"
  cfgPath <- writeStoreConfig (dir </> "c.toml") store fixtureLabels fixtureSo fixtureUser
  r <- check store cfgPath
  assertEqual "exit 1" 1 (ceCode r)
  assertBool "tag" ("store-missing:" `isPrefixOf` ceErr r)
  assertBool "not reported as in use" (not ("in use" `isInfixOf` ceErr r))
  created <- (||) <$> doesFileExist store <*> doesFileExist (store ++ ".lock")
  assertBool "nothing created" (not created)

caseCheckConfigMismatch :: IO ()
caseCheckConfigMismatch = withScratch "ctl-check" $ \dir -> do
  (store, _) <- copyReleasedFixture "v0.4.0.0" dir
  other <- writeStoreConfig (dir </> "o.toml") (dir </> "original.sqlite") fixtureLabels fixtureSo fixtureUser
  before <- captureState store
  r <- check store other
  assertEqual "exit 1" 1 (ceCode r)
  assertBool "tag" ("config-mismatch:" `isPrefixOf` ceErr r)
  assertUnchanged "check" before store

-- | The spelling check precedes the config select: an undecodable
-- --path reports the precise spelling refusal, never a
-- config-mismatch masking it.
caseCheckSpellingFirst :: IO ()
caseCheckSpellingFirst = withScratch "ctl-check" $ \dir -> do
  (store, _) <- copyReleasedFixture "v0.4.0.0" dir
  cfgPath <- writeStoreConfig (dir </> "c.toml") store fixtureLabels fixtureSo fixtureUser
  before <- captureState store
  r <- check "file:%zz" cfgPath
  assertEqual "exit 1" 1 (ceCode r)
  assertBool "tag" ("store-spelling:" `isPrefixOf` ceErr r)
  assertBool "reason" ("file: URI does not decode: file:%zz" `isInfixOf` ceErr r)
  assertUnchanged "check" before store

-- | The select compares what the opener will open: a URI twin
-- whose dot-dot crosses a missing directory resolves to the
-- configured store, so check accepts it (inspect already opens
-- the same spelling).
caseCheckUriDotDot :: IO ()
caseCheckUriDotDot = withScratch "ctl-check" $ \dir -> do
  let store = dir </> "store.sqlite"
  cfgPath <- writeStoreConfig (dir </> "c.toml") store fixtureLabels fixtureSo fixtureUser
  cfg <- loadConfigOrFail cfgPath
  openReconciled store cfg >>= either (assertFailure . show) closeAcquired
  r <- check ("file:" ++ dir ++ "/missing/../store.sqlite") cfgPath
  assertEqual "exit 0" 0 (ceCode r)
  assertBool "verdict ok" ("verdict: ok" `isInfixOf` ceOut r)
  assertEqual "quiet stderr" "" (ceErr r)

caseCheckJournal :: IO ()
caseCheckJournal = withScratch "ctl-check" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  BS.writeFile (store ++ "-journal") "interrupted"
  r <- check store cfgPath
  assertEqual "exit 1" 1 (ceCode r)
  assertBool "tag" ("store-journal-present:" `isPrefixOf` ceErr r)

-- A cold journal (nonzero, zeroed header: SQLite itself treats it as
-- not hot) is a distinct refusal whose remedy names store migrate.
caseCheckJournalCold :: IO ()
caseCheckJournalCold = withScratch "ctl-check" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  dbBytes <- BS.readFile store
  BS.writeFile (store ++ "-journal") (BS.replicate 512 0)
  jBytes <- BS.readFile (store ++ "-journal")
  r <- check store cfgPath
  assertEqual "exit 1" 1 (ceCode r)
  assertBool "tag" ("store-journal-cold:" `isPrefixOf` ceErr r)
  assertBool "remedy names store migrate" ("store migrate" `isInfixOf` ceErr r)
  BS.readFile (store ++ "-journal") >>= \b -> assertBool "journal untouched" (b == jBytes)
  BS.readFile store >>= \b -> assertBool "store untouched" (b == dbBytes)

caseCheckUnsupported :: IO ()
caseCheckUnsupported = withScratch "ctl-check" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  rawExec store "UPDATE store_meta SET value = '4' WHERE key = 'schema_version'"
  r <- check store cfgPath
  assertEqual "exit 1" 1 (ceCode r)
  assertBool "tag" ("store-unsupported-version:" `isPrefixOf` ceErr r)

-- An attribute of a newer version is not damage, and every command says so.
caseNewerAttribute :: IO ()
caseNewerAttribute = withScratch "ctl-newer" $ \dir -> do
  seedTokenDir dir
  let store = dir </> "token.sqlite"; cfg = dir </> "haskoki.toml"
  rawExec store "UPDATE objects SET attributes_json = '{\"from-the-future\":true,' || substr(attributes_json, 2)"
  mapM_ (\args -> do
      r <- runCtl args
      assertEqual (unwords args) (1, "") (ceCode r, ceOut r)
      assertBool (unwords args ++ ": " ++ ceErr r) ("store-unsupported-version:" `isPrefixOf` ceErr r
        && "the attribute \"from-the-future\"" `isInfixOf` ceErr r))
    [["store", "check", "--path", store, "--config", cfg], ["config", "check", "--dir", dir], ["token", "show", "--dir", dir]]

-- @config check@ finds what @C_Initialize@ would refuse, and leaves a
-- store alone.
caseConfigCheckStore :: IO ()
caseConfigCheckStore = withScratch "ctl-config" $ \dir -> do
  let config name extra path = do
        writeFile (dir </> name) (unlines (extra ++ ["[storage]", "kind = 'sqlite'", "path = '" ++ path ++ "'"]))
        runCtl ["config", "check", "--config", dir </> name]
      ok what r = assertEqual what (0, "config-ok\n", "") (ceCode r, ceOut r, ceErr r)
      no what tag why r = do
        assertEqual what (1, "") (ceCode r, ceOut r)
        assertBool (what ++ ": " ++ ceErr r) ((tag ++ ": storage.path") `isPrefixOf` ceErr r && why `isInfixOf` ceErr r)
  config "new.toml" [] "new.sqlite" >>= ok "no store yet"
  doesFileExist (dir </> "new.sqlite") >>= assertEqual "and none made" False
  config "dir.toml" [] "nowhere/new.sqlite" >>= no "no directory" "store-unreadable" "there is no directory"
  config "pins.toml" ["refuse_example_pins = true"] "new.sqlite" >>= no "example PINs" "store-demo-pins-refused" "example PINs"
  createSymbolicLink (dir </> "gone") (dir </> "link.sqlite")
  config "link.toml" [] "link.sqlite" >>= no "dangling link" "store-missing" "gone"
  writeFile (dir </> "junk.sqlite") "not a database, but longer than the header of one: 0123456789012345678901234567890123456789"
  config "junk.toml" [] "junk.sqlite" >>= no "no database" "store-unreadable" "not a database"
  (_, oldCfg) <- copyReleasedFixture "v0.4.0.0" dir
  runCtl ["config", "check", "--config", oldCfg] >>= no "an old store" "store-migration-required" "store migrate"

caseCheckUsage :: IO ()
caseCheckUsage = mapM_ one
  [ ["store", "check"]
  , ["store", "check", "--path", "a"]
  , ["store", "check", "--path", "a", "--config"]
  , ["store", "check", "--path", "a", "--config", "b", "--extra", "c"]
  , ["store", "check", "--path", "a", "--path", "b", "--config", "c"]
  , ["store", "check", "--path", "a", "--config", "b", "--async-home"]
  ]
  where
    one args = do
      r <- runCtl args
      assertEqual (unwords args) 2 (ceCode r)
      assertBool (unwords args ++ ": store-check usage on stderr")
        ("store check: " `isPrefixOf` ceErr r || "usage: haskoki-ctl store check " `isPrefixOf` ceErr r)
      assertBool (unwords args ++ ": usage text names the command")
        ("usage: haskoki-ctl store check [--dir DIR | --config FILE] [--path FILE]" `isInfixOf` ceErr r)
      assertEqual (unwords args ++ ": nothing on stdout") "" (ceOut r)

caseCheckConfigNoPins :: FilePath -> String -> IO ()
caseCheckConfigNoPins name body = withScratch "ctl-check" $ \dir -> do
  (store, _) <- copyReleasedFixture "v0.4.0.0" dir
  writeFile (dir </> name) body
  r <- check store (dir </> name)
  assertEqual "exit 1" 1 (ceCode r)
  assertNoPins name (ceOut r ++ ceErr r)

caseCheckNoPins :: IO ()
caseCheckNoPins = withScratch "ctl-check" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  drift <- writeStoreConfig (dir </> "d.toml") store ["haskoki-renamed", "haskoki-ops"] fixtureSo fixtureUser
  writeFile (dir </> "broken.toml") "[tokens]\nso_pins = [\"58213946\"\nlabels = 7\n"
  writeFile (dir </> "badval.toml") "[tokens]\nso_pins = 58213946\nuser_pins = [\"12873465\"]\n"
  rs <- mapM (check store) [cfgPath, drift, dir </> "broken.toml", dir </> "badval.toml"]
  mapM_ (\r -> assertNoPins "check output" (ceOut r ++ ceErr r)) rs
  assertBool "config error names the file and the line"
    (("config-invalid: " ++ dir </> "broken.toml" ++ ": line ") `isPrefixOf` ceErr (rs !! 2))
  assertEqual "mistyped PIN key is named, its value is not"
    ("config-invalid: " ++ dir </> "badval.toml" ++ ": tokens.so_pins must be a list of texts in quotes\n")
    (ceErr (rs !! 3))

-- The store is rollback-journal only, so a -wal or -shm file can only
-- come from foreign tooling: the check refuses it like a journal. A
-- zero-byte leftover is ignored, as zero-byte journals are.
caseCheckWalShm :: IO ()
caseCheckWalShm = do
  withScratch "ctl-check" $ \dir -> do
    (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
    BS.writeFile (store ++ "-wal") "foreign write-ahead log"
    r <- check store cfgPath
    assertEqual "wal: exit 1" 1 (ceCode r)
    assertBool "wal: tag" ("store-foreign-sidecar:" `isPrefixOf` ceErr r)
  withScratch "ctl-check" $ \dir -> do
    (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
    BS.writeFile (store ++ "-shm") "foreign shared memory"
    r <- check store cfgPath
    assertEqual "shm: exit 1" 1 (ceCode r)
    assertBool "shm: tag" ("store-foreign-sidecar:" `isPrefixOf` ceErr r)
  withScratch "ctl-check" $ \dir -> do
    (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
    BS.writeFile (store ++ "-wal") ""
    r <- check store cfgPath
    assertEqual "empty wal: exit 1" 1 (ceCode r)
    assertBool "empty wal: ignored" ("verdict: migration-required" `isInfixOf` ceOut r)

-- A foreign WAL beside the real file is refused through a symlink:
-- the guard follows the link to the real file's sidecars, the store
-- bytes are unchanged, and no -shm appears at either name.
caseCheckSymlinkWal :: IO EnvScope -> IO ()
caseCheckSymlinkWal mkScope = withScratch "ctl-check" $ \dir -> do
  (link, cfgPath, real) <- withSymlinkedFixture "v0.4.0.0" dir
  plantForeignWal mkScope real "meta"
  dbBefore <- BS.readFile real
  wBefore <- BS.readFile (real ++ "-wal")
  r <- check link cfgPath
  assertEqual "exit 1" 1 (ceCode r)
  assertEqual "no plan printed" "" (ceOut r)
  assertBool "tag" ("store-foreign-sidecar:" `isPrefixOf` ceErr r)
  BS.readFile real >>= \b -> assertBool "store untouched" (b == dbBefore)
  BS.readFile (real ++ "-wal") >>= \b -> assertBool "wal untouched" (b == wBefore)
  shmReal <- doesFileExist (real ++ "-shm")
  shmLink <- doesFileExist (link ++ "-shm")
  assertBool "no -shm at the real path" (not shmReal)
  assertBool "no -shm at the link name" (not shmLink)

-- A hot journal beside the real file is named as the journal
-- through a symlink, not reported as an unreadable store.
caseCheckSymlinkHotJournal :: IO ()
caseCheckSymlinkHotJournal = withScratch "ctl-check" $ \dir -> do
  (link, cfgPath, real) <- withSymlinkedFixture "v0.4.0.0" dir
  dbBefore <- BS.readFile real
  BS.writeFile (real ++ "-journal")
    (BS.pack [0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7] <> BS.replicate 504 0)
  jBefore <- BS.readFile (real ++ "-journal")
  r <- check link cfgPath
  assertEqual "exit 1" 1 (ceCode r)
  assertBool "tag names the journal" ("store-journal-present:" `isPrefixOf` ceErr r)
  BS.readFile (real ++ "-journal") >>= \b -> assertBool "journal untouched" (b == jBefore)
  BS.readFile real >>= \b -> assertBool "store untouched" (b == dbBefore)

-- A FIFO at the store path is refused by lstat, never opened: the
-- held writer only keeps a regression from hanging the suite (an
-- open would read its garbage instead of blocking).
caseCheckFifoStore :: IO EnvScope -> IO ()
caseCheckFifoStore mkScope = withScratch "ctl-check" $ \dir -> do
  let store = dir </> "store.sqlite"
  createNamedPipe store 0o600
  cfgPath <- writeStoreConfig (dir </> "c.toml") store fixtureLabels fixtureSo fixtureUser
  withFifoWriter mkScope store "not a database file, only pipe garbage" $ do
    r <- check store cfgPath
    assertEqual "exit 1" 1 (ceCode r)
    assertEqual "no plan printed" "" (ceOut r)
    assertBool "tag" ("store-unreadable:" `isPrefixOf` ceErr r)
    assertBool "names non-regular" ("not a regular file" `isInfixOf` ceErr r)

-- A journal that is not a regular file (a symlink, FIFO or device)
-- is refused without opening it: opening would hang on a FIFO or
-- misclassify a device. Each FIFO probe holds a writer first, so a
-- regression that opens the journal reads zeros (cold, the wrong
-- refusal) and fails instead of hanging the suite; the timeout is
-- only a backstop. A device read is interruptible, so the /dev/zero
-- probe keeps the timeout alone.
caseCheckNonRegularJournal :: IO EnvScope -> IO ()
caseCheckNonRegularJournal mkScope = withScratch "ctl-check" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  let journal = store ++ "-journal"
      runCheck = runCtl ["store", "check", "--path", store, "--config", cfgPath]
      zeros = BS.replicate 512 0
  let fifo = dir </> "fifo"
  createNamedPipe fifo 0o600
  createSymbolicLink fifo journal
  mc <- withFifoWriter mkScope fifo zeros (timeout 5000000 runCheck)
  case mc of
    Nothing -> assertFailure "check hung on a symlinked FIFO journal"
    Just c -> do
      assertEqual "symlink FIFO: exit 1" 1 (ceCode c)
      assertBool "symlink FIFO: refused as present, not cold"
        ("store-journal-present:" `isPrefixOf` ceErr c)
  removeFile journal
  createNamedPipe journal 0o600
  mf <- withFifoWriter mkScope journal zeros (timeout 5000000 runCheck)
  case mf of
    Nothing -> assertFailure "check hung on a FIFO journal"
    Just f -> do
      assertEqual "FIFO: exit 1" 1 (ceCode f)
      assertBool "FIFO: refused" ("store-journal-present:" `isPrefixOf` ceErr f)
  removeFile journal
  createSymbolicLink "/dev/zero" journal
  mz <- timeout 5000000 runCheck
  case mz of
    Nothing -> assertFailure "check hung on a symlinked device journal"
    Just z -> do
      assertEqual "device symlink: exit 1" 1 (ceCode z)
      assertBool "device symlink: refused as present, not cold"
        ("store-journal-present:" `isPrefixOf` ceErr z)
  stillThere <- doesFileExist journal
  assertBool "the symlink was not unlinked" stillThere

-- An unexpected exception through check prints a fixed tagged line
-- with the exception type only, never the raw message.
caseCheckUnexpectedTagged :: IO ()
caseCheckUnexpectedTagged = do
  let (tag, detail) = renderCheckUnexpectedFailure (toException (userError "boom 58213946"))
  assertEqual "tag" "store-unreadable" tag
  assertBool "fixed shape" ("unexpected failure: " `isPrefixOf` detail)
  assertBool "names the exception type" ("IOException" `isInfixOf` detail)
  assertBool "no raw message" (not ("boom" `isInfixOf` detail))
  assertBool "no PIN" (not ("58213946" `isInfixOf` detail))
  assertBool "single line" ('\n' `notElem` detail)
  assertNoPins "unexpected check failure" (tag ++ ": " ++ detail)
  let (_, alpha) = renderCheckUnexpectedFailure (toException (userError "auth ab12CD34"))
  assertBool "no alphanumeric message" (not ("ab12CD34" `isInfixOf` alpha))

-- An interrupt during check is exit 130 with the fixed interrupted
-- line: never store-unreadable. The worker runs the command back to
-- back while the parent pounds it with interrupts; a throw that
-- lands between runs is retried, and only the command's own handler
-- can produce the 130, so the first 130 proves the wiring. (A
-- queued-then-unmasked interrupt cannot work instead: GHC raises
-- pending exceptions at the unmask point, before any inner handler
-- installs.)
caseCheckInterrupt130 :: IO ()
caseCheckInterrupt130 = withScratch "ctl-check" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  ready <- newEmptyMVar
  resVar <- newEmptyMVar
  let args = ["--path", store, "--config", cfgPath]
      loop = do
        r <- (Right <$> runCommand storeCheck args) `catch` \e -> case e :: AsyncException of
          UserInterrupt -> pure (Left ())
          _ -> throwIO e
        case r of
          Right triple@(130, _, _) -> putMVar resVar triple
          _ -> loop
  tid <- forkIO (putMVar ready () >> loop)
  takeMVar ready
  mR <- timeout 10000000 $ do
    let pound = do
          done <- not <$> isEmptyMVar resVar
          unless done $ throwTo tid UserInterrupt >> threadDelay 500 >> pound
    pound
    takeMVar resVar
  case mR of
    Nothing -> assertFailure "check worker never reported an interrupt"
    Just (code, _, err) -> do
      assertEqual "exit 130" 130 code
      assertEqual "interrupted line"
        "check-interrupted: no verdict; rerun store check\n" err

-- A cold journal must not hide an identity refusal: on a current
-- store with a drifted catalog, check reports the identity refusal
-- (like migrate does), with the plan on stdout.
caseCheckColdJournalIdentityRefused :: IO ()
caseCheckColdJournalIdentityRefused = withScratch "ctl-check" $ \dir -> do
  let store = dir </> "store.sqlite"; journal = store ++ "-journal"; backups = dir </> "backups"
  createDirectory backups
  cfgPath <- writeStoreConfig (dir </> "c.toml") store fixtureLabels fixtureSo fixtureUser
  cfg <- loadConfigOrFail cfgPath
  openReconciled store cfg >>= either (assertFailure . show) closeAcquired
  BS.writeFile journal (BS.replicate 512 0)
  drift <- writeStoreConfig (dir </> "d.toml") store ["haskoki-demo"] (take 1 fixtureSo) (take 1 fixtureUser)
  dbBefore <- BS.readFile store
  jBefore <- BS.readFile journal
  r <- check store drift
  assertEqual "exit 1" 1 (ceCode r)
  assertBool "identity refusal takes precedence" ("store-identity-refused:" `isPrefixOf` ceErr r)
  assertBool "plan printed" ("verdict: identity-refused" `isInfixOf` ceOut r)
  m <- migrateCli store drift backups
  assertEqual "migrate refuses" 1 (ceCode m)
  assertBool "migrate agrees" ("store-identity-refused:" `isPrefixOf` ceErr m)
  BS.readFile store >>= \b -> assertBool "store untouched" (b == dbBefore)
  BS.readFile journal >>= \b -> assertBool "journal untouched" (b == jBefore)
  listDirectory backups >>= assertEqual "no backup" []
