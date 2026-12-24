{-# LANGUAGE OverloadedStrings #-}
{- | CLI store subcommands (hermetic temp dirs).

@store check@ diagnoses a store without writing; @store inspect@ reads a SQLite store offline; @store reset@ refuses a
live (lock-held) store and resets an offline one only with the
confirm flag; @store unlock@ refuses a live store and clears an
offline one's PIN locks and counters without wiping anything.
Never mutates a live store.
-}
module StoreCtlSpec (spec, relChildMain) where

import Control.Concurrent (forkIO, isEmptyMVar, myThreadId, newEmptyMVar, putMVar, takeMVar, threadDelay, throwTo)
import Control.Exception (AsyncException (..), IOException, bracket, catch, throwIO, toException, try)
import Control.Monad (unless)
import qualified Data.ByteString as BS
import qualified Data.ByteString.Char8 as BC8
import qualified Data.Map.Strict as Map
import Data.IORef (newIORef, readIORef, writeIORef)
import Data.List (find, isInfixOf, isPrefixOf, isSuffixOf)
import qualified Data.Text as T
import qualified Database.SQLite3 as S
import GHC.IO.Handle (hDuplicate, hDuplicateTo)
import System.IO (BufferMode (..), IOMode (..), hClose, hFlush, hGetBuffering, hSetBuffering, openFile, stderr, stdout)
import System.IO.Error (isEOFError)
import Foreign.C.String (withCString)
import Foreign.Marshal.Alloc (alloca)
import Foreign.Ptr (nullPtr)
import Foreign.StablePtr (castStablePtrToPtr)
import Foreign.Storable (poke)
import System.Directory (copyFile, createDirectory, createDirectoryIfMissing, doesDirectoryExist, doesFileExist, listDirectory, removeFile, renameFile)
import System.Environment (getExecutablePath)
import System.Exit (ExitCode (..))
import System.FilePath ((</>))
import System.Posix.Files (createNamedPipe, createSymbolicLink, removeLink)
import System.Posix.IO (OpenMode (..), closeFd, defaultFileFlags, openFd)
import System.Posix.IO.ByteString (fdRead)
import System.Posix.User (getEffectiveUserID)
import System.Process (CreateProcess (..), createProcess, proc, readProcess, terminateProcess, waitForProcess)
import System.Timeout (timeout)
import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (assertBool, assertEqual, assertFailure, testCase)

import Haskoki.Ctl (CtlExit (..), ResetHooks (..), ctlHelp, noResetHooks, resetStoreWith, runCtl)
import Haskoki.Ctl.Store (renderCheckUnexpectedFailure, renderUnexpectedFailure, storeCheckCommand, storeMigrateCommandWith)
import Haskoki.Runtime.Storage.Preflight (MigrateHooks (..), backupCandidates, noMigrateHooks)
import Haskoki.FFI.Async (haskokiAsyncStoreClose, haskokiAsyncStoreOpen)
import Haskoki.FFI.Standard (StdStoreError (..), openStdStore)
import Haskoki.Runtime.Catalog (asyncHomeEntry)
import Haskoki.Runtime.Lifecycle (newEnv, rulesFromConfig)
import Haskoki.Attribute (AttributeType (..), AttributeValue (..))
import Haskoki.Runtime.Storage (CommitResult (..), CredentialRecord (..), ObjectPut (..), ObjectRecord (..), Store (..), StoreDelta (..), StoreError (..), TokenRecord (..), emptyDelta)
import Haskoki.Runtime.Storage.SQLite (MigrationHooks (..), noMigrationHooks, openSQLiteStore)
import Haskoki.Session (TokenAuth (..), tokenAuthNew)
import Haskoki.Types (ObjectId (..), Revision (..), TokenId (..))

import StoreFixtures

spec :: IO EnvScope -> TestTree
spec mkScope = testGroup "Store commands"
  [ testCase "inspect reads an offline store" caseInspect
  , testCase "reset refuses a live store" caseResetLive
  , testCase "token show lists a token in use, without key values" caseTokenShow
  , testCase "token reset puts the new token back" caseTokenReset
  , testCase "token reset refuses a store in use" caseTokenResetLive
  , testCase "reset removes a leftover lock file too" caseResetLeftoverLock
  , testCase "reset: a replaced database fails and keeps the sidecar" caseResetDbReplacedKeepsSidecar
  , testCase "reset: a denied database removal fails and keeps the sidecar" caseResetDbRemoveDeniedKeepsSidecar
  , testCase "reset needs the confirm flag" caseResetConfirm
  , testCase "reset clears an offline store with the flag" caseResetOffline
  , testCase "unlock refuses a live store" caseUnlockLive
  , testCase "unlock: usage errors exit 2" caseUnlockUsage
  , testCase "unlock: a missing store is refused, nothing created" caseUnlockMissing
  , testCase "unlock clears locks and counters on an offline store" caseUnlockOffline
  , testCase "unlock: no output carries a PIN" caseUnlockNoPins
  , testCase "seed: example PINs warn on stderr" caseSeedDemoPinsWarns
  , testCase "migrate: frozen example PINs warn" caseMigrateDemoPinsWarns
  , testCase "migrate: PIN digits in the scratch path and clock are not PIN bytes" caseMigratePinDigitsInRunTokens
  , testCase "PIN byte check: strict outside the cut run tokens" casePinBytesCheckStrict
  , testCase "restricted: seed refuses" caseRestrictedSeedRefuses
  , testCase "restricted: freeze refuses" caseRestrictedFreezeRefuses
  , testCase "check: a current store is ok (exit 0)" caseCheckOk
  , testCase "check: a v0.4 store needs migration (exit 1), unchanged" caseCheckMigrationRequired
  , testCase "check: the migration hint replays through the select" caseCheckHintReplays
  , testCase "sh argv capture ignores quoted command words" caseShArgvQuotedWord
  , testCase "check: a drifted catalog is refused (exit 1), unchanged" caseCheckIdentityRefused
  , testCase "check: a live owner is refused and keeps serving" caseCheckLive
  , testCase "check: a missing store is refused, nothing created" caseCheckMissing
  , testCase "check: another store's config is refused" caseCheckConfigMismatch
  , testCase "check: an undecodable --path reports the spelling, not a mismatch" caseCheckSpellingFirst
  , testCase "migrate: an undecodable --path reports the spelling, not a mismatch" caseMigrateSpellingFirst
  , testCase "migrate: an undecodable --backup-dir reports the spelling" caseMigrateBackupDirSpelling
  , testCase "migrate: a URI --backup-dir decodes and is used" caseMigrateBackupDirUri
  , testCase "migrate: a symlinked --backup-dir with a trailing slash refuses" caseMigrateBackupDirSymlinkSlash
  , testCase "migrate: a URI --backup-dir with a decoded trailing slash refuses" caseMigrateBackupDirUriSlash
  , testCase "migrate: a bad --backup-dir spelling beats a config mismatch" caseMigrateBackupSpellingFirst
  , testCase "check: a URI spelling with dot-dot through missing selects the store" caseCheckUriDotDot
  , testCase "migrate: a URI spelling with dot-dot through missing selects the store" caseMigrateUriDotDot
  , testCase "migrate: a symlinked --backup-dir with a terminal dot refuses" caseMigrateBackupDirSymlinkDot
  , testCase "migrate: a URI --backup-dir with a decoded terminal dot refuses" caseMigrateBackupDirUriDot
  , testCase "check: a hot journal is refused" caseCheckJournal
  , testCase "check: a cold journal names store migrate" caseCheckJournalCold
  , testCase "check: a newer schema is refused" caseCheckUnsupported
  , testCase "check: usage errors exit 2" caseCheckUsage
  , testCase "check: no output carries a PIN" caseCheckNoPins
  , testCase "check: broken config output carries no PIN" (caseCheckConfigNoPins "broken.toml" "[tokens]\nso_pins = [\"58213946\"\nlabels = 7\n")
  , testCase "check: mistyped value output carries no PIN" (caseCheckConfigNoPins "badval.toml" "[tokens]\nso_pins = 58213946\nuser_pins = [\"12873465\"]\n")
  , testCase "check: --async-home plans an async-created store" caseCheckAsyncHome
  , testCase "check: --async-home plans the v0.4 async shape" caseCheckAsyncHomeV04
  , testCase "check: --async-home as a flag value is a usage error" caseCheckAsyncHomeValue
  , testCase "check: a -wal or -shm file is refused" caseCheckWalShm
  , testCase "check: a foreign WAL through a symlink refuses and writes no shm" (caseCheckSymlinkWal mkScope)
  , testCase "check: a hot journal through a symlink names the journal" caseCheckSymlinkHotJournal
  , testCase "migrate: a foreign WAL through a symlink refuses, keeping the credential" (caseMigrateSymlinkWal mkScope)
  , testCase "migrate: a bare symlink migrates the target" caseMigrateSymlinkBare
  , testCase "migrate: a failure after the clear still reports the clearing" caseMigrateCliReportsClearOnFailure
  , testCase "migrate: a backup that fails verification is removed" caseMigrateBadBackupRemoved
  , testCase "check: a FIFO store is refused without hanging" (caseCheckFifoStore mkScope)
  , testCase "migrate: a FIFO store is refused without hanging" (caseMigrateFifoStore mkScope)
  , testCase "migrate: a v0.4 store migrates (exit 0) and then checks ok" caseMigrateCliV04
  , testCase "migrate: a current store needs nothing (exit 0)" caseMigrateCliNotNeeded
  , testCase "migrate: a drifted catalog refuses (exit 1), nothing written" caseMigrateCliRefusesDrift
  , testCase "migrate: a live owner refuses (exit 1)" caseMigrateCliLive
  , testCase "migrate: a hot journal refuses (exit 1), both files untouched" caseMigrateCliJournal
  , testCase "migrate: a hot journal header refuses (exit 1), both files untouched" caseMigrateCliJournalHot
  , testCase "migrate: a -wal file refuses (exit 1), everything untouched" caseMigrateCliWal
  , testCase "migrate: a -shm file refuses (exit 1), everything untouched" caseMigrateCliShm
  , testCase "migrate: a cold journal plus a -wal refuses (exit 1), everything untouched" caseMigrateCliColdWal
  , testCase "migrate: a current store with a cold journal needs nothing, journal untouched" caseMigrateCliSchema3Cold
  , testCase "check: a symlinked, FIFO or device journal is refused without hanging" (caseCheckNonRegularJournal mkScope)
  , testCase "migrate: --async-home as a flag value is a usage error" caseMigrateCliAsyncHomeValue
  , testCase "migrate: a missing backup dir refuses (exit 1), nothing written" caseMigrateCliMissingBackupDir
  , testCase "migrate: an unwritable backup dir refuses (exit 1), nothing written" caseMigrateCliUnwritableBackupDir
  , testCase "migrate: a wrong config refuses (exit 1), nothing written" caseMigrateCliWrongConfig
  , testCase "migrate: --async-home migrates a v0.4 async-created store, then the async open serves" caseMigrateCliAsyncHome
  , testCase "migrate: usage errors exit 2" caseMigrateCliUsage
  , testCase "migrate: no output or receipt carries a PIN" caseMigrateCliNoPins
  , testCase "migrate: an unexpected failure is a fixed redacted line" caseMigrateUnexpectedRedacted
  , testCase "check: an unexpected failure is a fixed tagged line with the type only" caseCheckUnexpectedTagged
  , testCase "migrate: an interrupt after planning is exit 130, never migrate-failed" caseMigrateInterrupt130
  , testCase "migrate: a sync failure after planning keeps a tag distinct from migrate-failed" caseMigrateSyncFailureDistinctTag
  , testCase "migrate: an unknown COMMIT outcome uses the migrate-commit-unknown tag" caseMigrateCommitUnknownTag
  , testCase "migrate: a non-interrupt async exception is rethrown, not reported" caseMigrateAsyncRethrown
  , testCase "config check looks at the store" caseConfigCheckStore
  , testCase "check: an interrupt is exit 130, never store-unreadable" caseCheckInterrupt130
  , testCase "check: a relative path through an absolute symlink reaches the target" (caseCheckRelativeThroughAbsoluteLink mkScope)
  , testCase "check: a relative path with dotdot through an absolute symlink reaches the target" (caseCheckRelativeDotDotThroughAbsoluteLink mkScope)
  , testCase "migrate: a relative path through an absolute symlink migrates the target" (caseMigrateRelativeThroughAbsoluteLink mkScope)
  , testCase "open: a relative storage.path through an absolute symlink serves the target" (caseOpenRelativeThroughAbsoluteLink mkScope)
  , testCase "open: a relative storage.path never serves a mirrored directory" (caseOpenRelativeThroughAbsoluteLinkMirror mkScope)
  , testCase "check: a dangling symlink refuses, creating nothing at the target" caseCheckDanglingLink
  , testCase "migrate: a dangling symlink refuses, creating nothing at the target" caseMigrateDanglingLink
  , testCase "open: a dangling symlink refuses, creating nothing at the target" caseOpenDanglingLink
  , testCase "check: a missing store under a symlinked parent reports the resolved path" caseCheckMissingUnderSymlinkedDir
  , testCase "migrate: a missing store under a symlinked parent refuses, writing nothing" caseMigrateMissingUnderSymlinkedDir
  , testCase "open: a missing store under a symlinked parent is created and served" caseOpenMissingUnderSymlinkedDir
  , testCase "migrate: the backup-dir guard follows a symlink to the real store dir" caseMigrateSymlinkBackupDir
  , testCase "inspect: through a symlink, a live owner at the target reads live" caseInspectSymlinkLive
  , testCase "inspect: through a symlink, an offline store names the target" caseInspectSymlinkOffline
  , testCase "reset: through a symlink, a live owner at the target refuses" caseResetSymlinkLive
  , testCase "reset: through a symlink, an offline store removes the target" caseResetSymlinkOffline
  , testCase "reset: through a symlink, the dangling link is reported" caseResetSymlinkWarnsDangling
  , testCase "reset: a plain reset reports nothing on stderr" caseResetOfflineQuietStderr
  , testCase "migrate: after a clear, backup-exists stays honest about the store" caseMigrateClearBackupExistsHonest
  , testCase "migrate: after a clear, backup-failed stays honest about the store" caseMigrateClearBackupFailedHonest
  , testCase "migrate: after a clear, a failed transaction stays honest about the store" caseMigrateClearTxnFailedHonest
  , testCase "migrate: the clearing is on stdout before the backup verifies" caseMigrateClearRecordedAtClearTime
  , testCase "migrate: a backup that fails its read-back is removed" caseMigrateBackupReadbackFailureRemoved
  , testCase "check: with a cold journal, an identity refusal takes precedence" caseCheckColdJournalIdentityRefused
  , testCase "help lists check and migrate" caseHelpListsStoreCommands
  ]

withStoreFile :: (FilePath -> IO a) -> IO a
withStoreFile = bracket (makeTempDir "store-ctl") dropDir
  where
    dropDir _ = pure ()

seedDb :: FilePath -> IO FilePath
seedDb dir = do
  let db = dir </> "demo-token.sqlite"
  eSt <- openSQLiteStore db
  case eSt of
    Left err -> fail ("seed open failed: " ++ show err)
    Right st -> do
      _ <- storeCommit st emptyDelta
      storeClose st
      pure db

caseInspect :: IO ()
caseInspect = withStoreFile $ \dir -> do
  db <- seedDb dir
  r <- runCtl ["store", "inspect", "--path", db]
  assertEqual "inspect exits 0" 0 (ceCode r)
  assertBool "reports offline" ("offline" `elem` words (ceOut r))

-- | A token directory as @token new@ leaves it: a config, a store
-- with one private AES key, and the copy that reset puts back.
seedTokenDir :: FilePath -> IO ()
seedTokenDir dir = do
  let db = dir </> "token.sqlite"
  _ <- writeStoreConfig (dir </> "haskoki.toml") db ["haskoki-demo"] ["58213946"] ["12873465"]
  eSt <- openSQLiteStore db
  st <- either (assertFailure . show) pure eSt
  r <- storeCommit st emptyDelta
    { sdPutTokens = [fixtureToken 1 0 "haskoki-demo"]
    , sdPutObjects = [ObjectPut Nothing (aesKey 1 "kept")]
    }
  storeClose st
  assertEqual "seed commit" Committed r
  copyFile db (db ++ ".pristine")

aesKey :: Int -> String -> ObjectRecord
aesKey oid label = ObjectRecord
  (ObjectId (fromIntegral oid)) (TokenId 1) 4 (Just 0x1f)
  (Map.fromList
    [ (AttrClass, ValULong 4), (AttrKeyType, ValULong 0x1f)
    , (AttrLabel, ValBytes (BC8.pack label)), (AttrId, ValBytes (BS.pack [0xab, 0x01]))
    , (AttrPrivate, ValBool True), (AttrEncrypt, ValBool True), (AttrSign, ValBool False)
    , (AttrDecrypt, ValBool True), (AttrValueLen, ValULong 32)
    , (AttrValue, ValBytes (BC8.pack (replicate 32 'S')))
    ])
  "attr-value/v1" Nothing (Revision 1)

addKey :: Store -> IO ()
addKey st = do
  r <- storeCommit st emptyDelta { sdPutObjects = [ObjectPut Nothing (aesKey 2 "added")] }
  assertEqual "a client adds a key" Committed r

caseTokenShow :: IO ()
caseTokenShow = withScratch "ctl-token" $ \dir -> do
  seedTokenDir dir
  st <- openSQLiteStore (dir </> "token.sqlite") >>= either (assertFailure . show) pure
  addKey st
  r <- runCtl ["token", "show", "--dir", dir]
  j <- runCtl ["token", "show", "--config", dir </> "haskoki.toml", "--json"]
  storeClose st
  assertEqual ("show exits 0: " ++ ceErr r) 0 (ceCode r)
  assertBool ("names the token: " ++ ceOut r) ("slot 0: token \"haskoki-demo\"" `isInfixOf` ceOut r)
  let line = [l | l <- lines (ceOut r), "\"added\"" `isInfixOf` l]
  assertEqual "one line per object"
    [["secret", "key", "AES", "256", "label", "\"added\"", "id", "ab01", "private", "encrypt,decrypt"]]
    (map words line)
  assertEqual ("json exits 0: " ++ ceErr j) 0 (ceCode j)
  assertBool ("json object: " ++ ceOut j)
    ("{\"class\":\"secret key\",\"keyType\":\"AES\",\"bits\":256,\"label\":\"kept\",\"id\":\"ab01\",\"private\":true,\"usage\":[\"encrypt\",\"decrypt\"]}" `isInfixOf` ceOut j)
  assertBool "no key value" (not (any (\o -> "SSSS" `isInfixOf` o || "U1NT" `isInfixOf` o) [ceOut r, ceOut j]))

caseTokenReset :: IO ()
caseTokenReset = withScratch "ctl-token" $ \dir -> do
  seedTokenDir dir
  st <- openSQLiteStore (dir </> "token.sqlite") >>= either (assertFailure . show) pure
  addKey st
  storeClose st
  r <- runCtl ["token", "reset", "--dir", dir]
  assertEqual ("reset exits 0: " ++ ceErr r) 0 (ceCode r)
  s <- runCtl ["token", "show", "--dir", dir]
  assertBool "the new key is gone" (not ("\"added\"" `isInfixOf` ceOut s))
  assertBool "the first key is back" ("\"kept\"" `isInfixOf` ceOut s)
  again <- runCtl ["token", "reset", "--dir", dir]
  assertEqual "reset works again" 0 (ceCode again)
  removeFile (dir </> "token.sqlite.pristine")
  none <- runCtl ["token", "reset", "--dir", dir]
  assertEqual "no copy, no reset" 1 (ceCode none)
  assertBool "says so" ("token.sqlite.pristine" `isInfixOf` ceErr none)

caseTokenResetLive :: IO ()
caseTokenResetLive = withScratch "ctl-token" $ \dir -> do
  seedTokenDir dir
  st <- openSQLiteStore (dir </> "token.sqlite") >>= either (assertFailure . show) pure
  addKey st
  r <- runCtl ["token", "reset", "--dir", dir]
  s <- runCtl ["token", "show", "--dir", dir]
  storeClose st
  assertEqual "refused" 1 (ceCode r)
  assertBool ("says why: " ++ ceErr r) ("in use" `isInfixOf` ceErr r)
  assertBool "untouched" ("\"added\"" `isInfixOf` ceOut s)

caseResetLive :: IO ()
caseResetLive = withStoreFile $ \dir -> do
  let db = dir </> "live.sqlite"
  eSt <- openSQLiteStore db
  case eSt of
    Left err -> fail ("open failed: " ++ show err)
    Right st -> do
      r <- runCtl ["store", "reset", "--path", db, "--confirm-demo-reset"]
      storeClose st
      assertBool "live store refused" (ceCode r /= 0)
      assertBool "names the lock" ("live" `elem` words (ceOut r ++ ceErr r))
      stillThere <- doesFileExist db
      assertBool "live db untouched" stillThere

-- | A lock file that a version before 0.8 left goes with the store.
caseResetLeftoverLock :: IO ()
caseResetLeftoverLock = withScratch "store-ctl" $ \dir -> do
  db <- seedDb dir
  writeFile (db ++ ".lock") "1\n"
  r <- runCtl ["store", "reset", "--path", db, "--confirm-demo-reset"]
  assertEqual "resets" 0 (ceCode r)
  gone <- doesFileExist db
  assertBool "db removed" (not gone)
  lockGone <- doesFileExist (db ++ ".lock")
  assertBool "lock file removed" (not lockGone)

-- | A database swapped for a stranger file after ownership is taken
-- is not removed: reset fails, the sidecar stays in place, and the
-- stranger file is untouched. The hook performs the swap inside the
-- owned window, deterministically.
caseResetDbReplacedKeepsSidecar :: IO ()
caseResetDbReplacedKeepsSidecar = withScratch "store-ctl" $ \dir -> do
  db <- seedDb dir
  writeFile (db ++ ".lock") "1\n"
  origBytes <- BS.readFile db
  let swapped = db ++ ".orig"
      hooks = ResetHooks { rhBeforeRemove = renameFile db swapped >> createDirectory db }
  r <- resetStoreWith hooks db True
  assertEqual "exit 1" 1 (ceCode r)
  assertBool "failed tag" ("reset-failed:" `isPrefixOf` ceErr r)
  lockStillThere <- doesFileExist (db ++ ".lock")
  assertBool "sidecar kept" lockStillThere
  strangerThere <- doesDirectoryExist db
  assertBool "stranger directory untouched" strangerThere
  BS.readFile swapped >>= assertEqual "original bytes kept" origBytes
  assertBool "names the replacement" ("replaced during reset" `isInfixOf` ceErr r)

-- | A database removal the filesystem denies fails the reset and
-- keeps the sidecar in place, with the reason in the report.
caseResetDbRemoveDeniedKeepsSidecar :: IO ()
caseResetDbRemoveDeniedKeepsSidecar = withScratch "store-ctl" $ \dir -> do
  db <- seedDb dir
  writeFile (db ++ ".lock") "1\n"
  euid <- getEffectiveUserID
  if euid == 0
    then putStrLn "skipped the denied database removal: mode 0555 does not deny root"
    else withFileMode dir 0o555 $ do
      r <- resetStoreWith noResetHooks db True
      assertEqual "exit 1" 1 (ceCode r)
      assertBool "failed tag with reason" (("reset-failed: cannot remove " ++ db ++ ": ") `isPrefixOf` ceErr r)
      lockStillThere <- doesFileExist (db ++ ".lock")
      assertBool "sidecar kept" lockStillThere
      dbStillThere <- doesFileExist db
      assertBool "database kept" dbStillThere

caseResetConfirm :: IO ()
caseResetConfirm = withStoreFile $ \dir -> do
  db <- seedDb dir
  r <- runCtl ["store", "reset", "--path", db]
  assertBool "no flag, no reset" (ceCode r /= 0)
  stillThere <- doesFileExist db
  assertBool "db untouched" stillThere

caseResetOffline :: IO ()
caseResetOffline = withStoreFile $ \dir -> do
  db <- seedDb dir
  r <- runCtl ["store", "reset", "--path", db, "--confirm-demo-reset"]
  assertEqual "reset exits 0" 0 (ceCode r)
  gone <- doesFileExist db
  assertBool "offline db removed" (not gone)

-- | Unlock refuses a live store (the reset discipline): the
-- held database is untouched.
caseUnlockLive :: IO ()
caseUnlockLive = withScratch "ctl-unlock" $ \dir -> do
  let db = dir </> "live.sqlite"
  eSt <- openSQLiteStore db
  case eSt of
    Left err -> fail ("open failed: " ++ show err)
    Right st -> do
      r <- runCtl ["store", "unlock", "--path", db]
      storeClose st
      assertBool "live store refused" (ceCode r /= 0)
      assertBool "names the lock" ("live" `elem` words (ceOut r ++ ceErr r))
      assertNoPins "live unlock" (ceOut r ++ ceErr r)
      stillThere <- doesFileExist db
      assertBool "live db untouched" stillThere

caseUnlockUsage :: IO ()
caseUnlockUsage = do
  r <- runCtl ["store", "unlock"]
  assertEqual "exit 2" 2 (ceCode r)
  assertBool "needs --path" ("store unlock needs --path FILE" `isInfixOf` ceErr r)
  assertEqual "nothing on stdout" "" (ceOut r)

caseUnlockMissing :: IO ()
caseUnlockMissing = withScratch "ctl-unlock" $ \dir -> do
  let db = dir </> "no-such.sqlite"
  r <- runCtl ["store", "unlock", "--path", db]
  assertBool "missing refused" (ceCode r /= 0)
  assertBool "names store-missing" ("store-missing:" `isPrefixOf` ceErr r)
  assertNoPins "missing unlock" (ceOut r ++ ceErr r)
  gone <- doesFileExist db
  assertBool "nothing created" (not gone)

-- | Read every token row's durable auth straight from the file.
readStoredAuth :: FilePath -> IO [(TokenId, TokenAuth)]
readStoredAuth path = do
  eSt <- openSQLiteStore path
  st <- either (assertFailure . show) pure eSt
  eLoaded <- storeLoadTokens st
  loaded <- either (assertFailure . show) pure eLoaded
  storeClose st
  pure [(trId t, trAuth t) | (t, _) <- loaded]

-- | Unlock clears locks and counters on an offline store and
-- nothing else: both roles' attempts reset, both locks clear,
-- and the schema marker, table set, and credential rows are
-- byte-identical.
caseUnlockOffline :: IO ()
caseUnlockOffline = withScratch "ctl-unlock" $ \dir -> do
  let db = dir </> "locked.sqlite"
      lockedUser = (fixtureToken 1 0 "haskoki-demo")
        { trAuth = tokenAuthNew { taUserAttempts = 3, taUserLocked = True, taSoAttempts = 2 } }
      lockedSo = (fixtureToken 2 1 "haskoki-ops")
        { trAuth = tokenAuthNew { taSoAttempts = 3, taSoLocked = True } }
      creds =
        [ CredentialRecord (TokenId 1) "58213946" (Just "12873465")
        , CredentialRecord (TokenId 2) "69324057" (Just "23984576")
        ]
  makeSchemaStore 3 db [lockedUser, lockedSo] creds
  before <- captureState db
  r <- runCtl ["store", "unlock", "--path", db]
  assertEqual "unlock exits 0" 0 (ceCode r)
  assertBool "names the unlock" (("unlock: " ++ db) `isPrefixOf` ceOut r)
  assertEqual "quiet stderr" "" (ceErr r)
  assertNoPins "unlock output" (ceOut r ++ ceErr r)
  auths <- readStoredAuth db
  assertEqual "two token rows" 2 (length auths)
  mapM_ (\(tid, a) -> do
    assertEqual ("user attempts reset " ++ show tid) 0 (taUserAttempts a)
    assertEqual ("SO attempts reset " ++ show tid) 0 (taSoAttempts a)
    assertEqual ("user unlocked " ++ show tid) False (taUserLocked a)
    assertEqual ("SO unlocked " ++ show tid) False (taSoLocked a)) auths
  after <- captureState db
  assertEqual "schema marker unchanged" (ssSchema before) (ssSchema after)
  assertEqual "tables unchanged" (ssTables before) (ssTables after)
  assertBool "credential rows unchanged" (ssCredentials before == ssCredentials after)
  assertBool "no lock left behind" (not (ssLockPresent after))
  assertBool "no journal left behind" (not (ssJournalPresent after))

-- | No unlock output carries a PIN, on any path (offline,
-- missing, usage, live).
caseUnlockNoPins :: IO ()
caseUnlockNoPins = withScratch "ctl-unlock" $ \dir -> do
  let db = dir </> "locked.sqlite"
      missing = dir </> "no-such.sqlite"
  makeSchemaStore 3 db
    [(fixtureToken 1 0 "haskoki-demo")
      { trAuth = tokenAuthNew { taUserAttempts = 3, taUserLocked = True } }]
    [CredentialRecord (TokenId 1) "58213946" (Just "12873465")]
  rOff <- runCtl ["store", "unlock", "--path", db]
  rMissing <- runCtl ["store", "unlock", "--path", missing]
  rUsage <- runCtl ["store", "unlock"]
  eSt <- openSQLiteStore db
  case eSt of
    Left err -> fail ("open failed: " ++ show err)
    Right st -> do
      rLive <- runCtl ["store", "unlock", "--path", db]
      storeClose st
      mapM_ (\r -> assertNoPins "unlock output" (ceOut r ++ ceErr r))
        [rOff, rMissing, rUsage, rLive]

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

check :: FilePath -> FilePath -> IO CtlExit
check store cfg = runCtl ["store", "check", "--path", store, "--config", cfg]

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
  -- The async suffix rides the same hint: an async schema-2
  -- store checked with --async-home gets a migration hint
  -- whose argv ends with the flag.
  let astore = dir </> "async'2.sqlite"
      (label, _, _) = asyncHomeEntry
  makeSchemaStore 2 astore [fixtureToken 1 0 label] []
  acfgPath <- writeStoreConfig (dir </> "a'cfg.toml") astore ["haskoki-demo"] ["58213946"] ["12873465"]
  r2 <- runCtl ["store", "check", "--async-home", "--path", astore, "--config", acfgPath]
  assertEqual "async check exit 1" 1 (ceCode r2)
  assertBool "async tag" ("store-migration-required:" `isPrefixOf` ceErr r2)
  assertEqual "async hint is one line" 1 (length (lines (ceErr r2)))
  case hintLine (ceErr r2) of
    Nothing -> assertFailure ("no async hint command: " ++ ceErr r2)
    Just oneLiner2 -> do
      argv2 <- shArgv oneLiner2
      assertEqual "async hint carries the suffix"
        ["store", "migrate", "--path", astore, "--config", acfgPath, "--backup-dir", "DIR", "--async-home"] argv2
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

-- | Same order for migrate: with a mismatching config AND a bad
-- --path, the spelling refusal wins (the config check cannot
-- place a path the opener would refuse).
caseMigrateSpellingFirst :: IO ()
caseMigrateSpellingFirst = withScratch "ctl-migrate" $ \dir -> do
  (store, _) <- copyReleasedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"
  createDirectory backups
  other <- writeStoreConfig (dir </> "o.toml") (dir </> "original.sqlite") fixtureLabels fixtureSo fixtureUser
  before <- captureState store
  m <- migrateCli "file:%zz" other backups
  assertEqual "exit 1" 1 (ceCode m)
  assertBool "tag" ("store-spelling:" `isPrefixOf` ceErr m)
  assertBool "reason" ("file: URI does not decode: file:%zz" `isInfixOf` ceErr m)
  assertUnchanged "refused migrate" before store
  listDirectory backups >>= assertEqual "no backup" []

-- | The backup directory decodes with the same rule: an
-- undecodable --backup-dir fails the run with the precise
-- spelling reason (backup candidates enter SQLite on verify,
-- where a file: prefix would re-enter URI interpretation).
caseMigrateBackupDirSpelling :: IO ()
caseMigrateBackupDirSpelling = withScratch "ctl-migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  before <- captureState store
  m <- migrateCli store cfgPath "file:%zz"
  assertEqual "exit 1" 1 (ceCode m)
  assertBool "tag" ("migrate-unsafe-backup-dir:" `isPrefixOf` ceErr m)
  assertBool "reason" ("file: URI does not decode: file:%zz" `isInfixOf` ceErr m)
  assertUnchanged "refused migrate" before store

-- | A URI --backup-dir decodes and is USED: the backup lands in
-- the decoded directory, not beside a literal file: twin.
caseMigrateBackupDirUri :: IO ()
caseMigrateBackupDirUri = withScratch "ctl-migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"
  createDirectory backups
  r <- migrateCli store cfgPath ("file:" ++ backups)
  assertEqual "exit 0" 0 (ceCode r)
  assertBool "done" ("migrate-done" `elem` lines (ceOut r))
  files <- listDirectory backups
  assertBool "backup written to the decoded dir" (any (".bak" `isSuffixOf`) files)

-- | A trailing slash must not smuggle a symlinked backup dir
-- past the symlink refusal: lstat follows through the slash,
-- so the check strips it and sees the link itself.
caseMigrateBackupDirSymlinkSlash :: IO ()
caseMigrateBackupDirSymlinkSlash = withScratch "ctl-migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  let real = dir </> "real"
      link = dir </> "link"
  createDirectory real
  createSymbolicLink real link
  before <- captureState store
  m <- migrateCli store cfgPath (link ++ "/")
  assertEqual "exit 1" 1 (ceCode m)
  assertBool "tag" ("migrate-unsafe-backup-dir:" `isPrefixOf` ceErr m)
  assertBool "reason" ("is a symbolic link" `isInfixOf` ceErr m)
  assertUnchanged "refused migrate" before store
  listDirectory real >>= assertEqual "no backup through the link" []

-- | Same refusal through a URI spelling: the decoded trailing
-- slash (%2F) strips before the lstat too.
caseMigrateBackupDirUriSlash :: IO ()
caseMigrateBackupDirUriSlash = withScratch "ctl-migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  let real = dir </> "real"
      link = dir </> "link"
  createDirectory real
  createSymbolicLink real link
  before <- captureState store
  m <- migrateCli store cfgPath ("file:" ++ link ++ "%2F")
  assertEqual "exit 1" 1 (ceCode m)
  assertBool "tag" ("migrate-unsafe-backup-dir:" `isPrefixOf` ceErr m)
  assertBool "reason" ("is a symbolic link" `isInfixOf` ceErr m)
  assertUnchanged "refused migrate" before store
  listDirectory real >>= assertEqual "no backup through the link" []

-- | Input validity precedes identity: with a mismatching config
-- AND a bad --backup-dir spelling, the spelling refusal wins
-- (the CLI no longer pre-selects the config for migrate; the
-- select runs inside, after both spellings check).
caseMigrateBackupSpellingFirst :: IO ()
caseMigrateBackupSpellingFirst = withScratch "ctl-migrate" $ \dir -> do
  (store, _) <- copyReleasedFixture "v0.4.0.0" dir
  other <- writeStoreConfig (dir </> "o.toml") (dir </> "original.sqlite") fixtureLabels fixtureSo fixtureUser
  before <- captureState store
  m <- migrateCli store other "file:%zz"
  assertEqual "exit 1" 1 (ceCode m)
  assertBool "tag" ("migrate-unsafe-backup-dir:" `isPrefixOf` ceErr m)
  assertBool "reason" ("file: URI does not decode: file:%zz" `isInfixOf` ceErr m)
  assertUnchanged "refused migrate" before store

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

-- | Same acceptance for migrate: the resolved CLI spelling
-- selects the store, so a current store reports not-needed.
caseMigrateUriDotDot :: IO ()
caseMigrateUriDotDot = withScratch "ctl-migrate" $ \dir -> do
  let store = dir </> "store.sqlite"; backups = dir </> "backups"
  createDirectory backups
  cfgPath <- writeStoreConfig (dir </> "c.toml") store fixtureLabels fixtureSo fixtureUser
  cfg <- loadConfigOrFail cfgPath
  openReconciled store cfg >>= either (assertFailure . show) closeAcquired
  r <- migrateCli ("file:" ++ dir ++ "/missing/../store.sqlite") cfgPath backups
  assertEqual "exit 0" 0 (ceCode r)
  assertBool "not needed" ("migrate-not-needed:" `isPrefixOf` ceOut r)
  listDirectory backups >>= assertEqual "no backup" []

-- | A terminal dot is the directory itself, not a child: lstat
-- follows through @link/.@, so the check strips it and sees
-- the link (same refusal as the bare link).
caseMigrateBackupDirSymlinkDot :: IO ()
caseMigrateBackupDirSymlinkDot = withScratch "ctl-migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  let real = dir </> "real"
      link = dir </> "link"
  createDirectory real
  createSymbolicLink real link
  before <- captureState store
  m <- migrateCli store cfgPath (link ++ "/.")
  assertEqual "exit 1" 1 (ceCode m)
  assertBool "tag" ("migrate-unsafe-backup-dir:" `isPrefixOf` ceErr m)
  assertBool "reason" ("is a symbolic link" `isInfixOf` ceErr m)
  assertUnchanged "refused migrate" before store
  listDirectory real >>= assertEqual "no backup through the link" []

-- | Same refusal through a URI spelling: the decoded terminal
-- dot (%2e) strips before the lstat too.
caseMigrateBackupDirUriDot :: IO ()
caseMigrateBackupDirUriDot = withScratch "ctl-migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  let real = dir </> "real"
      link = dir </> "link"
  createDirectory real
  createSymbolicLink real link
  before <- captureState store
  m <- migrateCli store cfgPath ("file:" ++ link ++ "/%2e")
  assertEqual "exit 1" 1 (ceCode m)
  assertBool "tag" ("migrate-unsafe-backup-dir:" `isPrefixOf` ceErr m)
  assertBool "reason" ("is a symbolic link" `isInfixOf` ceErr m)
  assertUnchanged "refused migrate" before store
  listDirectory real >>= assertEqual "no backup through the link" []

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
  , ["store", "check", "--path", "a", "--config", "b", "--async-home", "--async-home"]
  ]
  where
    one args = do
      r <- runCtl args
      assertEqual (unwords args) 2 (ceCode r)
      assertBool (unwords args ++ ": store-check usage on stderr")
        ("store check: " `isPrefixOf` ceErr r || "usage: haskoki-ctl store check " `isPrefixOf` ceErr r)
      assertBool (unwords args ++ ": usage text names the command")
        ("usage: haskoki-ctl store check --path FILE --config FILE [--async-home]" `isInfixOf` ceErr r)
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

-- A store created through the async open carries the async home label
-- and plans under --async-home; the standard catalog refuses it.
caseCheckAsyncHome :: IO ()
caseCheckAsyncHome = withScratch "ctl-check" $ \dir -> do
  let store = dir </> "async.sqlite"
  withCString store $ \cPath -> alloca $ \slot -> do
    box <- haskokiAsyncStoreOpen cPath
    poke slot box
    haskokiAsyncStoreClose slot
  labels <- roTexts store "SELECT record_json FROM tokens"
  assertBool "home label is haskoki-async" (any ("haskoki-async" `isInfixOf`) labels)
  cfgPath <- writeStoreConfig (dir </> "c.toml") store ["haskoki-demo"] ["5678"] ["1234"]
  before <- captureState store
  plain <- check store cfgPath
  assertEqual "no flag: exit 0" 0 (ceCode plain)
  assertBool "no flag: names the label" ("is named \"haskoki-async\"" `isInfixOf` ceOut plain)
  r <- runCtl ["store", "check", "--path", store, "--config", cfgPath, "--async-home"]
  assertEqual "flag: exit 0" 0 (ceCode r)
  assertBool "flag: verdict ok" ("verdict: ok" `isInfixOf` ceOut r)
  assertNoPins "async check" (ceOut plain ++ ceErr plain ++ ceOut r ++ ceErr r)
  assertUnchanged "check" before store

caseCheckAsyncHomeV04 :: IO ()
caseCheckAsyncHomeV04 = withScratch "ctl-check" $ \dir -> do
  let store = dir </> "async2.sqlite"
  makeSchemaStore 2 store [fixtureToken 1 0 "haskoki-async"] []
  cfgPath <- writeStoreConfig (dir </> "c.toml") store ["haskoki-demo"] ["5678"] ["1234"]
  plain <- check store cfgPath
  assertEqual "no flag: exit 1" 1 (ceCode plain)
  assertBool "no flag: identity refusal" ("store-identity-refused:" `isPrefixOf` ceErr plain)
  r <- runCtl ["store", "check", "--async-home", "--path", store, "--config", cfgPath]
  assertEqual "flag: exit 1" 1 (ceCode r)
  assertBool "plan" ("actions: freeze-credentials 0000000000000001; set-schema-version 2->3" `isInfixOf` ceOut r)
  assertBool "tag" ("store-migration-required:" `isPrefixOf` ceErr r)
  assertNoPins "async v0.4 check" (ceOut plain ++ ceErr plain ++ ceOut r ++ ceErr r)

-- --async-home is only a standalone switch: where a flag value is
-- expected it is a usage error, never silently the switch and never
-- the value.
caseCheckAsyncHomeValue :: IO ()
caseCheckAsyncHomeValue = withScratch "ctl-check" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  let usage = "usage: haskoki-ctl store check --path FILE --config FILE [--async-home]"
      one args = do
        r <- runCtl args
        assertEqual (unwords args) 2 (ceCode r)
        assertBool (unwords args ++ ": usage on stderr") (usage `isInfixOf` ceErr r)
        assertEqual (unwords args ++ ": nothing on stdout") "" (ceOut r)
  one ["store", "check", "--path", store, "--config", "--async-home", cfgPath]
  one ["store", "check", "--path", "--async-home", store, "--config", cfgPath]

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

caseHelpListsStoreCommands :: IO ()
caseHelpListsStoreCommands = do
  assertBool "check line" ("haskoki-ctl store check --path FILE --config FILE [--async-home]" `isInfixOf` ctlHelp)
  assertBool "flag explained" ("--async-home" `isInfixOf` ctlHelp)
  assertBool "migrate line"
    ("haskoki-ctl store migrate --path FILE --config FILE --backup-dir DIR [--async-home]" `isInfixOf` ctlHelp)
  assertBool "unlock line"
    ("haskoki-ctl store unlock --path FILE" `isInfixOf` ctlHelp)

migrateCli :: FilePath -> FilePath -> FilePath -> IO CtlExit
migrateCli store cfg backups = runCtl ["store", "migrate", "--path", store, "--config", cfg, "--backup-dir", backups]

caseMigrateCliV04 :: IO ()
caseMigrateCliV04 = withScratch "ctl-migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"
  createDirectory backups
  r <- migrateCli store cfgPath backups
  assertEqual "exit 0" 0 (ceCode r)
  assertBool "done" ("migrate-done" `elem` lines (ceOut r))
  assertBool "frozen" ("frozen-credentials: 0000000000000001" `elem` lines (ceOut r))
  assertBool "preserved" ("preserved-credentials: 0000000000000002" `elem` lines (ceOut r))
  assertEqual "quiet stderr" "" (ceErr r)
  c <- runCtl ["store", "check", "--path", store, "--config", cfgPath]
  assertEqual "check ok afterwards" 0 (ceCode c)

caseMigrateCliNotNeeded :: IO ()
caseMigrateCliNotNeeded = withScratch "ctl-migrate" $ \dir -> do
  let store = dir </> "store.sqlite"; backups = dir </> "backups"
  createDirectory backups
  cfgPath <- writeStoreConfig (dir </> "c.toml") store fixtureLabels fixtureSo fixtureUser
  cfg <- loadConfigOrFail cfgPath
  openReconciled store cfg >>= either (assertFailure . show) closeAcquired
  r <- migrateCli store cfgPath backups
  assertEqual "exit 0" 0 (ceCode r)
  assertBool "not needed" ("migrate-not-needed:" `isPrefixOf` ceOut r)
  listDirectory backups >>= assertEqual "no backup" []

caseMigrateCliRefusesDrift :: IO ()
caseMigrateCliRefusesDrift = withScratch "ctl-migrate" $ \dir -> do
  (store, _) <- copyReleasedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"
  createDirectory backups
  cfgPath <- writeStoreConfig (dir </> "d.toml") store ["haskoki-renamed", "haskoki-ops"] fixtureSo fixtureUser
  before <- captureState store
  r <- migrateCli store cfgPath backups
  assertEqual "exit 1" 1 (ceCode r)
  assertBool "tag" ("store-identity-refused:" `isPrefixOf` ceErr r)
  assertUnchanged "refused migrate" before store
  listDirectory backups >>= assertEqual "no backup" []

caseMigrateCliLive :: IO ()
caseMigrateCliLive = withScratch "ctl-migrate" $ \dir -> do
  let store = dir </> "store.sqlite"; backups = dir </> "backups"
  createDirectory backups
  cfgPath <- writeStoreConfig (dir </> "c.toml") store fixtureLabels fixtureSo fixtureUser
  e <- openSQLiteStore store
  s <- either (assertFailure . show) pure e
  before <- captureState store
  r <- migrateCli store cfgPath backups
  c <- storeCommit s emptyDelta
  storeClose s
  assertEqual "exit 1" 1 (ceCode r)
  assertBool "tag" ("store-live:" `isPrefixOf` ceErr r)
  assertEqual "owner kept serving" Committed c
  assertUnchanged "refused migrate" before store
  listDirectory backups >>= assertEqual "no backup" []

caseMigrateCliJournal :: IO ()
caseMigrateCliJournal = withScratch "ctl-migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"
  createDirectory backups
  dbBytes <- BS.readFile store
  BS.writeFile (store ++ "-journal") "interrupted"
  jBytes <- BS.readFile (store ++ "-journal")
  r <- migrateCli store cfgPath backups
  assertEqual "exit 1" 1 (ceCode r)
  assertBool "tag" ("store-journal-present:" `isPrefixOf` ceErr r)
  BS.readFile (store ++ "-journal") >>= \b -> assertBool "journal untouched" (b == jBytes)
  BS.readFile store >>= \b -> assertBool "store untouched" (b == dbBytes)
  listDirectory backups >>= assertEqual "no backup" []

-- A hot journal header (SQLite's magic) stays refused: only a cold
-- journal is ever cleared.
caseMigrateCliJournalHot :: IO ()
caseMigrateCliJournalHot = withScratch "ctl-migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"
  createDirectory backups
  dbBytes <- BS.readFile store
  BS.writeFile (store ++ "-journal")
    (BS.pack [0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7] <> BS.replicate 504 0)
  jBytes <- BS.readFile (store ++ "-journal")
  r <- migrateCli store cfgPath backups
  assertEqual "exit 1" 1 (ceCode r)
  assertBool "tag" ("store-journal-present:" `isPrefixOf` ceErr r)
  BS.readFile (store ++ "-journal") >>= \b -> assertBool "journal untouched" (b == jBytes)
  BS.readFile store >>= \b -> assertBool "store untouched" (b == dbBytes)
  listDirectory backups >>= assertEqual "no backup" []

-- The store is rollback-journal only, so a -wal file can only come
-- from foreign tooling: migration refuses it like a journal.
caseMigrateCliWal :: IO ()
caseMigrateCliWal = withScratch "ctl-migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"
  createDirectory backups
  dbBytes <- BS.readFile store
  BS.writeFile (store ++ "-wal") "foreign write-ahead log"
  wBytes <- BS.readFile (store ++ "-wal")
  r <- migrateCli store cfgPath backups
  assertEqual "exit 1" 1 (ceCode r)
  assertBool "tag" ("store-foreign-sidecar:" `isPrefixOf` ceErr r)
  BS.readFile (store ++ "-wal") >>= \b -> assertBool "wal untouched" (b == wBytes)
  BS.readFile store >>= \b -> assertBool "store untouched" (b == dbBytes)
  listDirectory backups >>= assertEqual "no backup" []

-- Likewise for a -shm file.
caseMigrateCliShm :: IO ()
caseMigrateCliShm = withScratch "ctl-migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"
  createDirectory backups
  dbBytes <- BS.readFile store
  BS.writeFile (store ++ "-shm") "foreign shared memory"
  sBytes <- BS.readFile (store ++ "-shm")
  r <- migrateCli store cfgPath backups
  assertEqual "exit 1" 1 (ceCode r)
  assertBool "tag" ("store-foreign-sidecar:" `isPrefixOf` ceErr r)
  BS.readFile (store ++ "-shm") >>= \b -> assertBool "shm untouched" (b == sBytes)
  BS.readFile store >>= \b -> assertBool "store untouched" (b == dbBytes)
  listDirectory backups >>= assertEqual "no backup" []

-- Migrating through a symlink must not merge a foreign WAL sitting
-- beside the real file: the run refuses, the file keeps its bytes
-- (a read-only query would see through the WAL, so the credential
-- check reads the file bytes: the original token-2 SO PIN stays and
-- the WAL's replacement never lands), and the WAL stays in place
-- for the operator.
caseMigrateSymlinkWal :: IO EnvScope -> IO ()
caseMigrateSymlinkWal mkScope = withScratch "ctl-migrate" $ \dir -> do
  (link, cfgPath, real) <- withSymlinkedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"
      originalSo = "NjkzMjQwNTc="    -- token 2's v0.4 SO PIN, base64
      foreignSo = "MTExMTExMTE="     -- the WAL's replacement value
  createDirectory backups
  plantForeignWal mkScope real "credential"
  dbBefore <- BS.readFile real
  wBefore <- BS.readFile (real ++ "-wal")
  assertBool "the WAL carries the replacement" (foreignSo `BS.isInfixOf` wBefore)
  assertBool "the file starts without it" (not (foreignSo `BS.isInfixOf` dbBefore))
  r <- migrateCli link cfgPath backups
  assertEqual "exit 1" 1 (ceCode r)
  assertBool "tag" ("store-foreign-sidecar:" `isPrefixOf` ceErr r)
  dbAfter <- BS.readFile real
  assertBool "store untouched" (dbAfter == dbBefore)
  assertBool "original credential still filed" (originalSo `BS.isInfixOf` dbAfter)
  assertBool "foreign credential never filed" (not (foreignSo `BS.isInfixOf` dbAfter))
  BS.readFile (real ++ "-wal") >>= \b -> assertBool "wal untouched" (b == wBefore)
  shmLeft <- doesFileExist (real ++ "-shm")
  assertBool "no -shm created" (not shmLeft)
  listDirectory backups >>= assertEqual "no backup" []

-- A bare symlink is a legitimate store path: check plans it and
-- migrate moves the real file, leaving no lock at either name.
caseMigrateSymlinkBare :: IO ()
caseMigrateSymlinkBare = withScratch "ctl-migrate" $ \dir -> do
  (link, cfgPath, real) <- withSymlinkedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"
  createDirectory backups
  c <- check link cfgPath
  assertEqual "check exit 1" 1 (ceCode c)
  assertBool "plan" ("verdict: migration-required" `isInfixOf` ceOut c)
  r <- migrateCli link cfgPath backups
  assertEqual "migrate exit 0" 0 (ceCode r)
  assertBool "done" ("migrate-done" `elem` lines (ceOut r))
  roTexts real "SELECT value FROM store_meta WHERE key = 'schema_version'"
    >>= assertEqual "real file migrated" ["3"]
  lockLink <- doesFileExist (link ++ ".lock")
  lockReal <- doesFileExist (real ++ ".lock")
  assertBool "no lock at the link" (not lockLink)
  assertBool "no lock at the target" (not lockReal)

-- Every outcome after a clear reports it on stdout: here the
-- backup digest fails after the cold journal is gone, and the
-- failure output still carries the clearing line.
caseMigrateCliReportsClearOnFailure :: IO ()
caseMigrateCliReportsClearOnFailure = withScratch "ctl-migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"
  createDirectory backups
  BS.writeFile (store ++ "-journal") (BS.replicate 512 0)
  let failing = noMigrateHooks { mhDigest = \_ -> pure (Left "SHA-256 engine unavailable: test") }
  (code, out, err) <- storeMigrateCommandWith failing
    ["--path", store, "--config", cfgPath, "--backup-dir", backups]
  assertEqual "exit 1" 1 code
  assertBool "tag" ("migrate-backup-failed:" `isPrefixOf` err)
  assertBool "clearing reported" ("cold-journal-removed: yes" `elem` lines out)
  gone <- not <$> doesFileExist (store ++ "-journal")
  assertBool "journal removed" gone

-- A backup that fails verification is removed, never left behind
-- for a later restore to trust: the hook swaps the just-created
-- file under the writer so the byte readback differs.
caseMigrateBadBackupRemoved :: IO ()
caseMigrateBadBackupRemoved = withScratch "ctl-migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"
  createDirectory backups
  let swap = noMigrateHooks { mhAfterCreate = \p -> removeLink p >> BS.writeFile p "bogus" }
  (code, _, err) <- storeMigrateCommandWith swap
    ["--path", store, "--config", cfgPath, "--backup-dir", backups]
  assertEqual "exit 1" 1 code
  assertBool "tag" ("migrate-backup-failed:" `isPrefixOf` err)
  listDirectory backups >>= assertEqual "bad backup removed" []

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

-- Likewise for migrate: no backup, nothing written beside the FIFO.
caseMigrateFifoStore :: IO EnvScope -> IO ()
caseMigrateFifoStore mkScope = withScratch "ctl-migrate" $ \dir -> do
  let store = dir </> "store.sqlite"; backups = dir </> "backups"
  createNamedPipe store 0o600
  createDirectory backups
  cfgPath <- writeStoreConfig (dir </> "c.toml") store fixtureLabels fixtureSo fixtureUser
  withFifoWriter mkScope store "not a database file, only pipe garbage" $ do
    r <- migrateCli store cfgPath backups
    assertEqual "exit 1" 1 (ceCode r)
    assertBool "tag" ("store-unreadable:" `isPrefixOf` ceErr r)
    assertBool "names non-regular" ("not a regular file" `isInfixOf` ceErr r)
    listDirectory backups >>= assertEqual "no backup" []

-- A cold journal must not bypass the -wal refusal: check names the
-- -wal (not the cold journal) and migrate refuses with every byte
-- untouched, before any SQLite connection opens.
caseMigrateCliColdWal :: IO ()
caseMigrateCliColdWal = withScratch "ctl-migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"; journal = store ++ "-journal"; wal = store ++ "-wal"
  createDirectory backups
  dbBefore <- BS.readFile store
  BS.writeFile journal (BS.replicate 512 0)
  BS.writeFile wal "foreign write-ahead log"
  jBefore <- BS.readFile journal
  wBefore <- BS.readFile wal
  c <- runCtl ["store", "check", "--path", store, "--config", cfgPath]
  assertEqual "check refuses" 1 (ceCode c)
  assertBool "check names the wal" ("store-foreign-sidecar:" `isPrefixOf` ceErr c)
  assertBool "check does not report cold" (not ("store-journal-cold:" `isPrefixOf` ceErr c))
  m <- migrateCli store cfgPath backups
  assertEqual "migrate refuses" 1 (ceCode m)
  assertBool "migrate names the wal" ("store-foreign-sidecar:" `isPrefixOf` ceErr m)
  BS.readFile store >>= \b -> assertBool "store untouched" (b == dbBefore)
  BS.readFile journal >>= \b -> assertBool "journal untouched" (b == jBefore)
  BS.readFile wal >>= \b -> assertBool "wal untouched" (b == wBefore)
  listDirectory backups >>= assertEqual "no backup" []
  shmLeft <- doesFileExist (store ++ "-shm")
  assertBool "no -shm created" (not shmLeft)

-- A current store with a cold journal is openable: the check
-- exits 0 with the harmless-journal line (the serving open takes
-- the store and the next write reuses the file), while migrate
-- still needs nothing and leaves the journal untouched.
caseMigrateCliSchema3Cold :: IO ()
caseMigrateCliSchema3Cold = withScratch "ctl-migrate" $ \dir -> do
  let store = dir </> "store.sqlite"; backups = dir </> "backups"; journal = store ++ "-journal"
  createDirectory backups
  cfgPath <- writeStoreConfig (dir </> "c.toml") store fixtureLabels fixtureSo fixtureUser
  cfg <- loadConfigOrFail cfgPath
  openReconciled store cfg >>= either (assertFailure . show) closeAcquired
  dbBefore <- BS.readFile store
  BS.writeFile journal (BS.replicate 512 0)
  jBefore <- BS.readFile journal
  c <- runCtl ["store", "check", "--path", store, "--config", cfgPath]
  assertEqual "check accepts the cold journal on a current store" 0 (ceCode c)
  assertBool "verdict ok" ("verdict: ok" `isInfixOf` ceOut c)
  assertBool "journal line" ("journal: cold (harmless; left alone by this command)" `elem` lines (ceOut c))
  assertEqual "quiet stderr" "" (ceErr c)
  m <- migrateCli store cfgPath backups
  assertEqual "migrate needs nothing" 0 (ceCode m)
  assertBool "not needed" ("migrate-not-needed:" `isPrefixOf` ceOut m)
  BS.readFile journal >>= \b -> assertBool "journal untouched" (b == jBefore)
  BS.readFile store >>= \b -> assertBool "store untouched" (b == dbBefore)
  listDirectory backups >>= assertEqual "no backup" []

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

-- --async-home is only a standalone switch: where a flag value is
-- expected it is a usage error, never silently the switch and never
-- the value.
caseMigrateCliAsyncHomeValue :: IO ()
caseMigrateCliAsyncHomeValue = withScratch "ctl-migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"
  createDirectory backups
  before <- captureState store
  r <- runCtl ["store", "migrate", "--path", store, "--config", "--async-home", cfgPath, "--backup-dir", backups]
  assertEqual "exit 2" 2 (ceCode r)
  assertBool "usage on stderr"
    ("usage: haskoki-ctl store migrate --path FILE --config FILE --backup-dir DIR [--async-home]" `isInfixOf` ceErr r)
  assertEqual "nothing on stdout" "" (ceOut r)
  assertUnchanged "usage error" before store
  listDirectory backups >>= assertEqual "no backup" []

-- A missing backup directory is refused through migrate with nothing
-- written anywhere.
caseMigrateCliMissingBackupDir :: IO ()
caseMigrateCliMissingBackupDir = withScratch "ctl-migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  let backups = dir </> "backups" -- never created
  before <- captureState store
  r <- migrateCli store cfgPath backups
  assertEqual "exit 1" 1 (ceCode r)
  assertBool "tag" ("migrate-unsafe-backup-dir:" `isPrefixOf` ceErr r)
  assertUnchanged "refused migrate" before store
  created <- doesFileExist backups
  assertBool "backup dir not created" (not created)

-- An unwritable backup directory is refused through migrate with
-- nothing written.
caseMigrateCliUnwritableBackupDir :: IO ()
caseMigrateCliUnwritableBackupDir = withScratch "ctl-migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"
  createDirectory backups
  before <- captureState store
  euid <- getEffectiveUserID
  if euid == 0
    then putStrLn "skipped the unwritable backup dir: mode 0555 does not deny root"
    else withFileMode backups 0o555 $ do
      r <- migrateCli store cfgPath backups
      assertEqual "exit 1" 1 (ceCode r)
      assertBool "tag" ("migrate-unsafe-backup-dir:" `isPrefixOf` ceErr r)
  assertUnchanged "refused migrate" before store
  listDirectory backups >>= assertEqual "no backup" []

-- A config that names another store, or one that does not parse, is
-- refused through migrate with nothing written.
caseMigrateCliWrongConfig :: IO ()
caseMigrateCliWrongConfig = withScratch "ctl-migrate" $ \dir -> do
  (store, _) <- copyReleasedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"
  createDirectory backups
  other <- writeStoreConfig (dir </> "o.toml") (dir </> "original.sqlite") fixtureLabels fixtureSo fixtureUser
  writeFile (dir </> "broken.toml") "[tokens]\nso_pins = [\"58213946\"\nlabels = 7\n"
  before <- captureState store
  m <- migrateCli store other backups
  assertEqual "mismatch: exit 1" 1 (ceCode m)
  assertBool "mismatch: tag" ("config-mismatch:" `isPrefixOf` ceErr m)
  b <- migrateCli store (dir </> "broken.toml") backups
  assertEqual "broken: exit 1" 1 (ceCode b)
  assertBool "broken: tag" ("config-invalid:" `isPrefixOf` ceErr b)
  assertNoPins "wrong config" (ceOut m ++ ceErr m ++ ceOut b ++ ceErr b)
  assertUnchanged "refused migrate" before store
  listDirectory backups >>= assertEqual "no backup" []

-- A v0.4-shape store the async open created (home label, no
-- credential row) refuses under the standard catalog and migrates
-- under --async-home, freezing the async home PINs (not the
-- config's); the async open then serves the migrated store.
caseMigrateCliAsyncHome :: IO ()
caseMigrateCliAsyncHome = withScratch "ctl-migrate" $ \dir -> do
  let store = dir </> "async2.sqlite"; backups = dir </> "backups"
      (label, so, user) = asyncHomeEntry
  createDirectory backups
  makeSchemaStore 2 store [fixtureToken 1 0 label] []
  cfgPath <- writeStoreConfig (dir </> "c.toml") store ["haskoki-demo"] ["58213946"] ["12873465"]
  before <- captureState store
  plain <- migrateCli store cfgPath backups
  assertEqual "no flag: exit 1" 1 (ceCode plain)
  assertBool "no flag: identity refusal" ("store-identity-refused:" `isPrefixOf` ceErr plain)
  assertUnchanged "refused migrate" before store
  listDirectory backups >>= assertEqual "no backup" []
  r <- runCtl ["store", "migrate", "--async-home", "--path", store, "--config", cfgPath, "--backup-dir", backups]
  assertEqual "flag: exit 0" 0 (ceCode r)
  assertBool "done" ("migrate-done" `elem` lines (ceOut r))
  assertBool "frozen" ("frozen-credentials: 0000000000000001" `elem` lines (ceOut r))
  assertBool "preserved" ("preserved-credentials: none" `elem` lines (ceOut r))
  assertEqual "quiet stderr" "" (ceErr r)
  e <- openSQLiteStore store
  s <- either (assertFailure . show) pure e
  creds <- storeLoadCredentials s
  storeClose s
  assertEqual "async home PINs frozen"
    (Right [CredentialRecord (TokenId 1) (BC8.pack so) (Just (BC8.pack user))]) creds
  box <- withCString store haskokiAsyncStoreOpen
  assertBool "async open serves the migrated store" (castStablePtrToPtr box /= nullPtr)
  alloca $ \slot -> poke slot box >> haskokiAsyncStoreClose slot
  c <- runCtl ["store", "check", "--path", store, "--config", cfgPath, "--async-home"]
  assertEqual "check ok afterwards" 0 (ceCode c)
  mapM_ (assertNoPins "async migrate")
    [ceOut plain ++ ceErr plain, ceOut r ++ ceErr r, ceOut c ++ ceErr c]

caseMigrateCliUsage :: IO ()
caseMigrateCliUsage = mapM_ one
  [ ["store", "migrate", "--path", "a", "--config", "b"]
  , ["store", "migrate", "--path", "a", "--config", "b", "--backup-dir"]
  , ["store", "migrate", "--path", "a", "--config", "b", "--backup-dir", "c", "--force"]
  , ["store", "migrate", "--path", "a", "--config", "b", "--backup-dir", "c", "--async-home", "--async-home"]
  ]
  where
    one args = do
      r <- runCtl args
      assertEqual (unwords args) 2 (ceCode r)
      assertBool (unwords args ++ ": store-migrate usage on stderr")
        ("store migrate: " `isPrefixOf` ceErr r || "usage: haskoki-ctl store migrate " `isPrefixOf` ceErr r)
      assertBool (unwords args ++ ": usage text names the command")
        ("usage: haskoki-ctl store migrate --path FILE --config FILE --backup-dir DIR [--async-home]" `isInfixOf` ceErr r)
      assertEqual (unwords args ++ ": nothing on stdout") "" (ceOut r)

caseMigrateCliNoPins :: IO ()
caseMigrateCliNoPins = withScratch "ctl-migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"
  createDirectory backups
  drift <- writeStoreConfig (dir </> "d.toml") store ["haskoki-renamed", "haskoki-ops"] fixtureSo fixtureUser
  r1 <- migrateCli store drift backups
  r2 <- migrateCli store cfgPath backups
  r3 <- migrateCli store cfgPath backups
  receipts <- filter (".receipt" `isSuffixOf`) <$> listDirectory backups
  texts <- mapM (readFile . (backups </>)) receipts
  assertEqual "r1 refused" 1 (ceCode r1)
  assertEqual "r2 migrated" 0 (ceCode r2)
  assertEqual "r3 not needed" 0 (ceCode r3)
  assertBool "a receipt was written" (not (null receipts))
  mapM_ (\r -> assertNoPins "migrate output" (ceOut r ++ ceErr r)) [r1, r2, r3]
  mapM_ (assertNoPins "receipt") texts

-- An unexpected exception through migrate prints a fixed tagged line
-- with the exception type only: no raw message text ever reaches
-- operator output, so no PIN of any shape can survive.
caseMigrateUnexpectedRedacted :: IO ()
caseMigrateUnexpectedRedacted = do
  let (tag, detail) = renderUnexpectedFailure (toException (userError "boom 58213946"))
  assertEqual "tag" "migrate-unexpected" tag
  assertBool "fixed shape" ("unexpected failure: " `isPrefixOf` detail)
  assertBool "names the exception type" ("IOException" `isInfixOf` detail)
  assertBool "no raw message" (not ("boom" `isInfixOf` detail))
  assertBool "no PIN" (not ("58213946" `isInfixOf` detail))
  assertBool "names the next step" ("run store check before anything else" `isInfixOf` detail)
  assertBool "single line" ('\n' `notElem` detail)
  assertNoPins "unexpected failure" (tag ++ ": " ++ detail)
  let (_, alpha) = renderUnexpectedFailure (toException (userError "auth ab12CD34"))
  assertBool "no alphanumeric message" (not ("ab12CD34" `isInfixOf` alpha))
  assertNoPins "alphanumeric failure" alpha
  let (_, store) = renderUnexpectedFailure (toException (StoreIO "disk 58213946"))
  assertBool "store type" ("StoreError" `isInfixOf` store)
  assertBool "no store message" (not ("disk" `isInfixOf` store))
  assertNoPins "store failure" store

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

-- A true async interrupt during migrate is exit 130 with the fixed
-- interrupted line: never migrate-failed, which reports a failed
-- transaction (rollback conditional and unverified). The hook only
-- synchronises: a second
-- thread throws, so the exception arrives the way SIGINT delivers
-- it (a 'throwIO' would be a synchronous raise, not an interrupt).
caseMigrateInterrupt130 :: IO ()
caseMigrateInterrupt130 = withScratch "ctl-migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"
  createDirectory backups
  me <- myThreadId
  fired <- newEmptyMVar
  _ <- forkIO (takeMVar fired >> throwTo me UserInterrupt)
  let interrupted = noMigrateHooks { mhAfterPlan = putMVar fired () }
  (code, _, err) <- storeMigrateCommandWith interrupted
    ["--path", store, "--config", cfgPath, "--backup-dir", backups]
  assertEqual "exit 130" 130 code
  assertEqual "interrupted line"
    "migrate-interrupted: store state unknown; run store check\n" err

-- A synchronous failure the plan did not foresee keeps a tag of its
-- own: migrate-failed is reserved for a rolled-back transaction.
caseMigrateSyncFailureDistinctTag :: IO ()
caseMigrateSyncFailureDistinctTag = withScratch "ctl-migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"
  createDirectory backups
  let failing = noMigrateHooks { mhAfterPlan = throwIO (userError "boom") }
  (code, _, err) <- storeMigrateCommandWith failing
    ["--path", store, "--config", cfgPath, "--backup-dir", backups]
  assertEqual "exit 1" 1 code
  assertBool "distinct tag" ("migrate-unexpected:" `isPrefixOf` err)
  assertBool "not migrate-failed" (not ("migrate-failed:" `isPrefixOf` err))

-- An unknown COMMIT outcome reaches the operator under its own
-- tag: the store may already be at schema 3, so the
-- failed-transaction tag must not appear.
caseMigrateCommitUnknownTag :: IO ()
caseMigrateCommitUnknownTag = withScratch "ctl-migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.3.1.0" dir
  let backups = dir </> "backups"
  createDirectory backups
  let commitEarly = noMigrateHooks
        { mhSQLite = noMigrationHooks { mgBeforeCommit = (`S.exec` "COMMIT") } }
  (code, _, err) <- storeMigrateCommandWith commitEarly
    ["--path", store, "--config", cfgPath, "--backup-dir", backups]
  assertEqual "exit 1" 1 code
  assertBool "distinct unknown-outcome tag" ("migrate-commit-unknown:" `isPrefixOf` err)
  assertBool "no unchanged claim" (not ("was not changed" `isInfixOf` err))
  assertBool "says COMMIT failed" ("COMMIT failed" `isInfixOf` err)
  assertBool "says outcome unknown" ("outcome is unknown" `isInfixOf` err)
  assertBool "backup kept" ("Backup kept at" `isInfixOf` err)

-- An async exception that is not an interrupt propagates out of the
-- migrate command instead of being reported as a store outcome. The
-- kill arrives from a second thread, the way 'killThread' delivers
-- it (a 'throwIO' would be a synchronous raise).
caseMigrateAsyncRethrown :: IO ()
caseMigrateAsyncRethrown = withScratch "ctl-migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"
  createDirectory backups
  me <- myThreadId
  fired <- newEmptyMVar
  proceed <- newEmptyMVar
  _ <- forkIO (takeMVar fired >> throwTo me ThreadKilled)
  -- The hook parks the migrate after the plan until the killer's
  -- throw lands: the kill is delivered while the migrate is
  -- provably in flight (no timing margin), and the parked hook
  -- cannot complete first, so the outcome is always 'Left'. The
  -- park carries an explicit 30 s backstop (a safety net, not a
  -- tuning knob): a lost kill fails loudly here instead of
  -- relying on RTS deadlock detection.
  let killing = noMigrateHooks
        { mhAfterPlan = putMVar fired () >> do
            mR <- timeout 30000000 (takeMVar proceed)
            case mR of
              Nothing -> assertFailure "migrate killer never delivered ThreadKilled"
              Just () -> pure ()
        }
  r <- try (storeMigrateCommandWith killing
    ["--path", store, "--config", cfgPath, "--backup-dir", backups])
    :: IO (Either AsyncException (Int, String, String))
  case r of
    Left ThreadKilled -> pure ()
    Left other -> assertFailure ("wrong async exception: " ++ show other)
    Right outcome -> assertFailure ("swallowed ThreadKilled: " ++ show outcome)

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
        r <- (Right <$> storeCheckCommand args) `catch` \e -> case e :: AsyncException of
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

-- | The @--rel-child@ body: run one store operation with a relative
-- path from THIS process's working directory (the parent spawns us
-- with @cwd@ set, so no test ever changes the suite's own
-- directory) and report the outcome to a result file as a 'show'n
-- tuple the parent reads back. @mode@ is @check@, @migrate@ or
-- @open@; @backups@ is used only by @migrate@.
relChildMain :: String -> FilePath -> FilePath -> FilePath -> FilePath -> IO ()
relChildMain mode relpath cfgPath backups result = do
  body <- case mode of
    "check" -> do
      CtlExit code out err <- runCtl ["store", "check", "--path", relpath, "--config", cfgPath]
      pure (show (code, out, err))
    "migrate" -> do
      CtlExit code out err <-
        runCtl ["store", "migrate", "--path", relpath, "--config", cfgPath, "--backup-dir", backups]
      pure (show (code, out, err))
    "open" -> show <$> openRelStore cfgPath
    _ -> pure (show (False, "unknown rel-child mode: " ++ mode))
  writeFile result body

-- | The serving open of the config's own storage path (the same
-- 'openStdStore' the instance open threads), closed at once.
openRelStore :: FilePath -> IO (Bool, String)
openRelStore cfgPath = do
  cfg <- loadConfigOrFail cfgPath
  env <- newEnv (rulesFromConfig cfg)
  eSt <- openStdStore env cfg
  case eSt of
    Left err -> pure (False, show err)
    Right mSt -> closeAcquired mSt >> pure (True, "opened")

-- | Spawn this test binary as a @--rel-child@ with its working
-- directory set to @workdir@. Bounded: a wedged child is killed at
-- 30s and fails loudly instead of hanging the suite.
runRelChild :: IO EnvScope -> FilePath -> [String] -> IO ()
runRelChild mkScope workdir args = do
  frozenEnv <- mkScope
  exe <- getExecutablePath
  (_, _, _, ph) <- createProcess ((proc exe ("--rel-child" : args)) { cwd = Just workdir, close_fds = True, env = Just frozenEnv })
  mCode <- timeout 30000000 (waitForProcess ph)
  case mCode of
    Nothing -> do
      terminateProcess ph
      _ <- waitForProcess ph
      assertFailure "rel child timed out after 30s"
    Just code -> assertEqual "rel child exit" ExitSuccess code

-- | Read back a @--rel-child@ result file (a 'show'n tuple).
readRelChild :: Read a => FilePath -> IO a
readRelChild result = do
  body <- readFile result
  case reads body of
    [(v, "")] -> pure v
    _ -> assertFailure ("unparseable rel-child result: " ++ body)

-- A relative --path through an absolute symlink resolves to the
-- absolute target: the mangling that drops the leading slash
-- reports the target as missing instead of planning it.
caseCheckRelativeThroughAbsoluteLink :: IO EnvScope -> IO ()
caseCheckRelativeThroughAbsoluteLink mkScope = withScratch "ctl-rel" $ \dir -> do
  let realDir = dir </> "real"; workdir = dir </> "cwd"; result = dir </> "result.txt"
  createDirectory realDir
  (realStore, _) <- copyReleasedFixture "v0.4.0.0" realDir
  createDirectory workdir
  createSymbolicLink realStore (workdir </> "store.sqlite")
  cfgPath <- writeStoreConfig (workdir </> "config.toml") "store.sqlite" fixtureLabels fixtureSo fixtureUser
  dbBefore <- BS.readFile realStore
  runRelChild mkScope workdir ["check", "store.sqlite", cfgPath, "-", result]
  (code, out, err) <- readRelChild result :: IO (Int, String, String)
  assertEqual "exit 1" 1 code
  assertBool "plan names migration" ("verdict: migration-required" `isInfixOf` out)
  assertBool "tag" ("store-migration-required:" `isPrefixOf` err)
  BS.readFile realStore >>= \b -> assertBool "store untouched" (b == dbBefore)

-- A relative path with dotdot after an absolute symlink still
-- resolves against the absolute target, not against the mangled
-- relative spelling.
caseCheckRelativeDotDotThroughAbsoluteLink :: IO EnvScope -> IO ()
caseCheckRelativeDotDotThroughAbsoluteLink mkScope = withScratch "ctl-rel" $ \dir -> do
  let workdir = dir </> "cwd"; realDir = workdir </> "realdir"; result = dir </> "result.txt"
      relpath = "./pd/../pd/store.sqlite"
  createDirectory workdir
  createDirectory realDir
  (realStore, _) <- copyReleasedFixture "v0.4.0.0" realDir
  createSymbolicLink realDir (workdir </> "pd")
  cfgPath <- writeStoreConfig (workdir </> "config.toml") relpath fixtureLabels fixtureSo fixtureUser
  dbBefore <- BS.readFile realStore
  runRelChild mkScope workdir ["check", relpath, cfgPath, "-", result]
  (code, out, err) <- readRelChild result :: IO (Int, String, String)
  assertEqual "exit 1" 1 code
  assertBool "plan names migration" ("verdict: migration-required" `isInfixOf` out)
  assertBool "tag" ("store-migration-required:" `isPrefixOf` err)
  BS.readFile realStore >>= \b -> assertBool "store untouched" (b == dbBefore)

-- A relative --path through an absolute symlink migrates the real
-- file: the receipt names the absolute target.
caseMigrateRelativeThroughAbsoluteLink :: IO EnvScope -> IO ()
caseMigrateRelativeThroughAbsoluteLink mkScope = withScratch "ctl-rel" $ \dir -> do
  let realDir = dir </> "real"; workdir = dir </> "cwd"; backups = dir </> "backups"
      result = dir </> "result.txt"
  createDirectory realDir
  (realStore, _) <- copyReleasedFixture "v0.4.0.0" realDir
  createDirectory workdir
  createDirectory backups
  createSymbolicLink realStore (workdir </> "store.sqlite")
  cfgPath <- writeStoreConfig (workdir </> "config.toml") "store.sqlite" fixtureLabels fixtureSo fixtureUser
  runRelChild mkScope workdir ["migrate", "store.sqlite", cfgPath, backups, result]
  (code, out, err) <- readRelChild result :: IO (Int, String, String)
  assertEqual "exit 0" 0 code
  assertEqual "quiet stderr" "" err
  assertBool "done" ("migrate-done" `elem` lines out)
  assertBool "receipt names the target" (("store: " ++ realStore) `elem` lines out)
  roTexts realStore "SELECT value FROM store_meta WHERE key = 'schema_version'"
    >>= assertEqual "real file migrated" ["3"]

-- The serving open with a relative storage.path through an absolute
-- symlink serves the target: the mangled spelling refuses a config
-- the release serves.
caseOpenRelativeThroughAbsoluteLink :: IO EnvScope -> IO ()
caseOpenRelativeThroughAbsoluteLink mkScope = withScratch "ctl-rel" $ \dir -> do
  let realDir = dir </> "real"; workdir = dir </> "cwd"; result = dir </> "result.txt"
      realStore = realDir </> "store.sqlite"
  createDirectory realDir
  seedCfg <- writeStoreConfig (dir </> "seed.toml") realStore fixtureLabels fixtureSo fixtureUser
  cfg <- loadConfigOrFail seedCfg
  openReconciled realStore cfg >>= either (assertFailure . show) closeAcquired
  createDirectory workdir
  createSymbolicLink realStore (workdir </> "store.sqlite")
  relCfg <- writeStoreConfig (workdir </> "config.toml") "store.sqlite" fixtureLabels fixtureSo fixtureUser
  dbBefore <- BS.readFile realStore
  runRelChild mkScope workdir ["open", "-", relCfg, "-", result]
  (ok, note) <- readRelChild result :: IO (Bool, String)
  assertBool ("serving open refused: " ++ note) ok
  BS.readFile realStore >>= \b -> assertBool "store untouched" (b == dbBefore)

-- The worst case: the mangled relative directory exists under the
-- working directory. The serving open must still serve the real
-- store, never create or serve a store at the mangled path.
caseOpenRelativeThroughAbsoluteLinkMirror :: IO EnvScope -> IO ()
caseOpenRelativeThroughAbsoluteLinkMirror mkScope = withScratch "ctl-rel" $ \dir -> do
  let realDir = dir </> "real"; workdir = dir </> "cwd"; result = dir </> "result.txt"
      mirrorBase = workdir </> dropWhile (== '/') realDir
      realStore = realDir </> "store.sqlite"
  createDirectory realDir
  seedCfg <- writeStoreConfig (dir </> "seed.toml") realStore fixtureLabels fixtureSo fixtureUser
  cfg <- loadConfigOrFail seedCfg
  openReconciled realStore cfg >>= either (assertFailure . show) closeAcquired
  createDirectory workdir
  createSymbolicLink realStore (workdir </> "store.sqlite")
  createDirectoryIfMissing True mirrorBase
  relCfg <- writeStoreConfig (workdir </> "config.toml") "store.sqlite" fixtureLabels fixtureSo fixtureUser
  runRelChild mkScope workdir ["open", "-", relCfg, "-", result]
  (ok, note) <- readRelChild result :: IO (Bool, String)
  assertBool ("serving open refused: " ++ note) ok
  mirrorLeft <- doesFileExist (mirrorBase </> "store.sqlite")
  assertBool "no store created at the mangled path" (not mirrorLeft)
  roTexts realStore "SELECT value FROM store_meta WHERE key = 'schema_version'"
    >>= assertEqual "real store still served" ["3"]

-- A dangling store symlink refuses as missing: the error names the
-- resolved target, and nothing is created there.
caseCheckDanglingLink :: IO ()
caseCheckDanglingLink = withScratch "ctl-dangling" $ \dir -> do
  let realDir = dir </> "real"; target = realDir </> "store.sqlite"; link = dir </> "link.sqlite"
  createDirectory realDir
  createSymbolicLink target link
  cfgPath <- writeStoreConfig (dir </> "c.toml") link fixtureLabels fixtureSo fixtureUser
  r <- check link cfgPath
  assertEqual "exit 1" 1 (ceCode r)
  assertBool "tag" ("store-missing:" `isPrefixOf` ceErr r)
  assertBool "names the resolved target" (("no store file at " ++ target) `isInfixOf` ceErr r)
  targetLeft <- doesFileExist target
  lockLeft <- doesFileExist (target ++ ".lock")
  assertBool "nothing created at the target" (not targetLeft)
  assertBool "no lock at the target" (not lockLeft)

-- A dangling store symlink refuses before ownership: no backup, no
-- lock, nothing at the target.
caseMigrateDanglingLink :: IO ()
caseMigrateDanglingLink = withScratch "ctl-dangling" $ \dir -> do
  let realDir = dir </> "real"; target = realDir </> "store.sqlite"; link = dir </> "link.sqlite"
      backups = dir </> "backups"
  createDirectory realDir
  createDirectory backups
  createSymbolicLink target link
  cfgPath <- writeStoreConfig (dir </> "c.toml") link fixtureLabels fixtureSo fixtureUser
  r <- migrateCli link cfgPath backups
  assertEqual "exit 1" 1 (ceCode r)
  assertBool "tag" ("store-unreadable:" `isPrefixOf` ceErr r)
  assertBool "names the missing target" (("no store file at " ++ target) `isInfixOf` ceErr r)
  targetLeft <- doesFileExist target
  lockLeft <- doesFileExist (target ++ ".lock")
  assertBool "nothing created at the target" (not targetLeft)
  assertBool "no lock at the target" (not lockLeft)
  listDirectory backups >>= assertEqual "no backup" []

-- The serving open never creates a store at a link target: a
-- dangling symlink refuses, leaving the target absent.
caseOpenDanglingLink :: IO ()
caseOpenDanglingLink = withScratch "ctl-dangling" $ \dir -> do
  let realDir = dir </> "real"; target = realDir </> "store.sqlite"; link = dir </> "link.sqlite"
  createDirectory realDir
  createSymbolicLink target link
  cfgPath <- writeStoreConfig (dir </> "c.toml") link fixtureLabels fixtureSo fixtureUser
  (ok, note) <- openRelStore cfgPath
  assertBool ("serving open must refuse a dangling link, but opened: " ++ note) (not ok)
  targetLeft <- doesFileExist target
  lockLeft <- doesFileExist (target ++ ".lock")
  assertBool "nothing created at the target" (not targetLeft)
  assertBool "no lock at the target" (not lockLeft)

-- A missing store under a symlinked parent directory is a missing
-- store, not a dangling link: check reports it at the resolved path
-- and creates nothing.
caseCheckMissingUnderSymlinkedDir :: IO ()
caseCheckMissingUnderSymlinkedDir = withScratch "ctl-symdir" $ \dir -> do
  let realDir = dir </> "realdir"; via = dir </> "pd"
      target = realDir </> "store.sqlite"; path = via </> "store.sqlite"
  createDirectory realDir
  createSymbolicLink realDir via
  cfgPath <- writeStoreConfig (dir </> "c.toml") path fixtureLabels fixtureSo fixtureUser
  r <- check path cfgPath
  assertEqual "exit 1" 1 (ceCode r)
  assertBool "tag" ("store-missing:" `isPrefixOf` ceErr r)
  assertBool "names the resolved target" (("no store file at " ++ target) `isInfixOf` ceErr r)
  targetLeft <- doesFileExist target
  lockLeft <- doesFileExist (target ++ ".lock")
  assertBool "nothing created at the target" (not targetLeft)
  assertBool "no lock at the target" (not lockLeft)

-- A missing store under a symlinked parent directory refuses the
-- migration before ownership: no backup, no lock, nothing created.
caseMigrateMissingUnderSymlinkedDir :: IO ()
caseMigrateMissingUnderSymlinkedDir = withScratch "ctl-symdir" $ \dir -> do
  let realDir = dir </> "realdir"; via = dir </> "pd"
      target = realDir </> "store.sqlite"; path = via </> "store.sqlite"
      backups = dir </> "backups"
  createDirectory realDir
  createDirectory backups
  createSymbolicLink realDir via
  cfgPath <- writeStoreConfig (dir </> "c.toml") path fixtureLabels fixtureSo fixtureUser
  r <- migrateCli path cfgPath backups
  assertEqual "exit 1" 1 (ceCode r)
  assertBool "tag" ("store-unreadable:" `isPrefixOf` ceErr r)
  assertBool "names the missing target" (("no store file at " ++ target) `isInfixOf` ceErr r)
  targetLeft <- doesFileExist target
  lockLeft <- doesFileExist (target ++ ".lock")
  assertBool "nothing created at the target" (not targetLeft)
  assertBool "no lock at the target" (not lockLeft)
  listDirectory backups >>= assertEqual "no backup" []

-- A first start under a symlinked parent directory creates the
-- store at the resolved path and serves it: the link is in an
-- ancestor directory, not at the store's own final component.
caseOpenMissingUnderSymlinkedDir :: IO ()
caseOpenMissingUnderSymlinkedDir = withScratch "ctl-symdir" $ \dir -> do
  let realDir = dir </> "realdir"; via = dir </> "pd"
      target = realDir </> "store.sqlite"; path = via </> "store.sqlite"
  createDirectory realDir
  createSymbolicLink realDir via
  cfgPath <- writeStoreConfig (dir </> "c.toml") path fixtureLabels fixtureSo fixtureUser
  (ok, note) <- openRelStore cfgPath
  assertBool ("serving open must create a fresh store under a symlinked parent, but refused: " ++ note) ok
  targetLeft <- doesFileExist target
  assertBool "store created at the resolved path" targetLeft
  roTexts target "SELECT value FROM store_meta WHERE key = 'schema_version'"
    >>= assertEqual "fresh store serves schema 3" ["3"]

-- The backup-dir guard compares against the resolved store path: a
-- backup dir beside the real file refuses even when --path names a
-- link from elsewhere.
caseMigrateSymlinkBackupDir :: IO ()
caseMigrateSymlinkBackupDir = withScratch "ctl-migrate" $ \dir -> do
  (link, cfgPath, real) <- withSymlinkedFixture "v0.4.0.0" dir
  let realDir = dir </> "real"
  dbBefore <- BS.readFile real
  r <- migrateCli link cfgPath realDir
  assertEqual "exit 1" 1 (ceCode r)
  assertBool "tag" ("migrate-unsafe-backup-dir:" `isPrefixOf` ceErr r)
  BS.readFile real >>= \b -> assertBool "store untouched" (b == dbBefore)
  leftovers <- filter (\f -> ".bak" `isSuffixOf` f || ".receipt" `isSuffixOf` f)
    <$> listDirectory realDir
  assertEqual "no backup beside the store" [] leftovers

-- Through a symlink, inspect asks for the users of the target.
caseInspectSymlinkLive :: IO ()
caseInspectSymlinkLive = withScratch "store-ctl" $ \dir -> do
  let realDir = dir </> "real"; real = realDir </> "store.sqlite"; link = dir </> "link.sqlite"
  createDirectory realDir
  eSt <- openSQLiteStore real
  case eSt of
    Left err -> fail ("open failed: " ++ show err)
    Right st -> do
      createSymbolicLink real link
      r <- runCtl ["store", "inspect", "--path", link]
      c <- storeCommit st emptyDelta
      storeClose st
      assertEqual "inspect exits 0" 0 (ceCode r)
      assertBool "names the target" (("store: " ++ real) `elem` lines (ceOut r))
      assertBool "reports live" ("lock: in use" `isInfixOf` ceOut r)
      assertEqual "owner kept serving" Committed c

-- Through a symlink, an offline inspect still works and names the
-- resolved target.
caseInspectSymlinkOffline :: IO ()
caseInspectSymlinkOffline = withScratch "store-ctl" $ \dir -> do
  let realDir = dir </> "real"; real = realDir </> "store.sqlite"; link = dir </> "link.sqlite"
  createDirectory realDir
  eSt <- openSQLiteStore real
  case eSt of
    Left err -> fail ("open failed: " ++ show err)
    Right st -> storeClose st
  createSymbolicLink real link
  r <- runCtl ["store", "inspect", "--path", link]
  assertEqual "inspect exits 0" 0 (ceCode r)
  assertBool "names the target" (("store: " ++ real) `elem` lines (ceOut r))
  assertBool "reports offline" ("lock: offline" `isInfixOf` ceOut r)

-- Through a symlink, reset refuses while the target's owner is
-- live: neither the link nor the target is touched.
caseResetSymlinkLive :: IO ()
caseResetSymlinkLive = withScratch "store-ctl" $ \dir -> do
  let realDir = dir </> "real"; real = realDir </> "store.sqlite"; link = dir </> "link.sqlite"
  createDirectory realDir
  eSt <- openSQLiteStore real
  case eSt of
    Left err -> fail ("open failed: " ++ show err)
    Right st -> do
      createSymbolicLink real link
      r <- runCtl ["store", "reset", "--path", link, "--confirm-demo-reset"]
      c <- storeCommit st emptyDelta
      storeClose st
      assertEqual "exit 1" 1 (ceCode r)
      assertBool "refused live" ("reset-refused:" `isPrefixOf` ceErr r)
      assertEqual "owner kept serving" Committed c
      linkLeft <- doesFileExist link
      realLeft <- doesFileExist real
      assertBool "link untouched" linkLeft
      assertBool "target untouched" realLeft

-- Through a symlink, resetting an offline store removes the target
-- (and its lock); the operator's symlink is left dangling, so the
-- next open fails closed instead of serving a fresh store.
caseResetSymlinkOffline :: IO ()
caseResetSymlinkOffline = withScratch "store-ctl" $ \dir -> do
  let realDir = dir </> "real"; real = realDir </> "store.sqlite"; link = dir </> "link.sqlite"
  createDirectory realDir
  eSt <- openSQLiteStore real
  case eSt of
    Left err -> fail ("open failed: " ++ show err)
    Right st -> storeClose st
  createSymbolicLink real link
  r <- runCtl ["store", "reset", "--path", link, "--confirm-demo-reset"]
  assertEqual "reset exits 0" 0 (ceCode r)
  assertEqual "names the target" ("reset: " ++ real ++ " removed (offline)\n") (ceOut r)
  realLeft <- doesFileExist real
  lockLeft <- doesFileExist (real ++ ".lock")
  assertBool "target removed" (not realLeft)
  assertBool "target lock removed" (not lockLeft)
  entries <- listDirectory dir
  assertBool "symlink left dangling" ("link.sqlite" `elem` entries)

-- Resetting through a store symlink reports that the link now
-- dangles and the next start refuses; the next serving open through
-- the link does refuse.
caseResetSymlinkWarnsDangling :: IO ()
caseResetSymlinkWarnsDangling = withScratch "store-ctl" $ \dir -> do
  let realDir = dir </> "real"; real = realDir </> "store.sqlite"; link = dir </> "link.sqlite"
  createDirectory realDir
  eSt <- openSQLiteStore real
  case eSt of
    Left err -> fail ("open failed: " ++ show err)
    Right st -> storeClose st
  createSymbolicLink real link
  cfgPath <- writeStoreConfig (dir </> "c.toml") link fixtureLabels fixtureSo fixtureUser
  r <- runCtl ["store", "reset", "--path", link, "--confirm-demo-reset"]
  assertEqual "reset exits 0" 0 (ceCode r)
  assertBool "tag" ("reset-dangling-link:" `isPrefixOf` ceErr r)
  assertBool "names the link" (link `isInfixOf` ceErr r)
  assertBool "next start refuses" ("the next start refuses" `isInfixOf` ceErr r)
  (ok, note) <- openRelStore cfgPath
  assertBool ("serving open through the dangling link must refuse, but opened: " ++ note) (not ok)
  assertBool "refusal is the dangling link" ("dangling" `isInfixOf` note)

-- A reset that removes the operator's own path leaves no link
-- behind, so there is nothing to report on stderr.
caseResetOfflineQuietStderr :: IO ()
caseResetOfflineQuietStderr = withStoreFile $ \dir -> do
  db <- seedDb dir
  r <- runCtl ["store", "reset", "--path", db, "--confirm-demo-reset"]
  assertEqual "reset exits 0" 0 (ceCode r)
  assertEqual "quiet stderr" "" (ceErr r)

-- Hooks with a fixed clock, so every backup name is known up front.
epochClock :: MigrateHooks
epochClock = noMigrateHooks { mhClock = pure 1700000000 }

-- After clearing a cold journal, an exhausted backup namespace must
-- not claim nothing was written: no backup went out, the journal
-- is gone, and even the database bytes are unclaimable (recovery
-- during the clear's BEGIN can roll back a late hot journal).
caseMigrateClearBackupExistsHonest :: IO ()
caseMigrateClearBackupExistsHonest = withScratch "ctl-migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"; journal = store ++ "-journal"
  createDirectory backups
  BS.writeFile journal (BS.replicate 512 0)
  mapM_ (`writeFile` "taken") (backupCandidates store backups 2 1700000000)
  (code, out, err) <- storeMigrateCommandWith epochClock
    ["--path", store, "--config", cfgPath, "--backup-dir", backups]
  assertEqual "exit 1" 1 code
  assertBool "tag" ("migrate-backup-exists:" `isPrefixOf` err)
  assertBool "clearing reported" ("cold-journal-removed: yes" `elem` lines out)
  gone <- not <$> doesFileExist journal
  assertBool "journal removed" gone
  assertBool "no nothing-written claim" (not ("nothing was written" `isInfixOf` err))
  assertBool "no backup written" ("no backup was written" `isInfixOf` err)
  assertBool "no unchanged claim" (not ("was not changed" `isInfixOf` err))
  assertBool "names the clearing" ("cold journal was unlinked or treated as absent" `isInfixOf` err)

-- After clearing a cold journal, a backup failure must not claim
-- the store was unchanged: the backup did not complete, the
-- journal is gone, and even the database bytes are unclaimable
-- (recovery during the clear's BEGIN can roll back a late hot
-- journal).
caseMigrateClearBackupFailedHonest :: IO ()
caseMigrateClearBackupFailedHonest = withScratch "ctl-migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"; journal = store ++ "-journal"
  createDirectory backups
  BS.writeFile journal (BS.replicate 512 0)
  let failing = noMigrateHooks { mhDigest = \_ -> pure (Left "SHA-256 engine unavailable: test") }
  (code, out, err) <- storeMigrateCommandWith failing
    ["--path", store, "--config", cfgPath, "--backup-dir", backups]
  assertEqual "exit 1" 1 code
  assertBool "tag" ("migrate-backup-failed:" `isPrefixOf` err)
  assertBool "clearing reported" ("cold-journal-removed: yes" `elem` lines out)
  gone <- not <$> doesFileExist journal
  assertBool "journal removed" gone
  assertBool "backup not completed" ("the backup was not completed" `isInfixOf` err)
  assertBool "no unchanged claim" (not ("was not changed" `isInfixOf` err))
  assertBool "names the clearing" ("cold journal was unlinked or treated as absent" `isInfixOf` err)

-- After clearing a cold journal, a failed transaction reports the
-- failure without claiming a rollback or an unchanged store; the
-- backup is still kept and the clearing is named.
caseMigrateClearTxnFailedHonest :: IO ()
caseMigrateClearTxnFailedHonest = withScratch "ctl-migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.3.1.0" dir
  let backups = dir </> "backups"; journal = store ++ "-journal"
  createDirectory backups
  BS.writeFile journal (BS.replicate 512 0)
  let full = noMigrateHooks { mhSQLite = noMigrationHooks { mgAfterBegin = \db -> do
        n <- pragmaInt db "PRAGMA page_count"
        S.exec db (T.pack ("PRAGMA max_page_count = " ++ show n)) } }
  (code, out, err) <- storeMigrateCommandWith full
    ["--path", store, "--config", cfgPath, "--backup-dir", backups]
  assertEqual "exit 1" 1 code
  assertBool "tag" ("migrate-failed:" `isPrefixOf` err)
  assertBool "clearing reported" ("cold-journal-removed: yes" `elem` lines out)
  gone <- not <$> doesFileExist journal
  assertBool "journal removed" gone
  assertBool "says transaction failed" ("transaction failed" `isInfixOf` err)
  assertBool "says before committing" ("before committing" `isInfixOf` err)
  assertBool "says establish state" ("to establish the store state" `isInfixOf` err)
  assertBool "says run store check" ("store check" `isInfixOf` err)
  assertBool "names the clearing" ("cold journal was unlinked or treated as absent" `isInfixOf` err)
  assertBool "no rollback word" (not ("rollback" `isInfixOf` err))
  assertBool "no rolled-back claim" (not ("rolled back" `isInfixOf` err))
  assertBool "no unchanged claim" (not ("was not changed" `isInfixOf` err))
  assertBool "backup kept" ("Backup kept at" `isInfixOf` err)

-- | Run an action with the process stdout redirected to a file
-- (block-buffered, so only flushed bytes land there), restoring the
-- original stdout afterwards.
withStdoutToFile :: FilePath -> IO a -> IO a
withStdoutToFile file act = bracket acquire release (const act)
  where
    acquire = do
      hFlush stdout
      mode <- hGetBuffering stdout
      backup <- hDuplicate stdout
      h <- openFile file WriteMode
      hDuplicateTo h stdout
      hSetBuffering stdout (BlockBuffering (Just 65536))
      pure (backup, h, mode)
    release (backup, h, mode) = do
      hFlush stdout
      hDuplicateTo backup stdout
      hSetBuffering stdout mode
      hClose backup
      hClose h

-- | Run an action with the process stderr redirected to a file,
-- restoring the original stderr afterwards (the stdout
-- capture above, for the seed-warning assertion).
withStderrToFile :: FilePath -> IO a -> IO a
withStderrToFile file act = bracket acquire release (const act)
  where
    acquire = do
      hFlush stderr
      mode <- hGetBuffering stderr
      backup <- hDuplicate stderr
      h <- openFile file WriteMode
      hDuplicateTo h stderr
      hSetBuffering stderr (BlockBuffering (Just 65536))
      pure (backup, h, mode)
    release (backup, h, mode) = do
      hFlush stderr
      hDuplicateTo backup stderr
      hSetBuffering stderr mode
      hClose backup
      hClose h

-- | Snapshot a file's current bytes through a fresh POSIX
-- descriptor. A second System.IO open would fail on GHC's file
-- lock while the capture handle holds the file for writing; the
-- raw descriptor takes no lock and reads only flushed bytes (the
-- snapshot never flushes stdout itself, so an unflushed record
-- stays invisible).
snapshotFile :: FilePath -> IO String
snapshotFile path =
  bracket (openFd path ReadOnly defaultFileFlags) closeFd drain
  where
    drain fd = go []
      where
        go acc = do
          eBs <- try (fdRead fd 65536) :: IO (Either IOError BS.ByteString)
          case eBs of
            Left e | isEOFError e -> pure (BC8.unpack (BS.concat (reverse acc)))
            Left e -> ioError e
            Right bs -> go (bs : acc)

-- The clearing is recorded on stdout the moment it happens, not
-- only in the end-of-run output: a hook that runs after the backup
-- (still mid-run) already sees the flushed line in the captured
-- stdout. Without the immediate record, a kill after the clear
-- leaves no trace of it.
caseMigrateClearRecordedAtClearTime :: IO ()
caseMigrateClearRecordedAtClearTime = withScratch "ctl-migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"; journal = store ++ "-journal"; capture = dir </> "stdout.log"
  createDirectory backups
  BS.writeFile journal (BS.replicate 512 0)
  seenRef <- newIORef ""
  let hooks = noMigrateHooks
        { mhAfterBackup = snapshotFile capture >>= writeIORef seenRef }
  (code, out, err) <- withStdoutToFile capture $
    storeMigrateCommandWith hooks ["--path", store, "--config", cfgPath, "--backup-dir", backups]
  seen <- readIORef seenRef
  assertEqual ("exit 0; stderr: " ++ err) 0 code
  assertBool "clearing reported at the end" ("cold-journal-removed: yes" `elem` lines out)
  assertBool ("clearing already on stdout mid-run; seen: " ++ seen) ("cold-journal-removed: yes" `isInfixOf` seen)

-- A backup that cannot even be read back is removed like any other
-- unverified backup: the hook swaps the just-created file for a
-- dangling symlink, which the O_NOFOLLOW read-back refuses.
caseMigrateBackupReadbackFailureRemoved :: IO ()
caseMigrateBackupReadbackFailureRemoved = withScratch "ctl-migrate" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  let backups = dir </> "backups"
  createDirectory backups
  let dangling = noMigrateHooks
        { mhAfterCreate = \p -> removeLink p >> createSymbolicLink (dir </> "no-such-target") p }
  (code, _, err) <- storeMigrateCommandWith dangling
    ["--path", store, "--config", cfgPath, "--backup-dir", backups]
  assertEqual "exit 1" 1 code
  assertBool "tag" ("migrate-backup-failed:" `isPrefixOf` err)
  assertBool "names the read-back" ("cannot read back the backup" `isInfixOf` err)
  listDirectory backups >>= assertEqual "unreadable backup removed" []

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
