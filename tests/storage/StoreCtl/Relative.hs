{- | Store-command path-resolution cases.
-}
{-# LANGUAGE OverloadedStrings #-}
module StoreCtl.Relative
  ( relChildMain
  , caseCheckRelativeThroughAbsoluteLink
  , caseCheckRelativeDotDotThroughAbsoluteLink
  , caseMigrateRelativeThroughAbsoluteLink
  , caseOpenRelativeThroughAbsoluteLink
  , caseOpenRelativeThroughAbsoluteLinkMirror
  , caseCheckDanglingLink
  , caseMigrateDanglingLink
  , caseOpenDanglingLink
  , caseCheckMissingUnderSymlinkedDir
  , caseMigrateMissingUnderSymlinkedDir
  , caseOpenMissingUnderSymlinkedDir
  ) where

import Control.Concurrent (threadDelay)
import qualified Data.ByteString as BS
import Data.List (isInfixOf, isPrefixOf)
import qualified Data.Text as T
import qualified Database.SQLite3 as S
import System.Directory (createDirectory, createDirectoryIfMissing, doesFileExist, listDirectory)
import System.Environment (getExecutablePath)
import System.Exit (ExitCode (..))
import System.FilePath ((</>))
import System.Posix.Files (createSymbolicLink)
import System.Process (CreateProcess (..), createProcess, proc, terminateProcess, waitForProcess)
import System.Timeout (timeout)
import Test.Tasty.HUnit (assertBool, assertEqual, assertFailure)

import Haskoki.Ctl (CtlExit (..), runCtl)
import Haskoki.FFI.Standard (openStdStore)
import Haskoki.Runtime.Lifecycle (newEnv, rulesFromConfig)

import StoreFixtures
import StoreCtl.Fixtures

-- | The @--rel-child@ body: run one store operation with a relative
-- path from THIS process's working directory (the parent spawns us
-- with @cwd@ set, so no test ever changes the suite's own
-- directory) and report the outcome to a result file as a 'show'n
-- tuple the parent reads back. @mode@ is @check@, @migrate@ or
-- @open@; @backups@ is used only by @migrate@.
-- | Open a store, start a spilling write transaction, signal
-- readiness, and sleep until killed: the parent kills this child
-- to stage a hot journal from a real interrupted writer. Reads
-- @relpath@ as the database and @backups@ as the ready path.
holdWriteChild :: FilePath -> FilePath -> IO ()
holdWriteChild dbpath ready = do
  db <- S.open (T.pack dbpath)
  S.exec db "PRAGMA cache_size = 10; BEGIN IMMEDIATE"
  S.exec db (T.pack ("INSERT INTO store_meta(key, value) VALUES ('ivctr."
    ++ replicate 64 'd' ++ "', '" ++ replicate 100000 'x' ++ "')"))
  writeFile ready "ready"
  threadDelay maxBound

relChildMain :: String -> FilePath -> FilePath -> FilePath -> FilePath -> IO ()
relChildMain mode relpath cfgPath backups result = case mode of
  "hold-write" -> holdWriteChild relpath backups
  _ -> do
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
