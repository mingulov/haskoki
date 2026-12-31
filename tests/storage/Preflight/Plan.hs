{- | Preflight plan cases.
-}
{-# LANGUAGE ForeignFunctionInterface #-}
{-# LANGUAGE OverloadedStrings #-}
module Preflight.Plan
  ( casePlanV04
  , casePlanV031
  , casePlanCurrentOpenable
  , casePlanDrift
  , casePlanSeeds
  , casePlanRedacted
  , caseConfigSelects
  , caseConfigSelectsUri
  , casePlanV3Rowless
  , casePlanAsyncV04
  , casePlanAsyncSeededV3
  , caseAsyncHomeEntry
  , casePlanMissingPath
  , casePlanLiveOwner
  , casePlanTransientLockFree
  , caseStoreFullTag
  , caseRefusalProse
  , caseNoPinsDigitBoundary
  ) where

import qualified Data.ByteString.Char8 as BC8
import qualified Data.Map.Strict as Map
import Control.Concurrent (forkIO, threadDelay)
import Control.Concurrent.MVar (newEmptyMVar, putMVar, takeMVar)
import Control.Exception (bracket, try)
import Data.List (isInfixOf)
import Foreign.C.Types (CInt (..))
import System.Directory (doesFileExist)
import System.FilePath ((</>))
import System.Posix.Files (createSymbolicLink)
import System.Posix.IO (OpenMode (ReadOnly), closeFd, defaultFileFlags, openFd)
import Test.Tasty.HUnit (HUnitFailure, assertBool, assertEqual, assertFailure)

import Haskoki.Runtime.Storage
  (CredentialRecord (..), IdentityRefusal (..), StoreError (..), renderIdentityRefusal)
import Haskoki.Types (SlotId (..), TokenId (..))
import Haskoki.Runtime.Catalog (asyncHomeEntry, homeCatalogEntry, identityCatalog)
import Haskoki.Runtime.Config (Config (..), StorageCfg (..), StorageKind (..))

import Haskoki.Runtime.Storage.Preflight
  ( MigrateError (..), MigrateHooks (..), MigrateOutcome (..), MigrationOp (..), MigrationReceipt (..)
  , PlanVerdict (..), PreflightRefusal (..), StoreOpenPlan (..)
  , backupCandidates, checkStoreOpen, configSelectsStore, migrateStore, migrateStoreWith
  , noMigrateHooks, planVerdict, renderMigrateError, renderMigrateErrorAfterClear, renderPlan, renderReceipt, renderStoreRefusal
  , sha256Hex )

import StoreFixtures
import Preflight.Fixtures

fixturePlan :: String -> FilePath -> IO (FilePath, FilePath, StoreOpenPlan)
fixturePlan tag dir = do
  (store, cfgPath) <- copyReleasedFixture tag dir
  cfg <- loadConfigOrFail cfgPath
  r <- checkStoreOpen store cfg
  plan <- either (assertFailure . show) pure r
  pure (store, cfgPath, plan)

casePlanV04 :: IO ()
casePlanV04 = withScratch "plan" $ \dir -> do
  (store, _, plan) <- fixturePlan "v0.4.0.0" dir
  assertEqual "schema" 2 (sopSchema plan)
  assertEqual "rowless" [TokenId 1] (sopAbsentCredentials plan)
  assertEqual "holders" [TokenId 2] (sopCredentialTokens plan)
  assertEqual "ops" [OpFreezeCredentials [TokenId 1], OpSetSchemaVersion 2 3] (sopOps plan)
  assertEqual "verdict" VerdictMigrationRequired (planVerdict plan)
  lockAbsent <- not <$> doesFileExist (store ++ ".lock")
  assertBool "check created no lock" lockAbsent

casePlanV031 :: IO ()
casePlanV031 = withScratch "plan" $ \dir -> do
  (_, _, plan) <- fixturePlan "v0.3.1.0" dir
  assertEqual "ops"
    [ OpCreateCredentialsTable, OpFreezeCredentials [TokenId 1, TokenId 2]
    , OpSetSchemaVersion 1 3 ] (sopOps plan)

casePlanCurrentOpenable :: IO ()
casePlanCurrentOpenable = withScratch "plan" $ \dir -> do
  let store = dir </> "store.db"
  cfgPath <- writeStoreConfig (dir </> "c.toml") store fixtureLabels fixtureSo fixtureUser
  cfg <- loadConfigOrFail cfgPath
  openReconciled store cfg >>= either (assertFailure . show) closeAcquired
  r <- checkStoreOpen store cfg
  plan <- either (assertFailure . show) pure r
  assertEqual "no ops" [] (sopOps plan)
  assertEqual "openable" VerdictOpenable (planVerdict plan)

casePlanDrift :: IO ()
casePlanDrift = withScratch "plan" $ \dir -> do
  (store, _) <- copyReleasedFixture "v0.4.0.0" dir
  cfgPath <- writeStoreConfig (dir </> "d.toml") store ["haskoki-renamed", "haskoki-ops"] fixtureSo fixtureUser
  cfg <- loadConfigOrFail cfgPath
  r <- checkStoreOpen store cfg
  plan <- either (assertFailure . show) pure r
  case planVerdict plan of
    VerdictIdentityRefused (RefuseLabelChanged (TokenId 1) _ "haskoki-demo" "haskoki-renamed") -> pure ()
    other -> assertFailure ("wrong verdict: " ++ show other)
  assertEqual "ops still required"
    [OpFreezeCredentials [TokenId 1], OpSetSchemaVersion 2 3] (sopOps plan)

casePlanSeeds :: IO ()
casePlanSeeds = withScratch "plan" $ \dir -> do
  (store, _) <- copyReleasedFixture "v0.4.0.0" dir
  cfgPath <- writeStoreConfig (dir </> "s.toml") store
    (fixtureLabels ++ ["haskoki-audit"]) (fixtureSo ++ ["70435168"]) (fixtureUser ++ ["81546279"])
  cfg <- loadConfigOrFail cfgPath
  r <- checkStoreOpen store cfg
  plan <- either (assertFailure . show) pure r
  assertEqual "seed id 3" (Right [TokenId 3]) (sopIdentity plan)
  assertEqual "freeze only the stored rowless token"
    [OpFreezeCredentials [TokenId 1], OpSetSchemaVersion 2 3] (sopOps plan)

casePlanRedacted :: IO ()
casePlanRedacted = withScratch "plan" $ \dir -> do
  (_, _, plan) <- fixturePlan "v0.4.0.0" dir
  let out = renderPlan plan
  assertNoPins "renderPlan" out
  assertNoPins "show plan" (show plan)
  assertBool "names the rowless id" ("credentials-absent: 0000000000000001" `isInfixOf` out)
  assertBool "names the verdict" ("verdict: migration-required" `isInfixOf` out)

caseConfigSelects :: IO ()
caseConfigSelects = withScratch "plan" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  cfg <- loadConfigOrFail cfgPath
  configSelectsStore store store cfg >>= assertEqual "same string" (Right ())
  createSymbolicLink store (dir </> "alias.sqlite")
  aliasCfgPath <- writeStoreConfig (dir </> "a.toml") (dir </> "alias.sqlite") fixtureLabels fixtureSo fixtureUser
  cfgA <- loadConfigOrFail aliasCfgPath
  -- The symlink spelling sits in the CONFIG here (the CLI side
  -- arrives resolved), so only the inode fallback can accept:
  -- identity legs cannot match distinct spellings.
  configSelectsStore store store cfgA >>= assertEqual "same inode" (Right ())
  other <- writeStoreConfig (dir </> "o.toml") (dir </> "other.sqlite") fixtureLabels fixtureSo fixtureUser
  cfgO <- loadConfigOrFail other
  r <- configSelectsStore store store cfgO
  assertEqual "different file" (Left (ConfigPathMismatch (dir </> "other.sqlite") store)) r
  configSelectsStore store store cfg { cfgStorage = (cfgStorage cfg) { scKind = StorageMemory } }
    >>= assertEqual "memory" (Left ConfigNotSQLite)

-- | The select compares EFFECTIVE (decoded) spellings on both
-- sides, matching the opener: a URI twin of the configured store
-- selects it (identity short-circuits before any stat, so a
-- literal twin file beside the store cannot sway the verdict),
-- while an undecodable side or a URI decoding elsewhere
-- mismatches with the operator's spellings named.
caseConfigSelectsUri :: IO ()
caseConfigSelectsUri = withScratch "config-uri" $ \dir -> do
  (store, _) <- copyReleasedFixture "v0.4.0.0" dir
  cfgPath <- writeStoreConfig (dir </> "c.toml") store fixtureLabels fixtureSo fixtureUser
  cfg <- loadConfigOrFail cfgPath
  uriCfgPath <- writeStoreConfig (dir </> "u.toml") ("file:" ++ store) fixtureLabels fixtureSo fixtureUser
  cfgUri <- loadConfigOrFail uriCfgPath
  configSelectsStore store store cfgUri >>= assertEqual "URI config, POSIX CLI" (Right ())
  configSelectsStore store ("file:" ++ store) cfg >>= assertEqual "POSIX config, URI CLI" (Right ())
  badCfgPath <- writeStoreConfig (dir </> "b.toml") "file:%zz" fixtureLabels fixtureSo fixtureUser
  cfgBad <- loadConfigOrFail badCfgPath
  rBad <- configSelectsStore store store cfgBad
  assertEqual "undecodable config mismatches" (Left (ConfigPathMismatch "file:%zz" store)) rBad
  rElse <- configSelectsStore (dir </> "elsewhere.sqlite") ("file:" ++ dir </> "elsewhere.sqlite") cfg
  assertEqual "URI decoding elsewhere mismatches"
    (Left (ConfigPathMismatch store ("file:" ++ dir </> "elsewhere.sqlite"))) rElse
  -- A .. through a missing directory places no file (stat
  -- cannot traverse it), so it mismatches conservatively even
  -- when the collapsed spelling would name the store: the
  -- select never invents a resolution the opener did not
  -- perform.
  missingCfgPath <- writeStoreConfig (dir </> "m.toml") (dir </> "missing" </> ".." </> "store.sqlite") fixtureLabels fixtureSo fixtureUser
  cfgMissing <- loadConfigOrFail missingCfgPath
  rMissing <- configSelectsStore store store cfgMissing
  assertEqual "dot-dot through missing mismatches"
    (Left (ConfigPathMismatch (dir </> "missing" </> ".." </> "store.sqlite") store)) rMissing
  -- The CLI side arrives resolved (the opener's spelling), so a
  -- CLI dot-dot through missing selects by identity with the
  -- configured store.
  rDotDot <- configSelectsStore store ("file:" ++ dir ++ "/missing/../store.sqlite") cfg
  assertEqual "CLI dot-dot through missing selects" (Right ()) rDotDot

-- A supported migrate input: the marker is already 3, so only the
-- rows are frozen and no version move is planned.
casePlanV3Rowless :: IO ()
casePlanV3Rowless = withScratch "plan" $ \dir -> do
  let store = dir </> "store.db"
  makeSchemaStore 3 store [fixtureToken 1 0 "haskoki-demo", fixtureToken 2 1 "haskoki-ops"]
    [CredentialRecord (TokenId 2) "69324057" (Just "23984576")]
  cfgPath <- writeStoreConfig (dir </> "c.toml") store fixtureLabels fixtureSo fixtureUser
  cfg <- loadConfigOrFail cfgPath
  r <- checkStoreOpen store cfg
  plan <- either (assertFailure . show) pure r
  assertEqual "schema" 3 (sopSchema plan)
  assertEqual "ops" [OpFreezeCredentials [TokenId 1]] (sopOps plan)
  assertEqual "verdict" VerdictMigrationRequired (planVerdict plan)
  assertNoPins "renderPlan" (renderPlan plan)

-- A store the v0.4 async open created: one token labelled
-- haskoki-async and, in that build, no credential row (its open
-- committed the token alone). The parser's slot-0 anchor keeps any
-- loaded config from naming that label, so the plan runs under the
-- async home catalog; the standard catalog refuses on identity.
casePlanAsyncV04 :: IO ()
casePlanAsyncV04 = withScratch "plan" $ \dir -> do
  let store = dir </> "store.db"
  makeSchemaStore 2 store [fixtureToken 1 0 "haskoki-async"] []
  std <- writeStoreConfig (dir </> "s.toml") store ["haskoki-demo"] ["5678"] ["1234"]
  cfg <- loadConfigOrFail std
  checkStoreOpen store cfg >>= either (assertFailure . show) (\p ->
    case planVerdict p of
      VerdictIdentityRefused (RefuseLabelChanged (TokenId 1) _ "haskoki-async" "haskoki-demo") -> pure ()
      other -> assertFailure ("standard config: wrong verdict: " ++ show other))
  r <- checkStoreOpen store (asyncHomeConfig cfg)
  plan <- either (assertFailure . show) pure r
  assertEqual "rowless" [TokenId 1] (sopAbsentCredentials plan)
  assertEqual "ops" [OpFreezeCredentials [TokenId 1], OpSetSchemaVersion 2 3] (sopOps plan)
  assertEqual "verdict" VerdictMigrationRequired (planVerdict plan)
  assertNoPins "renderPlan" (renderPlan plan)

-- A store this build's async open creates: schema 3 with the home
-- credential row seeded, so nothing to migrate.
casePlanAsyncSeededV3 :: IO ()
casePlanAsyncSeededV3 = withScratch "plan" $ \dir -> do
  let store = dir </> "store.db"
      (_, so, user) = homeCatalogEntry
  makeSchemaStore 3 store [fixtureToken 1 0 "haskoki-async"]
    [CredentialRecord (TokenId 1) (BC8.pack so) (Just (BC8.pack user))]
  std <- writeStoreConfig (dir </> "s.toml") store ["haskoki-demo"] ["5678"] ["1234"]
  cfg <- loadConfigOrFail std
  r <- checkStoreOpen store (asyncHomeConfig cfg)
  plan <- either (assertFailure . show) pure r
  assertEqual "no ops" [] (sopOps plan)
  assertEqual "verdict" VerdictOpenable (planVerdict plan)
  checkStoreOpen store cfg >>= either (assertFailure . show) (\p -> do
    assertEqual "standard config: openable too" VerdictOpenable (planVerdict p)
    assertBool "standard config: says which label serves"
      ("label: the token in slot 0 is named \"haskoki-async\", not \"haskoki-demo\"" `isInfixOf` renderPlan p))

caseAsyncHomeEntry :: IO ()
caseAsyncHomeEntry = withScratch "plan" $ \dir -> do
  let (label, so, user) = asyncHomeEntry
      (_, hso, huser) = homeCatalogEntry
  assertEqual "label" "haskoki-async" label
  assertEqual "pins" (hso, huser) (so, user)
  cfgPath <- writeStoreConfig (dir </> "c.toml") (dir </> "s.db") fixtureLabels fixtureSo fixtureUser
  cfg <- loadConfigOrFail cfgPath
  assertEqual "catalog" [(SlotId 0, (TokenId 1, "haskoki-async"))]
    (Map.toList (identityCatalog (asyncHomeConfig cfg)))

casePlanMissingPath :: IO ()
casePlanMissingPath = withScratch "plan" $ \dir -> do
  let store = dir </> "absent.db"
  cfgPath <- writeStoreConfig (dir </> "c.toml") store fixtureLabels fixtureSo fixtureUser
  cfg <- loadConfigOrFail cfgPath
  r <- checkStoreOpen store cfg
  case r of
    Left (StoreIO m) -> assertBool "names the missing store" ("no store file" `isInfixOf` m)
    other -> assertFailure ("wrong result: " ++ show (fmap sopPath other))
  exists <- doesFileExist store
  assertBool "check created nothing" (not exists)

foreign import ccall unsafe "flock" c_flockT :: CInt -> CInt -> IO CInt

casePlanLiveOwner :: IO ()
casePlanLiveOwner = withScratch "plan" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  cfg <- loadConfigOrFail cfgPath
  bracket (openFd store ReadOnly defaultFileFlags) closeFd $ \fd -> do
    rc <- c_flockT (fromIntegral fd) 2 -- LOCK_EX
    assertEqual "test holds the db lock" 0 rc
    r <- checkStoreOpen store cfg
    case r of
      Left (StoreSecondWriter m) -> assertBool "says in use" ("in use" `isInfixOf` m)
      other -> assertFailure ("wrong result: " ++ show (fmap sopPath other))

-- A kernel lock held only for a moment (a forked child that has not
-- exec'd yet keeps an inherited copy past the owner's close) does not
-- refuse the check: the probe retries briefly before reporting live.
casePlanTransientLockFree :: IO ()
casePlanTransientLockFree = withScratch "plan" $ \dir -> do
  (store, cfgPath) <- copyReleasedFixture "v0.4.0.0" dir
  cfg <- loadConfigOrFail cfgPath
  bracket (openFd store ReadOnly defaultFileFlags) closeFd $ \fd -> do
    rc <- c_flockT (fromIntegral fd) 2 -- LOCK_EX
    assertEqual "test holds the db lock" 0 rc
    -- Condition-based release: the holder waits for the check to
    -- start, then releases after a 1ms head start so the probe has
    -- attempted the lock (contention, not a vacuous early release),
    -- well inside the 20ms retry window.
    started <- newEmptyMVar
    _ <- forkIO (takeMVar started >> threadDelay 1000 >> voidFlock fd)
    putMVar started ()
    r <- checkStoreOpen store cfg
    case r of
      Right plan -> assertEqual "migration still planned" VerdictMigrationRequired (planVerdict plan)
      other -> assertFailure ("transient lock refused: " ++ show (fmap sopPath other))
  where
    voidFlock fd = c_flockT (fromIntegral fd) 8 >> pure () -- LOCK_UN

caseStoreFullTag :: IO ()
caseStoreFullTag = do
  assertEqual "store-full" "store-full" (fst (renderStoreRefusal (StoreFull "disk full")))
  assertEqual "io" "store-unreadable" (fst (renderStoreRefusal (StoreIO "x")))

caseRefusalProse :: IO ()
caseRefusalProse = do
  let label = renderIdentityRefusal (RefuseLabelChanged (TokenId 2) (SlotId 1) "a" "b")
      removed = renderIdentityRefusal (RefuseStoredUnconfigured (TokenId 2) (SlotId 1) "a")
      moved = renderIdentityRefusal (RefuseSlotChanged (TokenId 2) (SlotId 1) (SlotId 2) "a")
  mapM_ (\m -> assertBool "no phase wording" (not ("in this phase" `isInfixOf` m))) [label, removed, moved]
  assertBool "relabel: names both labels" (all (`isInfixOf` label) ["\"a\"", "\"b\""])
  assertBool "move: library operation, no command" ("Haskell library" `isInfixOf` moved && "planSlotMoves" `isInfixOf` moved)

-- | The redaction check counts a PIN only as a whole number: no
-- digit directly before or after it.
caseNoPinsDigitBoundary :: IO ()
caseNoPinsDigitBoundary = do
  r <- try (assertNoPins "self-test" "x1234y") :: IO (Either HUnitFailure ())
  assertBool "a bounded PIN is detected" (either (const True) (const False) r)
  assertNoPins "self-test" "a-512345-b"
  assertNoPins "self-test" "/tmp/migrate-9582139460-0/store.sqlite"
  edge <- try (assertNoPins "self-test" "58213946") :: IO (Either HUnitFailure ())
  assertBool "a PIN filling the text is detected" (either (const True) (const False) edge)
