{- | Store-command unlock cases.
-}
{-# LANGUAGE OverloadedStrings #-}
module StoreCtl.Unlock
  ( caseUnlockLive
  , caseUnlockUsage
  , caseUnlockMissing
  , caseUnlockOffline
  , caseUnlockNoPins
  ) where

import Data.List (isInfixOf, isPrefixOf)
import System.Directory (doesFileExist)
import System.FilePath ((</>))
import Test.Tasty.HUnit (assertBool, assertEqual, assertFailure)

import Haskoki.Ctl (CtlExit (..), runCtl)
import Haskoki.Runtime.Storage (CredentialRecord (..), Store (..), TokenRecord (..))
import Haskoki.Runtime.Storage.SQLite (openSQLiteStore)
import Haskoki.Session (TokenAuth (..), tokenAuthNew)
import Haskoki.Types (TokenId (..))

import StoreFixtures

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
  assertBool "needs a configuration or a path" ("store unlock: no configuration: give --dir or --config" `isPrefixOf` ceErr r
    && "[--path FILE]" `isInfixOf` ceErr r)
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
  -- token show tells which PINs are locked, and what to do.
  _ <- writeStoreConfig (dir </> "haskoki.toml") db ["haskoki-demo", "haskoki-ops"] ["x234", "x234"] ["x234", "x234"]
  let pins = (\s -> [l | l <- lines (ceOut s), "  user PIN" `isPrefixOf` l]) <$> runCtl ["token", "show", "--dir", dir]
  pins >>= assertEqual "locked PINs"
    [ "  user PIN locked; SO PIN ok, 1 try left. haskoki-ctl store unlock unlocks it"
    , "  user PIN ok, 3 tries left; SO PIN locked. haskoki-ctl store unlock unlocks it" ]
  before <- captureState db
  r <- runCtl ["store", "unlock", "--path", db]
  assertEqual "unlock exits 0" 0 (ceCode r)
  pins >>= assertEqual "and after it" (replicate 2 "  user PIN ok, 3 tries left; SO PIN ok, 3 tries left")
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
