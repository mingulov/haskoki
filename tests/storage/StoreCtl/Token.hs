{- | Store-command token cases.
-}
{-# LANGUAGE OverloadedStrings #-}
module StoreCtl.Token
  ( caseTokenShow
  , caseTokenReset
  , caseTokenResetCarriesIvCounters
  , caseTokenResetCleansStaleStaging
  , caseTokenResetRecoversHotLiveJournal
  , caseTokenResetLive
  , caseTokenResetBadPristine
  ) where

import Control.Concurrent (threadDelay)
import Control.Exception (bracket)
import Control.Monad (unless)
import qualified Data.ByteString as BS
import Data.List (isInfixOf, isPrefixOf, sortOn)
import qualified Data.Text as T
import qualified Database.SQLite3 as S
import System.Directory (doesFileExist, removeFile)
import System.Environment (getExecutablePath)
import System.FilePath ((</>))
import System.Posix.Signals (sigKILL, signalProcess)
import System.Process (CreateProcess (..), createProcess, getPid, proc, terminateProcess, waitForProcess)
import System.Timeout (timeout)
import Test.Tasty.HUnit (assertBool, assertEqual, assertFailure)

import Haskoki.Ctl (CtlExit (..), runCtl)
import Haskoki.Runtime.Storage (CommitResult (..), Store (..), StoreDelta (..), emptyDelta)
import Haskoki.Runtime.Storage.SQLite (openSQLiteStore)
import Haskoki.Runtime.Storage.SQLite.Snapshot (journalMagic)

import StoreFixtures
import StoreCtl.Fixtures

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
  assertBool ("both PINs: " ++ ceOut r)
    ("\n  user PIN not set; SO PIN ok, 3 tries left\n" `isInfixOf` ceOut r)
  assertEqual ("json exits 0: " ++ ceErr j) 0 (ceCode j)
  assertBool ("json object: " ++ ceOut j)
    ("{\"class\":\"secret key\",\"key_type\":\"AES\",\"bits\":256,\"label\":\"kept\",\"id\":\"ab01\",\"private\":true,\"usage\":[\"encrypt\",\"decrypt\"]}" `isInfixOf` ceOut j)
  assertBool ("json PINs: " ++ ceOut j)
    ("\"user_pin\":null,\"so_pin\":{\"locked\":false,\"tries_left\":3}" `isInfixOf` ceOut j)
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

-- | The reset restores the token contents but carries the live
-- store's per-key IV-counter rows across (NIST SP 800-38D: the
-- same keys must never mint repeated IVs, even across a reset).
caseTokenResetCarriesIvCounters :: IO ()
caseTokenResetCarriesIvCounters = withScratch "ctl-token" $ \dir -> do
  seedTokenDir dir
  let rows =
        [ ("ivctr." ++ replicate 64 'a', "(5,GenPlain,Just 12)")
        , ("ivctr." ++ replicate 64 'b', "(9,GenXor 7,Just 3)")
        ]
  st <- openSQLiteStore (dir </> "token.sqlite") >>= either (assertFailure . show) pure
  r <- storeCommit st emptyDelta { sdPutMeta = rows }
  storeClose st
  assertEqual "counter rows land" Committed r
  reset <- runCtl ["token", "reset", "--dir", dir]
  assertEqual ("reset exits 0: " ++ ceErr reset) 0 (ceCode reset)
  st2 <- openSQLiteStore (dir </> "token.sqlite") >>= either (assertFailure . show) pure
  eMeta <- storeLoadMeta st2
  storeClose st2
  meta <- either (assertFailure . show) pure eMeta
  let carried = [(k, v) | (k, v) <- meta, "ivctr." `isPrefixOf` k]
  assertEqual "counter rows survive the reset" (sortOn fst rows) (sortOn fst carried)

-- | A killed earlier attempt leaves a stale staging copy and a
-- hot staging journal behind; the next reset clears both and
-- succeeds, and a refusal clears them too so a later retry with
-- a repaired copy is not blocked.
caseTokenResetCleansStaleStaging :: IO ()
caseTokenResetCleansStaleStaging = withScratch "ctl-token" $ \dir -> do
  seedTokenDir dir
  let db = dir </> "token.sqlite"
      temp = db ++ ".reset"
      journal = temp ++ "-journal"
      stale = do
        BS.writeFile temp "partial staged copy"
        BS.writeFile journal (journalMagic <> "junk")
  st <- openSQLiteStore db >>= either (assertFailure . show) pure
  r <- storeCommit st emptyDelta
    { sdPutMeta = [("ivctr." ++ replicate 64 'c', "(3,GenPlain,Just 1)")] }
  storeClose st
  assertEqual "counter row lands" Committed r
  stale
  reset <- runCtl ["token", "reset", "--dir", dir]
  assertEqual ("reset exits 0: " ++ ceErr reset) 0 (ceCode reset)
  st2 <- openSQLiteStore db >>= either (assertFailure . show) pure
  eMeta <- storeLoadMeta st2
  storeClose st2
  meta <- either (assertFailure . show) pure eMeta
  assertBool "counter row carried"
    (("ivctr." ++ replicate 64 'c', "(3,GenPlain,Just 1)") `elem` meta)
  doesFileExist temp >>= assertEqual "staging removed" False
  doesFileExist journal >>= assertEqual "staging journal removed" False
  stale
  BS.writeFile (db ++ ".pristine") "damaged"
  refused <- runCtl ["token", "reset", "--dir", dir]
  assertEqual "reset refuses" 1 (ceCode refused)
  doesFileExist temp >>= assertEqual "staging removed on refusal" False
  doesFileExist journal >>= assertEqual "journal removed on refusal" False

-- | A serving process that died mid-commit leaves a hot journal
-- on the live store; the reset replays it under the exclusive
-- lock and carries the committed counters (the killed
-- transaction's row rolls back). The hot journal comes from a
-- real killed writer, not a staged file.
caseTokenResetRecoversHotLiveJournal :: IO EnvScope -> IO ()
caseTokenResetRecoversHotLiveJournal mkScope = withScratch "ctl-token" $ \dir -> do
  seedTokenDir dir
  let db = dir </> "token.sqlite"
      ready = dir </> "holder-ready"
      committed = ("ivctr." ++ replicate 64 'c', "(3,GenPlain,Just 1)")
  st <- openSQLiteStore db >>= either (assertFailure . show) pure
  r <- storeCommit st emptyDelta { sdPutMeta = [committed] }
  storeClose st
  assertEqual "counter row lands" Committed r
  frozenEnv <- mkScope
  exe <- getExecutablePath
  (_, _, _, ph) <- createProcess
    ((proc exe ["--rel-child", "hold-write", db, "-", ready, "-"])
      { cwd = Just dir, close_fds = True, env = Just frozenEnv })
  let await = do
        there <- doesFileExist ready
        unless there (threadDelay 50000 >> await)
  awaited <- timeout 10000000 await
  case awaited of
    Nothing -> do
      terminateProcess ph
      _ <- waitForProcess ph
      assertFailure "holder child never opened its transaction"
    Just () -> pure ()
  mPid <- getPid ph
  case mPid of
    Nothing -> assertFailure "holder child has no pid"
    Just pid -> signalProcess sigKILL pid
  _ <- waitForProcess ph
  magic <- BS.take 8 <$> BS.readFile (db ++ "-journal")
  assertEqual "killed writer left a hot journal" journalMagic magic
  reset <- runCtl ["token", "reset", "--dir", dir]
  assertEqual ("reset exits 0: " ++ ceErr reset) 0 (ceCode reset)
  st2 <- openSQLiteStore db >>= either (assertFailure . show) pure
  eMeta <- storeLoadMeta st2
  storeClose st2
  meta <- either (assertFailure . show) pure eMeta
  assertBool "committed row carried" (committed `elem` meta)
  assertBool "killed row rolled back"
    (("ivctr." ++ replicate 64 'd') `notElem` map fst meta)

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

-- | A damaged saved copy refuses the reset and the live store stays
-- byte-identical: zero-byte, truncated, and wrong-schema copies.
caseTokenResetBadPristine :: IO ()
caseTokenResetBadPristine = mapM_ runVariant
  [ ("zero-byte", \copy -> BS.writeFile copy BS.empty)
  , ("truncated", \copy -> BS.readFile copy >>= BS.writeFile copy . BS.take 100)
  , ("wrong-schema", \copy -> bracket (S.open (T.pack copy)) S.close
      (\db -> S.exec db "DROP TABLE tokens"))
  ]
  where
    runVariant (name, spoil) = withScratch "ctl-token" $ \dir -> do
      seedTokenDir dir
      let db = dir </> "token.sqlite"
          copy = db ++ ".pristine"
      st <- openSQLiteStore db >>= either (assertFailure . show) pure
      addKey st
      storeClose st
      before <- BS.readFile db
      _ <- spoil copy
      r <- runCtl ["token", "reset", "--dir", dir]
      assertEqual (name ++ ": reset exits 1, stdout: " ++ ceOut r) 1 (ceCode r)
      assertBool (name ++ ": names the saved copy: " ++ ceErr r)
        ("token.sqlite.pristine" `isInfixOf` ceErr r)
      s <- runCtl ["token", "show", "--dir", dir]
      assertEqual (name ++ ": show still exits 0: " ++ ceErr s) 0 (ceCode s)
      assertBool (name ++ ": the new key is still there") ("\"added\"" `isInfixOf` ceOut s)
      after <- BS.readFile db
      assertEqual (name ++ ": live store byte-identical") before after
      staged <- doesFileExist (db ++ ".reset")
      assertBool (name ++ ": no staged copy left behind") (not staged)
