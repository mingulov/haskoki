{- | Store-command fixtures shared across commands.
-}
{-# LANGUAGE OverloadedStrings #-}
module StoreCtl.Fixtures
  ( seedTokenDir
  , addKey
  , check
  , migrateCli
  , withStderrToFile
  ) where

import Control.Exception (bracket)
import qualified Data.ByteString as BS
import qualified Data.ByteString.Char8 as BC8
import qualified Data.Map.Strict as Map
import GHC.IO.Handle (hDuplicate, hDuplicateTo)
import System.IO (BufferMode (..), IOMode (..), hClose, hFlush, hGetBuffering, hSetBuffering, openFile, stderr)
import System.Directory (copyFile)
import System.FilePath ((</>))
import Test.Tasty.HUnit (assertEqual, assertFailure)

import Haskoki.Ctl (CtlExit (..), runCtl)
import Haskoki.Attribute (AttributeType (..), AttributeValue (..))
import Haskoki.Runtime.Storage (CommitResult (..), ObjectPut (..), ObjectRecord (..), Store (..), StoreDelta (..), emptyDelta)
import Haskoki.Runtime.Storage.SQLite (openSQLiteStore)
import Haskoki.Types (ObjectId (..), Revision (..), TokenId (..))

import StoreFixtures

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

check :: FilePath -> FilePath -> IO CtlExit
check store cfg = runCtl ["store", "check", "--path", store, "--config", cfg]

migrateCli :: FilePath -> FilePath -> FilePath -> IO CtlExit
migrateCli store cfg backups = runCtl ["store", "migrate", "--path", store, "--config", cfg, "--backup-dir", backups]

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
