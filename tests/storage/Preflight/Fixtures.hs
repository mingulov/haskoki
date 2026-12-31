{- | Preflight fixtures shared across groups.
-}
{-# LANGUAGE OverloadedStrings #-}
module Preflight.Fixtures
  ( frozen
  , waitForFileOrExit
  , asyncHomeConfig
  ) where

import Control.Concurrent (threadDelay)
import System.Directory (doesFileExist)
import System.Process (ProcessHandle, getProcessExitCode)
import Test.Tasty.HUnit (assertFailure)

import Haskoki.Runtime.Storage
  (CredentialRecord (..))
import Haskoki.Types (TokenId (..))
import Haskoki.Runtime.Catalog (asyncHomeEntry)
import Haskoki.Runtime.Config (Config (..), TokensCfg (..))



frozen :: [CredentialRecord]
frozen =
  [ CredentialRecord (TokenId 1) "58213946" (Just "12873465")
  , CredentialRecord (TokenId 2) "69324057" (Just "23984576") ]

-- | Wait for a child to create a file, failing fast if the child
-- exits first (a bad config or early crash must not cost a 30s wait).
waitForFileOrExit :: ProcessHandle -> FilePath -> Int -> IO ()
waitForFileOrExit ph p polls = do
  ok <- doesFileExist p
  if ok then pure ()
  else do
    mSt <- getProcessExitCode ph
    case mSt of
      Just st -> assertFailure ("holder child exited early (" ++ show st ++ ") before " ++ p)
      Nothing ->
        if polls <= 0 then assertFailure ("timed out waiting for " ++ p)
        else threadDelay 10000 >> waitForFileOrExit ph p (polls - 1)

-- | The catalog of a store that the async open made, which no
-- configuration file can name.
asyncHomeConfig :: Config -> Config
asyncHomeConfig cfg = cfg { cfgTokens = (cfgTokens cfg) { tcEntries = [asyncHomeEntry] }, cfgTokenIds = Nothing }
