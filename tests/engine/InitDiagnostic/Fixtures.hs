{- | Init-diagnostic scratch shared by path and process cases.
-}
{-# LANGUAGE OverloadedStrings #-}
module InitDiagnostic.Fixtures
  ( withAliasScratch
  , isNull
  ) where

import Control.Exception (IOException, bracket, try)
import Foreign.Ptr (nullPtr)
import Foreign.StablePtr (StablePtr, castStablePtrToPtr)
import GHC.Clock (getMonotonicTimeNSec)
import System.Directory
  ( createDirectory
  , getTemporaryDirectory
  , removeDirectoryRecursive
  )


-- ---------------------------------------------------------------------------
-- Store-alias guard: a file tracer aimed at the store must not write it.
-- ---------------------------------------------------------------------------

-- | A scratch dir with a missing store path and a trace path: the
-- store file never exists (the open is refused before touching
-- it), so any file the drain creates is the test's signal.
withAliasScratch :: (FilePath -> FilePath -> FilePath -> IO ()) -> IO ()
withAliasScratch act = bracket acquire release (\(dir, store, trace) -> act dir store trace)
  where
    acquire = do
      base <- getTemporaryDirectory
      t <- getMonotonicTimeNSec
      let dir = base ++ "/haskoki-initdiag-alias-" ++ show t
      createDirectory dir
      pure (dir, dir ++ "/store.sqlite", dir ++ "/trace.jsonl")
    release (dir, _, _) = do
      _ <- try (removeDirectoryRecursive dir) :: IO (Either IOException ())
      pure ()

isNull :: StablePtr a -> Bool
isNull sp = castStablePtrToPtr sp == nullPtr
