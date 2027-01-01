{- | The source files the hygiene cases read.
-}
module SourceWalk
  ( walkHs
  ) where

import Control.Monad (forM)
import System.Directory (doesDirectoryExist, listDirectory)
import System.FilePath ((</>), takeExtension)

-- | All @.hs@ files under a root (@[]@ when the root is absent).
walkHs :: FilePath -> IO [FilePath]
walkHs root = do
  ok <- doesDirectoryExist root
  if not ok then pure [] else go root
  where
    go dir = do
      ents <- listDirectory dir
      fmap concat $ forM ents $ \e -> do
        let p = dir </> e
        isDir <- doesDirectoryExist p
        if isDir then go p else pure [p | takeExtension p == ".hs"]
