{- | FFI hygiene structural pins.

No global made with 'unsafePerformIO': the state of the library lives in
C or in the instance. A walk over @src/@, @ffi/@, @tests/@ and @app/@:
any 'unsafePerformIO' line fails with file and line.
-}
module FfiHygieneSpec (spec) where

import Control.Exception (evaluate)
import Control.Monad (forM)
import Data.List (isInfixOf)
import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (assertFailure, testCase)
import SourceWalk (walkHs)

spec :: TestTree
spec = testGroup "FFI hygiene"
  [ testCase "no unsafePerformIO globals" caseNoUnsafePerformIO
  ]

caseNoUnsafePerformIO :: IO ()
caseNoUnsafePerformIO = do
  -- This probe names 'unsafePerformIO' throughout, so it exempts its
  -- own file (the exemption is this line, auditable here).
  files <- filter (/= "tests/model/FfiHygieneSpec.hs")
    . concat <$> mapM walkHs ["src", "ffi", "tests", "app"]
  hits <- fmap concat $ forM files $ \fp -> do
    -- Strict read (see SlotInsertSpec): never hold the whole slurp open.
    body <- readFile fp
    _ <- evaluate (length body)
    pure
      [ (fp, n)
      | (n, ln) <- zip [1 :: Int ..] (lines body)
      , "unsafePerformIO" `isInfixOf` ln
      , not ("unsafeUseAsCString" `isInfixOf` ln)
      ]
  case hits of
    [] -> pure ()
    _ -> assertFailure ("unsafePerformIO uses: " ++ show hits)
