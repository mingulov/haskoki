{- | @haskoki-ctl@ executable: thin wrapper over 'Haskoki.Ctl'.
-}
module Main (main) where

import GHC.IO.Encoding (getLocaleEncoding)
import System.Environment (getArgs)
import System.Exit (ExitCode (..), exitWith)
import System.IO (hPutStr, hSetEncoding, mkTextEncoding, stderr, stdout)

import Haskoki.Ctl (CtlExit (..), runCtlWith)
import Haskoki.Ctl.Token (startModule)

main :: IO ()
main = do
  args <- getArgs
  CtlExit code out err <- runCtlWith startModule args
  -- A label can have characters that the locale has not (LANG=C in a
  -- container): print a question mark instead of failing.
  enc <- mkTextEncoding . (++ "//TRANSLIT") . show =<< getLocaleEncoding
  mapM_ (`hSetEncoding` enc) [stdout, stderr]
  putStr out
  hPutStr stderr err
  exitWith (if code == 0 then ExitSuccess else ExitFailure code)
