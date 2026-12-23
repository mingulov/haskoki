{- | @haskoki-ctl live@: show and change the live control file that a
configuration names. The command only edits the file; the module that
has it configured, in whatever process, looks at it on its next call.
-}
module Haskoki.Ctl.Live
  ( liveCommand
  ) where

import Control.Exception (IOException, onException, try)
import qualified Data.ByteString as BS
import qualified Data.Text as T
import qualified Data.Text.Encoding as TE
import System.Directory (removeFile, renameFile)
import System.FilePath (takeDirectory, takeFileName)
import System.IO (hClose, openBinaryTempFileWithDefaultPermissions)
import System.IO.Error (isDoesNotExistError)

import Haskoki.Ctl.Init (isOption)
import Haskoki.Runtime.Config (Config (..), ControlCfg (..), loadConfigFile)
import Haskoki.Runtime.Live (LiveSettings, noEffects, parseLive, renderLive, setLiveKey)

-- | Run @live@ over the words after it: exit code, output, errors.
liveCommand :: [String] -> IO (Int, String, String)
liveCommand args = case break (== "--config") args of
  (before, _ : cfgPath : after) | not (isOption cfgPath) -> do
    eCfg <- loadConfigFile cfgPath
    case eCfg of
      Left err -> failed ("config-invalid: " ++ show err)
      Right cfg -> case ccFile (cfgControl cfg) of
        Nothing -> failed (cfgPath ++ " has no control file: set file = \"PATH\" under [control]")
        Just path -> run path (before ++ after)
  _ -> usage

usage :: IO (Int, String, String)
usage = pure (2, "", "live needs --config FILE and show, set KEY VALUE or clear\n")

failed :: String -> IO (Int, String, String)
failed why = pure (1, "", why ++ "\n")

run :: FilePath -> [String] -> IO (Int, String, String)
run path command = case command of
  ["show"] -> withCurrent $ \current -> pure (0, shown current, "")
  ["set", key, value] -> withCurrent $ \current ->
    case setLiveKey key value current of
      Left why -> failed why
      Right new -> attempt $ do
        replaceFile path (renderLive new)
        pure (0, shown new, "")
  ["clear"] -> attempt $ do
    gone <- try (removeFile path)
    case gone of
      Left e | not (isDoesNotExistError e) -> ioError e
      _ -> pure (0, shown noEffects, "")
  _ -> usage
  where
    shown :: LiveSettings -> String
    shown s = "# " ++ path ++ "\n" ++ case renderLive s of
      "" -> "# no effects\n"
      text -> text
    -- A file the module would ignore is an error here too: "clear"
    -- starts over.
    withCurrent act = do
      eBytes <- try (BS.readFile path)
      case eBytes of
        Left e | isDoesNotExistError e -> act noEffects
               | otherwise -> failed (show e)
        Right bytes -> case TE.decodeUtf8' bytes of
          Left _ -> failed (path ++ ": not valid UTF-8")
          Right text -> either (\why -> failed (path ++ ": " ++ why)) act
            (parseLive (T.unpack text))
    attempt act = do
      r <- try act
      either (\e -> failed (show (e :: IOException))) pure r

-- | Replace the file in one step, so that no call ever reads half of it.
replaceFile :: FilePath -> String -> IO ()
replaceFile path text = do
  (tmp, h) <- openBinaryTempFileWithDefaultPermissions (takeDirectory path) (takeFileName path)
  (do BS.hPut h (TE.encodeUtf8 (T.pack text))
      hClose h
      renameFile tmp path) `onException` (hClose h >> removeFile tmp)
