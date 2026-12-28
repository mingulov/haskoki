{- | @haskoki-ctl live@: show and change the live control file that a
configuration names. The command only edits the file; the module that
has it configured, in whatever process, looks at it on its next call.
-}
module Haskoki.Ctl.Live
  ( live
  ) where

import Control.Exception (IOException, bracket, onException, try)
import qualified Data.ByteString as BS
import qualified Data.Map.Strict as Map
import qualified Data.Text as T
import qualified Data.Text.Encoding as TE
import Data.Time.Clock.POSIX (getPOSIXTime)
import Foreign.C.Error (eINTR, getErrno, throwErrno)
import Foreign.C.Types (CInt (..))
import System.Directory (removeFile, renameFile)
import System.FilePath (takeDirectory, takeFileName)
import System.IO (hClose, openBinaryTempFileWithDefaultPermissions)
import System.IO.Error (isDoesNotExistError, tryIOError)
import System.Posix.IO (OpenFileFlags (..), OpenMode (..), closeFd, defaultFileFlags, openFd)
import Text.Read (readMaybe)

import Haskoki.Ctl.Args
import Haskoki.Runtime.Catalog (effectiveCatalog)
import Haskoki.Runtime.Config (Config (..), ControlCfg (..))
import Haskoki.Runtime.Live (LiveSettings, dropAgain, liveKeyNames, maxLiveFileBytes, noEffects, parseLive, renderLive, setLiveKey)
import Haskoki.Runtime.Storage.SQLite.Conn (c_flock)
import Haskoki.Types (SlotId (..))

live :: Command
live = Command
  { cName = ["live"]
  , cWords = "show | set KEY VALUE | drop-sessions | clear"
  , cConfig = True
  , cOptions = [Option "--slot" "N" False False "with set and drop-sessions: for the token in this slot only"]
  , cAbout = "make calls fail or be slow, pull a token, in running programs"
  , cMore =
      [ "Edits the file that control.file names, which every module that is loaded with"
      , "the configuration looks at on its next call. An empty VALUE removes a setting."
      , "drop-sessions closes the sessions of the clients, each time it runs."
      , "docs/live-control.md explains the keys:" ]
      ++ map ("  " ++) liveKeyNames
  , cRun = \args -> withConfig live args $ \cfgPath cfg -> case ccFile (cfgControl cfg) of
      Nothing -> failed (cfgPath ++ " has no control file: set file = \"PATH\" under [control]")
      Just path -> run path (map unSlotId (Map.keys (effectiveCatalog cfg)))
        (given "--slot" args) (givenWords args)
  }

failed :: String -> IO Result
failed = refused "live"

run :: FilePath -> [Int] -> Maybe String -> [String] -> IO Result
run path slots slot command = case command of
  ["show"] | Nothing <- slot -> withCurrent $ \current -> pure (0, shown current, "")
  ["set", key, value] -> onSlot $ \only -> change (setLiveKey slots only key value)
  ["drop-sessions"] -> onSlot $ \only -> do
    now <- getPOSIXTime
    change (dropAgain slots only (floor (now * 1000)))
  ["clear"] | Nothing <- slot -> attempt $ withEditLock path $ do
    gone <- try (removeFile path)
    case gone of
      Left e | not (isDoesNotExistError e) -> ioError e
      _ -> pure (0, shown noEffects, "")
  _ -> wrong "want show, set KEY VALUE, drop-sessions, or clear"
  where
    wrong = pure . usageError live
    onSlot act = case slot of
      Nothing -> act Nothing
      Just s -> maybe (wrong ("--slot " ++ s ++ " is not a number")) (act . Just) (readMaybe s)
    change edit = attempt $ withEditLock path $ withCurrent $ \current ->
      case edit current of
        Left why -> failed why
        Right new -> do
          let bytes = TE.encodeUtf8 (T.pack (renderLive new))
          if BS.length bytes > maxLiveFileBytes
            then failed (path ++ ": the new file is larger than 64 KiB")
            else replaceFile path bytes >> pure (0, shown new, "")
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
        Right bytes
          | BS.length bytes > maxLiveFileBytes -> failed (path ++ ": larger than 64 KiB")
          | otherwise -> case TE.decodeUtf8' bytes of
              Left _ -> failed (path ++ ": not valid UTF-8")
              Right text -> either (\why -> failed (path ++ ": " ++ why)) act
                (parseLive slots (T.unpack text))
    attempt act = do
      r <- try act
      either (\e -> failed (show (e :: IOException))) pure r

-- | Hold the control file alone for one edit: an exclusive, blocking
-- kernel lock on a sidecar file spans the read, the change and the
-- replacement, so two editors running at once cannot read the same
-- old version and lose each other's setting (#117). Both commands
-- succeed, one after the other; a reader never waits, because the
-- replacement is still one rename. The lock is on a file of its own
-- because the control file itself is replaced, not rewritten; the
-- kernel frees it when the process dies, and the empty sidecar stays.
withEditLock :: FilePath -> IO a -> IO a
withEditLock path act = bracket acquire release (\_ -> act)
  where
    acquire = do
      fd <- openFd (path ++ ".lock") ReadWrite defaultFileFlags { cloexec = True, creat = Just 0o644 }
      exclusive fd `onException` closeQuiet fd
      pure fd
    exclusive fd = do
      ok <- (== 0) <$> c_flock (fromIntegral fd) lockEx
      if ok
        then pure ()
        else do
          errno <- getErrno
          if errno == eINTR
            then exclusive fd
            else throwErrno ("cannot lock " ++ path)
    release = closeQuiet
    closeQuiet fd = do
      _ <- c_flock (fromIntegral fd) lockUn
      _ <- tryIOError (closeFd fd)
      pure ()

lockEx, lockUn :: CInt
lockEx = 2 -- LOCK_EX
lockUn = 8 -- LOCK_UN

-- | Replace the file in one step, so that no call ever reads half of it.
replaceFile :: FilePath -> BS.ByteString -> IO ()
replaceFile path bytes = do
  (tmp, h) <- openBinaryTempFileWithDefaultPermissions (takeDirectory path) (takeFileName path)
  (do BS.hPut h bytes
      hClose h
      renameFile tmp path) `onException` (hClose h >> removeFile tmp)
