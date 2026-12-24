{- | The locks of a store file.

Every process that uses a store holds a shared @flock(2)@ on the
database file from open to close; an offline command holds the
exclusive one, so it starts only when nobody uses the store and nobody
can start to use it meanwhile. The kernel frees both when a process
dies. What two users do to each other's data is SQLite's business (see
"Haskoki.Runtime.Storage.SQLite.Shared").
-}
{-# LANGUAGE OverloadedStrings #-}
module Haskoki.Runtime.Storage.SQLite.Ownership
  ( guardFlags
  , readFileCloexec
  , lstatOpt
  , requireRegularStore
  , LockKind (..)
  , tryFlock
  , takeExclusive
  , openForUse
  ) where

import Control.Concurrent (threadDelay)
import Control.Exception (bracket, bracketOnError, mask_, onException)
import Data.Bits ((.|.))
import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import Foreign.C.Types (CInt (..))
import System.FilePath (takeDirectory)
import System.IO (hClose)
import System.IO.Error (ioeGetErrorString, isAlreadyExistsError, isDoesNotExistError, tryIOError)
import System.Posix.Directory (closeDirStream, openDirStream, readDirStream)
import System.Posix.Files (FileStatus, deviceID, fileID, getFdStatus, getSymbolicLinkStatus, isRegularFile)
import System.Posix.IO (OpenFileFlags (..), OpenMode (..), closeFd, defaultFileFlags, fdToHandle, openFd)
import System.Posix.Types (Fd)
import Haskoki.Runtime.Storage
  ( StoreError (..)
  )
import Haskoki.Runtime.Storage.SQLite.Conn

-- | Flags for every guard fd: close-on-exec is requested at creation
-- (@O_CLOEXEC@), never set afterwards. A separate @fcntl(F_SETFD)@
-- after the open leaves a window in which a concurrent fork+exec
-- inherits the fd; the child then keeps the open file description, and
-- with it the @flock(2)@ lock, alive after our close.
guardFlags :: OpenFileFlags
guardFlags = defaultFileFlags { cloexec = True, nonBlock = True, nofollow = True }

-- | All bytes of a file, read through a 'guardFlags' descriptor. A GHC
-- 'Handle' open ('readFile', 'BS.readFile') does not set O_CLOEXEC, so
-- a concurrent fork+exec could inherit it.
readFileCloexec :: FilePath -> IO ByteString
readFileCloexec p = bracket open hClose BS.hGetContents
  where open = bracketOnError (openFd p ReadOnly guardFlags) closeFd fdToHandle

-- | lstat without following the final component and without opening:
-- missing files report 'Nothing' (callers keep their create/absent
-- paths); present files report their status for a regular-file
-- check. Other I\/O failures report 'Left'. A FIFO can never hang
-- this call.
lstatOpt :: FilePath -> IO (Either String (Maybe FileStatus))
lstatOpt path = do
  e <- tryIOError (getSymbolicLinkStatus path)
  pure $ case e of
    Left err
      | isDoesNotExistError err -> Right Nothing
      | otherwise -> Left (show err)
    Right st -> Right (Just st)

-- | Refuse anything but a regular file or a missing path (missing
-- paths keep their downstream report): lstat only, never opened, so
-- a FIFO cannot hang the caller.
requireRegularStore :: FilePath -> IO (Either StoreError ())
requireRegularStore path = do
  e <- lstatOpt path
  pure $ case e of
    Right (Just st) | not (isRegularFile st) ->
      Left (StoreIO ("not a regular file: " ++ path))
    _ -> Right ()

-- | How a store file is held: by one of its users, or by a command
-- that needs it for itself.
data LockKind = SharedUse | ExclusiveUse deriving (Eq, Show)

-- | Try a kernel lock on an open database fd, retrying briefly (10
-- tries over ~45 ms): the conflicting lock may be the remains of a
-- process that ended (a child it forked holds copies of the fd until
-- its exec or exit), or the short look of another command. Any
-- persistent failure means "not ours".
tryFlock :: LockKind -> Fd -> IO Bool
tryFlock kind fd = go (0 :: Int)
  where
    op = case kind of
      SharedUse -> lockSh .|. lockNb
      ExclusiveUse -> lockEx .|. lockNb
    go n = do
      ok <- (== 0) <$> c_flock (fromIntegral fd) op
      if ok || n >= 9
        then pure ok
        else threadDelay 5000 >> go (n + 1)

lockSh, lockEx, lockNb :: CInt
lockSh = 1 -- LOCK_SH
lockEx = 2 -- LOCK_EX
lockNb = 4 -- LOCK_NB

-- | Lock an open database fd for one offline command, or close it and
-- refuse.
takeExclusive :: FilePath -> Fd -> IO (Either StoreError Fd)
takeExclusive dbPath fd = do
  locked <- tryFlock ExclusiveUse fd `onException` closeQuietFd fd
  if locked
    then pure (Right fd)
    else do
      closeQuietFd fd
      pure (Left (StoreSecondWriter ("store is in use: " ++ dbPath)))

-- | Whether this process has the file open already. A second open is
-- refused: POSIX locks belong to the process, so two handles would not
-- exclude each other, and closing one would drop the locks of the other.
openHere :: FileStatus -> IO Bool
openHere st = do
  eNames <- tryIOError (bracket (openDirStream "/proc/self/fd") closeDirStream (entries []))
  or <$> mapM same (either (const []) id eNames)
  where
    entries acc s = do
      e <- readDirStream s
      if null e then pure acc else entries (e : acc) s
    same name = case reads name of
      [(fd, "")] -> either (const False) ((== identity st) . identity)
        <$> tryIOError (getFdStatus (fromIntegral (fd :: Int)))
      _ -> pure False
    identity s = (deviceID s, fileID s)

-- | Open the database file as one of its users, creating it when it is
-- missing: a shared lock that keeps offline commands away until
-- the fd closes. The fd stays open as long as the store does, because
-- closing any fd of the file drops the POSIX locks SQLite holds on it.
-- A file that a reset replaced meanwhile is tried again (bounded).
openForUse :: FilePath -> IO (Either StoreError Fd)
openForUse dbPath = mask_ (go (5 :: Int))
  where
    go n
      | n <= 0 = refuse (StoreIO ("store database keeps being replaced: " ++ dbPath))
      | otherwise = do
          eSt <- lstatOpt dbPath
          case eSt of
            Right (Just st)
              | not (isRegularFile st) -> refuse (StoreIO ("not a regular file: " ++ dbPath))
              | otherwise -> do
                  mine <- openHere st
                  if mine
                    then refuse (StoreSecondWriter ("store is already open in this process: " ++ dbPath))
                    else existing n
            _ -> existing n
    refuse = pure . Left
    existing n = do
      eFd <- tryIOError (openFd dbPath ReadOnly guardFlags)
      case eFd of
        Right fd -> use n fd
        Left e
          | isDoesNotExistError e -> create n
          | otherwise -> refuse (StoreIO ("store database cannot be opened: " ++ dbPath
              ++ " (" ++ ioeGetErrorString e ++ ")"))
    create n = do
      eFd <- tryIOError (openFd dbPath ReadWrite guardFlags { creat = Just 0o600, exclusive = True })
      case eFd of
        Right fd -> use n fd
        Left e
          | isAlreadyExistsError e -> go (n - 1)
          | isDoesNotExistError e -> refuse (StoreIO ("there is no directory " ++ takeDirectory dbPath))
          | otherwise -> refuse (StoreIO ("store database cannot be created: " ++ dbPath
              ++ " (" ++ ioeGetErrorString e ++ ")"))
    use n fd = do
      locked <- tryFlock SharedUse fd `onException` closeQuietFd fd
      same <- sameFile fd dbPath `onException` closeQuietFd fd
      if not locked
        then do
          closeQuietFd fd
          refuse (StoreSecondWriter ("an offline command, or a haskoki before 0.8, holds the store: " ++ dbPath))
        else if not same
          then closeQuietFd fd >> go (n - 1)
          else pure (Right fd)
