{- | What the processes that use one store do for each other: the write
lock of a whole call, news of what others committed, and marks.

The write lock is SQLite's own: @BEGIN IMMEDIATE@. The marks are read
locks on single bytes far behind the data and behind SQLite's lock
bytes; asking whether another process holds one is a lock query. They
are locks of our file descriptor (@F_OFD_SETLK@), because SQLite drops
all locks of the process on the file after each transaction. A process
that dies loses the lock, its unfinished transaction and its marks.
-}
{-# LANGUAGE CApiFFI #-}
{-# LANGUAGE OverloadedStrings #-}
module Haskoki.Runtime.Storage.SQLite.Shared
  ( beginTxn
  , beginWriteConn
  , endWriteConn
  , hasNewsConn
  , newsConn
  , dataVersion
  , markConn
  , unmarkConn
  , markedElsewhereConn
  , leaveStore
  ) where

import Control.Concurrent.MVar (putMVar, takeMVar, tryPutMVar)
import Control.Exception (finally, mask_, onException, try)
import Control.Monad (when)
import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import qualified Data.ByteString.Internal as BSI
import Data.Int (Int16, Int64)
import Data.IORef (readIORef, writeIORef)
import Data.Map.Strict (Map)
import Data.Maybe (isNothing)
import Data.Word (Word8)
import qualified Database.SQLite3 as S
import Foreign.C.Error (throwErrnoIfMinus1_)
import Foreign.C.Types (CInt (..), CSize (..))
import Foreign.Marshal.Alloc (allocaBytes)
import Foreign.Marshal.Utils (fillBytes)
import Foreign.Ptr (Ptr)
import Foreign.Storable (peekByteOff, pokeByteOff)
import System.Posix.Types (COff (..), CSsize (..), Fd)

import Haskoki.Runtime.Storage
  ( StoreError (..)
  , StoreMark (..)
  , StoreNews (..)
  )
import Haskoki.Runtime.Storage.SQLite.Conn
import Haskoki.Runtime.Storage.SQLite.Records
import Haskoki.Runtime.Storage.SQLite.Statements
import Haskoki.Runtime.Storage.SQLite.Types
import Haskoki.Types (ObjectId, Revision, TokenId (..))

-- | Begin the transaction of one commit: the one the call already holds
-- ('beginWriteConn'), else a new one. The commit ends it either way.
beginTxn :: SQLiteConn -> S.Database -> IO (Either StoreError ())
beginTxn conn db = do
  held <- readIORef (sqWriting conn)
  if held
    then Right () <$ writeIORef (sqWriting conn) False
    else trySQLite (S.exec db "BEGIN IMMEDIATE")

-- | Take the write lock for a whole call. A closed or quarantined
-- handle passes: its commit refuses with its own reason. So does a
-- database that cannot be written: nothing can change it from here.
-- Threads of this process take turns; whatever the answer is,
-- 'endWriteConn' ends the turn.
beginWriteConn :: SQLiteConn -> IO (Either StoreError ())
beginWriteConn conn = mask_ $ do
  takeMVar (sqTurn conn)
  withLive conn (const (Right ())) (go (12 :: Int)) `onException` putMVar (sqTurn conn) ()
  where
    -- Each try waits as long as the connection's busy timeout (5 s).
    go n db = do
      r <- try (S.exec db "BEGIN IMMEDIATE")
      case r of
        Right () -> Right () <$ writeIORef (sqWriting conn) True
        Left e
          | S.sqlError e == S.ErrorReadOnly -> pure (Right ())
          | S.sqlError e /= S.ErrorBusy -> pure (Left (StoreIO (show e)))
          | n <= 1 -> pure (Left (StoreIO "another process keeps the store locked"))
          | otherwise -> go (n - 1) db

-- | Give the write lock back when no commit used it.
endWriteConn :: SQLiteConn -> IO ()
endWriteConn conn = (`finally` tryPutMVar (sqTurn conn) ()) $ withConn conn (pure ()) $ \db -> do
  held <- readIORef (sqWriting conn)
  when held $ do
    writeIORef (sqWriting conn) False
    rollbackQuiet db
    ended <- getAutoCommit db
    when (not ended) $
      writeIORef (sqOpenTxn conn) (Just "the write lock could not be given back")

-- | One 'pread' of the file change counter, which every commit moves
-- (ours too).
hasNewsConn :: SQLiteConn -> IO Bool
hasNewsConn conn = do
  counter <- changeCounter (sqDbFd conn)
  (seenCounter, _) <- readIORef (sqSeen conn)
  pure (isNothing counter || counter /= seenCounter)

-- | What other connections committed since the last answer, against the
-- revisions that the caller has. @PRAGMA data_version@ tells their
-- commits from ours. The counter to remember is read under the read
-- lock: a writer killed in its commit leaves a moved counter behind,
-- which the next lock takes back.
newsConn :: SQLiteConn -> Map ObjectId Revision -> IO (Either StoreError (Maybe StoreNews))
newsConn conn known = do
  due <- hasNewsConn conn
  (_, seenVersion) <- readIORef (sqSeen conn)
  if not due
    then pure (Right Nothing)
    else withLive conn (const (Right Nothing)) $ \db -> do
      held <- readIORef (sqWriting conn)
      r <- if held then look db seenVersion else do
        eBegin <- trySQLite (S.exec db "BEGIN")
        case eBegin of
          Left err -> pure (Left err)
          Right () -> do
            r <- look db seenVersion `onException` rollbackQuiet db
            rollbackQuiet db
            pure r
      case r of
        Left err -> pure (Left err)
        Right (version, now, news) -> do
          writeIORef (sqSeen conn) (now, version)
          pure (Right news)
  where
    look db seen = do
      eVersion <- dataVersion db
      case eVersion of
        Left err -> pure (Left err)
        Right version -> do
          now <- changeCounter (sqDbFd conn)
          if version == seen
            then pure (Right (version, now, Nothing))
            else do
              eToks <- loadTokenRecords db
              eObjs <- loadChangedObjects db known
              eCreds <- loadCredentials db
              eMeta <- loadMeta db
              pure (do
                (present, changed) <- eObjs
                news <- StoreNews <$> eToks <*> pure changed <*> pure present <*> eCreds <*> eMeta
                Right (version, now, Just news))

-- | A number that changes when another connection commits.
dataVersion :: S.Database -> IO (Either StoreError Int64)
dataVersion db = do
  r <- queryRows db "PRAGMA data_version" []
  pure (case r of
    Right [[S.SQLInteger v]] -> Right v
    Right _ -> Left (StoreIO "sqlite reports no data version")
    Left err -> Left err)

-- | Bytes 24 to 27 of the file: SQLite's change counter.
changeCounter :: Fd -> IO (Maybe ByteString)
changeCounter fd = do
  bs <- BSI.createAndTrim 4 $ \p ->
    max 0 . fromIntegral <$> c_pread (fromIntegral fd) p 4 24
  pure (if BS.length bs == 4 then Just bs else Nothing)

-- | The byte that stands for a mark.
markByte :: StoreMark -> Int64
markByte mark = case mark of
  WorkingOn pid -> 2 ^ (61 :: Int) + fromIntegral (pid `mod` 2 ^ (60 :: Int))
  SessionsOn (TokenId n) -> 2 ^ (62 :: Int) + fromIntegral (n `mod` 2 ^ (32 :: Int))

markConn, unmarkConn :: SQLiteConn -> StoreMark -> IO ()
markConn conn mark = throwErrnoIfMinus1_ "mark" $
  fst <$> fileLock (sqDbFd conn) ofdSet lockRead (markByte mark) 1
unmarkConn conn mark = throwErrnoIfMinus1_ "unmark" $
  fst <$> fileLock (sqDbFd conn) ofdSet lockNone (markByte mark) 1

-- | A failed question reads as a mark: refuse rather than disturb.
markedElsewhereConn :: SQLiteConn -> StoreMark -> IO Bool
markedElsewhereConn conn mark = do
  (rc, found) <- fileLock (sqDbFd conn) ofdGet lockWrite (markByte mark) 1
  pure (rc == -1 || found /= lockNone)

-- | Give up the use of the store and every mark. Closing the fd alone
-- does not do it while a forked child has a copy.
leaveStore :: Fd -> IO ()
leaveStore fd = do
  _ <- fileLock fd ofdSet lockNone (2 ^ (61 :: Int)) 0
  closeQuietFd fd

-- | One @fcntl@ lock call from a byte on, for so many bytes (0: to the
-- end): the result, and the lock type it left in the @struct flock@
-- (64-bit Linux layout).
fileLock :: Fd -> CInt -> Int16 -> Int64 -> Int64 -> IO (CInt, Int16)
fileLock fd cmd kind at len = allocaBytes 32 $ \p -> do
  fillBytes p 0 32
  pokeByteOff p 0 kind
  pokeByteOff p 8 at
  pokeByteOff p 16 len
  rc <- c_fcntl (fromIntegral fd) cmd p
  (,) rc <$> peekByteOff p 0

-- F_OFD_GETLK, F_OFD_SETLK; F_RDLCK, F_WRLCK, F_UNLCK.
ofdGet, ofdSet :: CInt
ofdGet = 36
ofdSet = 37

lockRead, lockWrite, lockNone :: Int16
lockRead = 0
lockWrite = 1
lockNone = 2

foreign import capi unsafe "fcntl.h fcntl"
  c_fcntl :: CInt -> CInt -> Ptr () -> IO CInt

foreign import ccall unsafe "unistd.h pread"
  c_pread :: CInt -> Ptr Word8 -> CSize -> COff -> IO CSsize
