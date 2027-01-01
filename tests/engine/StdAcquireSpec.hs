{- | Acquisition of a Standard instance with an injected failure at
every step: whatever was acquired so far is released (counting
wrappers over the production steps) and the open reports NULL.

* failing initialize: no store or backend acquisition;
* failing store open: no backend acquisition;
* failing backend: the acquired store is closed.

The success probe pins the balanced counts (opens counted, no
failure-path closes) and closes cleanly.

The async-unwind probe blocks the victim inside the backend acquire
at a rendezvous (the injected hook signals @entered@, then blocks on
@proceed@): main fires ONE kill, opens @proceed@, and joins on @res@.
Both joins carry a 10s 'System.Timeout' backstop ('assertFailure' on
expiry). The kill aborts the open and releases the store; a swallowed
kill (the open completes) fails the case. A kill spray wedges here:
the first kill can land before the victim installs its report handler.

The dishonest-config pins change @HASKOKI_CONFIG@, which is state of
the whole process, so they run under @EnvLock.withEnvLock@.
-}
module StdAcquireSpec (spec) where

import Control.Concurrent
  ( forkIO
  , killThread
  , newEmptyMVar
  , putMVar
  , takeMVar
  )
import Control.Concurrent.MVar (MVar)
import Control.Concurrent.STM (readTVarIO)
import Control.Exception
  ( AsyncException (ThreadKilled)
  , IOException
  , SomeException
  , bracket
  , catch
  , fromException
  , try
  )
import Control.Monad (replicateM_)
import qualified Data.ByteString.Char8 as BC8
import Data.IORef (modifyIORef', newIORef, readIORef)
import Data.List (isInfixOf)
import Data.Maybe (isJust)
import EnvLock (withEnvLock)
import Foreign.Ptr (nullPtr)
import Foreign.StablePtr (StablePtr, castStablePtrToPtr, deRefStablePtr)
import GHC.Clock (getMonotonicTimeNSec)
import System.Directory
  ( createDirectory
  , doesFileExist
  , getTemporaryDirectory
  , removeDirectoryRecursive
  , removeFile
  )
import System.Environment (lookupEnv, setEnv, unsetEnv)
import System.Timeout (timeout)
import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (assertBool, assertEqual, assertFailure, testCase)

import Haskoki.Engine.Backend
  ( BackendEnv
  , BackendError (..)
  , CryptoBackend (..)
  , EngineResult (..)
  )
import Haskoki.Engine.OpenSSL4 (OpenSSL4 (..))
import Haskoki.FFI.Standard
  ( StdAcquisition (..)
  , StdInstance (..)
  , StdStoreError (..)
  , haskokiStdClose
  , haskokiStdOpen
  , openStdInstanceWith
  , publishRejectionE
  , stdAcquisition
  )
import Haskoki.FFI.Instance (haskokiInstanceClose, haskokiInstanceOpen)
import Haskoki.Operation (CryptoCause (..), CryptoError (..))
import Haskoki.Outcome (Rejection (..), StateDelta (..))
import Haskoki.Request (FunctionId (..))
import Haskoki.Runtime.Config
  ( Config (..)
  , StorageCfg (..)
  , StorageKind (..)
  , defaultConfig
  )
import Haskoki.Runtime.Lifecycle (envTracer)
import Haskoki.Runtime.Trace (drainTracer, newTracer)
import Haskoki.Session (AdmitDeny (..))
import Haskoki.Types
  ( Outcome (..)
  , ReturnCode (..)
  )

spec :: MVar () -> TestTree
spec envLock = testGroup "Acquisition hooks"
  [ testCase "std init failure acquires nothing" caseStdInitFail
  , testCase "std store failure opens no backend" caseStdStoreFail
  , testCase "std backend failure closes the store" caseStdBackendFail
  , testCase "std success counts balance" caseStdSuccess
  , testCase "std acquisition threads its tracer" caseStdTracerThreaded
  , testCase "std publish emits the kept cause" caseStdPublishEmitsCause
  , testCase "instance close drains the trace file" (caseInstanceCloseDrainsTrace envLock)
  , testCase "std async unwind releases the store" caseStdAsyncUnwind
  , testCase "std open dishonest config is NULL" (caseStdEnvDishonest envLock)
  , testCase "Instance open dishonest config is NULL" (caseInstanceEnvDishonest envLock)
  , testCase "real openBackend kill-loop unwinds without wedge" caseRealOpenKillLoop
  ]

isNull :: StablePtr a -> Bool
isNull sp = castStablePtrToPtr sp == nullPtr

removeIfExists :: FilePath -> IO ()
removeIfExists path = catch (removeFile path) handler
  where
    handler :: IOException -> IO ()
    handler _ = pure ()

sqliteCfg :: FilePath -> Config
sqliteCfg path = defaultConfig
  { cfgStorage = (cfgStorage defaultConfig)
      { scKind = StorageSQLite
      , scPath = Just path
      }
  }

withTimeout :: String -> IO a -> IO a
withTimeout label action = do
  mR <- timeout 10000000 action
  case mR of
    Nothing -> assertFailure ("wedge detected: " ++ label)
    Just r -> pure r

injectedBackend :: EngineResult a
injectedBackend =
  EngineFail (BackendUnsupported "acquire-probe" "injected backend failure")

-- ---------------------------------------------------------------------------
-- Standard-surface acquisition
-- ---------------------------------------------------------------------------

caseStdInitFail :: IO ()
caseStdInitFail = do
  storeCalls <- newIORef (0 :: Int)
  backendCalls <- newIORef (0 :: Int)
  let sa = stdAcquisition
        { saInit = \_ -> pure (OutcomeErr CKR_GENERAL_ERROR)
        , saOpenStore = \e c -> do
            modifyIORef' storeCalls (+ 1)
            saOpenStore stdAcquisition e c
        , saOpenBackend = do
            modifyIORef' backendCalls (+ 1)
            saOpenBackend stdAcquisition
        }
  sp <- openStdInstanceWith sa defaultConfig
  assertBool "init failure is NULL" (isNull sp)
  assertEqual "no store acquisition" 0 =<< readIORef storeCalls
  assertEqual "no backend acquisition" 0 =<< readIORef backendCalls

caseStdStoreFail :: IO ()
caseStdStoreFail = do
  backendCalls <- newIORef (0 :: Int)
  let sa = stdAcquisition
        { saOpenStore = \_ _ -> pure (Left (StdStoreSeating AdmitTokensFull))
        , saOpenBackend = do
            modifyIORef' backendCalls (+ 1)
            saOpenBackend stdAcquisition
        }
  sp <- openStdInstanceWith sa defaultConfig
  assertBool "store failure is NULL" (isNull sp)
  assertEqual "no backend acquisition" 0 =<< readIORef backendCalls

caseStdBackendFail :: IO ()
caseStdBackendFail = withPrivateDir $ \tmp -> do
  let path = tmp ++ "/haskoki-acquire-std.db"
  bracket (removeIfExists path) (\_ -> removeIfExists path) $ \_ -> do
    storeOpens <- newIORef (0 :: Int)
    storeCloses <- newIORef (0 :: Int)
    let sa = stdAcquisition
          { saOpenStore = \e c -> do
              modifyIORef' storeOpens (+ 1)
              saOpenStore stdAcquisition e c
          , saCloseStore = \m -> do
              modifyIORef' storeCloses (+ 1)
              saCloseStore stdAcquisition m
          , saOpenBackend = pure injectedBackend
          }
    sp <- openStdInstanceWith sa (sqliteCfg path)
    assertBool "backend failure is NULL" (isNull sp)
    assertEqual "store was acquired" 1 =<< readIORef storeOpens
    assertEqual "store was released" 1 =<< readIORef storeCloses

caseStdSuccess :: IO ()
caseStdSuccess = do
  storeOpens <- newIORef (0 :: Int)
  storeCloses <- newIORef (0 :: Int)
  backendOpens <- newIORef (0 :: Int)
  backendCloses <- newIORef (0 :: Int)
  let sa = stdAcquisition
        { saOpenStore = \e c -> do
            modifyIORef' storeOpens (+ 1)
            saOpenStore stdAcquisition e c
        , saCloseStore = \m -> do
            modifyIORef' storeCloses (+ 1)
            saCloseStore stdAcquisition m
        , saOpenBackend = do
            modifyIORef' backendOpens (+ 1)
            saOpenBackend stdAcquisition
        , saCloseBackend = \be -> do
            modifyIORef' backendCloses (+ 1)
            saCloseBackend stdAcquisition be
        }
  sp <- openStdInstanceWith sa defaultConfig
  assertBool "success is non-NULL" (not (isNull sp))
  assertEqual "one store acquisition" 1 =<< readIORef storeOpens
  assertEqual "one backend acquisition" 1 =<< readIORef backendOpens
  assertEqual "no failure-path store close" 0 =<< readIORef storeCloses
  assertEqual "no failure-path backend close" 0 =<< readIORef backendCloses
  haskokiStdClose sp

caseStdTracerThreaded :: IO ()
caseStdTracerThreaded = do
  rows <- newIORef []
  tr <- newTracer 64 (\l -> modifyIORef' rows (l :) >> pure (Right ())) False
  let sa = stdAcquisition { saTracer = Just tr }
  bracket (openStdInstanceWith sa defaultConfig) haskokiStdClose $ \sp -> do
    assertBool "open succeeds" (not (isNull sp))
    inst <- deRefStablePtr sp
    mTr <- readTVarIO (envTracer (siEnv inst))
    assertBool "env carries the acquisition tracer" (isJust mTr)

caseStdPublishEmitsCause :: IO ()
caseStdPublishEmitsCause = do
  rows <- newIORef []
  tr <- newTracer 64 (\l -> modifyIORef' rows (BC8.unpack l :) >> pure (Right ())) False
  let sa = stdAcquisition { saTracer = Just tr }
      rej = Rejection
        { rejCode = CKR_GENERAL_ERROR
        , rejOutputs = []
        , rejDelta = StateDelta []
        , rejReleases = []
        , rejReasons = ["kept failure"]
        , rejCause = Just (CryptoCause F_Sign (CryptoFailed "boom"))
        }
  bracket (openStdInstanceWith sa defaultConfig) haskokiStdClose $ \sp -> do
    assertBool "open succeeds" (not (isNull sp))
    inst <- deRefStablePtr sp
    _ <- publishRejectionE inst rej
    _ <- drainTracer tr
    ls <- reverse <$> readIORef rows
    assertEqual "one cause row" 1 (length ls)
    case ls of
      [line] -> do
        assertBool "names the entry" ("C_Sign" `isInfixOf` line)
        assertBool "keeps the code" ("\"ckr\":5" `isInfixOf` line)
        assertBool "names the ctor" ("CryptoFailed" `isInfixOf` line)
      other -> fail ("expected exactly one row, got: " ++ show (length other))

caseInstanceCloseDrainsTrace :: MVar () -> IO ()
caseInstanceCloseDrainsTrace envLock = withPrivateDir $ \tmp -> do
  let path = tmp ++ "/trace.jsonl"
      config = tmp ++ "/config.toml"
      rej = Rejection
        { rejCode = CKR_GENERAL_ERROR
        , rejOutputs = []
        , rejDelta = StateDelta []
        , rejReleases = []
        , rejReasons = ["kept failure"]
        , rejCause = Just (CryptoCause F_Digest (CryptoFailed "boom"))
        }
  writeFile config $ unlines
    ["schema_version = 1", "[trace]", "enabled = true", "path = " ++ show path]
  withConfigEnv envLock (Just config) $
    bracket haskokiInstanceOpen haskokiInstanceClose $ \cell -> do
      assertBool "instance opens" (not (isNull cell))
      bracket (haskokiStdOpen cell) haskokiStdClose $ \sp -> do
        assertBool "open succeeds" (not (isNull sp))
        inst <- deRefStablePtr sp
        () <$ publishRejectionE inst rej
  exists <- doesFileExist path
  assertBool "trace file written on close" exists
  body <- readFile path
  assertBool "row landed in the file" ("C_Digest" `isInfixOf` body)

-- ---------------------------------------------------------------------------
-- Async unwind (deterministic rendezvous inside the backend acquire)
-- ---------------------------------------------------------------------------

asSync :: IO a -> IO (Either SomeException a)
asSync = try

caseStdAsyncUnwind :: IO ()
caseStdAsyncUnwind = withPrivateDir $ \tmp -> do
  let path = tmp ++ "/haskoki-acquire-unwind.db"
  bracket (removeIfExists path) (\_ -> removeIfExists path) $ \_ -> do
    entered <- newEmptyMVar
    proceed <- newEmptyMVar
    storeCloses <- newIORef (0 :: Int)
    res <- newEmptyMVar
    let sa = stdAcquisition
          { saOpenBackend = do
              putMVar entered ()
              takeMVar proceed
              saOpenBackend stdAcquisition
          , saCloseStore = \m -> do
              modifyIORef' storeCloses (+ 1)
              saCloseStore stdAcquisition m
          }
    victimTid <- forkIO $ do
      r <- asSync (openStdInstanceWith sa (sqliteCfg path))
      putMVar res r
    -- The victim is blocked inside the backend acquire with the
    -- SQLite store already acquired; the single kill is delivered
    -- there and the already-acquired store must unwind.
    withTimeout "std unwind victim never entered the backend acquire"
      (takeMVar entered)
    killThread victimTid
    putMVar proceed ()
    r <- withTimeout "std unwind open never reported after kill"
      (takeMVar res)
    nCloses <- readIORef storeCloses
    case r of
      Left _ -> assertEqual "store unwound on async" 1 nCloses
      Right _ -> assertFailure "async kill did not propagate (swallowed)"

-- ---------------------------------------------------------------------------
-- Routed-crypto environment opens (pins)
-- ---------------------------------------------------------------------------

withConfigEnv :: MVar () -> Maybe String -> IO a -> IO a
withConfigEnv envLock mVal action =
  withEnvLock envLock $ bracket (lookupEnv "HASKOKI_CONFIG") restore $ \_ -> do
    case mVal of
      Nothing -> unsetEnv "HASKOKI_CONFIG"
      Just v -> setEnv "HASKOKI_CONFIG" v
    action
  where
    restore prev = maybe (unsetEnv "HASKOKI_CONFIG") (setEnv "HASKOKI_CONFIG") prev

-- | A dishonest-but-parseable config (here
-- trace.redact_secrets=false) refuses at every
-- native startup path with NULL - the honesty error fails the
-- resolve, and every open maps resolve failure to NULL.
dishonestToml :: String
dishonestToml = unlines
  [ "schema_version = 1"
  , "[trace]"
  , "redact_secrets = false"
  ]

withDishonestEnv :: MVar () -> String -> (FilePath -> IO a) -> IO a
withDishonestEnv envLock tag action = withTimeout "dishonest open" $ withPrivateDir $ \tmp -> do
  let path = tmp ++ "/haskoki-dishonest-" ++ tag ++ ".toml"
  bracket (writeFile path dishonestToml >> pure path) removeIfExists $ \p ->
    withConfigEnv envLock (Just p) (action p)

caseStdEnvDishonest :: MVar () -> IO ()
caseStdEnvDishonest envLock = withDishonestEnv envLock "std" $ \_ -> do
  bracket haskokiInstanceOpen haskokiInstanceClose $ \cell -> do
    assertBool "authoritative config refuses dishonest cell" (isNull cell)
    sp <- haskokiStdOpen cell
    if isNull sp
      then pure ()
      else haskokiStdClose sp >> assertFailure "dishonest std open must be NULL"

caseInstanceEnvDishonest :: MVar () -> IO ()
caseInstanceEnvDishonest envLock = withDishonestEnv envLock "instance" $ \_ -> do
  sp <- haskokiInstanceOpen
  if isNull sp
    then pure ()
    else haskokiInstanceClose sp >> assertFailure "dishonest instance open must be NULL"

-- | Adoption pin (no hooks): a victim looping the REAL
-- 'openBackend' dies 'ThreadKilled' when killed - the masked
-- adoption bracketing unwinds the raw env instead of wedging -
-- and a fresh open/close works after. The rendezvous sits inside
-- the tried region, so the kill always lands in 'try' (no silent
-- death, no wedge). Successful opens in the loop are deliberately
-- not closed (GC owns them; closing in the loop would race
-- close-gating work instead of pinning adoption). Leak-freedom under
-- faults is proven with per-test gates in OwnershipSpec: this
-- suite's KAT traffic shares the process, so no hook state is
-- armed here.
caseRealOpenKillLoop :: IO ()
caseRealOpenKillLoop = withTimeout "real-open-kill" $ do
  replicateM_ 3 trial
  r <- openBackend "provider=default"
    :: IO (EngineResult (BackendEnv OpenSSL4))
  case r of
    EngineFail err -> assertFailure ("post-test open failed: " ++ show err)
    EngineOk env -> closeBackend env
  where
    trial = do
      entered <- newEmptyMVar
      done <- newEmptyMVar
      tid <- forkIO (try (putMVar entered () >> loop) >>= putMVar done)
      takeMVar entered
      killThread tid
      r <- takeMVar done :: IO (Either SomeException ())
      case r of
        Left e -> case fromException e of
          Just ThreadKilled -> pure ()
          _ -> assertFailure ("expected ThreadKilled, got " ++ show e)
        Right () -> assertFailure "kill-loop victim must die, loop returned"
    loop = do
      _ <- openBackend "provider=default"
        :: IO (EngineResult (BackendEnv OpenSSL4))
      loop

-- | A fresh private directory under the temp root, removed on exit.
withPrivateDir :: (FilePath -> IO a) -> IO a
withPrivateDir = bracket create (\d -> removeDirectoryRecursive d `catch` ignoreIO)
  where
    ignoreIO :: IOException -> IO ()
    ignoreIO _ = pure ()
    create = do
      base <- getTemporaryDirectory
      let go :: Int -> IO FilePath
          go n = do
            t <- getMonotonicTimeNSec
            let d = base ++ "/haskoki-acquire-" ++ show t ++ "-" ++ show n
            r <- try (createDirectory d)
            case r of
              Right () -> pure d
              Left (e :: IOException)
                | n < 100 -> go (n + 1)
                | otherwise -> ioError e
      go 0
