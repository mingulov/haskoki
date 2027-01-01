{- | Standard surface: instance lifetime, stores, guards, shared gates.

Split from 'Haskoki.FFI.Standard'; behaviour unchanged.
-}
{-# LANGUAGE ForeignFunctionInterface #-}
{-# LANGUAGE OverloadedStrings #-}

module Haskoki.FFI.Standard.Instance
  ( LedgerEvent (..)
  , StdAcquisition (..)
  , StdAsyncBinding (..)
  , StdInstance (..)
  , haskokiStdClose
  , haskokiStdOpen
  , openStdInstance
  , openStdInstanceWith
  , openStdInstanceWithNotify
  , openStdInstanceWithSlots
  , renderLedgerEvent
  , stdAcquisition
  , withStdCtx
  , reserveIvCounter
  , storeWriteProtected
  , finishAll
  , LiveControl (..)
  , abandonStdAsyncJobs
  , ckrArgsBad
  , ckrBufferTooSmall
  , ckrGeneralError
  , ckrOk
  , ckrSlotIdInvalid
  , ckrUserPinNotInitialized
  , ckrUserTypeInvalid
  , clearCursor
  , clearSlotCursors
  , dropStdAsyncView
  , rejectionLoggedOut
  , syncSessionMarks
  , withStdWrite
  , withWriteLock
  , checkGetAttrHandles
  , ckrAttrSensitive
  , ckrAttrTypeInvalid
  , requireSession
  , retireSessionNotify
  , liveRuleRow
  , slotTokenId
  , usdtFlushAbandoned
  , usdtPurgeSession
  , ckrPinLenRange
  , ckrSessionExists
  , ckrTokenNotInitialized
  , maxPinBytes
  ) where

import Control.Exception
  ( Exception (displayException, fromException)
  , SomeAsyncException
  , SomeException
  , bracket
  , catch
  , finally
  , mask
  , mask_
  , onException
  , throwIO
  , try
  )
import Control.Concurrent.STM ( readTVarIO)
import Control.Monad ( forM, forM_, unless, when)
import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import Data.Either (fromRight, isRight)
import Data.List (isPrefixOf)
import Data.IORef (IORef, atomicModifyIORef', newIORef, readIORef, writeIORef)
import qualified Data.Map.Strict as Map
import Data.Map.Strict (Map)
import Data.Maybe ( isJust)
import qualified Data.Set as Set
import Data.Word (Word32, Word64, Word8)
import Foreign.C.Types ( CULong (..))
import Foreign.Ptr ( Ptr, nullPtr)
import Foreign.StablePtr
  ( StablePtr
  , castStablePtrToPtr
  , deRefStablePtr
  , freeStablePtr
  , newStablePtr
  )
import Text.Read (readMaybe)

import Haskoki.Engine.Backend
  ( BackendEnv
  , CryptoBackend (..)
  , EngineResult (..)
  )
import Haskoki.Engine.OpenSSL4 (OpenSSL4)
import Haskoki.FFI.Async
  ( AsyncCtx (..)
  , abandonAsync
  , cancelAsync
  , liveAsyncJobs
  )
import Haskoki.FFI.Standard.IvCounter
import Haskoki.FFI.Standard.Store
import Haskoki.ReturnCode.Generated (returnCodeToRV)
import Haskoki.FFI.Guards (guarded, guardedPtr, guardedSyncPtr, guardedUnit, nullStable, rvOf)
import Haskoki.FFI.Instance (Instance (..), InstanceCell, readLiveInstance)
import Haskoki.FFI.Notify
import Haskoki.Runtime.Catalog (effectiveCatalog)
import Haskoki.Runtime.SlotEvents
  ( SlotEvents, SlotDefinition (..), newSlotEvents
  , closeSlotEvents)
import Haskoki.FFI.MessageParams
  ( CounterUse (..)
  )
import Haskoki.Model
  ( Model (..)
  , SessionState (..)
  , lookupSession
  , Switches (..)
  , noSwitches
  , tokenProtected
  , firstSessionObjectId
  , sessionsOnSlot
  )
import Haskoki.Object ( objectVisible, resolveHandle)
import Haskoki.Outcome
  ( DeltaOp (..)
  , ModelFault (..)
  , Rejection (..)
  , StateDelta (..)
  )
import Haskoki.Rules (Rules (..), defaultRules)
import Haskoki.Runtime.Async
  ( AsyncTable
  , JobFunction (..)
  , newAsyncTable
  )
import Haskoki.Runtime.Detached (DetachCtx, openDetached, retireLiveTable)
import Haskoki.Runtime.Config
  ( Config (..)
  , StorageCfg (..)
  , ControlCfg (..)
  , slotsRemovable
  )
import Haskoki.Runtime.Live
  ( FiredRule (..)
  , FlipWait (..)
  , Watch
  , firedText
  , newWatch
  )
import Haskoki.Runtime.Lifecycle
  ( Env
  , defaultInitArgs
  , drainEnvTracer
  , envTracer
  , initialize
  , newEnv
  , rulesFromConfig
  , setSwitches
  , setEnvTracer
  , snapshotModel
  , withHeldModel
  )
import Haskoki.Runtime.Storage
  ( CredentialRecord (..)
  , Store (..)
  , StoreDelta (..)
  , StoreMark (..)
  , StoreNews (..)
  , applyNews
  , tokenRevisions
  , TokenRecord (..)
  , emptyDelta
  )
import Haskoki.Runtime.Storage.Preflight (aboutStore)
import Haskoki.Runtime.Storage.SQLite (resolveStorePath)
import Haskoki.Runtime.Trace (TraceEvent (..), Tracer, emitTrace, initRefusal, isFsEncodingUtf8, noteTraceDropped, tellUser, tracerFilePath, tracerSkipsStoreWith)
import Haskoki.Runtime.Usdt (Disposition (..), OpMode (..), UsdtRetainMap, UsdtStagedMeta (..), emitOperationEnd, newUsdtOpId, purgeRetainSession, takeRetainedMeta, usdtSlotStaged)
import Haskoki.Session
  ( SessionLogin (..)
  )
import Haskoki.Types
  ( ExternalHandle (..)
  , JobId
  , Outcome (..)
  , ReturnCode (..)
  , SessionId (..)
  , SlotId (..)
  , TokenId (..)
  )

-- | The owned standard-surface instance: model environment, live
-- OpenSSL4 backend, per-session find cursors, the optional process
-- store, the effective serving catalog (per-slot labels/PINs as
-- configured), the seated slot-to-identity layout (the reconciled
-- 'stdTokenIds' for SQLite, the pinned 'identityCatalog' for
-- memory; an empty map reads positionally), the live
-- serving-credential view (per-slot
-- effective labels/PINs: catalog-seeded, durable-winning,
-- rewritten by granted provisioning calls), and the dirty slots
-- (serving entries whose authority is unknown after a failed
-- provisioning write: authentication consults them only after a
-- successful re-sync).
data StdInstance = StdInstance
  { siEnv :: !Env
  , siBackend :: !(BackendEnv OpenSSL4)
  , siFind :: !(IORef (Map SessionId [ExternalHandle]))
  , siStore :: !(Maybe StdStore)
  , siCatalog :: !(Map SlotId (String, String, String))
  , siTokenIds :: !(Map SlotId TokenId)
  , siServing :: !(IORef (Map SlotId ServingCredential))
  , siDirty :: !(IORef [SlotId])
  , siSlots :: !SlotEvents
  , siReleaseResources :: !(IO ())
  , siAsyncTable :: !AsyncTable
  , siDetach :: !(Map TokenId DetachCtx)
  , siAsyncViews :: !(IORef (Map SessionId AsyncCtx))
  , siAsyncBindings :: !(IORef (Map (SessionId, JobFunction) StdAsyncBinding))
  , siAsyncDetached :: !(IORef (Map (SessionId, JobFunction) [Word64]))
  , siNotify :: !(IORef (Map SessionId SessionNotify))
  , siNotifyInvoker :: !NotifyInvoker
  , siLedger :: !(Maybe (IORef [LedgerEvent]))
  , siUsdtRetain :: !(IORef UsdtRetainMap)
    -- | Keys the MAC that names keys in saved operation states.
  , siStateSecret :: !ByteString
  , siLive :: !(Maybe LiveControl)
  -- | Per-key IV counters by key material fingerprint, backing the
  -- AEAD counter generators (memory backend; the store path keeps
  -- its own rows).
  , siIvCounters :: !(IORef (Map ByteString KeyCounter))
  }

-- | The control file's watch, and the configured switches that apply
-- while the file does not say.
data LiveControl = LiveControl !Watch !Switches

-- | Gate-held durable-publication observations, in emission order.
-- Production instances carry 'Nothing' (zero overhead, zero behavior
-- change); engine fixtures inject @Just ref@ through an 'saAssemble'
-- probe override via record update and print the event list for the
-- restart-ledger checker.
data LedgerEvent
  = EvProjectOk
  | EvProjectFault
  | EvBypass
  | EvIssued !Int !Int !Int
  | EvCommitted
  | EvNotCommitted
  | EvUnknown
  | EvReconciled !Bool
  | EvPublished
  deriving (Eq, Show)

-- | The checker's event strings: @project-ok | project-fault |
-- bypass | issued{puts,drops,meta} | committed | not-committed |
-- commit-unknown | reconciled{landed} | published@.
renderLedgerEvent :: LedgerEvent -> String
renderLedgerEvent e = case e of
  EvProjectOk -> "project-ok"
  EvProjectFault -> "project-fault"
  EvBypass -> "bypass"
  EvIssued puts drops meta ->
    "issued{" ++ show puts ++ "," ++ show drops ++ "," ++ show meta ++ "}"
  EvCommitted -> "committed"
  EvNotCommitted -> "not-committed"
  EvUnknown -> "commit-unknown"
  EvReconciled True -> "reconciled{true}"
  EvReconciled False -> "reconciled{false}"
  EvPublished -> "published"

-- | One caller-owned output allocation. Input bytes are copied by the worker;
-- neither its input pointer nor the caller's length-word address is retained.
-- A submit-time live report or flip waits here for the terminal
-- completion: the submit must stay pending while the job owns the
-- caller's buffer.
data StdAsyncBinding = StdAsyncBinding
  { sabFunction :: !JobFunction
  , sabJob :: !JobId
  , sabOutput :: !(Ptr Word8)
  , sabCapacity :: !Word64
  , sabReport :: !(Maybe CULong)
  , sabFlip :: !Bool
  , sabFlipRule :: !(Maybe FlipWait)
  }

foreign export ccall "haskoki_std_open" haskokiStdOpen
  :: StablePtr InstanceCell -> IO (StablePtr StdInstance)
foreign export ccall "haskoki_std_close" haskokiStdClose
  :: StablePtr StdInstance -> IO ()


-- | Run against a live instance or report @CKR_GENERAL_ERROR@ on a
-- null or dead one. No Haskell exception crosses into C. The call works
-- on the token as other processes left it ('hearNews').
withStdCtx :: StablePtr StdInstance -> (StdInstance -> IO CULong) -> IO CULong
withStdCtx ctx k = guarded $ do
  if castStablePtrToPtr ctx == nullPtr
    then pure (rvOf CKR_GENERAL_ERROR)
    else do
      inst <- deRefStablePtr ctx
      heard <- hearNews inst
      if heard then k inst else pure (rvOf CKR_FUNCTION_FAILED)

-- | 'withStdCtx' for a call that may change the token.
withStdWrite :: StablePtr StdInstance -> (StdInstance -> IO CULong) -> IO CULong
withStdWrite ctx k = withStdCtx ctx $ \inst -> withWriteLock inst id (k inst)

-- | Hold the store's write lock from the look at the token to the
-- commit, so that no other process changes it in between. Failing that,
-- the call answers @CKR_FUNCTION_FAILED@. Without a store there is
-- nothing to lock.
withWriteLock :: StdInstance -> (CULong -> a) -> IO a -> IO a
withWriteLock inst refuse act = case stdStore <$> siStore inst of
  Nothing -> act
  Just store -> bracket (storeBeginWrite store) (const (storeEndWrite store)) $ \locked -> do
    heard <- either (const (pure False)) (const (hearNews inst)) locked
    if heard then act else pure (refuse (rvOf CKR_FUNCTION_FAILED))

-- | Take over what other processes changed on the token since our last
-- look: its objects, PINs, PIN counters and labels. 'False' when the
-- store cannot be read.
hearNews :: StdInstance -> IO Bool
hearNews inst = case stdStore <$> siStore inst of
  Nothing -> pure True
  Just store -> do
    due <- storeHasNews store
    if not due then pure True else
      isRight <$> withHeldModel (siEnv inst) (takeOver store) (pure ())
  where
    -- Under the gate: a commit of another thread is either in the answer
    -- of the store and in the model, or in neither.
    takeOver store m = do
      eNews <- storeNews store (tokenRevisions m)
      case eNews of
        Left err -> pure (Left (FaultInternal (show err)))
        Right Nothing -> pure (Right Nothing)
        Right (Just news) -> case applyNews (siTokenIds inst) news m of
          Left err -> pure (Left (FaultInternal (show err)))
          Right m' -> Right (Just m') <$ serve news
    serve news = do
      let entries = Map.fromList
            [ (slot, ServingCredential (trLabel t) (crSoPin c) (crUserPin c))
            | (slot, tid) <- Map.toList (siTokenIds inst)
            , t <- snTokens news, trId t == tid
            , c <- snCredentials news, crToken c == tid
            ]
      atomicModifyIORef' (siServing inst) (\served -> (Map.union entries served, ()))
      atomicModifyIORef' (siDirty inst) (\s -> (filter (`Map.notMember` entries) s, ()))

-- | Show other processes on which tokens this one has sessions:
-- C_InitToken must refuse for the sessions of any application. The first
-- session on a token opens under the write lock, so it cannot meet a
-- C_InitToken half way.
syncSessionMarks :: StdInstance -> IO ()
syncSessionMarks inst = forM_ (stdStore <$> siStore inst) $ \store -> do
  m <- snapshotModel (siEnv inst)
  forM_ (Map.toList (siTokenIds inst)) $ \(slot, tid) ->
    (if null (sessionsOnSlot m slot) then storeUnmark else storeMark) store (SessionsOn tid)

-- | Production acquisition borrows the already resolved config and hub from
-- the unpublished cell.
haskokiStdOpen :: StablePtr InstanceCell -> IO (StablePtr StdInstance)
haskokiStdOpen cell = guardedPtr $ do
  live <- readLiveInstance cell
  case live of
    Nothing -> pure nullStable
    Just ops -> openStdInstanceWithSlots
      stdAcquisition { saTracer = Just (instTracer ops) }
      (instConfig ops) (instSlots ops)

-- | Injectable acquisition steps for the standard-surface open
-- The production open threads 'stdAcquisition'; probes
-- override steps to fail or count. Every failure arm releases what
-- was acquired through the bracket pairing in 'openStdInstanceWith'
-- (structural: a future step adds its release at its own acquire
-- site instead of relying on far-apart hand pairing).
data StdAcquisition = StdAcquisition
  { saInit :: !(Env -> IO (Outcome ()))
  , saOpenStore :: !(Env -> Config -> IO (Either StdStoreError (Maybe StdStore)))
  , saCloseStore :: !(Maybe StdStore -> IO ())
  , saOpenBackend :: !(IO (EngineResult (BackendEnv OpenSSL4)))
  , saCloseBackend :: !(BackendEnv OpenSSL4 -> IO ())
  , saAssemble :: !(StdInstance -> IO (StablePtr StdInstance))
  , saTracer :: !(Maybe Tracer)
  }

-- | Production acquisition steps.
stdAcquisition :: StdAcquisition
stdAcquisition = StdAcquisition
  { saInit = (`initialize` defaultInitArgs)
  , saOpenStore = openStdStore
  , saCloseStore = closeStdStore
  , saOpenBackend = openBackend "provider=default"
  , saCloseBackend = closeBackend
  , saAssemble = newStablePtr
  , saTracer = Nothing
  }

-- | Open an owned instance from a RESOLVED config: fresh 'Env',
-- provider initialization, catalog provisioning (seat-all, or
-- store reload plus seat-and-commit of missing catalog slots), a
-- live OpenSSL4 backend, and empty find cursors. Any sync failure
-- closes what it opened and reports NULL (the C layer then fails
-- @C_Initialize@ loudly). Exported for catalog-driven
-- test opens.
openStdInstance :: Config -> IO (StablePtr StdInstance)
openStdInstance = openStdInstanceWith stdAcquisition

-- | 'openStdInstance' over injected acquisition steps. The skeleton
-- runs masked with each step restored; every acquired resource
-- carries its release on exactly the region where it is held but
-- unowned (sequential brackets, never nested-double): a throwing
-- backend acquire releases the store, an explicit backend refusal
-- closes the store under mask, and a throwing finish releases
-- backend plus store. Sync failures report NULL; async exceptions
-- unwind through the releases and propagate (the @foreign export@
-- boundary above still maps them to NULL for C).
openStdInstanceWith
  :: StdAcquisition -> Config -> IO (StablePtr StdInstance)
openStdInstanceWith sa cfg = guardedSyncPtr $ mask_ $ do
  let catalog = effectiveCatalog cfg
  when (Map.size catalog > rulesMaxTokens defaultRules) $
    ioError (userError "more tokens than a module serves")
  slots <- newSlotEvents
    [SlotDefinition slot (slotsRemovable cfg) | slot <- Map.keys catalog]
    >>= either (ioError . userError . show) pure
  openStdInstanceWithSlots sa cfg slots

-- | Acquire over an explicit service. Failed acquisition closes that service;
-- successful ownership carries the matching injected releases through close.
-- Each acquired resource has exactly one unwind region.
openStdInstanceWithSlots
  :: StdAcquisition -> Config -> SlotEvents -> IO (StablePtr StdInstance)
openStdInstanceWithSlots sa cfg slots =
  openStdInstanceWithNotify sa cfg slots invokeNativeNotify

-- | The production invoker is explicit ownership, never a global registry or
-- public fault switch. Typed Haskell fixtures may inject a failing action.
openStdInstanceWithNotify
  :: StdAcquisition -> Config -> SlotEvents -> NotifyInvoker -> IO (StablePtr StdInstance)
openStdInstanceWithNotify sa cfg slots invoker = guardedSyncPtr $ mask $ \restore -> do
  let acquire = do
        env <- newEnv (rulesFromConfig cfg)
        case saTracer sa of
          Just tr -> setEnvTracer env tr
          Nothing -> pure ()
        ini <- restore (saInit sa env)
        case ini of
          OutcomeErr _ -> pure nullStable
          OutcomeOk () -> do
            -- The store open runs under the outer mask, NOT restored:
            -- a kill pending at the inner open's unmask point would
            -- otherwise land in the return suffix - after the seed
            -- commit, before this caller installs its release
            -- handler below - stranding the guard while reporting
            -- NULL. Under the mask the handoff (return, match,
            -- handler install) is atomic; the open's own
            -- interruptible waits stay cancellable, and a kill
            -- during them unwinds through the open's own cleanup.
            eStore <- saOpenStore sa env cfg
            case eStore of
              Left err -> refused (renderInitRefusal err)
              Right mStore -> do
                r <- restore (saOpenBackend sa)
                  `onException` saCloseStore sa mStore
                case r of
                  EngineFail err -> saCloseStore sa mStore >> refused (renderCryptoFailure err)
                  EngineOk be -> do
                    let release = saCloseBackend sa be `finally` saCloseStore sa mStore
                    (do
                      inst <- assembleStdInstance env be mStore cfg slots release invoker
                      ptr <- saAssemble sa inst
                      if castStablePtrToPtr ptr == nullPtr
                        then ioError (userError "standard assembly refused")
                        else pure ptr)
                      `onException` release
      -- C_Initialize can only answer CKR_GENERAL_ERROR, so the reason
      -- goes to stderr and, as @<tag>: <reason>@, to the trace.
      refused (tag, why) = do
        tellUser ("C_Initialize fails: " ++ told)
        forM_ (saTracer sa) $ \tr -> do
          -- A file tracer aimed at the store (or its journal, sidecars,
          -- or lock) would corrupt it on drain: skip the row and count
          -- the drop instead of emitting (fail closed).
          skip <- case (scPath (cfgStorage cfg), tracerFilePath tr) of
            (Just db, Just _) -> tracerSkipsStoreWith isFsEncodingUtf8 resolveStorePath tr db
            _ -> pure False
          if skip then noteTraceDropped tr
            else () <$ emitTrace tr (initRefusal tag told) (returnCodeToRV CKR_GENERAL_ERROR)
        pure nullStable
        where
          told = case scPath (cfgStorage cfg) of
            Just db | "store-" `isPrefixOf` tag -> snd (aboutStore db (tag, why))
            _ -> why
  ptr <- (acquire `catch` \e -> case fromException e of
      Just (stop :: SomeAsyncException) -> throwIO stop
      Nothing -> refused ("start-failed", displayException e))
    `onException` closeSlotEvents slots
  when (castStablePtrToPtr ptr == nullPtr) (closeSlotEvents slots)
  pure ptr

-- | Assemble under the acquisition mask. The detached context borrows the
-- existing store; its refusal unwinds in the caller's resource bracket.
assembleStdInstance
  :: Env -> BackendEnv OpenSSL4 -> Maybe StdStore -> Config -> SlotEvents
  -> IO () -> NotifyInvoker -> IO StdInstance
assembleStdInstance env be opened cfg slots release invoker = do
  let mStore = protectStore env <$> opened
  cursors <- newIORef mempty
  table <- newAsyncTable 8
  -- One detach view per seated token (#124): every token's sessions
  -- save and resume that token's jobs. Memory mode serves no
  -- contexts. Any refusal fails the open loudly, as the single
  -- home-token open did before.
  detach <- case mStore of
    Nothing -> pure Map.empty
    Just ss -> do
      let tids = Set.toList (Set.fromList (Map.elems (stdTokenIds ss)))
      fmap Map.fromList $ forM tids $ \tid -> do
        eDetach <- openDetached (stdStore ss) tid
        case eDetach of
          Left deny -> ioError (userError ("standard detached context: " ++ show deny))
          Right dc -> pure (tid, dc)
  (serving, unbacked) <- newServingView mStore cfg
  dirty <- newIORef unbacked
  views <- newIORef Map.empty
  bindings <- newIORef Map.empty
  detached <- newIORef Map.empty
  notify <- newIORef Map.empty
  usdtRetain <- newIORef Map.empty
  secret <- randomBytes be 32 >>= \case
    EngineOk bytes -> pure bytes
    EngineFail err -> ioError (userError ("saved state secret: " ++ show err))
  let switches = noSwitches
        { swWriteProtected = cfgWriteProtected cfg
        , swPinChangeRequired = cfgPinChangeRequired cfg
        , swProtectedAuth = cfgProtectedAuth cfg
        }
  setSwitches env switches Map.empty
  when (isJust mStore) (separateSessionObjects env be)
  live <- forM (ccFile (cfgControl cfg)) $ \path ->
    (`LiveControl` switches)
      <$> newWatch path (map unSlotId (Map.keys (effectiveCatalog cfg)))
  ivCounters <- newIORef Map.empty
  pure (StdInstance env be cursors mStore (effectiveCatalog cfg)
    (seatedIdentities mStore cfg)
    serving dirty slots release table detach views bindings detached notify invoker Nothing usdtRetain secret live ivCounters)

-- | With a store, session objects take their ids from a range that
-- starts at a random place, so that one that becomes a token object
-- does not meet an object of another process ('nextObjectIds').
separateSessionObjects :: Env -> BackendEnv OpenSSL4 -> IO ()
separateSessionObjects env be = do
  r <- randomBytes be 4
  case r of
    EngineOk bs | BS.length bs == 4 -> do
      let place = BS.foldl' (\n b -> n * 256 + fromIntegral b) 0 bs `mod` 2 ^ (30 :: Int)
          start = firstSessionObjectId + place * 2 ^ (32 :: Int)
      _ <- withHeldModel env
        (\m -> pure (Right (Just m { mNextSessionObject = Just start }))) (pure ())
      pure ()
    _ -> ioError (userError "no random bytes for the session object ids")

-- | Best-effort close flush: persist the final handle/object-revision
-- high-waters as a meta-only delta so the next open's reservation
-- observes this generation's high-waters (consecutive read-only
-- open/find/close cycles thus never alias handles). The delta
-- commits ONLY when an in-memory high-water advanced past the
-- persisted counter, so session-ephemeral burns and byte-neutral
-- closes leave the durable image untouched. Memory instances flush
-- nothing; store failures and exceptions are swallowed (the close
-- path has no error channel). A meta LOAD failure falls back to
-- the unconditional write attempt (the close path cannot refuse).
flushDurableCounters :: StdInstance -> IO ()
flushDurableCounters inst = case siStore inst of
  Nothing -> pure ()
  Just (StdStore store _ _) -> do
    r <- try $ (`finally` storeEndWrite store) $ do
      _ <- storeBeginWrite store
      m <- snapshotModel (siEnv inst)
      eMeta <- storeLoadMeta store
      -- Never below the counter of another process.
      let ahead = filter (exceeds (fromRight [] eMeta))
            [ ("handle_counter", mNextHandle m)
            , ("revision_counter", mObjectRevHW m)
            ]
      unless (null ahead) $ do
        _ <- storeCommit store emptyDelta
          { sdPutMeta = [(key, show cur) | (key, cur) <- ahead] }
        pure ()
    case r of
      Left (_ :: SomeException) -> pure ()
      Right () -> pure ()
  where
    exceeds :: [(String, String)] -> (String, Int) -> Bool
    exceeds meta (key, cur) = case lookup key meta >>= readMaybe of
      Just n -> cur > n
      Nothing -> True

-- | Close: shut the backend and the process store, then release
-- the handle. Idempotent on NULL, silent on failure.
haskokiStdClose :: StablePtr StdInstance -> IO ()
haskokiStdClose ctx = guardedUnit $
  if castStablePtrToPtr ctx == nullPtr
    then pure ()
    else mask_ $ do
      inst <- deRefStablePtr ctx
      flushDurableCounters inst
      let closeOwned = siReleaseResources inst `finally` freeStablePtr ctx
      (do
        -- Retire associations even if cancellation/native release later fails.
        writeIORef (siNotify inst) Map.empty
        views <- readIORef (siAsyncViews inst)
        (do
          finishAll (map (cancelStdAsyncJobs inst) (Map.keys views))
          forM_ (Map.elems (siDetach inst)) $ \dc -> do
            _ <- retireLiveTable dc
            pure ()) `finally` writeIORef (siAsyncViews inst) Map.empty)
        `finally` closeOwned

-- | Cancel every live job of a session.
cancelStdAsyncJobs :: StdInstance -> SessionId -> IO ()
cancelStdAsyncJobs inst sid = mask_ $ do
  views <- readIORef (siAsyncViews inst)
  forM_ (Map.lookup sid views) $ \view ->
    liveAsyncJobs view >>= mapM_ (cancelAsync view)
  dropStdAsyncBindings inst sid

-- | Abandon a closing session's async jobs: held joins relinquish
-- back to idle with their rows live and joinable, then the local
-- jobs go terminal-canceled, so close cannot strand a claimed job
-- behind a dead owner (#97 for joined jobs). A failed unlock
-- propagates with the session and its bindings preserved for
-- retry.
abandonStdAsyncJobs :: StdInstance -> SessionId -> IO ()
abandonStdAsyncJobs inst sid = mask_ $ do
  views <- readIORef (siAsyncViews inst)
  forM_ (Map.lookup sid views) $ \view ->
    liveAsyncJobs view >>= mapM_ (abandonAsync view)
  dropStdAsyncBindings inst sid

dropStdAsyncBindings :: StdInstance -> SessionId -> IO ()
dropStdAsyncBindings inst sid = mask_ $ do
  atomicModifyIORef' (siAsyncBindings inst) $ \bindings ->
    (Map.filterWithKey (\(owner, _) _ -> owner /= sid) bindings, ())
  -- Detached ids are forgotten, never resolved: closing must not
  -- cancel durable records (#97).
  atomicModifyIORef' (siAsyncDetached inst) $ \m ->
    (Map.filterWithKey (\(owner, _) _ -> owner /= sid) m, ())

dropStdAsyncView :: StdInstance -> SessionId -> IO ()
dropStdAsyncView inst sid =
  atomicModifyIORef' (siAsyncViews inst) (\views -> (Map.delete sid views, ()))

-- | Drop one session's find cursor (close/logout paths).
clearCursor :: StdInstance -> SessionId -> IO ()
clearCursor inst sid =
  atomicModifyIORef' (siFind inst) (\m -> (Map.delete sid m, ()))

-- | Drop every find cursor on a slot (logout paths): the
-- engine's logout transition destroys private session objects
-- slot-wide and stale-marks private handles slot-wide, so every
-- cached cursor on the slot would serve dead handles. The
-- session set comes from a pre-commit snapshot (login/logout
-- never add or drop sessions).
clearSlotCursors :: StdInstance -> Model -> SlotId -> IO ()
clearSlotCursors inst m slot =
  let sids = map ssId (sessionsOnSlot m slot)
  in atomicModifyIORef' (siFind inst) (\c -> (foldr Map.delete c sids, ()))

-- | A login rejection carrying the full logout transition: a
-- context-PIN lockout while the user is logged in returns every
-- session on the slot to public (the only login denial that
-- relabels sessions - ordinary denials only move counters), so
-- its cursors retire like a logout even when no private session
-- object existed to destroy.
rejectionLoggedOut :: Rejection -> Bool
rejectionLoggedOut rej = any isPublic (unStateDelta (rejDelta rej))
  where
    isPublic (DeltaSetSessionLogin _ LoginPublic) = True
    isPublic _ = False

-- | Resolve a session for the object paths (create, copy, destroy,
-- set-attributes): unknown sessions report @SESSION_HANDLE_INVALID@
-- (exactly what planning would say). Read/write enforcement is
-- owner-aware and lives in the planners ('admitWritable'), which
-- see the target owner; this is transport only.
requireSession :: StdInstance -> SessionId -> IO (Either CULong ())
requireSession inst sid = do
  m <- snapshotModel (siEnv inst)
  case lookupSession m sid of
    Nothing -> pure (Left (rvOf CKR_SESSION_HANDLE_INVALID))
    Just _ -> pure (Right ())

-- | Resolve the session and object for an attribute read over a
-- snapshot (pure): unknown sessions report
-- @SESSION_HANDLE_INVALID@, unresolvable or invisible objects
-- report @OBJECT_HANDLE_INVALID@ - exactly what planning the
-- read would say. Shared by the whole-call precheck and the
-- per-attribute unknown-type arm.
checkGetAttrHandles :: Model -> SessionId -> ExternalHandle -> Either CULong ()
checkGetAttrHandles m sid h = case lookupSession m sid of
  Nothing -> Left (rvOf CKR_SESSION_HANDLE_INVALID)
  Just st -> case resolveHandle m h of
    Nothing -> Left (rvOf CKR_OBJECT_HANDLE_INVALID)
    Just ost
      | objectVisible st ost -> Right ()
      | otherwise -> Left (rvOf CKR_OBJECT_HANDLE_INVALID)

-- ---------------------------------------------------------------------------
-- FFI-only CK_RV values (pinned by spec/vendor/pkcs11.h).
-- Boundary CK_RV aliases over the generated mapping (the pure core
-- types every served code; these names keep call sites readable).
-- ---------------------------------------------------------------------------

-- | @CKR_SLOT_ID_INVALID@ (0x03).
ckrSlotIdInvalid :: CULong
ckrSlotIdInvalid = rvOf CKR_SLOT_ID_INVALID

-- | @CKR_ARGUMENTS_BAD@ (0x07).
ckrArgsBad :: CULong
ckrArgsBad = rvOf CKR_ARGUMENTS_BAD

-- | @CKR_BUFFER_TOO_SMALL@ (0x150).
ckrBufferTooSmall :: CULong
ckrBufferTooSmall = rvOf CKR_BUFFER_TOO_SMALL

-- | @CKR_GENERAL_ERROR@ (0x05).
ckrGeneralError :: CULong
ckrGeneralError = rvOf CKR_GENERAL_ERROR

-- | @CKR_OK@ (0x00).
ckrOk :: CULong
ckrOk = rvOf CKR_OK

-- | @CKR_ATTRIBUTE_TYPE_INVALID@ (0x12).
ckrAttrTypeInvalid :: CULong
ckrAttrTypeInvalid = rvOf CKR_ATTRIBUTE_TYPE_INVALID

-- | @CKR_ATTRIBUTE_SENSITIVE@ (0x11).
ckrAttrSensitive :: CULong
ckrAttrSensitive = rvOf CKR_ATTRIBUTE_SENSITIVE

-- | @CKR_USER_TYPE_INVALID@ (0x103).
ckrUserTypeInvalid :: CULong
ckrUserTypeInvalid = rvOf CKR_USER_TYPE_INVALID

-- | @CKR_SESSION_EXISTS@ (0xB6).
ckrSessionExists :: CULong
ckrSessionExists = rvOf CKR_SESSION_EXISTS

-- | @CKR_PIN_LEN_RANGE@ (0xA2).
ckrPinLenRange :: CULong
ckrPinLenRange = rvOf CKR_PIN_LEN_RANGE

-- | @CKR_TOKEN_NOT_INITIALIZED@, a code of the control layer only.
ckrTokenNotInitialized :: CULong
ckrTokenNotInitialized = 0x208

-- | @CKR_USER_PIN_NOT_INITIALIZED@ (0x102).
ckrUserPinNotInitialized :: CULong
ckrUserPinNotInitialized = rvOf CKR_USER_PIN_NOT_INITIALIZED

-- | The next IV counter value of a key ('reserveKeyCounter').
reserveIvCounter
  :: StdInstance -> ByteString -> Bool -> CounterUse -> Maybe Word -> IO (Maybe (Word64, Integer))
reserveIvCounter inst = reserveKeyCounter (stdStore <$> siStore inst) (siIvCounters inst)

-- | Detaching and joining a job keep its record in the token's store,
-- so a write-protected stored token refuses both.
-- | Whether the session's token refuses record writes.
storeWriteProtected :: StdInstance -> SessionId -> IO Bool
storeWriteProtected inst sid = do
  m <- snapshotModel (siEnv inst)
  pure (maybe False (tokenProtected m . ssSlot) (lookupSession m sid) && isJust (siStore inst))

-- Each action owns its own finally tail: one throwing release cannot strand
-- another retired view/cursor/native stream. Nothing is drained precommit.
finishAll :: [IO ()] -> IO ()
finishAll [] = pure ()
finishAll (action : rest) = action `finally` finishAll rest


retireSessionNotify :: StdInstance -> SessionId -> IO ()
retireSessionNotify inst sid =
  atomicModifyIORef' (siNotify inst) (\pairs -> (Map.delete sid pairs, ()))


-- | The trace row of a rule that fired: the called function, the actual
-- slot and the match, decided before the call ran.
liveRuleRow :: StdInstance -> String -> Maybe Int -> Word32 -> FiredRule -> IO ()
liveRuleRow inst name slot code fr = do
  tracer <- readTVarIO (envTracer (siEnv inst))
  forM_ tracer $ \tr -> do
    _ <- emitTrace tr TraceEvent
      { teFunction = name
      , teMode = "sync"
      , teJob = Nothing
      , teCkr = code
      , teDisposition = "rule"
      , teReason = firedText fr
      , teSlot = slot
      , teRuleOrigin = Just (frOrigin fr)
      , teRuleKind = Just (frKind fr)
      , teRuleSelector = Just (frSelector fr)
      , teRuleOrdinal = Just (frOrdinal fr)
      , teRuleIndex = frIndex fr
      , teRuleRevision = Just (frRevision fr)
      , teRuleEntryRevision = Just (frEntryRevision fr)
      } code
    drainEnvTracer (siEnv inst)

-- | Internal Haskell release-interpreter seam. Production uses the backend
-- above; fixtures can fail one release and verify the remaining obligations.
-- No new C surface or stored state is involved.


-- | Resolve a serving slot to its durable token identity: the
-- instance's seated layout ('siTokenIds': the reconciled store
-- layout for SQLite, the pinned identity catalog for memory),
-- else the legacy positional reading (manually seated instances,
-- the auth-projection precedent).
slotTokenId :: StdInstance -> SlotId -> TokenId
slotTokenId inst slot =
  Map.findWithDefault (tokenIdForSlot slot) slot (siTokenIds inst)

-- | Rewrite one slot's serving credential after its commit
-- lands (the cursor-clearing precedent: the serving view
-- updates post-commit, never speculatively).

-- | Flush abandoned ends for slots whose staged bytes vanish
-- across a teardown (cancel/close/logout/finalize/guard): one
-- abandoned end per slot with retained facts, then drop. Slots
-- without staged bytes stay silent. Call with pre/post models.
usdtFlushAbandoned :: StdInstance -> Model -> Model -> SessionId -> IO ()
usdtFlushAbandoned inst mPre mPost sid =
  mapM_ flushOne [minBound .. maxBound]
  where
    flushOne kind =
      when (usdtSlotStaged mPre sid kind
        && not (usdtSlotStaged mPost sid kind)) $ do
        mOp <- newUsdtOpId
        case mOp of
          Nothing -> pure ()
          Just op -> do
            mret <- atomicModifyIORef' (siUsdtRetain inst) $ \mp ->
              let (hit, mp') = takeRetainedMeta sid kind mp in (mp', hit)
            case mret of
              Just meta -> do
                emitOperationEnd op (usmFunc meta) (usmMech meta) True
                  (returnCodeToRV CKR_OPERATION_NOT_INITIALIZED)
                  DispAbandoned ModeSync
                pure ()
              Nothing -> pure ()

-- | Purge retained metadata for a closed session.
usdtPurgeSession :: StdInstance -> SessionId -> IO ()
usdtPurgeSession inst sid =
  atomicModifyIORef' (siUsdtRetain inst) $ \mp ->
    (purgeRetainSession sid mp, ())

-- | Bound on PIN bytes read from C (provisioned PINs are 4 bytes;
-- anything past this bound fails closed before a byte is read).
maxPinBytes :: Word64
maxPinBytes = 65536
