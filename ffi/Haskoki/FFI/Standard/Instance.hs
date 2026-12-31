{- | Standard surface: instance lifetime, stores, guards, shared gates.

Split from 'Haskoki.FFI.Standard'; behaviour unchanged.
-}
{-# LANGUAGE ForeignFunctionInterface #-}
{-# LANGUAGE OverloadedStrings #-}

module Haskoki.FFI.Standard.Instance
  ( LedgerEvent (..)
  , ServingCredential (..)
  , StdAcquisition (..)
  , StdAsyncBinding (..)
  , StdInstance (..)
  , StdStore (..)
  , StdStoreError (..)
  , haskokiStdClose
  , haskokiStdOpen
  , homeTokenId
  , homeTokenLabel
  , openStdInstance
  , openStdInstanceWith
  , openStdInstanceWithNotify
  , openStdInstanceWithSlots
  , openStdStore
  , openStdStoreWith
  , provisionedSoPin
  , provisionedUserPin
  , renderInitRefusal
  , renderLedgerEvent
  , servingFor
  , stdAcquisition
  , stdRvOf
  , tokenIdForSlot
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
  , freeStdAsyncView
  , homeServing
  , rejectionLoggedOut
  , scBlank
  , syncSessionMarks
  , withStdWrite
  , withWriteLock
  , checkGetAttrHandles
  , ckrAttrSensitive
  , ckrAttrTypeInvalid
  , protectedTokens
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
  , uninterruptibleMask_
  )
import Control.Concurrent (MVar, forkIO, forkIOWithUnmask, newEmptyMVar, putMVar, takeMVar)
import Control.Concurrent.STM ( readTVarIO)
import System.Timeout (timeout)
import System.IO (hFlush, hPutStrLn, stderr)
import Control.Monad ( forM, forM_, unless, when)
import Data.Bifunctor (bimap)
import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import qualified Data.ByteString.Char8 as BC8
import Data.Either (fromRight, isRight)
import Data.List (find, intercalate, isPrefixOf)
import Data.IORef (IORef, atomicModifyIORef', newIORef, readIORef, writeIORef)
import qualified Data.Map.Strict as Map
import Data.Map.Strict (Map)
import Data.Maybe ( fromMaybe, isJust)
import qualified Data.Set as Set
import Data.Word (Word32, Word64, Word8)
import Foreign.C.Types ( CULong (..))
import Foreign.Ptr ( Ptr, nullPtr)
import Foreign.StablePtr
  ( StablePtr
  , castPtrToStablePtr
  , castStablePtrToPtr
  , deRefStablePtr
  , freeStablePtr
  , newStablePtr
  )
import Text.Read (readMaybe)
import Numeric (showHex)

import Haskoki.Engine.Backend
  ( BackendEnv
  , BackendError (..)
  , CryptoBackend (..)
  , EngineResult (..)
  )
import Haskoki.Engine.OpenSSL4 (OpenSSL4)
import Haskoki.FFI.Async
  ( AsyncCtx (..)
  , JobHandle
  , haskokiAsyncAbandon
  , haskokiAsyncCancel
  , releaseBorrowedView
  )
import Haskoki.FFI.Exports (returnCodeToRV)
import Haskoki.FFI.Guards (guarded, guardedPtr, guardedSyncPtr, guardedUnit, nullStable)
import Haskoki.FFI.Instance (Instance (..), InstanceCell, readLiveInstance)
import Haskoki.FFI.Notify
import Haskoki.Runtime.Catalog (catalogCredential, desiredTokens, effectiveCatalog, homeCatalogEntry, identityCatalog, isDemoCredential, renderDemoPinWarning)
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
  , StorageKind (..)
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
  , applyOpenLimitOverrides
  , defaultInitArgs
  , drainEnvTracer
  , envTracer
  , initialize
  , newEnv
  , restoreStoreState
  , rulesFromConfig
  , seatToken
  , setSwitches
  , setEnvTracer
  , snapshotModel
  , withHeldModel
  )
import Haskoki.Runtime.Storage
  ( CommitResult (..)
  , CredentialRecord (..)
  , JobRecord (..)
  , ObjectPut (..)
  , ObjectRecord (orToken)
  , ReconcilePlan (..)
  , Store (..)
  , StoreDelta (..)
  , StoreError (..)
  , StoreMark (..)
  , StoreNews (..)
  , applyNews
  , raiseCounters
  , TokenRecord (..)
  , defaultLimits
  , emptyDelta
  , noFaults
  , reconcileIdentities
  , renderIdentityRefusal
  , tokensWithoutCredentials
  )
import Haskoki.Runtime.Storage.Preflight (aboutStore, renderDemoPinRefusal, renderStoreRefusal, tooManyObjects)
import Haskoki.Runtime.Storage.SQLite (openSQLiteStoreWith, resolveStorePath)
import Haskoki.Runtime.Trace (TraceEvent (..), Tracer, emitTrace, initRefusal, isFsEncodingUtf8, noteTraceDropped, tellUser, tracerFilePath, tracerSkipsStoreWith)
import Haskoki.Runtime.Usdt (Disposition (..), OpMode (..), UsdtRetainMap, UsdtStagedMeta (..), emitOperationEnd, newUsdtOpId, purgeRetainSession, takeRetainedMeta, usdtSlotStaged)
import Haskoki.Session
  ( AdmitDeny (..)
  , SessionLogin (..)
  )
import Haskoki.Types
  ( ExternalHandle (..)
  , Outcome (..)
  , ReturnCode (..)
  , SessionId (..)
  , SlotId (..)
  , TokenId (..)
  , redactShown
  )

-- ---------------------------------------------------------------------------
-- Provisioning constants
-- ---------------------------------------------------------------------------

-- | Home token id in the process store (the detached-path
-- convention; store files are single-provider).
homeTokenId :: TokenId
homeTokenId = TokenId 1

-- | Provisioned token label. The model carries no label (token
-- metadata lives outside 'TokenAuth'), so the C token-info record
-- and fresh-store token rows both use exactly this string.
homeTokenLabel :: String
homeTokenLabel = let (label, _, _) = homeCatalogEntry in label

-- | Provisioned user PIN. The home token's INITIAL user PIN,
-- served until the token is provisioned in-band ('C_InitPIN'
-- or 'C_SetPIN' persist a durable credential that wins from
-- then on); every process seeding this token from configuration
-- agrees on it.
provisionedUserPin :: ByteString
provisionedUserPin = let (_, _, pin) = homeCatalogEntry in BC8.pack pin

-- | Provisioned security-officer PIN. The home token's INITIAL
-- SO PIN, served until in-band provisioning ('C_InitToken' or
-- 'C_SetPIN') persists a durable credential.
provisionedSoPin :: ByteString
provisionedSoPin = let (_, pin, _) = homeCatalogEntry in BC8.pack pin

-- | The legacy positional store identity for a catalog slot:
-- slot @i@ owns @TokenId (i+1)@, so slot 0 keeps 'homeTokenId'
-- and every slot is unique by construction. Configs without
-- pinned @token_ids@ read through this mapping
-- ('Haskoki.Runtime.Catalog.identityCatalog'); pinned configs
-- override it per entry, and the reconciled instance layout
-- ('stdTokenIds') is what the publish path resolves.
tokenIdForSlot :: SlotId -> TokenId
tokenIdForSlot (SlotId n) = TokenId (n + 1)

-- | One slot's LIVE serving credential: the effective label
-- plus the effective PINs. On a SQLite store the durable
-- credential row is the only authority (a stored token without
-- one serves no login); memory mode seeds from the catalog. Every
-- granted provisioning call rewrites exactly its slot's entry
-- after its commit lands, so the view tracks durable truth
-- under the single-writer invariant (the store admits one
-- owner, and every credential write in this process rides the
-- gate-held publish that updates this view next).
data ServingCredential = ServingCredential
  { scLabel :: !String
  , scSoPin :: !ByteString
  , scUserPin :: !(Maybe ByteString)
  } deriving (Eq)

-- | A token that C_InitToken has not made ready yet: it has no label.
scBlank :: ServingCredential -> Bool
scBlank = null . scLabel

-- | 'Show' redacts both PINs (kind and length only); the label
-- renders normally. Explicit inspection reads the exported
-- fields (never 'Show').
instance Show ServingCredential where
  show s = "ServingCredential {scLabel = " ++ show (scLabel s)
    ++ ", scSoPin = " ++ redactShown "pin" (BS.length (scSoPin s))
    ++ ", scUserPin = " ++ showPin (scUserPin s) ++ "}"
    where
      showPin Nothing = "Nothing"
      showPin (Just bs) = "Just " ++ redactShown "pin" (BS.length bs)

-- | The home serving credential: the home catalog entry with
-- both PINs set. The fallback for slots without serving data
-- (manually seated test instances) and for the moot verdict
-- behind an unknown session (the plan refuses those anyway).
homeServing :: ServingCredential
homeServing =
  let (label, so, user) = homeCatalogEntry
  in ServingCredential label (BC8.pack so) (Just (BC8.pack user))

-- | Look up a slot's serving credential, falling back to
-- 'homeServing' for instances without serving data.
servingFor :: Map SlotId ServingCredential -> SlotId -> ServingCredential
servingFor serving slot = Map.findWithDefault homeServing slot serving

-- ---------------------------------------------------------------------------
-- Instance
-- ---------------------------------------------------------------------------

-- | The open process store behind a SQLite-backed instance:
-- the store, the home token the detached context borrows, and
-- the reconciled slot-to-identity layout (durable slots for
-- restored tokens plus seed slots for new ones). The object
-- projection resolves serving slots through this map, so a
-- token moved by the explicit slot-move operation keeps its
-- objects under its durable identity instead of the slot's
-- legacy positional id.
data StdStore = StdStore
  { stdStore :: !Store
  , stdToken :: !TokenId
  , stdTokenIds :: !(Map SlotId TokenId)
  }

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
  , siAsyncViews :: !(IORef (Map SessionId (StablePtr AsyncCtx)))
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
  , sabHandle :: !(StablePtr JobHandle)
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


-- | Core return code to @CK_RV@.
stdRvOf :: ReturnCode -> CULong
stdRvOf = CULong . fromIntegral . returnCodeToRV

-- | Run against a live instance or report @CKR_GENERAL_ERROR@ on a
-- null or dead one. No Haskell exception crosses into C. The call works
-- on the token as other processes left it ('hearNews').
withStdCtx :: StablePtr StdInstance -> (StdInstance -> IO CULong) -> IO CULong
withStdCtx ctx k = guarded $ do
  if castStablePtrToPtr ctx == nullPtr
    then pure (stdRvOf CKR_GENERAL_ERROR)
    else do
      inst <- deRefStablePtr ctx
      heard <- hearNews inst
      if heard then k inst else pure (stdRvOf CKR_FUNCTION_FAILED)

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
    if heard then act else pure (refuse (stdRvOf CKR_FUNCTION_FAILED))

-- | Take over what other processes changed on the token since our last
-- look: its objects, PINs, PIN counters and labels. 'False' when the
-- store cannot be read.
hearNews :: StdInstance -> IO Bool
hearNews inst = case stdStore <$> siStore inst of
  Nothing -> pure True
  Just store -> do
    eNews <- storeNews store
    case eNews of
      Left _ -> pure False
      Right Nothing -> pure True
      Right (Just news) -> do
        applied <- withHeldModel (siEnv inst)
          (pure . bimap (FaultInternal . show) Just . applyNews (siTokenIds inst) news) (pure ())
        let entries = Map.fromList
              [ (slot, ServingCredential (trLabel t) (crSoPin c) (crUserPin c))
              | (slot, tid) <- Map.toList (siTokenIds inst)
              , (t, _) <- snTokens news, trId t == tid
              , c <- snCredentials news, crToken c == tid
              ]
        atomicModifyIORef' (siServing inst) (\m -> (Map.union entries m, ()))
        atomicModifyIORef' (siDirty inst) (\s -> (filter (`Map.notMember` entries) s, ()))
        pure (isRight applied)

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

-- | The serving view of the store: no write for a write-protected
-- token goes through, whichever path asks. The planners refuse
-- first with their own code; this also covers what has no caller to
-- answer to (the close-time counters, the end state of a joined job).
-- What names no token is refused when every token is protected.
protectStore :: Env -> StdStore -> StdStore
protectStore env ss = ss { stdStore = store
  { storeCommit = \delta -> orRefuse NotCommitted (touched delta) (storeCommit store delta)
  , storeResetToken = \tid gen rec ->
      orRefuse NotCommitted [tid] (storeResetToken store tid gen rec)
  , storeReserveJobId = orRefuse Left [] (storeReserveJobId store)
  } }
  where
    store = stdStore ss
    orRefuse :: (StoreError -> a) -> [TokenId] -> IO a -> IO a
    orRefuse refuse tids write = do
      m <- snapshotModel env
      let protected = protectedTokens (stdTokenIds ss) m
      if any (`elem` protected) tids || all (`elem` protected) (Map.elems (stdTokenIds ss))
        then pure (refuse (StoreIO "the token is write-protected"))
        else write
    touched d = map trId (sdPutTokens d) ++ sdDropTokens d
      ++ map (orToken . opRecord) (sdPutObjects d) ++ map jrToken (sdPutJobs d)
      ++ map crToken (sdPutCredentials d) ++ sdDropCredentials d

-- | The tokens that are write-protected right now.
protectedTokens :: Map SlotId TokenId -> Model -> [TokenId]
protectedTokens ids m = [tid | (slot, tid) <- Map.toList ids, tokenProtected m slot]

-- | The instance's slot-to-identity layout: the reconciled store
-- layout where a store is open (restored slots plus seeds), else
-- the configured identity catalog, so pinned @token_ids@ hold for
-- memory instances too (never a positional guess for a pinned
-- slot).
seatedIdentities :: Maybe StdStore -> Config -> Map SlotId TokenId
seatedIdentities mStore cfg = case mStore of
  Just ss -> stdTokenIds ss
  Nothing -> Map.map fst (identityCatalog cfg)

-- | Seed the live serving-credential view. Without a store
-- (memory mode) every catalog slot serves its catalog label and
-- PINs. With a store the token's row has the label, and the durable
-- credential row is the only authority for the PINs: a token's row serves both halves, and a token with
-- no row (a legacy store the open should have refused) is
-- returned as unbacked, so the instance starts with it dirty and
-- authentication against it fails closed instead of falling back
-- to the catalog PINs. A credential load failure fails the whole
-- open loudly, exactly like the detached refusal above: serving
-- must never start on an unknown credential.
newServingView
  :: Maybe StdStore -> Config
  -> IO (IORef (Map SlotId ServingCredential), [SlotId])
newServingView mStore cfg = do
  eRows <- case mStore of
    Nothing -> pure (Right ([], []))
    Just ss -> do
      eTokens <- storeLoadTokens (stdStore ss)
      eCreds <- storeLoadCredentials (stdStore ss)
      pure ((,) <$> (map fst <$> eTokens) <*> eCreds)
  case eRows of
    Left err -> ioError (userError ("standard credential view: " ++ show err))
    Right (tokens, creds) -> do
      ref <- newIORef (Map.fromList
        [ (slot, entry slot triple)
        | (slot, triple) <- Map.toAscList (effectiveCatalog cfg)
        ])
      pure (ref, unbacked)
      where
        ids = case mStore of
          Nothing -> Map.empty
          Just ss -> stdTokenIds ss
        tokenOf slot = Map.findWithDefault (tokenIdForSlot slot) slot ids
        rowOf slot = find ((== tokenOf slot) . crToken) creds
        labelOf slot configured = maybe configured trLabel
          (find ((== tokenOf slot) . trId) tokens)
        entry slot (configured, so, user) = let label = labelOf slot configured in case (mStore, rowOf slot) of
          (_, Just c) -> ServingCredential label (crSoPin c) (crUserPin c)
          (Nothing, Nothing) ->
            ServingCredential label (BC8.pack so)
              (if null label then Nothing else Just (BC8.pack user))
          -- Store-backed and no row: the entry keeps the label only
          -- and is never read for authentication (the slot starts
          -- dirty and its re-sync refuses).
          (Just _, Nothing) -> ServingCredential label BS.empty Nothing
        unbacked = case mStore of
          Nothing -> []
          Just _ ->
            [ slot | slot <- Map.keys (effectiveCatalog cfg)
            , Nothing <- [rowOf slot] ]

-- | Seat every catalog slot in index order. The first refusal
-- (past the seating bound) fails the whole open loudly - catalogs
-- are never truncated silently.
seatAll :: Env -> [SlotId] -> IO (Either AdmitDeny ())
seatAll _ [] = pure (Right ())
seatAll env (slot : rest) = do
  eSeat <- seatToken env slot
  case eSeat of
    Left deny -> pure (Left deny)
    Right () -> seatAll env rest

-- | Resolve the process store from the configuration: memory stays
-- transient (seat every catalog slot); SQLite opens the store
-- file, reloads token state, reconciles the configured catalog
-- against the durable token identities
-- ('Haskoki.Runtime.Storage.reconcileIdentities'), and seats
-- plus commits each seed the reconciler accepts. The config
-- arrives resolved (the open resolves once, up front); an
-- unopenable store, a refused seating, or a refused
-- reconciliation fails the whole open loudly. Pre-seed refusals
-- of a rollback-journal store that perform no recovery writes
-- leave the database bytes unchanged; completed rollback replays
-- first, and past the seed an unknown commit outcome can leave
-- durable rows, while WAL header switches and fresh schema
-- initialization write before later refusals are decided (full
-- accounting on 'openStdStoreWith').
--
-- The store-open failure is TYPED (settling the untyped edge):
-- every consumer maps failures to NULL uniformly, and the
-- typed cases keep any future dispatch honest instead of matching
-- on message strings. The C initialization path still reports every
-- store-open failure generically (NULL, hence CKR_GENERAL_ERROR),
-- and since R-09c it also best-effort emits one JSONL cause row
-- through the acquisition tracer ('renderInitRefusal'); the rollback
-- close drains once, and disabled tracing, overflow, or sink failure
-- loses the row. Haskell callers receive the typed refusal itself
-- through 'openStdStore'.
data StdStoreError
  = StdStoreSeating !AdmitDeny
  | StdStoreNoPath
  | StdStoreSQLite !StoreError
  | StdStoreReload !AdmitDeny
  | StdStoreCommit
  | StdStoreIdentityRefusal !String
  -- | Stored tokens with no durable credential row in a schema-3
  -- store. Lists every such token, ascending; the refusal returns
  -- before the seed commit and never invents a credential from the
  -- catalog PINs (an earlier WAL-to-rollback switch still rewrites
  -- the header, as for any refusal past connection setup).
  -- (An old-schema store never gets this far: it refuses as
  -- @StdStoreSQLite (StoreNeedsMigration n 3)@ before identity.)
  | StdStoreMigrationRequired ![TokenId]
  -- | @refuse_example_pins@ refuses to seed example PINs onto a
  -- persistent store. Lists every affected token, ascending; the
  -- refusal returns before the seed commit, so no rows land.
  | StdStoreDemoPinsRefused ![TokenId]
  deriving (Eq, Show)

-- | Tag and reason for a refused open, in the words of @store check@
-- where it finds the same thing. The tags are listed in
-- @docs/operations-notes.md@.
renderInitRefusal :: StdStoreError -> (String, String)
renderInitRefusal e = case e of
  StdStoreSeating deny -> ("store-seating-refused", "the configured tokens do not fit (" ++ show deny ++ ")")
  StdStoreNoPath -> ("store-no-path", "storage.kind = \"sqlite\" needs storage.path, the file of the store")
  StdStoreSQLite se -> renderStoreRefusal se
  StdStoreReload AdmitObjectsFull -> tooManyObjects
  StdStoreReload deny -> ("store-reload-refused", "the stored tokens do not fit (" ++ show deny ++ ")")
  StdStoreCommit -> ("store-commit-failed"
    , "the new tokens cannot be written: check the disk space and run haskoki-ctl store check")
  StdStoreIdentityRefusal why -> ("store-identity-refused", why)
  StdStoreMigrationRequired tids -> ("store-migration-required"
    , "no PINs are stored for " ++ intercalate ", " ["token " ++ show (unTokenId t) | t <- tids]
      ++ ": run haskoki-ctl store migrate")
  StdStoreDemoPinsRefused tids -> renderDemoPinRefusal tids

-- | The same for the cryptographic part. The usual cause is a module
-- that was copied out of its bundle alone.
renderCryptoFailure :: BackendError -> (String, String)
renderCryptoFailure err = ("crypto-failed", "OpenSSL does not start: " ++ case err of
  BackendNative { beWhy = why } -> why
  _ -> show err)

openStdStore :: Env -> Config -> IO (Either StdStoreError (Maybe StdStore))
openStdStore env cfg =
  openStdStoreWith
    (\p -> openSQLiteStoreWith p defaultLimits noFaults)
    env
    cfg

-- | 'openStdStore' over an injected store opener: production
-- passes 'openSQLiteStoreWith' with default limits and no faults;
-- fault-injection fixtures pass a scripted opener (custom limits and
-- faults). Load, seat and seed hold the write lock together, so two
-- processes that start on a new store do not both seed it.
-- The reconcile\/seat\/seed flow is identical either way, so injected
-- faults exercise the production open path.
-- The seed commit is the open's only write of store rows to an
-- existing store, and every pre-seed refusal (an old schema first,
-- as @StdStoreSQLite (StoreNeedsMigration n 3)@, then identity, then
-- missing credentials, then a restricted-profile demo seed)
-- returns before it. A pre-seed refusal of a
-- rollback-journal store that performs no recovery writes leaves
-- the database bytes unchanged. Completed hot-journal rollback
-- replays the journal before later refusals are decided; a failed
-- recovery can leave partial replay bytes behind. Ownership and
-- foreign-sidecar refusals precede SQLite: they roll back nothing,
-- and a refused -wal/-shm checkpoints nothing. Past the seed the
-- guarantee ends: a rejected
-- seed ('NotCommitted') writes no seed rows, but an unknown outcome
-- ('CommitUnknown') can leave durable seed rows. And creating a
-- fresh store writes its schema
-- rows - while a refusal before the schema statements, or a failed
-- creation, leaves the created empty file behind, which the next open
-- fills. Configuring the connection additionally
-- switches a WAL-format database to rollback-journal mode, rewriting
-- its header version bytes on success (SQLITE_FULL there surfaces as
-- @StoreFull@).
openStdStoreWith
  :: (FilePath -> IO (Either StoreError Store))
  -> Env
  -> Config
  -> IO (Either StdStoreError (Maybe StdStore))
-- Masked throughout: async exceptions are deferred except at
-- interruptible waits (which stay cancellable, so a stuck open can
-- still be killed), and the whole continuation runs under the
-- cleanup handler below. No case-match gap exists for a kill to
-- slip through between acquiring the store and installing the
-- handler.
openStdStoreWith openPath env cfg = mask_ $ case scKind (cfgStorage cfg) of
      StorageMemory -> do
        eSeat <- seatAll env (Map.keys catalog)
        case eSeat of
          Left deny -> pure (Left (StdStoreSeating deny))
          Right () -> pure (Right Nothing)
      StorageSQLite -> case scPath (cfgStorage cfg) of
        Nothing -> pure (Left StdStoreNoPath)
        Just path -> do
          eStore <- openPath path
          case eStore of
            Left err -> pure (Left (StdStoreSQLite err))
            -- An async exception anywhere below (each 'Left' already
            -- closes) must not strand the open store: close it and
            -- rethrow, so a cancelled open never leaks the lock. The
            -- whole body runs masked (see above), so no handoff gap
            -- exists between acquiring the store and installing this
            -- handler.
            Right store ->
              (do
                eLocked <- storeBeginWrite store
                eLoaded <- either (pure . Left) (const (storeLoadTokens store)) eLocked
                case eLoaded of
                  Left err -> do
                    storeClose store
                    pure (Left (StdStoreSQLite err))
                  Right loaded -> do
                    applyOpenLimitOverrides env cfg
                    eRestored <- restoreStoreState env loaded
                    case eRestored of
                      Left deny -> do
                        storeClose store
                        pure (Left (StdStoreReload deny))
                      Right () -> do
                        eReserved <- reserveDurableCounters env store
                        case eReserved of
                          Left err -> do
                            storeClose store
                            pure (Left (StdStoreSQLite err))
                          Right () ->
                            -- Durable identity reconciliation: the
                            -- configured catalog must name every
                            -- stored token at its durable slot (the
                            -- durable label serves). A shrunk
                            -- catalog, a reorder of pinned ids, or an
                            -- insertion that shifts slots
                            -- REFUSES here (never prunes or moves
                            -- silently), failing the
                            -- whole open with the reconciler's
                            -- actionable message; accepted seeds
                            -- seat and commit below.
                            case reconcileIdentities desired [t | (t, _) <- loaded] of
                              Left refusal -> do
                                storeClose store
                                pure (Left (StdStoreIdentityRefusal (renderIdentityRefusal refusal)))
                              Right plan -> do
                                -- Every stored token must carry its
                                -- durable credential row. A token
                                -- written before credentials were
                                -- seeded refuses as migration-required,
                                -- after the identity check so drift
                                -- reports first; the catalog PINs never
                                -- stand in for a missing row.
                                eCreds <- storeLoadCredentials store
                                case eCreds of
                                  Left err -> do
                                    storeClose store
                                    pure (Left (StdStoreSQLite err))
                                  Right creds ->
                                    case tokensWithoutCredentials [t | (t, _) <- loaded] (map crToken creds) of
                                      legacy@(_ : _) -> do
                                        storeClose store
                                        pure (Left (StdStoreMigrationRequired legacy))
                                      [] -> seatAndSeed store loaded plan
              -- A close that fails during cancellation (e.g. an
              -- injected FaultClose) must not replace the original
              -- exception: the primary failure wins. Retry once: the
              -- backend marks a failed close for a real retry, so a
              -- one-shot fault clears here; a persistently failing
              -- close is swallowed after the retry (nothing is left
              -- to retry it, and the original exception must stand).
              -- (On the sync paths above, closes are direct and
              -- their errors return normally; this handler fires
              -- only on exception.)
              <* storeEndWrite store) `onException` closeQuietly store
  where
    catalog = effectiveCatalog cfg
    -- Best-effort close for cancellation cleanup with a SINGLE
    -- deadline across both attempts: a supervisor thread owns one
    -- 10s timeout over up-to-two sequential closes (a slow failure
    -- no longer buys a fresh budget the way per-attempt timeouts
    -- did - worst case is 10s total, never ~20s). The supervisor
    -- publishes completion in 'finally' and the parent waits
    -- uninterruptibly, so a concurrent async kill cannot supersede
    -- the original exception mid-join: the kill stays pending until
    -- the bounded wait completes, and the original keeps unwinding
    -- afterwards. The attempt thread runs explicitly unmasked, so
    -- its own waits stay cancellable; a wedged attempt is abandoned
    -- by the supervisor's timeout (the waiter is abandoned, never
    -- the release). A close that fails outright is retried once (a
    -- one-shot injected fault clears); then we move on.
    -- Residual: the bound covers every Haskell-level wait. A kernel
    -- stall inside an UNSAFE foreign call in the close path (this
    -- module's own 'removeLink', external sqlite bindings) under
    -- a single capability - which the shipped provider pins (see
    -- cbits/rts_bootstrap.c) - occupies the sole capability, so
    -- even the supervisor's timer cannot fire. That is a platform
    -- limit (Haskell timeouts cannot preempt unsafe FFI), not a
    -- closable gap: no Haskell-level restructuring survives it.
    closeQuietly s = do
      done <- newEmptyMVar :: IO (MVar ())
      _ <- forkIOWithUnmask (\unmask -> unmask (supervise done))
      uninterruptibleMask_ (takeMVar done)
      where
        supervise doneM =
          (do att <- newEmptyMVar :: IO (MVar ())
              _ <- forkIO (tryTwice >> putMVar att ())
              _ <- timeout (10 * 1000000) (takeMVar att)
              pure ())
          `finally` putMVar doneM ()
        tryTwice = do
          e1 <- try (storeClose s) :: IO (Either SomeException ())
          case e1 of
            Right () -> pure ()
            Left (_ :: SomeException) -> do
              e2 <- try (storeClose s) :: IO (Either SomeException ())
              case e2 of
                Right () -> pure ()
                Left (_ :: SomeException) -> pure ()
    seatAndSeed store loaded plan = do
      let seeds = planSeeds plan
      eSeat <- seatAll env [trSlot t | t <- seeds]
      case eSeat of
        Left deny -> do
          storeClose store
          pure (Left (StdStoreSeating deny))
        Right () -> do
          -- A fresh durable token carries its catalog PINs as its
          -- credential from the start, in the same transaction: a
          -- later catalog PIN edit never rebinds a token that already
          -- exists.
          let seedCreds =
                [c | t <- seeds, Just c <- [catalogCredential cfg (trId t)]]
              demoSeeds = [crToken c | c <- seedCreds, isDemoCredential c]
          if cfgRefuseExamplePins cfg && not (null demoSeeds)
            then do
              storeClose store
              pure (Left (StdStoreDemoPinsRefused demoSeeds))
            else do
              -- Warn before the commit (a failed commit leaves a
              -- spurious line in the log, never a silent seed).
              unless (null demoSeeds) $ do
                hPutStrLn stderr (renderDemoPinWarning demoSeeds)
                hFlush stderr
              res <- if null seeds
                then pure Committed
                else storeCommit store emptyDelta
                  { sdPutTokens = seeds, sdPutCredentials = seedCreds }
              case res of
                Committed ->
                  let slotIds = Map.fromList
                        ([(trSlot t, trId t) | (t, _) <- loaded]
                          ++ [(trSlot t, trId t) | t <- seeds])
                  in pure (Right (Just (StdStore store homeTokenId slotIds)))
                _ -> do
                  storeClose store
                  pure (Left StdStoreCommit)
    desired = desiredTokens cfg

-- | Raise the counters of a freshly loaded model past the stored ones
-- ('raiseCounters'). A meta load failure or an unreadable counter
-- refuses the open.
reserveDurableCounters :: Env -> Store -> IO (Either StoreError ())
reserveDurableCounters env store = do
  eMeta <- storeLoadMeta store
  m <- snapshotModel env
  case eMeta >>= (`raiseCounters` m) of
    Left err -> pure (Left err)
    Right raised -> do
      _ <- withHeldModel env (\_ -> pure (Right (Just raised))) (pure ())
      pure (Right ())

-- | Close the process store, if any. Always succeeds (the close
-- path has no error channel).
closeStdStore :: Maybe StdStore -> IO ()
closeStdStore Nothing = pure ()
closeStdStore (Just ss) = storeClose (stdStore ss)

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
            pure ()) `finally` forM_ (Map.keys views) (freeStdAsyncView inst))
        `finally` closeOwned

-- | Borrowed views own only their StablePtr and live job handles. Their backend
-- and detached context are owned by Standard, so the proof close is never used.
cancelStdAsyncJobs :: StdInstance -> SessionId -> IO ()
cancelStdAsyncJobs inst sid = mask_ $ do
  views <- readIORef (siAsyncViews inst)
  forM_ (Map.lookup sid views) $ \view -> do
    c <- deRefStablePtr view
    handles <- Set.toList <$> readIORef (acLive c)
    forM_ handles $ \ptr -> do
      _ <- haskokiAsyncCancel view (castPtrToStablePtr ptr)
      pure ()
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
  forM_ (Map.lookup sid views) $ \view -> do
    c <- deRefStablePtr view
    handles <- Set.toList <$> readIORef (acLive c)
    forM_ handles $ \ptr ->
      haskokiAsyncAbandon view (castPtrToStablePtr ptr)
  dropStdAsyncBindings inst sid

dropStdAsyncBindings :: StdInstance -> SessionId -> IO ()
dropStdAsyncBindings inst sid = mask_ $ do
  atomicModifyIORef' (siAsyncBindings inst) $ \bindings ->
    (Map.filterWithKey (\(owner, _) _ -> owner /= sid) bindings, ())
  -- Detached ids are forgotten, never resolved: closing must not
  -- cancel durable records (#97).
  atomicModifyIORef' (siAsyncDetached inst) $ \m ->
    (Map.filterWithKey (\(owner, _) _ -> owner /= sid) m, ())

freeStdAsyncView :: StdInstance -> SessionId -> IO ()
freeStdAsyncView inst sid = mask_ $ do
  view <- atomicModifyIORef' (siAsyncViews inst) $ \views ->
    (Map.delete sid views, Map.lookup sid views)
  -- Retire strictly before free, and defer the free behind the
  -- entry's borrow count: a caller resuming after the release
  -- meets the tombstone and refuses instead of dereferencing a
  -- freed pointer, a caller admitted before it holds its borrow
  -- across its dereference, and the next owner of a recycled
  -- index re-registers over the tombstone.
  forM_ view releaseBorrowedView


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
    Nothing -> pure (Left (stdRvOf CKR_SESSION_HANDLE_INVALID))
    Just _ -> pure (Right ())

-- | Resolve the session and object for an attribute read over a
-- snapshot (pure): unknown sessions report
-- @SESSION_HANDLE_INVALID@, unresolvable or invisible objects
-- report @OBJECT_HANDLE_INVALID@ - exactly what planning the
-- read would say. Shared by the whole-call precheck and the
-- per-attribute unknown-type arm.
checkGetAttrHandles :: Model -> SessionId -> ExternalHandle -> Either CULong ()
checkGetAttrHandles m sid h = case lookupSession m sid of
  Nothing -> Left (stdRvOf CKR_SESSION_HANDLE_INVALID)
  Just st -> case resolveHandle m h of
    Nothing -> Left (stdRvOf CKR_OBJECT_HANDLE_INVALID)
    Just ost
      | objectVisible st ost -> Right ()
      | otherwise -> Left (stdRvOf CKR_OBJECT_HANDLE_INVALID)

-- ---------------------------------------------------------------------------
-- FFI-only CK_RV values (pinned by spec/vendor/pkcs11.h).
-- Boundary CK_RV aliases over the generated mapping (the pure core
-- types every served code; these names keep call sites readable).
-- ---------------------------------------------------------------------------

-- | @CKR_SLOT_ID_INVALID@ (0x03).
ckrSlotIdInvalid :: CULong
ckrSlotIdInvalid = stdRvOf CKR_SLOT_ID_INVALID

-- | @CKR_ARGUMENTS_BAD@ (0x07).
ckrArgsBad :: CULong
ckrArgsBad = stdRvOf CKR_ARGUMENTS_BAD

-- | @CKR_BUFFER_TOO_SMALL@ (0x150).
ckrBufferTooSmall :: CULong
ckrBufferTooSmall = stdRvOf CKR_BUFFER_TOO_SMALL

-- | @CKR_GENERAL_ERROR@ (0x05).
ckrGeneralError :: CULong
ckrGeneralError = stdRvOf CKR_GENERAL_ERROR

-- | @CKR_OK@ (0x00).
ckrOk :: CULong
ckrOk = stdRvOf CKR_OK

-- | @CKR_ATTRIBUTE_TYPE_INVALID@ (0x12).
ckrAttrTypeInvalid :: CULong
ckrAttrTypeInvalid = stdRvOf CKR_ATTRIBUTE_TYPE_INVALID

-- | @CKR_ATTRIBUTE_SENSITIVE@ (0x11).
ckrAttrSensitive :: CULong
ckrAttrSensitive = stdRvOf CKR_ATTRIBUTE_SENSITIVE

-- | @CKR_USER_TYPE_INVALID@ (0x103).
ckrUserTypeInvalid :: CULong
ckrUserTypeInvalid = stdRvOf CKR_USER_TYPE_INVALID

-- | @CKR_SESSION_EXISTS@ (0xB6).
ckrSessionExists :: CULong
ckrSessionExists = stdRvOf CKR_SESSION_EXISTS

-- | @CKR_PIN_LEN_RANGE@ (0xA2).
ckrPinLenRange :: CULong
ckrPinLenRange = stdRvOf CKR_PIN_LEN_RANGE

-- | @CKR_TOKEN_NOT_INITIALIZED@, a code of the control layer only.
ckrTokenNotInitialized :: CULong
ckrTokenNotInitialized = 0x208

-- | @CKR_USER_PIN_NOT_INITIALIZED@ (0x102).
ckrUserPinNotInitialized :: CULong
ckrUserPinNotInitialized = stdRvOf CKR_USER_PIN_NOT_INITIALIZED

-- | Which numbering map a key counter uses. Plain counting and a
-- zero-basis XOR share the identity map; a nonzero XOR basis owns
-- its own map, and maps never mix: plain 0, 1, 2 followed by a
-- basis-2 XOR takes 2 ^ 3 = 1, the second IV again. 'GenMigrated'
-- marks a row from an unreleased development build: no recorded
-- layout means any numbering could repeat one, so it refuses
-- everything and the key must rotate.
data CounterGen = GenFresh | GenPlain | GenXor !Integer | GenMigrated
  deriving (Eq, Show, Read)

-- | A key counter: the next value, its numbering map, and the
-- fixed-bits layout it subscribed to on first use. A layout change
-- across operations refuses: widening the counter field reuses a
-- buffer suffix as a fresh IV.
type KeyCounter = (Word64, CounterGen, Maybe Word)

-- | One step of a key counter: the state to keep, and the value plus
-- the basis to mint it with (0 for plain counters). 'Nothing' on
-- @Word64@ exhaustion, a generator switch, a layout change, or a
-- migrated row. A missing layout ('Nothing') means the operation
-- already holds IV state: the core owns within-operation
-- consistency then (it refuses generator and layout switches with
-- precise codes), so the key check only subscribes and counts — a
-- zeroed XOR buffer evolves across calls and must not refuse.
stepCounter :: KeyCounter -> CounterUse -> Maybe Word -> Maybe (KeyCounter, (Word64, Integer))
stepCounter (next, gen, layout) use mFixed
  | next == maxBound = Nothing
  | otherwise = case mFixed of
      Nothing -> live (next, gen, layout) use
      Just f -> case pin layout f of
        Nothing -> Nothing
        Just l -> keyed (next, gen, l) use
  where
    pin Nothing f = Just (Just f)
    pin (Just l) f | l == f = Just (Just l)
    pin _ _ = Nothing
    -- The generator pins on first use, but the XOR basis is the
    -- first buffer, not every buffer: callers reuse the buffer, so
    -- later candidates are ignored, never matched.
    sub l u = case u of
      CounterPlain -> ((next + 1, GenPlain, l), (next, 0))
      CounterXor 0 -> ((next + 1, GenPlain, l), (next, 0))
      CounterXor s -> ((next + 1, GenXor s, l), (next, s))
    live (n, g, l) u = case g of
      GenMigrated -> Nothing
      GenFresh -> Just (sub l u)
      GenPlain -> Just ((n + 1, g, l), (n, 0))
      GenXor s -> Just ((n + 1, g, l), (n, s))
    keyed (n, g, l) u = case (g, u) of
      (GenMigrated, _) -> Nothing
      (GenFresh, _) -> Just (sub l u)
      (GenPlain, CounterPlain) -> Just ((n + 1, g, l), (n, 0))
      (GenPlain, CounterXor 0) -> Just ((n + 1, g, l), (n, 0))
      (GenXor s, CounterXor _) -> Just ((n + 1, g, l), (n, s))
      _ -> Nothing

-- | Parse a counter row: current rows first, then the two shapes the
-- unreleased development builds wrote (a bare value, a value\/basis
-- pair). Development rows recorded no layout, so any numbering
-- could repeat one: they migrate to 'GenMigrated' and refuse
-- everything. Anything else refuses loudly instead of minting
-- a guess.
parseCounterRow :: String -> Maybe KeyCounter
parseCounterRow s = case readMaybe s of
  Just cur -> Just cur
  Nothing -> case readMaybe s :: Maybe (Word64, Maybe Integer) of
    Just (w, _) -> Just (w, GenMigrated, Nothing)
    Nothing -> case readMaybe s :: Maybe Word64 of
      Just w -> Just (w, GenMigrated, Nothing)
      Nothing -> Nothing

-- | One durable per-key IV counter value (NIST SP 800-38D): each AEAD
-- counter message consumes the next value of its key, so IVs never
-- repeat across operations or restarts. The counter is keyed by the
-- SHA-256 of the key material, so copies and duplicate imports of
-- one key share it, whichever object counts first. With a store,
-- every key reserves durably (one value per write: a restart never
-- skips); the memory backend counts in memory only. 'Nothing' on
-- store errors, an unreadable counter, or @Word64@ exhaustion: the
-- call fails instead of minting a guess. On a write-protected store
-- every counter reservation refuses: two clients sharing the store
-- would mint from separate memory maps, and a shared durable
-- reservation is impossible without writes — so fail closed.
reserveIvCounter :: StdInstance -> ByteString -> Bool -> CounterUse -> Maybe Word
  -> IO (Maybe (Word64, Integer))
reserveIvCounter inst fp protected use mFixed
  | protected = pure Nothing
  | otherwise = case siStore inst of
      Nothing -> atomicModifyIORef' (siIvCounters inst) memoryOne
      Just (StdStore store _ _) -> do
        r <- (try (reserveTxn store) :: IO (Either SomeException (Maybe (Word64, Integer))))
        case r of
          Right v -> pure v
          Left _ -> pure Nothing
  where
    memoryOne m0 = case stepCounter (Map.findWithDefault fresh fp m0) use mFixed of
      Nothing -> (m0, Nothing)
      Just (cur', out) -> (Map.insert fp cur' m0, Just out)
    fresh = (0, GenFresh, Nothing)
    -- The row is the durable truth; the memory map only serves the
    -- memory backend, so the store path never touches it.
    reserveTxn store =
      bracket (storeBeginWrite store) (const (storeEndWrite store)) $ \begun ->
        case begun of
          Left _ -> pure Nothing
          Right () -> do
            eMeta <- storeLoadMeta store
            case eMeta of
              Left _ -> pure Nothing
              Right meta -> case traverse parseCounterRow (lookup mkey meta) of
                Nothing -> pure Nothing
                Just mRow -> case stepCounter (fromMaybe fresh mRow) use mFixed of
                  Nothing -> pure Nothing
                  Just (cur', out) -> do
                    res <- storeCommit store emptyDelta { sdPutMeta = [(mkey, show cur')] }
                    case res of
                      Committed -> pure (Just out)
                      _ -> pure Nothing
    mkey = "ivctr." ++ hexBytes fp

-- | Lowercase hex of a strict byte string, for meta keys.
hexBytes :: ByteString -> String
hexBytes = concatMap w8 . BS.unpack
  where
    w8 b = let s = showHex b "" in if length s == 1 then '0' : s else s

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
