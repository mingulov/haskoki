{- | Native boundary: the owned provider instance behind
@C_WaitForSlotEvent@.

The C side (@cbits\/control_entry.c@) holds one @StablePtr@ per init
interval: opened from @C_Initialize@ (config resolved once from
@HASKOKI_CONFIG@\/@HASKOKI_TRACE@), closed from @C_Finalize@ before
Standard teardown. Closing discards pending flags and makes every undecided
wait runnable; an already committed decision still owns its output. The handle
points at a single-shot liveness cell, never at the
instance directly, and is never freed - so every export can
re-validate it with a plain read, and use-after-close answers
@CKR_CRYPTOKI_NOT_INITIALIZED@ instead of touching freed memory.
No top-level mutable Haskell state: the instance handle crosses as
an explicit pointer, and the per-handle cell carries the
generation.

Blocking waits run on the calling bound thread; the threaded RTS
keeps other Haskell threads live. No Haskell-side threads are ever
spawned here.
-}
{-# LANGUAGE ForeignFunctionInterface #-}

module Haskoki.FFI.Instance
  ( Instance (..)
  , InstanceCell
  , newInstanceCell
  , readLiveInstance
  , haskokiInstanceOpen
  , haskokiInstanceClose
  , haskokiWaitForSlotEvent
  , buildInstance
  ) where

import Control.Exception (SomeException, displayException, mask_, onException, try)
import Control.Monad (forM_, when)
import qualified Data.Map.Strict as Map
import Data.Bits ((.&.), complement)
import Data.IORef (IORef, atomicModifyIORef', newIORef, readIORef)
import Foreign.C.Types (CULong (..))
import Foreign.Ptr (Ptr, nullPtr)
import Foreign.StablePtr
  ( StablePtr
  , castPtrToStablePtr
  , castStablePtrToPtr
  , deRefStablePtr
  , newStablePtr
  )
import Foreign.Storable (poke)

import Haskoki.FFI.Exports (returnCodeToRV)
import Haskoki.Rules (Rules (..), defaultRules)
import Haskoki.Runtime.Catalog (effectiveCatalog)
import Haskoki.Runtime.SlotEvents
  ( SlotEvents, SlotDefinition (..), SlotWait (..), WaitMode (..)
  , newSlotEvents, closeSlotEvents, waitSlot
  )
import Haskoki.Runtime.Config
  ( Config (..)
  , TraceCfg (..)
  , defaultConfig
  , newConfigCell
  , resolveOnce
  , slotsRemovable
  , traceOverride
  )
import Haskoki.Runtime.Trace (Tracer, drainTracer, emitTrace, initRefusal, newFileTracer, tellUser)
import Haskoki.Types (ReturnCode (..), SlotId (..))

-- | Typed return code to @CK_RV@ (single authority:
-- 'returnCodeToRV'; no literals at use sites).
rvOf :: ReturnCode -> CULong
rvOf = CULong . fromIntegral . returnCodeToRV

-- ---------------------------------------------------------------------------
-- Instance
-- ---------------------------------------------------------------------------

-- | The owned provider instance: resolved config, slot events, tracer.
data Instance = Instance
  { instConfig :: !Config
  , instSlots :: !SlotEvents
  , instTracer :: !Tracer
  }

-- | @CKF_DONT_BLOCK@ for @C_WaitForSlotEvent@: 1, pinned by
-- @spec\/vendor\/pkcs11.h@ (NOT 0x2 - that is
-- @CKF_OS_LOCKING_OK@; the C proof caught the mixup).
ckfDontBlock :: CULong
ckfDontBlock = 0x00000001

-- | Mandatory top-level exception boundary: no Haskell exception may
-- cross into C. Ordinary failure is @CKR_GENERAL_ERROR@.
guarded :: IO CULong -> IO CULong
guarded body = do
  r <- try body
  case r of
    Right rv -> pure rv
    Left (_ :: SomeException) -> pure (rvOf CKR_GENERAL_ERROR)

-- ---------------------------------------------------------------------------
-- Liveness cell
-- ---------------------------------------------------------------------------

-- | The per-handle generation: @Just@ the owned instance while the
-- interval is live, @Nothing@ once closed. Open mints a fresh cell
-- per handle; close takes it exactly once (atomically).
newtype InstanceCell = InstanceCell (IORef (Maybe Instance))

-- | Allocate a fresh interval cell over explicitly constructed services. This
-- Haskell-only constructor also lets fixtures inject the SlotEvents observers;
-- it neither publishes a C root nor adds a foreign export. Never free its slot.
newInstanceCell :: Instance -> IO (StablePtr InstanceCell)
newInstanceCell inst = mask_ $
  (newIORef (Just inst) >>= newStablePtr . InstanceCell)
    `onException` closeSlotEvents (instSlots inst)

-- | Borrow the live value during unpublished construction under the init
-- lock. Never reinterpret the cell.
readLiveInstance :: StablePtr InstanceCell -> IO (Maybe Instance)
readLiveInstance ptr
  | castStablePtrToPtr ptr == nullPtr = pure Nothing
  | otherwise = do
      InstanceCell live <- deRefStablePtr ptr
      readIORef live

-- | Handle discipline. The crash this closes is resolve-then-enter
-- across close (@deRefStablePtr@ racing @freeStablePtr@): C cannot
-- observe Haskell entry completion, so no C-side grace period is
-- sound under preemption, and splitting queue-finalize from the
-- release would need a new dynamic symbol (C ABI freeze). Hence the
-- per-handle cell instead of a global gate (of which this module
-- keeps none - see the 'FfiHygieneSpec' pin):
--
-- * the export handle points at the CELL, never at the instance;
-- * the slot is NEVER freed (this module imports no @freeStablePtr@
--   at all), so every slot value is unique forever and every
--   @deRefStablePtr@ is memory-safe by construction - a
--   value-identity gate over freed slots could not promise that
--   (the RTS reuses freed slots);
-- * close atomically takes the cell to @Nothing@, so exactly one
--   closer finalizes; entries read the cell and serve the held
--   value, or answer @CKR_CRYPTOKI_NOT_INITIALIZED@ on @Nothing@.
--
-- Retention grows by one StablePtr slot and one empty cell/IORef per interval;
-- no fixed RTS byte cost is promised. Close unroots the instance graph from
-- that cell. A waiter that already read @Just@ keeps its service GC-live, but
-- must still arbitrate against service close in STM: only a committed claim
-- owns success. It never reloads the C root or follows a new interval.
-- The old plain-C-pointer data race and freed-StablePtr race are historical;
-- atomic C publication alone would not replace this lifetime discipline.
nullCell :: StablePtr InstanceCell
nullCell = castPtrToStablePtr nullPtr

foreign export ccall "haskoki_instance_open" haskokiInstanceOpen
  :: IO (StablePtr InstanceCell)
foreign export ccall "haskoki_instance_close" haskokiInstanceClose
  :: StablePtr InstanceCell -> IO ()
foreign export ccall "haskoki_wait_for_slot_event" haskokiWaitForSlotEvent
  :: StablePtr InstanceCell -> CULong -> Ptr CULong -> IO CULong

-- | Open; NULL on any failure, and the reason on stderr. A bad
-- configuration fails the open (the C layer then fails init loudly) -
-- misspellings never silently fall back to defaults.
haskokiInstanceOpen :: IO (StablePtr InstanceCell)
haskokiInstanceOpen = do
  r <- try openBody
  case r of
    Right ptr -> pure ptr
    Left (e :: SomeException) -> nullCell <$ tellUser ("C_Initialize fails: " ++ displayException e)
  where
    openBody = mask_ $ do
      cell <- newConfigCell
      eCfg <- resolveOnce cell
      case eCfg of
        Left why -> do
          tellUser ("C_Initialize fails: " ++ why)
          asked <- traceOverride
          forM_ asked $ \path -> do
            tr <- newFileTracer (cfgTrace defaultConfig) { tcEnabled = True, tcPath = path }
            _ <- emitTrace tr (initRefusal "config-invalid" why) 0
            drainTracer tr
          pure nullCell
        Right cfg -> do
          inst <- buildInstance cfg
          newInstanceCell inst

-- | Build an owned instance from an already-resolved config (the
-- environment-free half of 'haskokiInstanceOpen', extracted so
-- the config->wiring mapping is directly testable without
-- process-wide environment mutation).
buildInstance :: Config -> IO Instance
buildInstance cfg = mask_ $ do
  let catalog = effectiveCatalog cfg
  when (Map.size catalog > rulesMaxTokens defaultRules) $
    ioError (userError "more tokens than a module serves")
  slots <- newSlotEvents
    [SlotDefinition slot (slotsRemovable cfg) | slot <- Map.keys catalog]
    >>= either (ioError . userError . show) pure
  tr <- newFileTracer (cfgTrace cfg) `onException` closeSlotEvents slots
  pure (Instance cfg slots tr)

-- | Close: take the cell once, and atomically close the shared service/discard
-- flags before C releases any Standard resources. Mask that ownership handoff.
-- Production observers do not block, and close never joins already-decided
-- application threads. Standard cancellation/native teardown follows return.
-- Idempotent on NULL AND on already-closed handles (a stale close
-- takes @Nothing@ and does nothing - never a touch of freed
-- memory), silent on failure (finalize has no error channel left).
-- The emptied cell and its slot stay rooted (words per interval);
-- the taken instance graph is unrooted for collection.
haskokiInstanceClose :: StablePtr InstanceCell -> IO ()
haskokiInstanceClose ptr = do
  r <- try closeBody
  case r of
    Right () -> pure ()
    Left (_ :: SomeException) -> pure ()
  where
    closeBody = mask_ closeMasked
    closeMasked
      | castStablePtrToPtr ptr == nullPtr = pure ()
      | otherwise = do
          InstanceCell live <- deRefStablePtr ptr
          mInst <- atomicModifyIORef' live (\m -> (Nothing, m))
          case mInst of
            Nothing -> pure ()
            Just inst -> do
              closeSlotEvents (instSlots inst)
              _ <- drainTracer (instTracer inst)
              pure ()

-- | Run against a live instance or report @CKR_GENERAL_ERROR@ on a
-- null one (unchanged). The @deRef@ is memory-safe by construction
-- (slots are never freed, hence never reused); a taken cell
-- (stale generation) answers @CKR_CRYPTOKI_NOT_INITIALIZED@ - the
-- same fail-fast the C layer gives unpublished handles - and a live
-- cell serves its held value.
withInstance :: StablePtr InstanceCell -> (Instance -> IO CULong) -> IO CULong
withInstance ptr k = guarded $ do
  if castStablePtrToPtr ptr == nullPtr
    then pure (rvOf CKR_GENERAL_ERROR)
    else do
      mInst <- readLiveInstance ptr
      case mInst of
        Nothing -> pure (rvOf CKR_CRYPTOKI_NOT_INITIALIZED)
        Just inst -> k inst

-- | Claim one serving indication from the captured interval. Mask through the
-- output handoff: atomically/retry remains interruptible while empty, but after
-- a successful STM claim no asynchronous exception can suppress the slot write.
-- The native C entry validates reserved/pointer/flags before resolving this cell.
haskokiWaitForSlotEvent :: StablePtr InstanceCell -> CULong -> Ptr CULong -> IO CULong
haskokiWaitForSlotEvent ptr flags pSlot = withInstance ptr $ \inst ->
  if pSlot == nullPtr || flags .&. complement ckfDontBlock /= 0
    then pure (rvOf CKR_ARGUMENTS_BAD)
    else mask_ $ do
      result <- waitSlot (instSlots inst) (if flags == ckfDontBlock then DontBlock else Block)
      case result of
        SlotReady (SlotId slot) -> poke pSlot (fromIntegral slot) >> pure (rvOf CKR_OK)
        SlotNoEvent -> pure (rvOf CKR_NO_EVENT)
        SlotWaitClosed -> pure (rvOf CKR_CRYPTOKI_NOT_INITIALIZED)
