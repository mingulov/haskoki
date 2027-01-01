{- | Standard surface: async binding, detach, join, cancel.

Split from 'Haskoki.FFI.Standard'; behaviour unchanged.
-}
{-# LANGUAGE ForeignFunctionInterface #-}
{-# LANGUAGE OverloadedStrings #-}

module Haskoki.FFI.Standard.Async
  (haskokiStdAsyncComplete
  , haskokiStdAsyncGetId
  , haskokiStdAsyncJoin
  ) where

import Control.Exception
  ( SomeException
  , mask_
  , onException
  , try
  )
import Control.Monad (forM_, void, when)
import Data.Bits ( xor)
import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import qualified Data.ByteString.Char8 as BC8
import Data.IORef ( atomicModifyIORef', readIORef)
import qualified Data.Map.Strict as Map
import Control.Applicative ((<|>))
import Data.Maybe ( fromMaybe)
import Data.Int (Int64)
import Data.Word ( Word64, Word8)
import Foreign.C.String (CString)
import Foreign.C.Types (CInt (..), CULong (..))
import Foreign.Ptr ( Ptr, nullPtr)
import Foreign.StablePtr
  ( StablePtr
  , deRefStablePtr
  )
import Foreign.Marshal.Alloc (allocaBytesAligned)
import Foreign.Marshal.Utils (copyBytes, fillBytes)
import Foreign.Storable (alignment, sizeOf, poke, peekByteOff, pokeByteOff)

import Haskoki.FFI.Guards (rvOf)
import Haskoki.FFI.Memory (ifThere, writable)
import Haskoki.FFI.CShared (asyncDataSize, offValue, offValueLen, offVersion)
import Haskoki.FFI.Async
  ( AsyncCtx (..)
  , AsyncData
  , canonicalAsyncFunctionName
  , completeAsync
  , detachAsync
  , joinAsync
  , matchAsyncFunctionFamily
  , pollAsync
  , readAsyncFunctionName
  )
import Haskoki.Model
  ( SessionState (..)
  , lookupSession
  )
import Haskoki.Registry
  ( Operation (..)
  )
import Haskoki.Runtime.Async
  ( JobFunction (..)
  )
import Haskoki.Runtime.Detached (DetachEffect (..), claimSettledCancel)
import Haskoki.Runtime.Detached.Context (dcStore)
import Haskoki.Runtime.Live
  ( FlipWait (..)
  )
import Haskoki.Runtime.Lifecycle
  ( emitEnvGeneralError
  , snapshotModel
  )
import Haskoki.Runtime.Storage
  ( JobRecord (..)
  , Store (..)
  )
import Haskoki.Types
  ( ReturnCode (..)
  , SessionId (..)
  )


import Haskoki.FFI.Standard.Instance
import Haskoki.FFI.Standard.Crypto
import Haskoki.FFI.Standard.Publish


foreign export ccall "haskoki_std_async_complete" haskokiStdAsyncComplete
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> Ptr AsyncData -> IO CULong
foreign export ccall "haskoki_std_async_get_id" haskokiStdAsyncGetId
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> Ptr CULong -> IO CULong
foreign export ccall "haskoki_std_async_join" haskokiStdAsyncJoin
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong
  -> Ptr Word8 -> CULong -> IO CULong

-- The C state lock serializes these transactions. Resolve the authoritative
-- session before reading the bounded selector; never infer a function from a
-- different binding or persistent record. The raw selector travels with
-- its family so name-selected calls can match it exactly.
withStdAsyncFunction
  :: StablePtr StdInstance -> CULong -> Ptr Word8
  -> (StdInstance -> SessionId -> ByteString -> Maybe JobFunction -> IO CULong)
  -> IO CULong
withStdAsyncFunction ctx h name action =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid -> do
    eName <- readAsyncFunctionName name
    case eName of
      Left code -> pure (rvOf code)
      Right nameBytes -> case matchAsyncFunctionFamily nameBytes of
        Left code -> pure (rvOf code)
        Right function -> action inst sid nameBytes function

-- | A selector that names a pending job: the one spelling of a
-- family that async bindings stand for. Every other valid name is
-- not-initialized.
withStdAsyncPending
  :: StablePtr StdInstance -> CULong -> Ptr Word8
  -> (StdInstance -> SessionId -> ByteString -> JobFunction -> IO CULong)
  -> IO CULong
withStdAsyncPending ctx h name action =
  withStdAsyncFunction ctx h name $ \inst sid nameBytes family -> case family of
    Just function | nameBytes == canonicalAsyncFunctionName function ->
      action inst sid nameBytes function
    _ -> pure (rvOf CKR_OPERATION_NOT_INITIALIZED)

withStdAsyncBinding
  :: StdInstance -> SessionId -> JobFunction
  -> (AsyncCtx -> StdAsyncBinding -> IO CULong) -> IO CULong
withStdAsyncBinding inst sid function action = do
  bindings <- readIORef (siAsyncBindings inst)
  case lookupStdAsyncBinding sid function bindings of
    Nothing -> pure (rvOf CKR_OPERATION_NOT_INITIALIZED)
    Just binding -> do
      views <- readIORef (siAsyncViews inst)
      maybe (pure ckrGeneralError) (`action` binding) (Map.lookup sid views)


recordStdAsyncDetached :: StdInstance -> SessionId -> JobFunction -> Word64 -> IO ()
recordStdAsyncDetached inst sid function pid =
  atomicModifyIORef' (siAsyncDetached inst) $ \m ->
    (Map.insertWith (++) (sid, function) [pid] m, ())


foreign export ccall "haskoki_std_async_remember" haskokiStdAsyncRemember
  :: StablePtr StdInstance -> CString -> CULong -> CInt -> CULong -> CInt
  -> CString -> Int64 -> Int64 -> CString -> Int64 -> Int64 -> Int64 -> IO ()

-- | A submit answered pending under a live report or flip rule: the
-- rule waits on the just-installed binding for the terminal
-- completion. Unknown submitters and missing bindings are not ours
-- and stay untouched; exceptions never cross into C.
haskokiStdAsyncRemember
  :: StablePtr StdInstance -> CString -> CULong -> CInt -> CULong -> CInt
  -> CString -> Int64 -> Int64 -> CString -> Int64 -> Int64 -> Int64 -> IO ()
haskokiStdAsyncRemember ctx pName (CULong h) (CInt reports) (CULong report) (CInt doFlip)
    pRule cSlot cOrigin pSelector cOrdinal cIndex cRev = do
  r <- try remember
  pure $ case r of
    Right () -> ()
    Left (_ :: SomeException) -> ()
  where
    -- Only a terminal code waits: a reported retry code would
    -- answer pending (the submit already says pending) or short
    -- buffer for a retired job, stranding the client's retry at
    -- not-initialized, so both are dropped and the completion
    -- keeps the real status.
    wantReport = reports /= 0 && CULong report /= rvOf CKR_PENDING
      && CULong report /= ckrBufferTooSmall
    remember = do
      inst <- deRefStablePtr ctx
      if pName == nullPtr then pure () else do
        name <- BS.packCString pName
        let mFunc
              | name == canonicalAsyncFunctionName JobSign = Just JobSign
              | name == canonicalAsyncFunctionName JobDigest = Just JobDigest
              | otherwise = Nothing
        case mFunc of
          Nothing -> pure ()
          Just func -> do
            m <- snapshotModel (siEnv inst)
            case ssId <$> lookupSession m (SessionId (fromIntegral h)) of
              Nothing -> pure ()
              -- Atomic: a submitting sibling installs its binding
              -- between our read and write otherwise, and the stale
              -- write drops it (the submitter answered pending for a
              -- binding that no longer exists).
              Just sid -> do
                mWait <- if doFlip /= 0
                  then Just . uncurry FlipWait
                    <$> firedOutput pRule cSlot cOrigin pSelector cOrdinal cIndex cRev
                  else pure Nothing
                atomicModifyIORef' (siAsyncBindings inst) $ \binds ->
                  (Map.adjust (\b -> b { sabReport = if wantReport then Just (CULong report) else sabReport b
                                      , sabFlip = sabFlip b || doFlip /= 0
                                      , sabFlipRule = sabFlipRule b <|> mWait }) (sid, func) binds, ())

haskokiStdAsyncComplete
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> Ptr AsyncData -> IO CULong
haskokiStdAsyncComplete ctx h name result =
  withStdAsyncPending ctx h name $ \inst sid nameBytes function ->
    -- The name is the only selector: a valid spelling of another
    -- entry point names no pending job, so it answers
    -- not-initialized instead of completing the family's live job
    -- (#111 follow-up).
    withStdAsyncBinding inst sid function $ \view binding -> mask_ $
      -- The output was there when the job began.
      ifThere (writable (sabOutput binding) (if sabOutput binding == nullPtr then 0 else sabCapacity binding)) $
      allocaBytesAligned asyncDataSize (alignment (undefined :: CULong)) $ \private -> do
        fillBytes private 0 asyncDataSize
        pokeByteOff private offValue (sabOutput binding)
        pokeByteOff private offValueLen (CULong (sabCapacity binding))
        let job = sabJob binding
            retire = do
              void (cancelLiveJob view job)
              removeStdAsyncBinding inst sid function
            -- A terminal failure retires the operation too, or the
            -- slot strands: the next init would see it active.
            retireOp = case sabFunction binding of
              JobSign -> () <$ terminateOperation inst sid OpSign
              JobDigest -> () <$ terminateOperation inst sid OpDigest
            -- A submit-time live report waited for this delivery:
            -- the completion answers it instead of the real code.
            reported rv = pure (fromMaybe rv (sabReport binding))
            terminal rv = do
              retire
              retireOp
              pokeByteOff result offValue (sabOutput binding)
              reported rv
        polled <- pollAsync view function job
        if polled == rvOf CKR_PENDING then pure polled
        else if polled /= ckrOk then terminal polled
        else do
          -- Under the store's write lock, like join: the delivery
          -- mark lands atomically against a racing cancel, which
          -- then sees the terminal row and skips it (#97 follow-up).
          completed <- withWriteLock inst id $
            completeAsync view function job private
          if completed == ckrOk then do
            -- Every public field is output-only. The private worker's version
            -- one is deliberately translated to the public ABI version zero.
            copyBytes result private asyncDataSize
            pokeByteOff result offVersion (0 :: CULong)
            -- A submit-time flip lands on the delivered bytes, like
            -- the submit-time output rule it defers; the trace row
            -- fires with it, so a cancel or a zero-length
            -- delivery leaves no row.
            when (sabFlip binding) $ do
              CULong len <- peekByteOff result offValueLen
              when (len > 0) $ do
                b <- peekByteOff (sabOutput binding) (fromIntegral len - 1) :: IO Word8
                pokeByteOff (sabOutput binding) (fromIntegral len - 1) (b `xor` 1)
                forM_ (sabFlipRule binding) $ \(FlipWait mslot fr) ->
                  liveRuleRow inst (BC8.unpack nameBytes) mslot 0 fr
            removeStdAsyncBinding inst sid function
            reported ckrOk
          else if completed == ckrBufferTooSmall then do
            need <- peekByteOff private offValueLen :: IO CULong
            pokeByteOff result offValue (sabOutput binding)
            pokeByteOff result offValueLen need
            pure completed
          else if completed == rvOf CKR_PENDING then pure completed
          else terminal completed


jobRecordWritable :: StdInstance -> SessionId -> IO CULong -> IO CULong
jobRecordWritable inst sid action = do
  protected <- storeWriteProtected inst sid
  -- GetID's published list (v3.2 5.21.2) carries the state
  -- refusal, not the protection code.
  if protected
    then pure (rvOf CKR_STATE_UNSAVEABLE)
    else action

-- | Join's writability check. Join must record its claim in the
-- store, so a write-protected stored token refuses; the published
-- C_AsyncJoin list (v3.2 section 5.21.3) carries no
-- CKR_TOKEN_WRITE_PROTECTED, so this answers the listed
-- CKR_GENERAL_ERROR, like other durable-mark failures (#112).
joinRecordWritable :: StdInstance -> SessionId -> IO CULong -> IO CULong
joinRecordWritable inst sid action = do
  protected <- storeWriteProtected inst sid
  if protected
    then ckrGeneralError <$ emitEnvGeneralError (siEnv inst) "C_AsyncJoin"
      "the token is write-protected"
    else action

-- | Public 3.2 translation of internal join refusals (#112). The
-- published C_AsyncJoin list (v3.2 section 5.21.3) carries neither
-- CKR_SESSION_ASYNC_NOT_SUPPORTED (ordinary target),
-- CKR_OPERATION_ACTIVE (competing join), CKR_USER_NOT_LOGGED_IN
-- (login-gated job from a public session),
-- CKR_OPERATION_NOT_INITIALIZED (recipe replay mismatch) nor
-- CKR_FUNCTION_CANCELED (canceled record), and each arises on this
-- path only from its named outcome. Retryable refusals answer the
-- listed CKR_ARGUMENTS_BAD; a canceled record answers the listed
-- CKR_SAVED_STATE_INVALID, since its saved state can never be
-- restored. Every other internal code already belongs to the list
-- and passes through.
joinPublicCode :: CULong -> CULong
joinPublicCode rv
  | rv == rvOf CKR_SESSION_ASYNC_NOT_SUPPORTED = rvOf CKR_ARGUMENTS_BAD
  | rv == rvOf CKR_OPERATION_ACTIVE = rvOf CKR_ARGUMENTS_BAD
  | rv == rvOf CKR_USER_NOT_LOGGED_IN = rvOf CKR_ARGUMENTS_BAD
  | rv == rvOf CKR_OPERATION_NOT_INITIALIZED = rvOf CKR_ARGUMENTS_BAD
  | rv == rvOf CKR_FUNCTION_CANCELED = rvOf CKR_SAVED_STATE_INVALID
  | otherwise = rv

haskokiStdAsyncGetId
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> Ptr CULong -> IO CULong
haskokiStdAsyncGetId ctx h name pId =
  withStdAsyncPending ctx h name $ \inst sid _ function ->
    -- The name is the only selector: a valid spelling of another
    -- entry point names no pending job, so it answers
    -- not-initialized instead of detaching the family's live job
    -- (#111 follow-up).
    withStdAsyncBinding inst sid function $ \view binding -> mask_ $
      -- Sign jobs are attached-only: saveability precedes
      -- writability, since no write could ever happen. The id word
      -- still zeroes, as on any refused detach.
      if sabFunction binding == JobSign
        then do
          poke pId 0
          pure (rvOf CKR_STATE_UNSAVEABLE)
        -- Past resolution the id word zeroes on every refusal, as
        -- on a drive refusal; the drive overwrites it on success.
        else do
          poke pId 0
          -- A settled cancel needs no writability (V3's rule): it
          -- reports without writing, so it bypasses the gate and
          -- protection cannot mask its verdict. Anything else
          -- (including an unresolvable handle) stays gated.
          settled <- case acDetach view of
            Just dc -> claimSettledCancel dc (acTable view) (sabJob binding)
            Nothing -> pure False
          let run = if settled then id else jobRecordWritable inst sid
          run $
            -- Supported ABI is LP64; never silently narrow a persistent scalar id.
            if sizeOf (undefined :: CULong) /= sizeOf (undefined :: Word64)
              then pure ckrGeneralError
              else do
                -- The binding's submit-time live effect rides the
                -- record, so whoever completes the job answers it.
                let mRep = (\(CULong w) -> fromIntegral w) <$> sabReport binding
                detached <- detachAsync view function (sabJob binding)
                  (DetachEffect mRep (sabFlip binding) (sabFlipRule binding))
                case detached of
                  Right pid -> do
                    poke pId (CULong pid)
                    removeStdAsyncBinding inst sid function
                    recordStdAsyncDetached inst sid function pid
                    pure ckrOk
                  -- GetID's listed codes carry no canceled: a settled
                  -- cancellation answers not-initialized (no operation
                  -- is active), while completion still reports the
                  -- verdict.
                  Left rv
                    | rv == rvOf CKR_FUNCTION_CANCELED ->
                        pure (rvOf CKR_OPERATION_NOT_INITIALIZED)
                    | otherwise -> pure rv

haskokiStdAsyncJoin
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong
  -> Ptr Word8 -> CULong -> IO CULong
haskokiStdAsyncJoin ctx h name pid output capacity =
  -- The (id, name) pair selects the job: a valid spelling of
  -- another entry point mismatches the saved name, so it
  -- answers arguments-bad instead of joining the family's live
  -- job (join's listed codes have no not-initialized, unlike
  -- the name-only GetID and Complete selectors).
  withStdAsyncFunction ctx h name $ \inst sid nameBytes family ->
   if maybe False ((nameBytes /=) . canonicalAsyncFunctionName) family
     then pure (rvOf CKR_ARGUMENTS_BAD)
     else joinRecordWritable inst sid $ withWriteLock inst id $ mask_ $ do
    bindings <- readIORef (siAsyncBindings inst)
    -- Any live binding occupies the target, not just the joined
    -- family's: completing the other job first would advance the
    -- session past the joined job's reservation and lose it.
    if any ((== sid) . fst) (Map.keys bindings)
      then pure (rvOf CKR_ARGUMENTS_BAD)
      else do
        views <- readIORef (siAsyncViews inst)
        case Map.lookup sid views of
          Nothing -> pure ckrGeneralError
          Just view -> do
            joined <- joinAsync view family (fromIntegral pid) (fromIntegral capacity)
            case joined of
             Left rv -> pure (joinPublicCode rv)
             -- A name without a job family matches no record, so a
             -- join under it never gets here.
             Right job | Just function <- family -> (do
              -- Reread after the worker: installation itself may fail. A
              -- failed handoff must not leave an untracked live attachment.
              -- The record's submit-time live effect (if any) belongs
              -- to the fresh binding, so whoever completes the job
              -- answers it. A vanished record means there is no
              -- completion to apply it to, so a miss reads as none.
              (mRep, flip_, mRule) <- case acDetach view of
                Nothing -> pure (Nothing, False, Nothing)
                Just dc -> do
                  eJobs <- storeLoadJobs (dcStore dc)
                  case eJobs of
                    Left _ -> pure (Nothing, False, Nothing)
                    Right jobs ->
                      case [rec | rec <- jobs, jrPersistentId rec == fromIntegral pid] of
                        (rec : _) -> pure (CULong . fromIntegral <$> jrReport rec, jrFlip rec, jrFlipRule rec)
                        [] -> pure (Nothing, False, Nothing)
              -- Atomic like the submit install: a stale
              -- write-back drops a sibling binding or effect.
              atomicModifyIORef' (siAsyncBindings inst) $ \current ->
                (Map.insert (sid, function)
                  (StdAsyncBinding function job output (fromIntegral capacity) mRep flip_ mRule) current, ())
              pure ckrOk) `onException` cancelLiveJob view job
             Right job -> ckrGeneralError <$ cancelLiveJob view job
