{- | The async jobs of one session: submit, poll, complete, cancel,
detach and join over the 'Haskoki.Runtime.Async' table.

Standard keeps one 'AsyncCtx' for each open session and runs every
function here under the C state lock. The table, the backend and the
detach state belong to the instance; the context owns only the set of
its live jobs. A job that left the set (completed, canceled, detached)
answers @CKR_ARGUMENTS_BAD@.

A result lands in the pinned @CK_ASYNC_DATA@ layout (offsets in
@tests\/c\/layout_320.c@). A pending job leaves the struct unchanged; a
null @pValue@ with a ready job only reports the needed length.

With detach state ('acDetach') a job can move into the store under a
persistent id ('detachAsync') and come back as a fresh live job
('joinAsync'), in another session or another process.
-}
{-# LANGUAGE OverloadedStrings #-}

module Haskoki.FFI.Async
  ( AsyncCtx (..)
  , AsyncData
  , newAsyncCtx
  , liveAsyncJobs
  , submitAsync
  , pollAsync
  , completeAsync
  , cancelAsync
  , abandonAsync
  , detachAsync
  , joinAsync
  , readAsyncFunctionName
  , matchAsyncFunctionFamily
  , canonicalAsyncFunctionName
  , pokeCompletion
  , pokeNeed
  ) where

import Control.Exception (mask_)
import Control.Monad (forM_)
import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import Data.ByteString.Unsafe (unsafeUseAsCString)
import Data.IORef (IORef, atomicModifyIORef', newIORef, readIORef)
import qualified Data.Map.Strict as Map
import Data.Set (Set)
import qualified Data.Set as Set
import Data.Word (Word8, Word64)
import Foreign.C.Types (CULong (..))
import Foreign.Marshal.Utils (copyBytes)
import Foreign.Ptr (Ptr, castPtr, nullPtr, plusPtr)
import Foreign.Storable (peekByteOff, poke)

import Haskoki.CallWork (checkedCallWork)
import Haskoki.Engine.Backend (BackendEnv, KeyMaterial (..))
import Haskoki.Engine.Driver (KeyResolver, drainReleases, runEffect)
import Haskoki.Engine.OpenSSL4 (OpenSSL4)
import Haskoki.FFI.Guards (guarded, rvOf)
import Haskoki.Model (Model (..), tokenProtected)
import Haskoki.Operation.KeyManagement (keyBytesOf)
import Haskoki.Outcome (PlanResult (..))
import Haskoki.Output (maxOutputBytes)
import Haskoki.Request
  ( FunctionId (..)
  , OutputIntent (..)
  , OutputRegion (..)
  , Request (..)
  )
import Haskoki.Runtime.Async
  ( AsyncTable
  , AsyncWork (..)
  , CancelOutcome (..)
  , CompleteOutcome (..)
  , Completion (..)
  , Delivery (..)
  , EffectRunner
  , JobFunction (..)
  , JobRequest (..)
  , PollOutcome (..)
  , StartDeny (..)
  , TerminalState (..)
  , asyncTableId
  , cancelJob
  , completeJob
  , decodeCompletion
  , jobFunctionOf
  , jobReadyNeed
  , pollJob
  , startJob
  )
import Haskoki.Runtime.Detached
  ( DetachCtx
  , DetachEffect (..)
  , DetachOutcome (..)
  , JoinOutcome (..)
  , JoinRequest (..)
  , JoinedComplete (..)
  , cancelJoined
  , claimSettledCancel
  , completeJoined
  , detachCode
  , detachJob
  , detachSlot
  , inspectReverse
  , joinCode
  , joinJob
  , pollJoined
  , relinquishActive
  )
import Haskoki.Runtime.Lifecycle (Env, envRules, snapshotModel)
import Haskoki.Runtime.Storage (StoreError (..))
import Haskoki.Transition (planCall)
import Haskoki.Types
  ( ExternalHandle (..)
  , JobId (..)
  , Pkcs11Version (..)
  , ReturnCode (..)
  , SessionId (..)
  )

-- | What the async calls of one session work on. Only 'acLive', the
-- jobs that the session can still poll, complete or cancel, belongs to
-- it; 'acDetach' is there exactly when the token has a store.
data AsyncCtx = AsyncCtx
  { acEnv :: !Env
  , acBackend :: !(BackendEnv OpenSSL4)
  , acSession :: !SessionId
  , acTable :: !AsyncTable
  , acLive :: !(IORef (Set JobId))
  , acDetach :: !(Maybe DetachCtx)
  }

newAsyncCtx
  :: Env -> BackendEnv OpenSSL4 -> SessionId -> AsyncTable -> Maybe DetachCtx
  -> IO AsyncCtx
newAsyncCtx env be sid table detach = do
  live <- newIORef Set.empty
  pure (AsyncCtx env be sid table live detach)

-- | The @CK_ASYNC_DATA@ shape, manipulated by pinned offsets.
data AsyncData

-- | The attached-format result version poked on delivery.
asyncVersion :: Word64
asyncVersion = 1

-- | The live jobs of a session.
liveAsyncJobs :: AsyncCtx -> IO (Set JobId)
liveAsyncJobs c = readIORef (acLive c)

admitLive, retireLive :: AsyncCtx -> JobId -> IO ()
admitLive c jid = atomicModifyIORef' (acLive c) (\live -> (Set.insert jid live, ()))
retireLive c jid = atomicModifyIORef' (acLive c) (\live -> (Set.delete jid live, ()))

-- | Run a step on a live job; any other job id is a bad argument.
withLiveJob :: AsyncCtx -> JobId -> IO CULong -> IO CULong
withLiveJob c jid step = guarded $ do
  live <- liveAsyncJobs c
  if Set.member jid live then step else pure (rvOf CKR_ARGUMENTS_BAD)

-- ---------------------------------------------------------------------------
-- Function names
-- ---------------------------------------------------------------------------

-- | Read one public byte-job selector: at most 32 bytes, stopping
-- at the first NUL. Structural guards validate the pointer.
readAsyncFunctionName :: Ptr Word8 -> IO (Either ReturnCode ByteString)
readAsyncFunctionName ptr = go 0 []
  where
    go :: Int -> [Word8] -> IO (Either ReturnCode ByteString)
    go offset bytes
      | offset >= 32 = pure (Left CKR_ARGUMENTS_BAD)
      | otherwise = do
          byte <- peekByteOff ptr offset
          if byte == 0
            then pure (Right (BS.pack (reverse bytes)))
            else go (offset + 1) (byte : bytes)

-- | Match a selector to its async-capable family: every
-- single-function spelling of the four families selects its
-- family; anything else is not a function name.
matchAsyncFunctionFamily :: ByteString -> Either ReturnCode JobFunction
matchAsyncFunctionFamily name = case name of
  "C_Sign" -> Right JobSign
  "C_SignInit" -> Right JobSign
  "C_SignUpdate" -> Right JobSign
  "C_SignFinal" -> Right JobSign
  "C_SignRecover" -> Right JobSign
  "C_SignRecoverInit" -> Right JobSign
  "C_Digest" -> Right JobDigest
  "C_DigestInit" -> Right JobDigest
  "C_DigestUpdate" -> Right JobDigest
  "C_DigestFinal" -> Right JobDigest
  "C_DigestKey" -> Right JobDigest
  "C_GenerateKey" -> Right JobGenKey
  "C_GenerateKeyPair" -> Right JobGenKeyPair
  _ -> Left CKR_ARGUMENTS_BAD

-- | The canonical spelling of a family: the one-shot call async
-- bindings represent (multipart runs synchronously, joins inherit
-- the one-shot job). Name-selected calls ('C_AsyncGetID',
-- 'C_AsyncComplete') match it exactly; other spellings of the
-- family are valid but idle (#111 follow-up).
canonicalAsyncFunctionName :: JobFunction -> ByteString
canonicalAsyncFunctionName JobSign = "C_Sign"
canonicalAsyncFunctionName JobDigest = "C_Digest"
canonicalAsyncFunctionName JobGenKey = "C_GenerateKey"
canonicalAsyncFunctionName JobGenKeyPair = "C_GenerateKeyPair"

-- ---------------------------------------------------------------------------
-- Struct sink (pinned CK_ASYNC_DATA offsets, see tests/c/layout_320.c)
-- ---------------------------------------------------------------------------

offVersion, offValue, offValueLen, offObject, offObject2 :: Int
offVersion = 0
offValue = 8
offValueLen = 16
offObject = 24
offObject2 = 32

peekValuePtr :: Ptr AsyncData -> IO (Ptr Word8)
peekValuePtr pS = peekByteOff pS offValue

peekValueCap :: Ptr AsyncData -> IO Word64
peekValueCap pS = do
  CULong n <- peekByteOff pS offValueLen
  pure n

-- | Poke a sizing answer: the length field only.
pokeNeed :: Ptr AsyncData -> Word64 -> IO ()
pokeNeed pS need =
  poke (castPtr pS `plusPtr` offValueLen :: Ptr CULong) (CULong need)

-- | Poke a completion into the struct. Byte payloads copy into the
-- caller's @pValue@ (which the caller sized); handles land in the
-- object fields with the value buffer untouched. Every field is
-- deterministic after a delivery.
pokeCompletion :: Ptr AsyncData -> Completion -> IO ()
pokeCompletion pS completion = do
  poke (castPtr pS `plusPtr` offVersion :: Ptr CULong)
    (CULong asyncVersion)
  case completion of
    CompBytes bs -> do
      pV <- peekValuePtr pS
      unsafeUseAsCString bs $ \src ->
        copyBytes pV (castPtr src) (BS.length bs)
      poke (castPtr pS `plusPtr` offValueLen :: Ptr CULong)
        (CULong (fromIntegral (BS.length bs)))
      poke (castPtr pS `plusPtr` offObject :: Ptr CULong) (CULong 0)
      poke (castPtr pS `plusPtr` offObject2 :: Ptr CULong) (CULong 0)
    CompOneHandle (ExternalHandle h) -> do
      poke (castPtr pS `plusPtr` offObject :: Ptr CULong)
        (CULong (fromIntegral h))
      poke (castPtr pS `plusPtr` offObject2 :: Ptr CULong) (CULong 0)
      poke (castPtr pS `plusPtr` offValueLen :: Ptr CULong) (CULong 0)
    CompTwoHandles (ExternalHandle h1) (ExternalHandle h2) -> do
      poke (castPtr pS `plusPtr` offObject :: Ptr CULong)
        (CULong (fromIntegral h1))
      poke (castPtr pS `plusPtr` offObject2 :: Ptr CULong)
        (CULong (fromIntegral h2))
      poke (castPtr pS `plusPtr` offValueLen :: Ptr CULong) (CULong 0)

-- ---------------------------------------------------------------------------
-- Jobs
-- ---------------------------------------------------------------------------

-- | Submit a job: a live job id, or the code of the refusal. The call
-- was planned already with the buffer of the caller; the job plans it
-- again with the largest one, because its result waits for a delivery.
-- Masked, so that a started job always ends in the live set.
submitAsync
  :: AsyncCtx -> JobFunction -> ByteString -> Word64 -> Int
  -> IO (Either CULong JobId)
submitAsync c jfunc input cap ticks = case byteFunction of
  Nothing -> pure (Left (rvOf CKR_ARGUMENTS_BAD))
  Just fid -> mask_ $ do
    m <- snapshotModel (acEnv c)
    let sid = acSession c
        req = Request Pkcs11_3_2 fid (Just sid) Nothing input
          [RegionBytes "async" (IntentBuffer maxOutputBytes)]
    case planCall (envRules (acEnv c)) m req of
      Execute res eff | Right work <- checkedCallWork sid res eff -> do
        started <- startJob (acTable c) JobRequest
          { jrSession = sid
          , jrFunction = jfunc
          , jrWork = WorkCall work
          , jrTicks = ticks
          , jrCapacity = cap
          }
        case started of
          Left deny -> pure (Left (rvOf (denyCode deny)))
          Right jid -> Right jid <$ admitLive c jid
      _ -> pure (Left (rvOf CKR_GENERAL_ERROR))
  where
    byteFunction = case jfunc of
      JobSign -> Just F_Sign
      JobDigest -> Just F_Digest
      _ -> Nothing

-- | The code of a refused submission.
denyCode :: StartDeny -> ReturnCode
denyCode StartSessionNotAsync = CKR_SESSION_ASYNC_NOT_SUPPORTED
denyCode StartOverCapacity = CKR_HOST_MEMORY
denyCode StartBadCapacity = CKR_ARGUMENTS_BAD
denyCode StartIncompatibleWork = CKR_ARGUMENTS_BAD

-- | The code of a job that ended.
termCode :: TerminalState -> ReturnCode
termCode (TermDelivered _) = CKR_OK
termCode TermCanceled = CKR_FUNCTION_CANCELED
termCode (TermFailed code _) = code

-- | Answer an ended job and retire it. A canceled job whose durable
-- mark is outstanding answers pending and stays live for the retry: a
-- close could still roll that cancellation back.
ended :: AsyncCtx -> JobId -> TerminalState -> Maybe StoreError -> IO CULong
ended _ _ TermCanceled (Just _) = pure (rvOf CKR_PENDING)
ended c jid t _ = rvOf (termCode t) <$ retireLive c jid

-- | Poll a job: pending while the schedule elapses, OK once ready, the
-- terminal code when this poll drives the failure.
pollAsync :: AsyncCtx -> JobFunction -> JobId -> IO CULong
pollAsync c jfunc jid = withLiveJob c jid $ do
  (out, merr) <- pollThrough c jfunc jid
  case out of
    PollPending _ -> pure (rvOf CKR_PENDING)
    PollReady -> pure (rvOf CKR_OK)
    PollTerminal t -> ended c jid t merr
    PollUnknown -> pure (rvOf CKR_ARGUMENTS_BAD)
    PollWrongFunction _ _ -> pure (rvOf CKR_ARGUMENTS_BAD)

-- | Complete a job into the struct of the caller. A ready job delivers
-- exactly once and retires; a short buffer reports the needed length
-- and keeps the job.
completeAsync :: AsyncCtx -> JobFunction -> JobId -> Ptr AsyncData -> IO CULong
completeAsync c jfunc jid pResult = withLiveJob c jid $ do
  pValue <- peekValuePtr pResult
  if pValue == nullPtr
    then probeComplete c pResult jid jfunc
    else do
      cap <- peekValueCap pResult
      (out, merr) <- completeThrough c jfunc jid Delivery
        { dCapacity = cap
        , dWrite = writeFrame pResult
        , dReportNeeded = pokeNeed pResult
        }
      case out of
        CompletePending _ -> pure (rvOf CKR_PENDING)
        CompleteDelivered _ -> rvOf CKR_OK <$ retireLive c jid
        CompleteAlready t -> ended c jid t merr
        CompleteUnknown -> pure (rvOf CKR_ARGUMENTS_BAD)
        CompleteWrongFunction _ _ -> pure (rvOf CKR_ARGUMENTS_BAD)
        CompleteShort _ -> pure (rvOf CKR_BUFFER_TOO_SMALL)

-- | The null-value probe: lock-free peeks only, so probing never
-- ticks the schedule or drives the effect. A mismatched poller
-- refuses typed; a ready bytes job reports its sizing with the
-- result held; anything else reports pending with the struct
-- untouched. No state changes on any probe path.
probeComplete :: AsyncCtx -> Ptr AsyncData -> JobId -> JobFunction -> IO CULong
probeComplete c pResult jid jfunc = do
  mFunc <- jobFunctionOf (acTable c) jid
  case mFunc of
    Just actual | actual /= jfunc -> pure (rvOf CKR_ARGUMENTS_BAD)
    _ -> do
      mNeed <- jobReadyNeed (acTable c) jid
      case mNeed of
        Nothing -> pure (rvOf CKR_PENDING)
        Just need -> do
          pokeNeed pResult need
          pure (rvOf CKR_OK)

-- | The frame writer: decode the canonical completion and poke the
-- struct. Undecodable frames (impossible from the runtime encoder)
-- report loudly through the export boundary.
writeFrame :: Ptr AsyncData -> ByteString -> IO ()
writeFrame pResult frame = case decodeCompletion frame of
  Nothing -> ioError (userError "async: undecodable completion frame")
  Just completion -> pokeCompletion pResult completion

-- | Cancel a job and retire it. A cancel that could not take effect (its
-- durable mark failed) keeps the job live for the retry and answers
-- cancel-failed.
cancelAsync :: AsyncCtx -> JobId -> IO CULong
cancelAsync c jid = withLiveJob c jid $ do
  out <- cancelThrough c jid
  case out of
    CancelOk -> rvOf CKR_OK <$ retireLive c jid
    CancelAlready t -> rvOf (termCode t) <$ retireLive c jid
    CancelUnknown -> pure (rvOf CKR_ARGUMENTS_BAD)
    CancelFailed -> pure (rvOf CKR_OPERATION_CANCEL_FAILED)

-- | Drop a live job because its session closes. The record of a joined
-- job goes back to idle first and is never written, so that a later
-- session can join it again (#97). When the unlock fails, the exception
-- reaches the close with the job still live, and the close can be
-- called again.
abandonAsync :: AsyncCtx -> JobId -> IO ()
abandonAsync c jid = mask_ $ do
  forM_ (acDetach c) $ \dc -> do
    let tid = asyncTableId (acTable c)
    mPid <- inspectReverse dc tid jid
    forM_ mPid $ \pid -> relinquishActive dc pid tid jid
  _ <- cancelJob (acTable c) jid
  retireLive c jid

-- | Move a live job into the store under a persistent id, with the live
-- effect of its submission for whoever completes it. On a refusal the
-- job stays live. Without a store the job cannot be kept.
detachAsync
  :: AsyncCtx -> JobFunction -> JobId -> DetachEffect -> IO (Either CULong Word64)
detachAsync c jfunc jid effect = do
  live <- liveAsyncJobs c
  case acDetach c of
    _ | Set.notMember jid live -> pure (Left (rvOf CKR_ARGUMENTS_BAD))
    Nothing -> pure (Left (rvOf CKR_STATE_UNSAVEABLE))
    Just dc -> mask_ $ do
      out <- detachJob dc (acTable c) jid jfunc effect
      case out of
        DetachOk pid -> Right pid <$ retireLive c jid
        other -> pure (Left (rvOf (detachCode other)))

-- | Join a persistent id as a fresh live job, or the code of the
-- refusal. Masked, so that a committed join always ends in the live set.
joinAsync
  :: AsyncCtx -> JobFunction -> Word64 -> Word64 -> IO (Either CULong JobId)
joinAsync c jfunc pid cap = case acDetach c of
  Nothing -> pure (Left (rvOf CKR_GENERAL_ERROR))
  Just dc -> mask_ $ do
    out <- joinJob dc (acEnv c) (acTable c) JoinRequest
      { jqPid = pid
      , jqFunction = jfunc
      , jqSession = acSession c
      , jqCapacity = cap
      }
    case out of
      JoinOk jid -> Right jid <$ admitLive c jid
      other -> pure (Left (rvOf (joinCode other)))

-- | The production effect runner over the context backend. Keys
-- resolve against a fresh model snapshot at drive time, so a key
-- destroyed after submission fails the drive with a coded refusal
-- instead of signing with stale material (digest jobs need no key
-- material and resolve nothing).
runAsyncEffect :: AsyncCtx -> EffectRunner
runAsyncEffect c fx = do
  m <- snapshotModel (acEnv c)
  runEffect (acBackend c) (asyncResolver m) fx

-- | Resolve key material from a model snapshot (mirrors the
-- Standard surface's 'stdResolver'; this module cannot import it).
asyncResolver :: Model -> KeyResolver
asyncResolver m oid = KeyBytes <$> (keyBytesOf =<< Map.lookup oid (mObjects m))

-- ---------------------------------------------------------------------------
-- Detach routing: joined jobs resolve their durable records
-- ---------------------------------------------------------------------------

-- | Complete through the detach wrapper when the context has detach
-- state, else straight through the attached path, with the
-- durable-mark error when the mark failed. A durable-mark error cannot
-- change the delivery verdict (the bytes already landed); a locally-canceled
-- job holds its attachment and claim for the next completion, anything
-- else is terminal in memory either way.
completeThrough :: AsyncCtx -> JobFunction -> JobId -> Delivery -> IO (CompleteOutcome, Maybe StoreError)
completeThrough c jfunc jid del = case acDetach c of
  Nothing -> (, Nothing) <$> completeJob (acEnv c) (acTable c) jfunc jid del drain
  Just dc -> toPair <$> completeJoined dc (acEnv c) (acTable c) jfunc jid del drain
  where
    drain rel = drainReleases (acBackend c) [rel]
    toPair jc = (jcOutcome jc, jcMarkError jc)

-- | Cancel through the detach wrapper when the context has detach
-- state, else straight through the attached path. A joined job
-- whose durable mark the cancel needs preflights writability: a
-- write-protected token refuses upfront with nothing touched, so
-- the retry refuses again instead of running against a locally
-- dead job. A mark that fails anyway (the protection raced the
-- cancel, or the store errored) fails the cancel too: success
-- must never cover a durable row that stayed live. A cancel that
-- already settled needs no writability: it reuses its verdict
-- instead of writing, so it bypasses the gate.
cancelThrough :: AsyncCtx -> JobId -> IO CancelOutcome
cancelThrough c jid = case acDetach c of
  Nothing -> cancelJob (acTable c) jid
  Just dc -> do
    mPid <- inspectReverse dc (asyncTableId (acTable c)) jid
    case mPid of
      Nothing -> cancelJob (acTable c) jid
      Just _ -> do
        settled <- claimSettledCancel dc (acTable c) jid
        m <- snapshotModel (acEnv c)
        if tokenProtected m (detachSlot dc) && not settled
          then pure CancelFailed
          else do
            (out, merr) <- cancelJoined dc (acTable c) jid
            pure $ case (out, merr) of
              (CancelUnknown, _) -> CancelUnknown
              (_, Nothing) -> out
              _ -> CancelFailed

-- | Poll through the detach wrapper when the context has detach
-- state, else straight through the attached path. A durable-mark
-- error cannot change the poll verdict; a locally-canceled job
-- holds its attachment and claim for the next poll, anything
-- else is terminal in memory either way.
pollThrough :: AsyncCtx -> JobFunction -> JobId -> IO (PollOutcome, Maybe StoreError)
pollThrough c jfunc jid = case acDetach c of
  Nothing -> (, Nothing) <$> pollJob (runAsyncEffect c) (acEnv c) (acTable c) jfunc jid
  Just dc -> pollJoined dc (runAsyncEffect c) (acEnv c) (acTable c) jfunc jid
