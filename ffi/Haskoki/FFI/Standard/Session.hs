{- | Standard surface: slots, sessions, info, liveness, login.

Split from 'Haskoki.FFI.Standard'; behaviour unchanged.
-}
{-# LANGUAGE ForeignFunctionInterface #-}
{-# LANGUAGE OverloadedStrings #-}

module Haskoki.FFI.Standard.Session
  ( SessionOpenPoint (..)
  , haskokiStdGetOperationState
  , haskokiStdGetSessionInfo
  , haskokiStdGetSessionInfoWithAsync
  , haskokiStdGetSlotFlags
  , haskokiStdGetSlotList
  , haskokiStdLogin
  , haskokiStdLoginUser
  , haskokiStdLogout
  , haskokiStdOpenSession
  , haskokiStdOpenSessionWithAsync
  , haskokiStdOpenSessionWithNotify
  , haskokiStdOpenSessionWithNotifyWith
  , haskokiStdOpenSessionWithNotifyWithKey
  , haskokiStdSessionCancel
  , haskokiStdSetOperationState
  , haskokiStdSlotPresent
  , haskokiStdTerminateOperation
  , haskokiStdTokenLabel
  , haskokiStdTokenLive
  , haskokiStdTokenPolicy
  , haskokiStdTokenSerial
  , haskokiStdTokenUserInit
  , registerSessionNotify
  , decodeOperationCode
  ) where

import Control.Exception
  ( bracketOnError
  , evaluate
  , finally
  , mask_
  , onException
  )
import Control.Monad ( forM, forM_, when)
import Data.Bits ( (.&.))
import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import qualified Data.ByteString.Char8 as BC8
import Data.Char (ord)
import Data.IORef ( atomicModifyIORef', newIORef, readIORef, writeIORef)
import qualified Data.Map.Strict as Map
import Data.Maybe ( fromMaybe, isJust, mapMaybe)
import qualified Data.Set as Set
import Data.Word ( Word64, Word8)
import Foreign.C.Types ( CULong (..))
import Foreign.Ptr (FunPtr, Ptr, castPtr, nullFunPtr, nullPtr)
import Foreign.StablePtr
  ( StablePtr
  , newStablePtr
  )
import Foreign.Marshal.Array (pokeArray)
import Foreign.Marshal.Alloc (alloca)
import Foreign.Marshal.Utils (copyBytes)
import Foreign.Storable ( peek, poke)

import Haskoki.Engine.Backend
  ( DigestAlg (..)
  , MacSpec (..)
  , CryptoBackend (..)
  , EngineResult (..)
  , KeyMaterial (..)
  )
import Haskoki.Engine.Driver ( digestAlgFor)
import Haskoki.Engine.OpenSSL4 ( digestExport, digestImport)
import Haskoki.FFI.Async
  ( AsyncCtx (..)
  , registerBorrowedCtx
  , releaseBorrowedView
  )
import Haskoki.FFI.Notify
import Haskoki.Runtime.Catalog ( tokenSerial)
import Haskoki.Runtime.SlotEvents
  ( SlotSnapshot (..), snapshotSlots)
import Haskoki.Model
  ( Model (..)
  , ObjectState (..)
  , SessionState (..)
  , lookupSession
  , Switches (..)
  , liveRules
  , tokenProtected
  , tokenSwitches
  , sessionsOnSlot
  )
import Haskoki.Snapshot
  ( PendingStream (..)
  , SaveTarget (..)
  , SnapshotQuotas (..)
  , attachStream
  , defaultQuotas
  , KeyMac
  , keyMaterial
  , restoreCode
  , restoreKeysFor
  , restoreStreaming
  , saveCode
  , saveStreaming
  , sealSnapshot
  , unsealSnapshot
  )
import Haskoki.Object ( resolveHandle)
import Haskoki.Operation
  ( dualOf
  , commonKey
  , commonMech
  , DigestStream (..)
  , DualState (..)
  , activeDigest
  , activeSlots
  , commonOf
  , emptySessionOps
  , hasDual
  , liveResourceOf
  , lookupSingle
  , streamOf
  )
import Haskoki.Operation.Codec ( encodeCancelInput)
import Haskoki.Outcome
  ( DeltaOp (..)
  , PlanResult (..)
  , PreparedCommit (..)
  , Rejection (..)
  , ResourceRelease (..)
  , StateDelta (..)
  )
import Haskoki.Registry
  ( Operation (..)
  , lookupBehavior
  )
import Haskoki.Request
  ( FunctionId (..)
  , Request (..)
  )
import Haskoki.Rules (Rules (..))
import Haskoki.Runtime.Async
  ( JobFunction (..)
  , enableAsyncSession
  , isAsyncSession
  )
import Haskoki.Runtime.Detached ( detachSlot)
import Haskoki.Runtime.Lifecycle
  ( envRules
  , snapshotModel
  , snapshotPresence
  )
import Haskoki.Session
  ( SessionLogin (..)
  )
import Haskoki.Transition ( planCall)
import Haskoki.Types
  ( EngineResourceId
  , ExternalHandle (..)
  , Pkcs11Version (..)
  , ReturnCode (..)
  , SessionId (..)
  , SlotId (..)
  , padLabel32
  )


import Haskoki.FFI.Standard.Instance
import Haskoki.FFI.Standard.Crypto
import Haskoki.FFI.Standard.Provision
import Haskoki.FFI.Standard.Pure
import Haskoki.FFI.Standard.Publish

-- ---------------------------------------------------------------------------
-- slot list, sessions, session info, token liveness
-- ---------------------------------------------------------------------------

foreign export ccall "haskoki_std_get_slot_flags" haskokiStdGetSlotFlags
  :: StablePtr StdInstance -> CULong -> Ptr CULong -> IO CULong
foreign export ccall "haskoki_std_get_slot_list" haskokiStdGetSlotList
  :: StablePtr StdInstance -> Word8 -> Ptr CULong -> Ptr CULong -> IO CULong
foreign export ccall "haskoki_std_open_session" haskokiStdOpenSessionWithNotify
  :: StablePtr StdInstance -> CULong -> CULong -> CULong
  -> Ptr () -> FunPtr NativeNotify -> Ptr CULong -> IO CULong
foreign export ccall "haskoki_std_session_cancel" haskokiStdSessionCancel
  :: StablePtr StdInstance -> CULong -> CULong -> IO CULong
foreign export ccall "haskoki_std_terminate_operation" haskokiStdTerminateOperation
  :: StablePtr StdInstance -> CULong -> CULong -> IO CULong
foreign export ccall "haskoki_std_get_operation_state" haskokiStdGetOperationState
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> Ptr CULong -> IO CULong
foreign export ccall "haskoki_std_set_operation_state" haskokiStdSetOperationState
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> CULong -> CULong
  -> IO CULong
foreign export ccall "haskoki_std_get_session_info" haskokiStdGetSessionInfoWithAsync
  :: StablePtr StdInstance -> CULong
  -> Ptr CULong -> Ptr CULong -> Ptr CULong -> Ptr CULong
  -> Ptr CULong -> IO CULong
foreign export ccall "haskoki_std_token_live" haskokiStdTokenLive
  :: StablePtr StdInstance -> CULong
  -> Ptr CULong -> Ptr CULong -> Ptr CULong
  -> Ptr CULong -> Ptr CULong -> Ptr CULong -> IO CULong
foreign export ccall "haskoki_std_token_policy" haskokiStdTokenPolicy
  :: StablePtr StdInstance -> CULong
  -> Ptr CULong -> Ptr CULong -> Ptr CULong
  -> Ptr CULong -> Ptr CULong -> Ptr CULong -> IO CULong




-- | Ascending configured slots, optionally filtered by current serving presence.
-- Queries and short buffers publish only the count; no query acknowledges flags.
haskokiStdGetSlotList
  :: StablePtr StdInstance -> Word8 -> Ptr CULong -> Ptr CULong -> IO CULong
haskokiStdGetSlotList ctx tokenPresent pSlotList pCount =
  withLiveStdCtx ctx $ \inst ->
    if pCount == nullPtr
      then pure ckrArgsBad
      else do
        slots <- snapshotSlots (siSlots inst)
        let outIds = [fromIntegral (unSlotId (ssSlotId entry))
                     | entry <- slots, tokenPresent == 0 || ssPresent entry]
            want = fromIntegral (length outIds) :: CULong
        if pSlotList == nullPtr
          then poke pCount want >> pure ckrOk
          else do
            cap <- peek pCount
            if cap < want
              then poke pCount want >> pure ckrBufferTooSmall
              else do
                pokeArray pSlotList outIds
                poke pCount want
                pure ckrOk

-- | A configured empty slot is valid: TOKEN_PRESENT=1, REMOVABLE_DEVICE=2,
-- HW_SLOT clear. Slot validity precedes null output; refusals write nothing.
haskokiStdGetSlotFlags :: StablePtr StdInstance -> CULong -> Ptr CULong -> IO CULong
haskokiStdGetSlotFlags ctx native pFlags = withLiveStdCtx ctx $ \inst -> do
  slots <- snapshotSlots (siSlots inst)
  case slotSnapshot slots native of
    Left rv -> pure rv
    Right entry
      | pFlags == nullPtr -> pure ckrArgsBad
      | otherwise -> do
          poke pFlags ((if ssPresent entry then 1 else 0) + (if ssRemovable entry then 2 else 0))
          pure ckrOk

-- | Open a session on a seated slot (unseated slots refuse with
-- @SLOT_ID_INVALID@), read-only flag from the caller (the C side
-- owns @CKF_*@ spellings and enforces the serial mark). The new
-- handle allocates deterministically from the model counter.
haskokiStdOpenSession
  :: StablePtr StdInstance -> CULong -> CULong -> Ptr CULong -> IO CULong
haskokiStdOpenSession ctx slot ro = haskokiStdOpenSessionWithAsync ctx slot ro 0

-- | Existing proof wrapper: no callback, regardless of explicit async intent.
haskokiStdOpenSessionWithAsync
  :: StablePtr StdInstance -> CULong -> CULong -> CULong
  -> Ptr CULong -> IO CULong
haskokiStdOpenSessionWithAsync ctx slot ro async =
  haskokiStdOpenSessionWithNotify ctx slot ro async nullPtr nullFunPtr

-- | Each association borrows its pointers for exactly the model session's
-- lifetime. Serving callers serialize map access with the C state lock.
registerSessionNotify :: StdInstance -> SessionId -> SessionNotify -> IO ()
registerSessionNotify inst sid notification = do
  current <- readIORef (siNotify inst)
  updated <- evaluate (Map.insert sid notification current)
  writeIORef (siNotify inst) updated


data SessionOpenPoint
  = BeforeModelAdmission | AfterModelAdmission
  | BeforeNotifyRegistration | AfterNotifyRegistration
  | BeforeBorrowedViewInstall | AfterBorrowedViewInstall
  deriving (Eq, Show)

haskokiStdOpenSessionWithNotify
  :: StablePtr StdInstance -> CULong -> CULong -> CULong
  -> Ptr () -> FunPtr NativeNotify -> Ptr CULong -> IO CULong
haskokiStdOpenSessionWithNotify = haskokiStdOpenSessionWithNotifyWith (const (pure ()))

haskokiStdOpenSessionWithNotifyWith
  :: (SessionOpenPoint -> IO ()) -> StablePtr StdInstance -> CULong -> CULong -> CULong
  -> Ptr () -> FunPtr NativeNotify -> Ptr CULong -> IO CULong
haskokiStdOpenSessionWithNotifyWith observe =
  haskokiStdOpenSessionWithNotifyWithKey (\point _key -> observe point)

-- | TEST-ONLY key-carrying seam over the same open: the observer
-- also receives the borrowed view's key at the two view-install
-- points ('Just' there, 'Nothing' elsewhere), so a test can hold
-- the view's entry across the rollback the seam injects. The
-- plain seam above ignores the key and behaves identically.
--
-- A blank token has no session, so no login and no object: "C_InitToken
-- needs to be called before any other token related operations can be
-- completed" (PKCS#11 v3.2 section 5.1.3).
haskokiStdOpenSessionWithNotifyWithKey
  :: (SessionOpenPoint -> Maybe (StablePtr AsyncCtx) -> IO ())
  -> StablePtr StdInstance -> CULong -> CULong -> CULong
  -> Ptr () -> FunPtr NativeNotify -> Ptr CULong -> IO CULong
haskokiStdOpenSessionWithNotifyWithKey observe ctx slot (CULong ro) (CULong async) application callback phSession =
  withLiveStdCtx ctx $ \inst ->
    if phSession == nullPtr
      then pure ckrArgsBad
      else firstUnderLock inst $ do
        (m0, slots) <- snapshotPresence (siEnv inst) (siSlots inst)
        case tokenSlot slots slot of
          Left rv -> pure rv
          Right slotId -> refuseBlank inst slotId $ do
            let sid = SessionId (mNextSession m0)
                req = Request Pkcs11_3_2 F_OpenSession Nothing Nothing
                  (BC8.pack ("slot=" ++ show slot ++ if ro == 0 then ",rw" else ",ro")) []
            case planCall (envRules (siEnv inst)) m0 req of
              Immediate pc
                | pcCode pc == CKR_OK -> mask_ $ do
                    live <- newIORef Set.empty
                    -- The session borrows its own slot's token view
                    -- (#124); without one the session stays
                    -- attached-only, as non-home sessions did before.
                    let detached = case Map.lookup (slotTokenId inst slotId) (siDetach inst) of
                          Just dc | detachSlot dc == slotId -> Just dc
                          _ -> Nothing
                        rollbackModel = do
                          m <- snapshotModel (siEnv inst)
                          case lookupSession m sid of
                            Nothing -> pure ()
                            Just _ -> case planCall (envRules (siEnv inst)) m
                                (Request Pkcs11_3_2 F_CloseSession (Just sid) Nothing BS.empty []) of
                              Immediate close -> do
                                pr <- publishCommit inst close
                                either (ioError . userError . show) pure pr
                              _ -> ioError (userError "session rollback refused")
                        rollback = finishAll
                          [ retireSessionNotify inst sid
                          , atomicModifyIORef' (siAsyncViews inst) (\views -> (Map.delete sid views, ()))
                          , rollbackModel
                          ]
                    -- The bracket owns the StablePtr until successful output.
                    -- Rollback only removes its map entry; it never frees twice.
                    -- The view registers borrowed (admit-only, no teardown
                    -- authority) with its allocation, before it can escape;
                    -- every error path retires before it frees, and defers
                    -- the free behind the entry's borrow count, so a recycled
                    -- index never carries a stale entry into its next owner.
                    bracketOnError
                      (do view <- newStablePtr (AsyncCtx (siEnv inst) (siBackend inst)
                                sid (siAsyncTable inst) live detached)
                          registerBorrowedCtx view (siAsyncTable inst)
                          pure view)
                      releaseBorrowedView $ \view ->
                      (do
                        views <- readIORef (siAsyncViews inst)
                        installed <- evaluate (Map.insert sid view views)
                        observe BeforeModelAdmission Nothing
                        pr <- publishCommit inst pc
                        either (ioError . userError . show) pure pr
                        observe AfterModelAdmission Nothing
                        observe BeforeNotifyRegistration Nothing
                        registerSessionNotify inst sid (SessionNotify callback application)
                        observe AfterNotifyRegistration Nothing
                        observe BeforeBorrowedViewInstall (Just view)
                        writeIORef (siAsyncViews inst) installed
                        observe AfterBorrowedViewInstall (Just view)
                        -- No interruptible/test hook remains after async enable.
                        when (async /= 0) (enableAsyncSession (siAsyncTable inst) sid)
                        poke phSession (CULong (fromIntegral (unSessionId sid)))
                        pure ckrOk) `onException` rollback
                | otherwise -> do
                    pr <- publishCommit inst pc
                    pure $ either (const ckrGeneralError) (const (stdRvOf (pcCode pc))) pr
              Reject rej -> do
                publishRejection inst rej
                pure (stdRvOf (rejCode rej))
              Execute _ _ -> pure ckrGeneralError
  where
    firstUnderLock inst act = do
      m <- snapshotModel (siEnv inst)
      if null (sessionsOnSlot m (SlotId (fromIntegral slot)))
        then withWriteLock inst id (act `finally` syncSessionMarks inst)
        else act



haskokiStdSessionCancel
  :: StablePtr StdInstance -> CULong -> CULong -> IO CULong
haskokiStdSessionCancel ctx (CULong h) (CULong flags) =
  withStdCtx ctx $ \inst -> do
    m0 <- snapshotModel (siEnv inst)
    let sid = SessionId (fromIntegral h)
        req = Request Pkcs11_3_2 F_SessionCancel (Just sid)
          -- CK_FLAGS is wider than the planner's mask. No bit above 31
          -- names an operation, so those are dropped like other unknown
          -- bits, without disturbing the low ones.
          Nothing (encodeCancelInput (fromIntegral (flags .&. 0xFFFFFFFF))) []
    case planCall (envRules (siEnv inst)) m0 req of
      Immediate pc -> do
        -- CKF_DIGEST is 0x400 in the pinned header. Detached records
        -- resolve before the live binding: a failed durable write
        -- refuses the cancel with nothing else touched (#97).
        -- CKF_SIGN is 0x800; sign jobs are attached-only (#123),
        -- so only the live binding cancels, never a record. A live
        -- binding whose cancel could not take effect (its durable
        -- mark failed) refuses the same way: the op stays active
        -- and the retry re-drives the mark.
        dRv <- if pcCode pc == CKR_OK && flags .&. 0x400 /= 0
          then cancelStdAsyncDetached inst sid JobDigest
          else pure ckrOk
        bRv <- if dRv /= ckrOk
          then pure dRv
          else if pcCode pc == CKR_OK && flags .&. 0x400 /= 0
            then cancelStdAsyncBinding inst sid JobDigest
            else pure ckrOk
        sRv <- if bRv /= ckrOk
          then pure bRv
          else if pcCode pc == CKR_OK && flags .&. 0x800 /= 0
            then cancelStdAsyncBinding inst sid JobSign
            else pure ckrOk
        if sRv /= ckrOk
          then pure sRv
          else do
            pr <- publishCommit inst pc
            case pr of
              Left fault -> pure (faultRv fault)
              Right ()
                | pcCode pc == CKR_OK -> do
                    -- CKF_FIND_OBJECTS is 0x40 in the pinned header.
                    when (flags .&. 0x40 /= 0) $
                      clearCursor inst sid
                    mPost <- snapshotModel (siEnv inst)
                    usdtFlushAbandoned inst m0 mPost sid
                    pure ckrOk
                | otherwise -> pure (stdRvOf (pcCode pc))
      Reject rej -> do
        publishRejection inst rej
        pure (stdRvOf (rejCode rej))
      Execute _ _ -> pure ckrGeneralError

-- | An Init call with a NULL mechanism: end that function's active
-- operation, leaving every other one. With none active this is OK.
haskokiStdTerminateOperation
  :: StablePtr StdInstance -> CULong -> CULong -> IO CULong
haskokiStdTerminateOperation ctx (CULong h) (CULong code) =
  withStdCtx ctx $ \inst -> case decodeOperationCode (fromIntegral code) of
    Nothing -> pure ckrGeneralError
    Just op -> terminateOperation inst (SessionId (fromIntegral h)) op


-- | Operation codes mirrored from @HSK_OP_*@ (cbits/stdsurf_internal.h,
-- the single authority for the values).
hskOpDigest, hskOpSign, hskOpVerify, hskOpEncrypt, hskOpDecrypt :: Word64
hskOpDigest = 0
hskOpSign = 1
hskOpVerify = 2
hskOpEncrypt = 3
hskOpDecrypt = 4
hskOpSignRecover, hskOpVerifyRecover :: Word64
hskOpSignRecover = 5
hskOpVerifyRecover = 6
hskOpMessageEncrypt, hskOpMessageDecrypt, hskOpMessageSign, hskOpMessageVerify :: Word64
hskOpMessageEncrypt = 7
hskOpMessageDecrypt = 8
hskOpMessageSign = 9
hskOpMessageVerify = 10

decodeOperationCode :: Word64 -> Maybe Operation
decodeOperationCode code = lookup code
  [ (hskOpDigest, OpDigest)
  , (hskOpSign, OpSign)
  , (hskOpVerify, OpVerify)
  , (hskOpEncrypt, OpEncrypt)
  , (hskOpDecrypt, OpDecrypt)
  , (hskOpSignRecover, OpSignRecover)
  , (hskOpVerifyRecover, OpVerifyRecover)
  , (hskOpMessageEncrypt, OpMessageEncrypt)
  , (hskOpMessageDecrypt, OpMessageDecrypt)
  , (hskOpMessageSign, OpMessageSign)
  , (hskOpMessageVerify, OpMessageVerify)
  ]

-- | C_GetOperationState under the two-call length convention. The
-- session's operations are not touched.
haskokiStdGetOperationState
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> Ptr CULong -> IO CULong
haskokiStdGetOperationState ctx h pOut pLen =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid ->
    withStdAsyncIdle inst sid $ do
      m <- snapshotModel (siEnv inst)
      case lookupSession m sid of
        Nothing -> pure (stdRvOf CKR_SESSION_HANDLE_INVALID)
        Just st -> saveSessionOps inst m st >>= \case
          Left code -> pure (stdRvOf code)
          Right blob -> do
            let need = fromIntegral (BS.length blob)
            if pOut == nullPtr
              then poke pLen need >> pure ckrOk
              else do
                cap <- peek pLen
                poke pLen need
                if cap < need
                  then pure ckrBufferTooSmall
                  else BS.useAsCStringLen blob $ \(p, n) -> do
                    copyBytes pOut (castPtr p) n
                    pure ckrOk

-- | Serialize the session's one operation (or its dual). Several
-- independent operations do not fit one saved state.
saveSessionOps
  :: StdInstance -> Model -> SessionState -> IO (Either ReturnCode ByteString)
saveSessionOps inst m st = do
  mac <- keyMacFor inst
    [ ost
    | common <- map commonOf (mapMaybe (lookupSingle ops) (activeSlots ops))
        ++ maybe [] (\du -> [duDigest du, duCipher du]) (dualOf ops)
    , Just oid <- [commonKey common]
    , Just ost <- [Map.lookup oid (mObjects m)]
    ]
  let save state target = either (Left . saveCode) (Right . sealSnapshot)
        (saveStreaming mac defaultQuotas m st Pkcs11_3_2 state target)
  case activeSlots ops of
    [] -> pure (Left CKR_OPERATION_NOT_INITIALIZED)
    [_, _] | hasDual ops -> pure (save Nothing SaveDual)
    [kind] -> case liveStream kind of
      Nothing -> pure (save Nothing (SaveSlot kind))
      Just rid -> digestExport (siBackend inst) rid >>= \case
        Nothing -> pure (Left CKR_STATE_UNSAVEABLE)
        Just state -> pure (save (Just state) (SaveSlot kind))
    _ -> pure (Left CKR_STATE_UNSAVEABLE)
  where
    ops = ssOps st
    liveStream kind =
      lookupSingle ops kind >>= activeDigest >>= fmap dsResource . streamOf

-- | The key MAC of this instance (HMAC-SHA-256, cut to 8 bytes),
-- computed ahead for the keys one call can name.
keyMacFor :: StdInstance -> [ObjectState] -> IO KeyMac
keyMacFor inst objects = do
  macs <- forM (mapMaybe keyMaterial objects) $ \material ->
    macSign (siBackend inst) (MacHMAC D_SHA256 Nothing)
      (KeyBytes (siStateSecret inst)) material >>= \case
        EngineOk tag -> pure [(material, BS.foldl' step 0 (BS.take 8 tag))]
        EngineFail _ -> pure []
  pure (`Map.lookup` Map.fromList (concat macs))
  where
    step n byte = n * 256 + fromIntegral byte

-- | C_SetOperationState: a successful restore replaces whatever the
-- session was doing; a refused one changes nothing.
haskokiStdSetOperationState
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> CULong -> CULong
  -> IO CULong
haskokiStdSetOperationState ctx h pState (CULong len) (CULong enc) (CULong auth) =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid -> do
    m <- snapshotModel (siEnv inst)
    case lookupSession m sid of
      Nothing -> pure (stdRvOf CKR_SESSION_HANDLE_INVALID)
      Just st
        | len > fromIntegral (sqMaxTotal defaultQuotas + 8) ->
            pure (stdRvOf CKR_SAVED_STATE_INVALID)
        | otherwise -> do
            sealed <- BS.packCStringLen (castPtr pState, fromIntegral len)
            mac <- keyMacFor inst
              [ ost
              | w <- [enc, auth], w /= 0
              , Just ost <- [resolveHandle m (ExternalHandle (fromIntegral w))]
              ]
            let -- The grant belonged to an operation being replaced.
                cleared = st
                  { ssOps = emptySessionOps
                  , ssLogin = if ssLogin st == LoginContextUser
                      then LoginUser else ssLogin st
                  }
                handleOf w
                  | w == 0 = Nothing
                  | otherwise = Just (ExternalHandle (fromIntegral w))
                restored = do
                  body <- unsealSnapshot sealed
                  keys <- restoreKeysFor body (handleOf enc) (handleOf auth)
                  restoreStreaming mac defaultQuotas m cleared Pkcs11_3_2 keys body
            case restored of
              Left e -> pure (stdRvOf (restoreCode e))
              Right (st', Nothing)
                | restoredServed inst st' -> commitRestore inst sid m st st'
                | otherwise -> pure (stdRvOf CKR_SAVED_STATE_INVALID)
              Right (st', Just pending)
                | not (restoredServed inst st') ->
                    pure (stdRvOf CKR_SAVED_STATE_INVALID)
                | otherwise -> allocateStream inst pending >>= \case
                    Nothing -> pure (stdRvOf CKR_SAVED_STATE_INVALID)
                    Just rid -> commitRestore inst sid m st
                      (attachStream rid pending st')

-- | Whether the destination registry serves every restored
-- operation's mechanism: a snapshot saved with experimental rows
-- enabled refuses against an opted-out instance instead of
-- smuggling the operation past the opt-out.
restoredServed :: StdInstance -> SessionState -> Bool
restoredServed inst st = all served (singles ++ duals)
  where
    reg = rulesRegistry (envRules (siEnv inst))
    served mech = isJust (lookupBehavior reg mech)
    ops = ssOps st
    singles =
      [commonMech (commonOf a) | k <- activeSlots ops, Just a <- [lookupSingle ops k]]
    duals = case dualOf ops of
      Nothing -> []
      Just d -> [commonMech (duDigest d), commonMech (duCipher d)]

-- | A backend context holding a saved digest's state.
allocateStream :: StdInstance -> PendingStream -> IO (Maybe EngineResourceId)
allocateStream inst pending = case digestAlgFor (psMech pending) of
  Nothing -> pure Nothing
  Just alg -> digestInit (siBackend inst) alg >>= \case
    EngineFail _ -> pure Nothing
    EngineOk rid -> do
      loaded <- digestImport (siBackend inst) rid (psState pending)
      if loaded
        then pure (Just rid)
        else releaseResource (siBackend inst) rid >> pure Nothing

-- | Publish a restored session over the old one, ending what it
-- replaces.
commitRestore
  :: StdInstance -> SessionId -> Model -> SessionState -> SessionState
  -> IO CULong
commitRestore inst sid m0 old new = do
  cancelStdAsyncBinding inst sid JobDigest
  cancelStdAsyncBinding inst sid JobSign
  -- The restore replaces every slot: every live backend context
  -- the old ops held, digest or HMAC, drains with the commit.
  let replaced =
        [ rid
        | kind <- activeSlots (ssOps old)
        , Just rid <- [lookupSingle (ssOps old) kind >>= liveResourceOf . commonOf]
        ]
  published <- publishCommit inst PreparedCommit
    { pcCode = CKR_OK
    , pcDelta = StateDelta
        (DeltaSetSessionOps sid (ssOps new)
          : [ DeltaSetSessionLogin sid (ssLogin new)
            | ssLogin new /= ssLogin old ])
    , pcPersist = []
    , pcOutputs = []
    , pcReleases = [ReleaseEngineResource rid | rid <- replaced]
    , pcReasons = ["restored saved operation state"]
    }
  case published of
    Left _ -> pure ckrGeneralError
    Right () -> do
      clearCursor inst sid
      mPost <- snapshotModel (siEnv inst)
      usdtFlushAbandoned inst m0 mPost sid
      pure ckrOk

-- | Project one session onto the C scalars (see 'sessionScalars').
haskokiStdGetSessionInfo
  :: StablePtr StdInstance -> CULong
  -> Ptr CULong -> Ptr CULong -> Ptr CULong -> Ptr CULong -> IO CULong
haskokiStdGetSessionInfo ctx h pSlot pRO pLogin pDevErr = alloca $ \pAsync ->
  haskokiStdGetSessionInfoWithAsync ctx h pSlot pRO pLogin pDevErr pAsync

haskokiStdGetSessionInfoWithAsync
  :: StablePtr StdInstance -> CULong
  -> Ptr CULong -> Ptr CULong -> Ptr CULong -> Ptr CULong
  -> Ptr CULong -> IO CULong
haskokiStdGetSessionInfoWithAsync ctx (CULong h) pSlot pRO pLogin pDevErr pAsync =
  withStdCtx ctx $ \inst ->
    if pSlot == nullPtr || pRO == nullPtr || pLogin == nullPtr || pDevErr == nullPtr || pAsync == nullPtr
      then pure ckrArgsBad
      else do
        m <- snapshotModel (siEnv inst)
        case lookupSession m (SessionId (fromIntegral h)) of
          Nothing -> pure (stdRvOf CKR_SESSION_HANDLE_INVALID)
          Just st -> do
            let (slot, ro, login, devErr) = sessionScalars st
            poke pSlot (CULong slot)
            poke pRO (CULong ro)
            poke pLogin (CULong login)
            poke pDevErr (CULong devErr)
            async <- isAsyncSession (siAsyncTable inst) (ssId st)
            poke pAsync (if async then 1 else 0)
            pure ckrOk

-- | Project a seated slot's token liveness onto the C scalars
-- (see 'tokenScalars'; unseated slots refuse, checked before the
-- buffers).
haskokiStdTokenLive
  :: StablePtr StdInstance -> CULong
  -> Ptr CULong -> Ptr CULong -> Ptr CULong
  -> Ptr CULong -> Ptr CULong -> Ptr CULong -> IO CULong
haskokiStdTokenLive ctx slot
    pSess pRw pUserLock pSoLock pUserState pSoState =
  withLiveStdCtx ctx $ \inst -> do
    (m, slots) <- snapshotPresence (siEnv inst) (siSlots inst)
    case tokenSlot slots slot of
      Left rv -> pure rv
      Right slotId
        | pSess == nullPtr || pRw == nullPtr || pUserLock == nullPtr
          || pSoLock == nullPtr || pUserState == nullPtr || pSoState == nullPtr ->
            pure ckrArgsBad
        | otherwise -> do
            let (ns, nrw, ul, sl, ur, sr) =
                  tokenScalars (envRules (siEnv inst)) m slotId
            poke pSess (CULong ns)
            poke pRw (CULong nrw)
            poke pUserLock (CULong ul)
            poke pSoLock (CULong sl)
            poke pUserState (CULong ur)
            poke pSoState (CULong sr)
            pure ckrOk

-- | Project the effective session/PIN policy for a seated slot
-- onto the C scalars (see 'policyScalars'). The policy is
-- instance-wide, but the slot rides along for call-shape
-- symmetry with 'haskokiStdTokenLive', and unseated slots refuse
-- before the buffers under the same "bad slots rejected first"
-- discipline. Any null out-pointer refuses with
-- @ARGUMENTS_BAD@ and writes nothing.
haskokiStdTokenPolicy
  :: StablePtr StdInstance -> CULong
  -> Ptr CULong -> Ptr CULong -> Ptr CULong
  -> Ptr CULong -> Ptr CULong -> Ptr CULong -> IO CULong
haskokiStdTokenPolicy ctx slot
    pProvMax pTokMax pRwMax pPinMin pPinMax pAttempts =
  withLiveStdCtx ctx $ \inst -> do
    (m, slots) <- snapshotPresence (siEnv inst) (siSlots inst)
    case tokenSlot slots slot of
      Left rv -> pure rv
      Right _slotId
        | pProvMax == nullPtr || pTokMax == nullPtr || pRwMax == nullPtr
          || pPinMin == nullPtr || pPinMax == nullPtr || pAttempts == nullPtr ->
            pure ckrArgsBad
        | otherwise -> do
            let (prov, tok, rw, pmin, pmax, att) =
                  policyScalars (liveRules m (envRules (siEnv inst)))
            poke pProvMax (CULong prov)
            poke pTokMax (CULong tok)
            poke pRwMax (CULong rw)
            poke pPinMin (CULong pmin)
            poke pPinMax (CULong pmax)
            poke pAttempts (CULong att)
            pure ckrOk

foreign export ccall "haskoki_std_token_label" haskokiStdTokenLabel
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> IO CULong
foreign export ccall "haskoki_std_token_serial" haskokiStdTokenSerial
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> IO CULong
foreign export ccall "haskoki_std_slot_present" haskokiStdSlotPresent
  :: StablePtr StdInstance -> CULong -> IO CULong

-- | Project a seated slot's token label onto the 32-byte
-- blank-padded @CK_TOKEN_INFO@ label field (the C side copies the
-- bytes verbatim). The label comes from the serving view, so an
-- in-band relabel ('C_InitToken') reports immediately; a dirty
-- entry that would not re-sync fails closed instead of
-- reporting a possibly stale label. Unseated slots refuse
-- with @SLOT_ID_INVALID@, checked before the buffer (the "bad
-- slots rejected first" discipline).
haskokiStdTokenLabel :: StablePtr StdInstance -> CULong -> Ptr Word8 -> IO CULong
haskokiStdTokenLabel ctx slot pOut =
  withLiveStdCtx ctx $ \inst -> do
    slots <- snapshotSlots (siSlots inst)
    case tokenSlot slots slot of
      Left rv -> pure rv
      Right sid
        | pOut == nullPtr -> pure ckrArgsBad
        | otherwise -> do
            clean <- refreshServing inst sid
            if not clean
              then pure ckrGeneralError
              else do
                serving <- readIORef (siServing inst)
                pokeArray pOut (padLabel32 (scLabel (servingFor serving sid)))
                pure ckrOk

-- | Project a seated slot's durable identity onto the 16-byte
-- @CK_TOKEN_INFO@ serial field ('tokenSerial': canonical
-- lowercase hex, the C side copies the bytes verbatim). The
-- identity comes from the seated layout ('slotTokenId'), so the
-- serial follows the token across slot moves and is independent
-- of the label; identities are fixed for the instance's
-- lifetime, so no serving re-sync is consulted. Unseated slots
-- refuse with @SLOT_ID_INVALID@ and a null buffer with
-- @ARGUMENTS_BAD@, both before any byte is written.
haskokiStdTokenSerial :: StablePtr StdInstance -> CULong -> Ptr Word8 -> IO CULong
haskokiStdTokenSerial ctx slot pOut =
  withLiveStdCtx ctx $ \inst -> do
    slots <- snapshotSlots (siSlots inst)
    case tokenSlot slots slot of
      Left rv -> pure rv
      Right sid
        | pOut == nullPtr -> pure ckrArgsBad
        | otherwise -> do
            pokeArray pOut (map (fromIntegral . ord) (tokenSerial (slotTokenId inst sid)))
            pure ckrOk

-- | Token-required check for mechanism callers. Empty configured slots refuse
-- TOKEN_NOT_PRESENT; only the slot-info adapter uses existence alone.
haskokiStdSlotPresent :: StablePtr StdInstance -> CULong -> IO CULong
haskokiStdSlotPresent ctx slot =
  withLiveStdCtx ctx $ \inst -> do
    slots <- snapshotSlots (siSlots inst)
    pure (either id (const ckrOk) (tokenSlot slots slot))

foreign export ccall "haskoki_std_write_protected" haskokiStdWriteProtected
  :: StablePtr StdInstance -> CULong -> Ptr CULong -> IO CULong

-- | Whether the token in a slot is write-protected right now (1 or 0),
-- for the @CKF_WRITE_PROTECTED@ token flag.
haskokiStdWriteProtected :: StablePtr StdInstance -> CULong -> Ptr CULong -> IO CULong
haskokiStdWriteProtected ctx (CULong slot) pOut = withLiveStdCtx ctx $ \inst ->
  if pOut == nullPtr then pure ckrArgsBad else do
    m <- snapshotModel (siEnv inst)
    poke pOut (if tokenProtected m (SlotId (fromIntegral slot)) then 1 else 0)
    pure ckrOk

foreign export ccall "haskoki_std_token_user_init" haskokiStdTokenUserInit
  :: StablePtr StdInstance -> CULong -> Ptr CULong -> IO CULong

-- | Project a seated slot's user-PIN-initialized bit (1 set, 0
-- unset) for the @CKF_USER_PIN_INITIALIZED@ token flag; 2 is a blank
-- token, which has no @CKF_TOKEN_INITIALIZED@ either. The bit
-- comes from the serving view, so an 'C_InitToken' clears it
-- and an SO 'C_InitPIN' sets it immediately; a dirty entry
-- that would not re-sync fails closed. Bad slots refuse
-- before the buffer (the "bad slots rejected first"
-- discipline); a null buffer refuses with @ARGUMENTS_BAD@ and
-- writes nothing.
haskokiStdTokenUserInit
  :: StablePtr StdInstance -> CULong -> Ptr CULong -> IO CULong
haskokiStdTokenUserInit ctx slot pInit =
  withLiveStdCtx ctx $ \inst -> do
    slots <- snapshotSlots (siSlots inst)
    case tokenSlot slots slot of
      Left rv -> pure rv
      Right sid
        | pInit == nullPtr -> pure ckrArgsBad
        | otherwise -> do
            clean <- refreshServing inst sid
            if not clean
              then pure ckrGeneralError
              else do
                serving <- readIORef (siServing inst)
                let entry = servingFor serving sid
                poke pInit (if scBlank entry then 2 else if isJust (scUserPin entry) then 1 else 0)
                pure ckrOk


-- ---------------------------------------------------------------------------
-- login/logout
-- ---------------------------------------------------------------------------

foreign export ccall "haskoki_std_login_user" haskokiStdLoginUser
  :: StablePtr StdInstance -> CULong -> CULong -> Ptr Word8 -> CULong
  -> Ptr Word8 -> CULong -> IO CULong
foreign export ccall "haskoki_std_logout" haskokiStdLogout
  :: StablePtr StdInstance -> CULong -> IO CULong


-- | Log in: the caller @CKU_*@ word selects the role (0 SO, 1
-- user, 2 context-specific acting for the user - anything else
-- is @USER_TYPE_INVALID@), the caller PIN is compared with a
-- position-constant xor fold with length short-circuit against
-- the session slot's serving PIN (catalog-seeded, durable-
-- winning; accepted per the PIN-compare ruling, not machine
-- constant-time), and the verdict feeds the engine's attempt
-- counting, lockout, and session relabeling. A user or context
-- login against an uninitialized user PIN (no SO 'C_InitPIN'
-- yet) refuses with @CKR_USER_PIN_NOT_INITIALIZED@ before
-- planning, consuming no attempt. Denials publish their
-- counter moves; a context-PIN lockout denial carries the full
-- logout transition and retires every find cursor on the slot
-- like a logout. Durable retry/lock moves commit store-first
-- before the return code is observed ('authDurableChanged');
-- transient-only outcomes (grants on settled counters, logouts)
-- bypass the store, and a reopen never restores the granted
-- session. A durable write that does not land fails the call
-- with @CKR_GENERAL_ERROR@ instead of the denial code.
haskokiStdLogin
  :: StablePtr StdInstance -> CULong -> CULong -> Ptr Word8 -> CULong
  -> IO CULong
haskokiStdLogin ctx h userType pPin pinLen =
  haskokiStdLoginUser ctx h userType pPin pinLen nullPtr 0

-- | 'haskokiStdLogin' with a user name. A token has one SO and one
-- user, so the names are fixed: "so" for the SO, "user" for the user
-- (also in a context-specific login). No name is 'haskokiStdLogin'.
-- Any other name fails like a wrong PIN and counts like one: the
-- return list (section 5.6.9) has no code for a wrong name.
haskokiStdLoginUser
  :: StablePtr StdInstance -> CULong -> CULong -> Ptr Word8 -> CULong
  -> Ptr Word8 -> CULong -> IO CULong
haskokiStdLoginUser ctx (CULong h) (CULong userType) pPin (CULong pinLen)
    pName (CULong nameLen) =
  withStdWrite ctx $ \inst -> do
    usdtRv <- case userType of
      0 -> loginAs inst "so" "so" (Just . scSoPin)
      1 -> loginAs inst "user" "user" scUserPin
      2 -> loginAs inst "context" "user" scUserPin
      _ -> pure ckrUserTypeInvalid
    usdtPolicyOnly F_Login usdtRv
  where
    -- The length decides first, so no unbounded name is read.
    nameMatches :: ByteString -> IO Bool
    nameMatches name
      | nameLen == 0 = pure True
      | nameLen /= fromIntegral (BS.length name) = pure False
      | otherwise = (== name) <$> BS.packCStringLen (castPtr pName, BS.length name)
    loginAs
      :: StdInstance -> ByteString -> ByteString
      -> (ServingCredential -> Maybe ByteString) -> IO CULong
    loginAs inst who name pick
      | pPin == nullPtr && pinLen /= 0 = pure ckrArgsBad
      | pName == nullPtr && nameLen /= 0 = pure ckrArgsBad
      | pinLen > maxPinBytes = pure ckrArgsBad
      | otherwise = do
          pin <- if pinLen == 0
            then pure BS.empty
            else BS.packCStringLen (castPtr pPin, fromIntegral pinLen)
          nameOk <- nameMatches name
          m0 <- snapshotModel (siEnv inst)
          mExpected <- case lookupSession m0 (SessionId (fromIntegral h)) of
            -- Unknown session: the plan refuses below, so the
            -- verdict is moot; compare against home.
            Nothing -> pure (Right (Just (fromMaybe BS.empty (pick homeServing))))
            Just st -> do
              -- The view re-reads after the refresh: a re-sync
              -- may have replaced the entry (never read the
              -- pre-refresh snapshot once dirty).
              clean <- refreshServing inst (ssSlot st)
              if not clean
                then pure (Left ckrGeneralError)
                else do
                  serving <- readIORef (siServing inst)
                  pure (Right (pick (servingFor serving (ssSlot st))))
          case mExpected of
            -- Dirty view that would not re-sync: fail closed
            -- rather than authenticate against it.
            Left rv -> pure rv
            -- Uninitialized user PIN: nothing to attempt
            -- against, so no attempt is consumed.
            Right Nothing -> pure ckrUserPinNotInitialized
            Right (Just expected) -> do
              -- A token with its own PIN pad takes no PIN here.
              let onPad = pPin == nullPtr
                    && maybe False (swProtectedAuth . tokenSwitches m0 . ssSlot)
                      (lookupSession m0 (SessionId (fromIntegral h)))
                  verdict
                    | (onPad || pinsMatch pin expected) && nameOk = "ok"
                    | otherwise = "bad"
                  req = Request Pkcs11_3_2 F_Login
                    (Just (SessionId (fromIntegral h))) Nothing
                    (who <> ":" <> verdict) []
              case planCall (envRules (siEnv inst)) m0 req of
                Immediate pc -> do
                  pr <- publishCommit inst pc
                  case pr of
                    Left fault -> pure (faultRv fault)
                    Right ()
                      | pcCode pc == CKR_OK -> pure ckrOk
                      | otherwise -> pure (stdRvOf (pcCode pc))
                Reject rej -> do
                  pr <- publishRejectionE inst rej
                  case pr of
                    -- Fail closed: the counters did not move, so the
                    -- denial code (with its remaining-attempts
                    -- implication) must not answer.
                    Left fault -> pure (faultRv fault)
                    Right () -> do
                      when (rejectionLoggedOut rej) $
                        forM_ (lookupSession m0 (SessionId (fromIntegral h))) $ \st -> do
                          clearSlotCursors inst m0 (ssSlot st)
                          -- The lockout runs the logout transition:
                          -- flush every touched session like Logout.
                          mPost <- snapshotModel (siEnv inst)
                          forM_ (sessionsOnSlot m0 (ssSlot st)) $
                            usdtFlushAbandoned inst m0 mPost . ssId
                      pure (stdRvOf (rejCode rej))
                Execute _ _ -> pure ckrGeneralError

-- | Log out (refused without a login): publishes the engine's
-- logout delta (session relabeling, private-handle
-- stale-marking, private session-object destruction) and drops
-- every find cursor on the slot, whose cached handles the
-- logout may have killed.
haskokiStdLogout :: StablePtr StdInstance -> CULong -> IO CULong
haskokiStdLogout ctx (CULong h) =
  withStdCtx ctx $ \inst -> do
    m0 <- snapshotModel (siEnv inst)
    let sid = SessionId (fromIntegral h)
        req = Request Pkcs11_3_2 F_Logout (Just sid) Nothing BS.empty []
    case planCall (envRules (siEnv inst)) m0 req of
      Immediate pc -> do
        pr <- publishCommit inst pc
        case pr of
          Left fault -> pure (faultRv fault)
          Right ()
            | pcCode pc == CKR_OK -> do
                case lookupSession m0 sid of
                  Nothing -> clearCursor inst sid
                  Just st -> clearSlotCursors inst m0 (ssSlot st)
                mPost <- snapshotModel (siEnv inst)
                -- Logout retires private-key ops on EVERY session of
                -- the slot: flush each, or abandoned ends drop and
                -- retained metadata goes stale behind later records.
                case lookupSession m0 sid of
                  Nothing -> usdtFlushAbandoned inst m0 mPost sid
                  Just st -> forM_ (sessionsOnSlot m0 (ssSlot st)) $
                    usdtFlushAbandoned inst m0 mPost . ssId
                pure ckrOk
            | otherwise -> pure (stdRvOf (pcCode pc))
      Reject rej -> do
        publishRejection inst rej
        pure (stdRvOf (rejCode rej))
      Execute _ _ -> pure ckrGeneralError
