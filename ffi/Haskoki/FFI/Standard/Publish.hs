{- | Standard surface: publication, presence, liveness, projection.

Split from 'Haskoki.FFI.Standard'; behaviour unchanged.
-}
{-# LANGUAGE ForeignFunctionInterface #-}
{-# LANGUAGE OverloadedStrings #-}

module Haskoki.FFI.Standard.Publish
  ( ObjectProjection (..)
  , authPutsOf
  , buildObjectProjection
  , prepareStdRemoval
  , projectAuthPuts
  , publishRejectionE
  , setStdTokenPresence
  , setStdTokenPresenceWith
  , InitTokenOutcome (..)
  , faultRv
  , publishCommit
  , publishRejection
  , publishStd
  , genAllowance
  , liveSettings
  , haskokiStdCloseAllSessions
  , haskokiStdCloseSession
  , terminateOperation
  , cancelStdAsyncBinding
  , cancelStdAsyncDetached
  , lookupStdAsyncBinding
  , publishCommitWithCred
  , publishStdInitToken
  , withLiveStdCtx
  , tokenSlot
  , CredentialUpdate (..)
  , cancelStdAsyncHandle
  , removeStdAsyncBinding
  , slotSnapshot
  ) where

import Control.Exception
  ( Exception
  , SomeException
  , evaluate
  , finally
  , mask_
  , try
  )
import Control.Concurrent.STM (atomically, catchSTM, readTVarIO, throwSTM)
import Control.Monad (foldM, forM, forM_, unless, when)
import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import qualified Data.ByteString.Char8 as BC8
import Data.Char (ord)
import Data.List (find)
import Data.IORef ( atomicModifyIORef', modifyIORef', newIORef, readIORef, writeIORef)
import qualified Data.Map.Strict as Map
import Data.Map.Strict (Map)
import Data.Maybe (catMaybes, fromMaybe, isJust, isNothing)
import qualified Data.Set as Set
import Data.Int (Int64)
import Data.Word (Word32, Word64, Word8)
import Foreign.C.String (CString)
import Foreign.C.Types (CInt (..), CULong (..))
import Foreign.Ptr ( Ptr, castPtr, nullPtr, plusPtr)
import Foreign.StablePtr
  ( StablePtr
  , castPtrToStablePtr
  , castStablePtrToPtr
  , deRefStablePtr
  )
import Foreign.Marshal.Array (pokeArray)
import Foreign.Marshal.Utils ( fillBytes)
import Foreign.Storable ( peek, poke, pokeByteOff)

import Haskoki.Attribute
  ( AttributeType (..)
  , AttributeValue (..)
  )
import Haskoki.Der
  ( primeCurveBits
  )
import Haskoki.Engine.Computed ( settleComputed)
import Haskoki.Engine.Driver ( drainReleases)
import Haskoki.FFI.Async
  ( AsyncCtx (..)
  , JobHandle
  , canonicalAsyncFunctionName
  , haskokiAsyncCancel
  , readAsyncFunctionName
  )
import Haskoki.FFI.Exports (returnCodeToRV)
import Haskoki.Runtime.SlotEvents
  ( SlotEvents, SlotSnapshot (..), PresenceError (..), PresenceChange (..), NotificationPoint (RemovalPrepublication)
  , snapshotSlots, publishPresenceSTM, observeSlotEvents
  )
import Haskoki.Model
  ( Model (..)
  , HandleBinding (..)
  , ObjectState (..)
  , SessionState (..)
  , lookupSession
  , lookupTokenAuth
  , Switches (..)
  , sessionsOnSlot
  )
import Haskoki.Operation
  ( MsgFamily (..)
  )
import Haskoki.Operation.Message ( endOpenMessage)
import Haskoki.Operation.KeyManagement
  ( ecKeyPairGenMech
  , rsaKeyPairGenMech
  )
import Haskoki.Outcome
  ( DeltaOp (..)
  , ModelFault (..)
  , PlanResult (..)
  , PreparedCommit (..)
  , Rejection (..)
  , ResourceRelease (..)
  , StateDelta (..)
  )
import Haskoki.Registry
  ( MechanismId (..)
  , Operation (..)
  )
import Haskoki.Request
  ( FunctionId (..)
  , Request (..)
  )
import Haskoki.Registry.Experimental (experimentalEnabled)
import Haskoki.Rules (Rules (..))
import Haskoki.Runtime.Async
  ( JobFunction (..)
  , disableAsyncSession
  , JobSnapState (..), TerminalState (TermCanceled)
  , sessionJobs, snapshotJob, jobSnapshotState
  )
import Haskoki.Runtime.Attach (Attachment (..), JobExecState (..))
import Haskoki.Runtime.Detached.Context (dcStore, lookupAttachment)
import Haskoki.Runtime.Detached.JoinComplete (markStateCancel)
import Haskoki.Runtime.Live
  ( LiveSettings (..)
  , News (..)
  , Effect (..)
  , FiredRule (..)
  , Output (..)
  , checkFile
  , countCall
  , currentSettings
  , forSlot
  , mechanismFired
  , mechanismHidden
  , noEffects
  )
import Haskoki.Runtime.Lifecycle
  ( drainEnvTracer
  , envTracer
  , emitEnvRejectionCause
  , envRules
  , publish
  , publishPresence
  , setSwitches
  , snapshotModel
  , snapshotPresence
  , withHeldModel
  )
import Haskoki.Runtime.Storage
  ( CommitResult (..)
  , CredentialRecord (..)
  , JobRecord (..)
  , ObjectPut (..)
  , ObjectRecord (orId)
  , Reconcile (..)
  , Store (..)
  , StoreDelta (..)
  , StoreError (..)
  , StoreMark (..)
  , counterRows
  , TokenRecord (..)
  , emptyDelta
  , objectToRecord
  , reconcileCredentialsReload
  , reconcileJobsReload
  , reconcileReload
  )
import Haskoki.Runtime.Trace (TraceEvent (..), emitTrace)
import Haskoki.Session
  ( authDurableChanged
  , clearTransientAuth
  )
import Haskoki.Transition ( planCall, planTerminate, publishDelta)
import Haskoki.Types
  ( Generation (..)
  , Pkcs11Version (..)
  , ReturnCode (..)
  , SessionId (..)
  , SlotId (..)
  , TokenId (..)
  )


import Haskoki.FFI.Standard.Instance

-- ---------------------------------------------------------------------------
-- Publication
-- ---------------------------------------------------------------------------

-- | Compose the existing close plans against successively validated models.
-- Capture bindings from the original model, before session-object destruction
-- erases their slot identity. Token objects/auth metadata stay parked.
prepareStdRemoval :: Rules -> Model -> SlotId
  -> Either ModelFault (StateDelta, [SessionId], [ResourceRelease])
prepareStdRemoval rules model slot = do
  case lookupTokenAuth model slot of
    Nothing -> Left (FaultUnknownSlot slot)
    Just _ -> Right ()
  let sessions = map ssId (sessionsOnSlot model slot)
      handles = [handle | (handle, binding) <- Map.toAscList (mHandles model)
        , Just object <- [Map.lookup (hbObject binding) (mObjects model)]
        , osSlot object == slot]
  (_, operations, releases) <- foldM close (model, [], []) sessions
  let delta = StateDelta (operations ++ map DeltaUnbindHandle handles)
  _ <- publishDelta model delta
  pure (delta, sessions, releases)
  where
    close (current, operations, releases) sid =
      case planCall rules current (Request Pkcs11_3_2 F_CloseSession (Just sid) Nothing BS.empty []) of
        Immediate pc | pcCode pc == CKR_OK -> do
          next <- publishDelta current (pcDelta pc)
          pure (next, operations ++ unStateDelta (pcDelta pc), releases ++ pcReleases pc)
        _ -> Left (FaultInternal "presence retirement close plan refused")

-- A speculative STM branch always rolls back, including on success. Reuse the
-- leaf's exact closed/unknown/fixed/epoch precedence without publishing a flag
-- or adding a second mutable validation API to the leaf.
newtype PresencePreview = PresencePreview (Either PresenceError PresenceChange)
  deriving (Show)
instance Exception PresencePreview

previewPresence :: SlotEvents -> SlotId -> Bool -> IO (Either PresenceError PresenceChange)
previewPresence slots slot present = atomically $
  (publishPresenceSTM slots slot present >>= throwSTM . PresencePreview)
    `catchSTM` (\(PresencePreview result) -> pure result)

-- | Called under the serving C state lock. Cancellation uses Standard's
-- existing attached/joined workers and their leases outside the model gate.
setStdTokenPresence :: StdInstance -> SlotId -> Bool
  -> IO (Either PresenceError (PresenceChange, Int))
setStdTokenPresence inst = setStdTokenPresenceWith
  (\release -> drainReleases (siBackend inst) [release]) inst

foreign export ccall "haskoki_std_live_on" haskokiStdLiveOn
  :: StablePtr StdInstance -> IO CInt

-- | Whether this instance has a control file (1 or 0).
haskokiStdLiveOn :: StablePtr StdInstance -> IO CInt
haskokiStdLiveOn ctx = do
  inst <- deRefStablePtr ctx
  pure (if isJust (siLive inst) then 1 else 0)

foreign export ccall "haskoki_std_live_enter" haskokiStdLiveEnter
  :: StablePtr StdInstance -> CString -> CInt -> CULong -> Ptr CULong -> Ptr CULong -> CString -> IO CULong

-- | The live-control step before a call, under the C state lock: look
-- at the file, apply what changed, then count the call. Answers the code
-- the call must fail with (or OK) and writes the rest of its effect, the
-- words of @live_effect@ in cbits/exports.c. The call names the module
-- (0), a slot (1) or a session (2), and the mechanism that it takes.
-- A call that must fail ends its operation, as any error does. A call
-- with a refused mechanism does no work even when the report says that
-- it succeeded.
-- A NULL name only looks: a waiting call does that between its polls.
-- Trouble in here never fails the client's call.
haskokiStdLiveEnter
  :: StablePtr StdInstance -> CString -> CInt -> CULong -> Ptr CULong -> Ptr CULong -> CString -> IO CULong
haskokiStdLiveEnter ctx pName kind (CULong handle) pMechanism pEffect pSelector = do
  r <- try enter
  pure $ case r of
    Right rv -> rv
    Left (_ :: SomeException) -> ckrOk
  where
    enter = do
      inst <- deRefStablePtr ctx
      case siLive inst of
        Nothing -> pure ckrOk
        Just (LiveControl watch switches) -> do
          news <- checkFile watch
          case news of
            SameFile -> pure ()
            BadFile why -> liveTrace inst
              ("control file ignored, the previous state stays: " ++ why)
            NewSettings old new -> applyLive ctx inst switches old new
          if pName == nullPtr then pure ckrOk else do
            name <- BC8.unpack <$> BS.packCString pName
            m <- snapshotModel (siEnv inst)
            let slot = case kind of
                  1 -> Just (fromIntegral handle)
                  2 -> unSlotId . ssSlot <$> lookupSession m (SessionId (fromIntegral handle))
                  _ -> Nothing
            -- Without a session there is no token to refuse the mechanism.
            mech <- if pMechanism == nullPtr || isNothing slot then pure Nothing
              else (\(CULong w) -> Just w) <$> peek pMechanism
            effect <- countCall watch slot name mech
            let code = CULong (maybe 0 fromIntegral (efFail effect))
                (output, amount) = case efOutput effect of
                  Nothing -> (0, 0)
                  Just (Longer n, _) -> (1, n)
                  Just (Length n, _) -> (2, n)
                  Just (Flip, _) -> (3, 0)
            pokeArray pEffect
              [ fromIntegral (efDelay effect), if efCrash effect then 1 else 0
              , maybe 0 (const 1) (efReport effect), maybe 0 fromIntegral (efReport effect)
              , output, fromIntegral amount, if efRefused effect then 1 else 0 ]
            -- live_effect rule fields after the seven words and fired[96];
            -- offsets match cbits/exports.c (asserted there).
            forM_ (efOutput effect) $ \(_, fr) -> do
              let sel = take 63 (frSelector fr) ++ "\0"
              pokeArray (castPtr pEffect `plusPtr` 56)
                (map (fromIntegral . ord) (take 95 (frText fr) ++ "\0") :: [Word8])
              pokeByteOff (castPtr pEffect) 152 (maybe (-1) fromIntegral slot :: Int64)
              pokeByteOff (castPtr pEffect) 160 ((if frOrigin fr == "slot" then 1 else 0) :: Int64)
              pokeArray (castPtr pEffect `plusPtr` 168)
                (map (fromIntegral . ord) sel :: [Word8])
              fillBytes ((castPtr pEffect `plusPtr` 168) `plusPtr` length sel) 0 (64 - length sel)
              pokeByteOff (castPtr pEffect) 232 (fromIntegral (frOrdinal fr) :: Int64)
              pokeByteOff (castPtr pEffect) 240 (maybe (-1) fromIntegral (frIndex fr) :: Int64)
              pokeByteOff (castPtr pEffect) 248 (fromIntegral (frRevision fr) :: Int64)
            -- Every call numbers itself at entry for the trace
            -- callbacks, which run after the delay.
            pokeByteOff (castPtr pEffect) 256 (fromIntegral (efEntryHide effect) :: Int64)
            pokeByteOff (castPtr pEffect) 264 (fromIntegral (efEntryAttr effect) :: Int64)
            pokeByteOff (castPtr pEffect) 272 (fromIntegral (efEntryMech effect) :: Int64)
            pokeByteOff (castPtr pEffect) 280 (fromIntegral (efEntryRevision effect) :: Int64)
            forM_ (efFired effect) $ \fr -> liveRuleRow inst name slot
              (fromMaybe (if efCrash effect then 0 else fromMaybe 0 (efReport effect)) (efFail effect))
              fr
            -- A refusal ends the operation even when the report hides its
            -- code: the state follows the refusal, only the code is replaced.
            when (kind == 2 && (efRefused effect
              || code `notElem` [ckrOk, ckrBufferTooSmall, stdRvOf CKR_PENDING])) $
              endAfterError inst (SessionId (fromIntegral handle)) name pSelector
            pure code

-- | End what an error of the named function ends (PKCS#11 v3.2 sections
-- 5.7 to 5.17). A combined function ends its cipher; the other operation
-- got no data and goes on.
endAfterError :: StdInstance -> SessionId -> String -> CString -> IO ()
endAfterError inst sid name pSelector = do
  m <- snapshotModel (siEnv inst)
  forM_ (lookupSession m sid) $ \st -> case name of
    "C_FindObjectsFinal" -> clearCursor inst sid
    -- A failed completion ends the selected job's operation, like
    -- the handler: the selector must spell the family's canonical
    -- call exactly, and its binding must pend. The selector reads
    -- here, after the session resolved and bounded like the
    -- handler's own read, so an invalid session never touches the
    -- pointer; anything else ends nothing.
    "C_AsyncComplete" -> do
      mOp <- asyncCompleteOp pSelector
      forM_ mOp $ \op -> () <$ terminateOperation inst sid op
    _ | Just op <- lookup name operations -> () <$ terminateOperation inst sid op
      | Just fam <- lookup name messages -> do
          let ops = endOpenMessage fam (ssOps st)
          when (ops /= ssOps st) $ do
            _ <- publishStd inst (StateDelta [DeltaSetSessionOps sid ops])
            mPost <- snapshotModel (siEnv inst)
            usdtFlushAbandoned inst m mPost sid
      | otherwise -> pure ()
  where
    asyncCompleteOp sel
      | sel == nullPtr = pure Nothing
      | otherwise = do
          eName <- readAsyncFunctionName (castPtr sel)
          case eName of
            Right nameBytes
              | nameBytes == canonicalAsyncFunctionName JobSign ->
                  checkBinding JobSign OpSign
              | nameBytes == canonicalAsyncFunctionName JobDigest ->
                  checkBinding JobDigest OpDigest
            _ -> pure Nothing
    checkBinding func op = do
      bindings <- readIORef (siAsyncBindings inst)
      pure $ if Map.member (sid, func) bindings then Just op else Nothing
    operations = [(f, op) | (op, fs) <- operationCalls, f <- fs]
    messages = [(f, fam) | (fam, fs) <- messageCalls, f <- fs]
    operationCalls =
      [ (OpEncrypt, ["C_Encrypt", "C_EncryptUpdate", "C_EncryptFinal"
          , "C_DigestEncryptUpdate", "C_SignEncryptUpdate"])
      , (OpDecrypt, ["C_Decrypt", "C_DecryptUpdate", "C_DecryptFinal"
          , "C_DecryptDigestUpdate", "C_DecryptVerifyUpdate"])
      , (OpDigest, ["C_Digest", "C_DigestUpdate", "C_DigestKey", "C_DigestFinal"])
          -- C_AsyncComplete is routed by its selector above, not here.
      , (OpSign, ["C_Sign", "C_SignUpdate", "C_SignFinal"])
      , (OpSignRecover, ["C_SignRecover"])
      , (OpVerify, ["C_Verify", "C_VerifyUpdate", "C_VerifyFinal"
          , "C_VerifySignature", "C_VerifySignatureUpdate", "C_VerifySignatureFinal"])
      , (OpVerifyRecover, ["C_VerifyRecover"])
      , (OpMessageEncrypt, ["C_MessageEncryptFinal"])
      , (OpMessageDecrypt, ["C_MessageDecryptFinal"])
      , (OpMessageSign, ["C_MessageSignFinal"])
      , (OpMessageVerify, ["C_MessageVerifyFinal"])
      ]
    messageCalls =
      [ (MsgEncrypt, ["C_EncryptMessage", "C_EncryptMessageNext"])
      , (MsgDecrypt, ["C_DecryptMessage", "C_DecryptMessageNext"])
      , (MsgSign, ["C_SignMessage", "C_SignMessageNext"])
      , (MsgVerify, ["C_VerifyMessage", "C_VerifyMessageNext"])
      ]

-- | The live settings for one slot; without a control file there are none.
liveSettings :: StdInstance -> Maybe SlotId -> IO LiveSettings
liveSettings inst slot = case siLive inst of
  Nothing -> pure noEffects
  Just (LiveControl watch _) -> currentSettings watch (unSlotId <$> slot)

foreign export ccall "haskoki_std_live_fired" haskokiStdLiveFired
  :: StablePtr StdInstance -> CString -> CString -> Int64 -> Int64 -> CString
  -> Int64 -> Int64 -> Int64 -> IO ()

-- | The trace row of an @output@ rule, once the call has given out bytes.
-- The match was decided before the call ran; the C side carries the rule
-- as written plus the match through.
haskokiStdLiveFired :: StablePtr StdInstance -> CString -> CString -> Int64 -> Int64 -> CString
  -> Int64 -> Int64 -> Int64 -> IO ()
haskokiStdLiveFired ctx pName pRule cSlot cOrigin pSelector cOrdinal cIndex cRev = do
  r <- try $ do
    inst <- deRefStablePtr ctx
    name <- BC8.unpack <$> BS.packCString pName
    text <- BC8.unpack <$> BS.packCString pRule
    selector <- BC8.unpack <$> BS.packCString pSelector
    let slot = if cSlot < 0 then Nothing else Just (fromIntegral cSlot)
        fr = FiredRule "output" text selector
          (if cIndex < 0 then Nothing else Just (fromIntegral cIndex)) (fromIntegral cOrdinal)
          (if cOrigin == 1 then "slot" else "global") (fromIntegral cRev) (fromIntegral cRev)
    liveRuleRow inst name slot 0 fr
  either (\(_ :: SomeException) -> pure ()) pure r

foreign export ccall "haskoki_std_live_hidden" haskokiStdLiveHidden
  :: StablePtr StdInstance -> CULong -> CULong -> CString -> Int64 -> Int64 -> Int64 -> IO CInt

foreign export ccall "haskoki_std_experimental" haskokiStdExperimental
  :: StablePtr StdInstance -> IO CInt

-- | Whether the control file hides a mechanism of a slot (1 or 0). With
-- the name of the function that asks, the trace tells which rule did it.
-- | Whether the instance serves experimental behavior (1 or 0).
-- The C discovery gate asks once per call; the answer derives from
-- the instance rules, never from config directly.
haskokiStdExperimental :: StablePtr StdInstance -> IO CInt
haskokiStdExperimental ctx = do
  inst <- deRefStablePtr ctx
  pure (if experimentalEnabled (rulesRegistry (envRules (siEnv inst))) then 1 else 0)

-- The ordinals and the revision are the calling call's numbers,
-- captured at entry.
haskokiStdLiveHidden :: StablePtr StdInstance -> CULong -> CULong -> CString -> Int64 -> Int64 -> Int64 -> IO CInt
haskokiStdLiveHidden ctx (CULong slot) (CULong mech) pName cHide cMech cEntryRev = do
  inst <- deRefStablePtr ctx
  settings <- liveSettings inst (Just (SlotId (fromIntegral slot)))
  let hides = mechanismHidden settings mech
  when (hides && pName /= nullPtr) $ forM_ (siLive inst) $ \(LiveControl watch _) -> do
    name <- BC8.unpack <$> BS.packCString pName
    fr <- mechanismFired watch (Just (fromIntegral slot)) name mech (fromIntegral cHide) (fromIntegral cMech)
      (fromIntegral cEntryRev)
    forM_ fr (liveRuleRow inst name (Just (fromIntegral slot))
      (if name == "C_GetMechanismInfo" then 0x70 else 0))
  pure (if hides then 1 else 0)

-- | The narrowed discovery bounds of a slot for the pair
-- generation mechanisms with an allowlist (#127): the minimum and
-- maximum of the list in the mechanism's native units (bits for
-- both). 'Nothing' leaves the catalog row alone.
genBounds :: LiveSettings -> Word64 -> Maybe (Int, Int)
genBounds s mech
  | MechanismId mech == rsaKeyPairGenMech
  , Just sizes <- lsGenRsaSizes s = Just (minimum (map snd sizes), maximum (map snd sizes))
  | MechanismId mech == ecKeyPairGenMech
  , Just curves <- lsGenEcCurves s
  , bits <- [b | (_, name) <- curves, Just b <- [lookup name primeCurveBits]]
  , not (null bits) = Just (minimum bits, maximum bits)
  | otherwise = Nothing

-- | The generation allowance of a slot for a pair generation call
-- that planned cleanly (#127): the template's actual RSA size or
-- curve must be listed. A malformed template never reaches here -
-- the planner refused it first - so an exclusion answers the code
-- for a well-formed but unserved choice.
genAllowance :: LiveSettings -> MechanismId -> [(AttributeType, AttributeValue)] -> Maybe ReturnCode
genAllowance s mech pubT
  | mech == rsaKeyPairGenMech
  , Just sizes <- lsGenRsaSizes s
  , Just (ValULong bits) <- lookup AttrModulusBits pubT
  , fromIntegral bits `notElem` map snd sizes = Just CKR_KEY_SIZE_RANGE
  | mech == ecKeyPairGenMech
  , Just curves <- lsGenEcCurves s
  , Just (ValBytes params) <- lookup AttrEcParams pubT
  , params `notElem` map snd curves = Just CKR_CURVE_NOT_SUPPORTED
  | otherwise = Nothing

foreign export ccall "haskoki_std_live_gen_bounds" haskokiStdLiveGenBounds
  :: StablePtr StdInstance -> CULong -> CULong -> Ptr CULong -> Ptr CULong -> IO CInt

-- | Whether the control file narrows the discovery bounds of a
-- mechanism on a slot (1 or 0): with the narrowed minimum and
-- maximum, in bits, through the out-pointers. Only the two pair
-- generation mechanisms with an allowlist narrow.
haskokiStdLiveGenBounds
  :: StablePtr StdInstance -> CULong -> CULong -> Ptr CULong -> Ptr CULong -> IO CInt
haskokiStdLiveGenBounds ctx (CULong slot) (CULong mech) pMin pMax = do
  inst <- deRefStablePtr ctx
  settings <- liveSettings inst (Just (SlotId (fromIntegral slot)))
  case genBounds settings mech of
    Nothing -> pure 0
    Just (lo, hi) -> do
      poke pMin (CULong (fromIntegral lo))
      poke pMax (CULong (fromIntegral hi))
      pure 1

-- | Bring sessions, slots and switches in line with a new version of
-- the control file, each slot with the settings that hold for it.
applyLive
  :: StablePtr StdInstance -> StdInstance -> Switches -> LiveSettings -> LiveSettings -> IO ()
applyLive ctx inst configured old new = do
  slots <- map ssSlotId <$> snapshotSlots (siSlots inst)
  let present = fromMaybe True . lsTokenPresent
      drops = fromMaybe 0 . lsDropSessions
      both slot = (at old slot, at new slot)
      at settings slot = forSlot (Just (unSlotId slot)) settings
  forM_ slots $ \slot -> do
    let (before, now) = both slot
    when (drops now /= 0 && drops now /= drops before) $
      () <$ haskokiStdCloseAllSessions ctx (fromIntegral (unSlotId slot))
  forM_ slots $ \slot -> do
    let (before, now) = both slot
    when (present now /= present before) $ do
      moved <- setStdTokenPresence inst slot (present now)
      case moved of
        Left err -> liveTrace inst ("control file: token_present failed: " ++ show err)
        Right _ -> pure ()
  setSwitches (siEnv inst) (switches new) $ Map.fromList
    [(slot, switches (at new slot)) | slot <- map SlotId (Map.keys (lsSlots new))]
  where
    switches s = Switches
      { swWriteProtected = fromMaybe (swWriteProtected configured) (lsWriteProtected s)
      , swPinChangeRequired =
          fromMaybe (swPinChangeRequired configured) (lsPinChangeRequired s)
      , swProtectedAuth = fromMaybe (swProtectedAuth configured) (lsProtectedAuth s)
      , swMaxSessions = lsMaxSessions s
      , swMaxObjects = lsMaxObjects s
      }

-- | One trace row about the control file, written out at once: whoever
-- edits the file is looking for it now.
liveTrace :: StdInstance -> String -> IO ()
liveTrace inst = liveRow inst "control.file" (returnCodeToRV CKR_OK) "rejected"

-- | Function, return code, disposition and reason of such a row.
liveRow :: StdInstance -> String -> Word32 -> String -> String -> IO ()
liveRow inst name code disposition why = do
  tracer <- readTVarIO (envTracer (siEnv inst))
  forM_ tracer $ \tr -> do
    _ <- emitTrace tr TraceEvent
      { teFunction = name
      , teMode = "sync"
      , teJob = Nothing
      , teCkr = code
      , teDisposition = disposition
      , teReason = why
      , teSlot = Nothing
      , teRuleOrigin = Nothing
      , teRuleKind = Nothing
      , teRuleSelector = Nothing
      , teRuleOrdinal = Nothing
      , teRuleIndex = Nothing
      , teRuleRevision = Nothing
      , teRuleEntryRevision = Nothing
      } code
    drainEnvTracer (siEnv inst)

setStdTokenPresenceWith :: (ResourceRelease -> IO ()) -> StdInstance -> SlotId -> Bool
  -> IO (Either PresenceError (PresenceChange, Int))
setStdTokenPresenceWith release inst slot present = mask_ $ do
  preview <- previewPresence (siSlots inst) slot present
  case preview of
    Left err -> pure (Left err)
    Right unchanged@(PresenceUnchanged _) -> pure (Right (unchanged, 0))
    Right (PresenceChanged _) -> do
      model <- snapshotModel (siEnv inst)
      let prepared = if present then Right (StateDelta [], [], [])
                     else prepareStdRemoval (envRules (siEnv inst)) model slot
      case prepared of
        Left fault -> pure (Left (PresenceModelFault fault))
        Right (delta, sessions, releases) -> do
          -- Resolve all borrowed views before canceling any job. A corrupted
          -- ownership graph is a preflight failure, never permission to orphan
          -- a native binding. The normal C lock keeps these maps stable.
          views <- readIORef (siAsyncViews inst)
          bindings <- readIORef (siAsyncBindings inst)
          let missing = [sid | sid <- sessions, Map.notMember sid views
                , any ((== sid) . fst) (Map.keys bindings)]
          if not (null missing)
            then pure (Left (PresenceModelFault (FaultInternal "presence binding has no borrowed view")))
            else do
              committed <- newIORef False
              let cleanup = do
                    published <- readIORef committed
                    when published $ finishAll
                      (map (retireSessionNotify inst) sessions ++ map (clearCursor inst) sessions
                        ++ map (freeStdAsyncView inst) sessions
                        ++ map (disableAsyncSession (siAsyncTable inst)) sessions
                        ++ map release releases ++ [syncSessionMarks inst])
              (do
                canceled <- sum <$> mapM (cancelPresenceSession inst) sessions
                _ <- evaluate canceled
                when (not present) (observeSlotEvents (siSlots inst) RemovalPrepublication)
                result <- publishPresence (siEnv inst) (siSlots inst) delta slot present
                case result of
                  Left err -> pure (Left err)
                  Right change -> do
                    writeIORef committed True
                    pure (Right (change, canceled))) `finally` cleanup


cancelPresenceSession :: StdInstance -> SessionId -> IO Int
cancelPresenceSession inst sid = do
  -- Compare live -> canceled states around the actual worker, not all jobs or
  -- tombstones on a session. A joined attachment is an ordinary live table job;
  -- an idle detached record has no live native handle here and is untouched.
  jobs <- sessionJobs (siAsyncTable inst) sid
  before <- forM jobs $ \jid -> do
    snapshot <- snapshotJob (siAsyncTable inst) jid
    pure (jid, case jobSnapshotState <$> snapshot of
      Just (SnapTerminal _) -> False
      Nothing -> False
      _ -> True)
  views <- readIORef (siAsyncViews inst)
  forM_ (Map.lookup sid views) $ \view -> do
    context <- deRefStablePtr view
    handles <- Set.toList <$> readIORef (acLive context)
    forM_ handles $ \handle -> do
      rv <- haskokiAsyncCancel view (castPtrToStablePtr handle)
      live <- readIORef (acLive context)
      -- The worker frees terminal handles too (possibly returning the existing
      -- terminal code). Refusal/exception that retains ownership aborts removal.
      when (Set.member handle live) $
        ioError (userError ("presence cancellation retained a handle: " ++ show rv))
  atomicModifyIORef' (siAsyncBindings inst) $ \bindings ->
    (Map.filterWithKey (\(owner, _) _ -> owner /= sid) bindings, ())
  atomicModifyIORef' (siAsyncDetached inst) $ \m ->
    (Map.filterWithKey (\(owner, _) _ -> owner /= sid) m, ())
  counts <- forM before $ \(jid, wasLive) -> do
    snapshot <- snapshotJob (siAsyncTable inst) jid
    pure (if wasLive && fmap jobSnapshotState snapshot == Just (SnapTerminal TermCanceled) then 1 else 0)
  pure (sum counts)

-- | The store half of a gate-held publication: the projected
-- delta plus its put/drop/meta-row counts (the @issued@ ledger
-- payload).
data ObjectProjection = ObjectProjection
  { projDelta :: !StoreDelta
  , projPuts :: !Int
  , projDrops :: !Int
  , projMeta :: !Int
  }

-- | Project a published delta onto its durable store half
-- (@m@ = pre model, @m'@ = projected model):
--
-- * @DeltaCreateObjectFull@ with a token owner in @m'@ (session
--   creates excluded) becomes an unguarded initial put.
-- * @DeltaSetAttributes@ on a token-owned @m'@ object becomes a
--   guarded put: the expected revision is the PRE model @m@'s
--   @osRevision@ (what the store still holds); a session->token
--   promotion (or a same-delta creation) becomes an unguarded
--   initial put instead.
-- * @DeltaDestroyObject@ on a token-owned @m@ object becomes a
--   drop (the schema carries no drop revisions).
-- * Session-owned throughout, handle binds, and cursor, session,
--   and login ops project to nothing.
--
-- Every puts/drops-carrying commit also upserts the projected
-- counters ('counterRows').
--
-- Serving slots resolve to token identities through the
-- instance's reconciled layout (see 'StdStore'): a token that
-- reached its slot through the explicit slot-move operation
-- keeps its objects under its durable identity. Every seated
-- slot is covered (the open reconciles the catalog against the
-- durable layout before anything publishes, and seating is
-- fixed within the interval); an uncovered slot falls back to
-- the legacy positional id.
buildObjectProjection :: Map SlotId TokenId -> Model -> Model -> StateDelta -> ObjectProjection
buildObjectProjection ids m m' (StateDelta ops) = ObjectProjection
  { projDelta = emptyDelta
      { sdPutObjects = puts, sdDropObjects = drops, sdPutMeta = meta }
  , projPuts = length puts
  , projDrops = length drops
  , projMeta = length meta
  }
  where
    puts = concatMap putOf ops
    drops = concatMap dropOf ops
    meta
      | null puts && null drops = []
      | otherwise = counterRows m'
    tokenOf slot = Map.findWithDefault (tokenIdForSlot slot) slot ids
    putOf (DeltaCreateObjectFull oid _ _ _) =
      case Map.lookup oid (mObjects m') of
        Just ost' | isNothing (osOwner ost') ->
          [ObjectPut Nothing (objectToRecord (tokenOf (osSlot ost')) ost')]
        _ -> []
    putOf (DeltaSetAttributes oid _) =
      case Map.lookup oid (mObjects m') of
        Just ost' | isNothing (osOwner ost') ->
          let rec' = objectToRecord (tokenOf (osSlot ost')) ost'
              expected = case Map.lookup oid (mObjects m) of
                Just ost | isNothing (osOwner ost) -> Just (osRevision ost)
                _ -> Nothing
          in [ObjectPut expected rec']
        _ -> []
    putOf _ = []
    dropOf (DeltaDestroyObject oid)
      | destroyedTokenOwned oid = [oid]
      | otherwise = []
    dropOf _ = []
    destroyedTokenOwned oid = case Map.lookup oid (mObjects m) of
      Just ost -> isNothing (osOwner ost)
      Nothing -> False

-- | A projection with no puts, drops, or meta rows bypasses the
-- store (session/cursor activity publishes straight through).
nullProjection :: ObjectProjection -> Bool
nullProjection p = projPuts p == 0 && projDrops p == 0 && projMeta p == 0

-- | Project a published model step onto its durable
-- authentication half (@loaded@ = current stored token rows,
-- @m@ = pre model, @m'@ = projected model): every seated slot
-- whose durable half moved ('authDurableChanged' between @m@
-- and @m'@) becomes a token put - the stored row with its auth
-- replaced by the cleared 'clearTransientAuth' post-state.
-- Transient-only moves (grants on settled counters, logouts,
-- last-session-close logouts, no-op denials) project to
-- nothing: no write, no commit.
--
-- The comparison is over the pre\/post model maps directly, not
-- over delta-op shapes, so no delta arm - present or future -
-- can move durable auth past the projection silently. The puts
-- are scrubbed before issuing, so ambiguous-commit
-- reconciliation compares scrubbed against scrubbed.
--
-- 'Nothing' fails closed: a moved slot whose token row (or
-- pre-model auth) is missing is an internal inconsistency, and
-- the publish refuses instead of fabricating a row.
projectAuthPuts
  :: Map SlotId TokenId
  -> [(TokenRecord, [ObjectRecord])]
  -> Model
  -> Model
  -> Maybe [TokenRecord]
projectAuthPuts ids loaded m m' =
  fmap concat (mapM putOf (Map.keys (mTokenAuth m')))
  where
    tokenOf slot = Map.findWithDefault (tokenIdForSlot slot) slot ids
    putOf slot = do
      before <- Map.lookup slot (mTokenAuth m)
      after <- Map.lookup slot (mTokenAuth m')
      if not (authDurableChanged before after)
        then Just []
        else do
          (row, _) <- find ((== tokenOf slot) . trId . fst) loaded
          Just [row { trAuth = clearTransientAuth after }]

-- | Gate-held caller reconciliation after 'CommitUnknown': re-read
-- tokens plus meta, jobs, and credentials, and compare every
-- projected row against the reread state, token puts included
-- (both sides scrubbed, so an auth-only write reconciles like
-- any other). All match means the commit landed (publish @m'@);
-- any mismatch means it did not (keep @m@); a reread failure
-- fails closed (model unchanged, fault returned). Never calls
-- 'restoreStoreState' (it would deadlock on the non-reentrant
-- gate) and never reissues the commit. Empty job and credential
-- lists reconcile trivially, so paths that never write them
-- observe exactly the old verdict.
reconcileUnderGate :: Store -> StoreDelta -> IO Bool
reconcileUnderGate store proj = do
  eToks <- storeLoadTokens store
  eMeta <- storeLoadMeta store
  eJobs <- storeLoadJobs store
  eCreds <- storeLoadCredentials store
  case (eToks, eMeta, eJobs, eCreds) of
    (Right loaded, Right meta, Right jobs, Right creds) ->
      pure (reconcileReload proj loaded == ReconciledPresent
        && metaPresent (sdPutMeta proj) meta
        && reconcileJobsReload proj jobs == ReconciledPresent
        && reconcileCredentialsReload proj creds == ReconciledPresent)
    _ -> pure False
  where
    metaPresent expected loaded =
      all (\(k, v) -> lookup k loaded == Just v) expected

-- | Publish a delta through the instance environment. Memory stays
-- the plain gate publication; a stored instance commits the
-- projected store half store-FIRST under the gate (masked, so no
-- async exception can land between durable success and the model
-- write): only 'Committed' -- or an unknown commit that
-- reconciles landed -- publishes @m'@; anything else keeps @m@
-- and reports the store fault. The store half merges the object
-- projection ('buildObjectProjection') with the durable
-- authentication projection ('projectAuthPuts', loaded only when
-- durable auth moved): an auth-only change is a real write, and
-- a transient-only change bypasses the store. A landed unknown
-- commit reloads authoritatively inline (clearing the backend
-- quarantine) and publishes the reconciled model; even a failed
-- reload still publishes, because the reload just proved durable
-- holds this delta, so @m'@ is the authority-matching state -
-- while a surviving quarantine fails the NEXT write closed
-- rather than this one. An unlanded commit keeps the model and
-- stays quarantined until close/reopen.
publishStd :: StdInstance -> StateDelta -> IO (Either ModelFault ())
publishStd inst delta = publishStdWithCred inst Nothing delta

-- | One gate-held credential rewrite: the home token, the seed
-- used only when no durable row exists (catalog-derived; a store
-- opened through 'openStdStore' always has a row for every
-- token, because the open refuses rowless tokens), and the pure
-- modification producing the committed row. The
-- read-modify-put runs inside the gate-held publish section,
-- so concurrent provisioning calls linearize instead of losing
-- each other's halves.
data CredentialUpdate = CredentialUpdate
  { cuToken :: !TokenId
  , cuSeed :: !CredentialRecord
  , cuModify :: !(CredentialRecord -> CredentialRecord)
  }

-- | 'publishStd' with an optional credential rewrite joining
-- the committed store half. 'Nothing' is exactly 'publishStd'
-- (same projections, same bypass rule, same ledger); 'Just'
-- loads the current credential row under the gate, applies the
-- modification, and commits the row with the model step - so a
-- granted InitPIN\/SetPIN persists its new PIN atomically with
-- its auth half, and a refused one persists nothing. The
-- issued event stays object-focused (a credential-only write
-- reports @issued{0,0,0}@: the counts name object puts, drops,
-- and meta rows, as before).
publishStdWithCred :: StdInstance -> Maybe CredentialUpdate -> StateDelta -> IO (Either ModelFault ())
publishStdWithCred inst mCred delta = case siStore inst of
  Nothing -> publish (siEnv inst) delta
  Just (StdStore store _ ids) -> mask_ $ do
    r <- withHeldModel (siEnv inst)
      (\m -> case publishDelta m delta of
        Left fault -> emit EvProjectFault >> pure (Left fault)
        Right m' -> do
          emit EvProjectOk
          let proj = buildObjectProjection ids m m' delta
          eAuthPuts <- authPutsOf store ids m m'
          case eAuthPuts of
            Left fault -> pure (Left fault)
            Right allAuthPuts -> do
              -- Only session state and the PIN attempt counters still
              -- move on a write-protected token: they stay in memory.
              let authPuts = filter ((`notElem` protectedTokens ids m) . trId) allAuthPuts
              eCredPuts <- credPutsOf store mCred
              case eCredPuts of
                Left fault -> pure (Left fault)
                Right credPuts ->
                  let full = (projDelta proj)
                        { sdPutTokens = authPuts, sdPutCredentials = credPuts }
                  in if nullProjection proj && null authPuts && null credPuts
                    then emit EvBypass >> pure (Right (Just m'))
                    else do
                      emit (EvIssued (projPuts proj) (projDrops proj) (projMeta proj))
                      res <- storeCommit store full
                      case res of
                        Committed -> emit EvCommitted >> pure (Right (Just m'))
                        NotCommitted _ -> emit EvNotCommitted >> pure (Left (storeFault res))
                        CommitUnknown _ -> do
                          emit EvUnknown
                          landed <- reconcileUnderGate store full
                          emit (EvReconciled landed)
                          if landed
                            then do
                              _ <- storeReload store
                              pure (Right (Just m'))
                            else do
                              reloadAfterFull store res
                              pure (Left (storeFault res)))
      (emit EvPublished)
    pure (fmap (const ()) r)
  where
    emit e = forM_ (siLedger inst) (`modifyIORef'` (++ [e]))
    storeFault = commitFault "object store commit: "

-- | The fault of a store commit that did not land. A store limit and a
-- full disk stay apart from malfunctions: the caller can free room.
commitFault :: String -> CommitResult -> ModelFault
commitFault what res = case res of
  NotCommitted (StoreLimit m) -> FaultStoreFull m
  NotCommitted (StoreFull m) -> FaultStoreFull m
  -- SQLite mostly finds the disk full at COMMIT, where the outcome
  -- counts as unknown. The caller has looked, and nothing landed.
  CommitUnknown (StoreFull m) -> FaultStoreFull m
  _ -> FaultInternal (what ++ show res)

-- | A full disk refuses the COMMIT before anything lands, but leaves
-- the token quarantined. Reload, so that the caller can destroy objects
-- to free space.
reloadAfterFull :: Store -> CommitResult -> IO ()
reloadAfterFull store res = case res of
  CommitUnknown (StoreFull _) -> () <$ storeReload store
  _ -> pure ()

-- | The return code of a publish that did not land.
faultRv :: ModelFault -> CULong
faultRv fault = case fault of
  FaultStoreFull _ -> stdRvOf CKR_DEVICE_MEMORY
  FaultAttributeValue _ -> stdRvOf CKR_ATTRIBUTE_VALUE_INVALID
  _ -> ckrGeneralError

-- | Load the current credential row and project the rewrite:
-- the stored row when present, else the catalog-derived seed.
-- A load failure fails the publish closed (the auth-projection
-- precedent: never fabricate, never skip silently).
credPutsOf :: Store -> Maybe CredentialUpdate -> IO (Either ModelFault [CredentialRecord])
credPutsOf _ Nothing = pure (Right [])
credPutsOf store (Just upd) = do
  eCreds <- storeLoadCredentials store
  case eCreds of
    Left err -> pure (Left (FaultInternal ("credential projection reload: " ++ show err)))
    Right creds ->
      let base = fromMaybe (cuSeed upd) (find ((== cuToken upd) . crToken) creds)
      in pure (Right [cuModify upd base])

-- | Load the current token rows and project the model step's
-- durable authentication half. Steps whose durable auth is
-- unchanged skip the load and project to no puts (a pure
-- pre-check, so the common session\/cursor\/object path pays no
-- read); a load failure or a missing moved row fails the
-- publish closed.
authPutsOf
  :: Store -> Map SlotId TokenId -> Model -> Model
  -> IO (Either ModelFault [TokenRecord])
authPutsOf store ids m m'
  | not (authMoved m m') = pure (Right [])
  | otherwise = do
      eLoaded <- storeLoadTokens store
      case eLoaded of
        Left err -> pure (Left (FaultInternal ("auth projection reload: " ++ show err)))
        Right loaded -> case projectAuthPuts ids loaded m m' of
          Nothing -> pure (Left (FaultInternal "auth projection: moved token row missing"))
          Just puts -> pure (Right puts)
  where
    authMoved a b = any (moved a b) (Map.keys (mTokenAuth b))
    moved a b slot = case (Map.lookup slot (mTokenAuth a), Map.lookup slot (mTokenAuth b)) of
      (Just before, Just after) -> authDurableChanged before after
      -- A post-model slot with no pre-model auth is
      -- inconsistent; the projection fails closed after the
      -- load instead of skipping silently.
      (Nothing, Just _) -> True
      _ -> False

-- | Publish a prepared commit, then drain its releases through the
-- instance backend (every commit-application site routes
-- here, so releases are impossible to forget). A faulted
-- publish still drains (drain-then-report) - releases free engine
-- resources that exist independent of the model commit.
publishCommit :: StdInstance -> PreparedCommit -> IO (Either ModelFault ())
publishCommit inst pc = publishCommitWithCred inst Nothing pc

-- | 'publishCommit' with an optional credential rewrite joining
-- the committed store half (the granted provisioning shape).
publishCommitWithCred :: StdInstance -> Maybe CredentialUpdate -> PreparedCommit -> IO (Either ModelFault ())
publishCommitWithCred inst mCred pc = do
  settled <- settleComputed (siBackend inst) (pcDelta pc)
  pr <- case settled of
    Nothing -> pure (Left (FaultAttributeValue "a supplied value is not the computed one"))
    Just delta -> publishStdWithCred inst mCred delta
  case pr of
    -- Drain-then-report - a faulted publish still drains
    -- (same orphan analysis as 'commitAndTryDeliver''s fault arm:
    -- releases free resources that exist independent of the
    -- commit; frees are idempotent takes).
    Left fault -> do
      drainReleases (siBackend inst) (pcReleases pc)
      pure (Left fault)
    Right () -> do
      drainReleases (siBackend inst) (pcReleases pc)
      pure (Right ())

-- | Publish a rejection's termination, then drain its releases
-- through the instance backend (stale-alloc orphans ride
-- rejections). Plan-time rejections carry none.
publishRejection :: StdInstance -> Rejection -> IO ()
publishRejection inst rej = do
  _ <- publishRejectionE inst rej
  pure ()

-- | 'publishRejection' reporting the publish outcome. A faulted
-- publish still drains (drain-then-report); the caller decides
-- the code. Login denials use this to fail closed: a retry/lock
-- write that does not land must not answer with the denial code
-- as if the attempt had counted.
publishRejectionE :: StdInstance -> Rejection -> IO (Either ModelFault ())
publishRejectionE inst rej = do
  pr <- publishStd inst (rejDelta rej)
  drainReleases (siBackend inst) (rejReleases rej)
  emitEnvRejectionCause (siEnv inst) rej
  pure pr

-- | The InitToken publish outcome: committed, refused for a
-- session that appeared under the gate, or faulted.
data InitTokenOutcome
  = InitTokenDone
  | InitTokenBusy
  | InitTokenFault !ModelFault

-- | Publish an InitToken delta: the model step plus the token
-- reinitialization half, store-first under the gate (masked).
-- The sessions-empty precondition re-checks on the CURRENT
-- model inside the gate, so a session opened between the
-- snapshot and the commit refuses with 'InitTokenBusy' (the
-- caller answers @CKR_SESSION_EXISTS@) instead of racing the
-- reinitialization: concurrent open-vs-init linearizes here,
-- and concurrent login-vs-PIN-change linearizes on the same
-- gate behind the C state lock. Memory instances take the same
-- gate-held path with no store half. Only 'Committed' - or an
-- unknown commit that reconciles landed - publishes @m'@.
publishStdInitToken
  :: StdInstance -> SlotId -> TokenId -> String -> ByteString
  -> StateDelta -> IO InitTokenOutcome
publishStdInitToken inst slot tid newLabel newSoPin delta = mask_ $ do
  busyVar <- newIORef False
  r <- withHeldModel (siEnv inst)
    (\m ->
      if (not . null) (sessionsOnSlot m slot)
        then writeIORef busyVar True >> pure (Right Nothing)
        else case publishDelta m delta of
          Left fault -> pure (Left fault)
          Right m' -> case siStore inst of
            Nothing -> pure (Right (Just m'))
            Just (StdStore store _ _) -> do
              eLoaded <- storeLoadTokens store
              eJobs <- storeLoadJobs store
              case (eLoaded, eJobs) of
                (Right loaded, Right jobs) ->
                  case buildInitTokenDelta slot tid newLabel newSoPin loaded jobs m' of
                    Nothing -> pure (Left (FaultInternal "init-token projection: token row missing"))
                    Just full -> do
                      res <- storeCommit store full
                      case res of
                        Committed -> pure (Right (Just m'))
                        NotCommitted _ -> pure (Left (initTokenStoreFault res))
                        CommitUnknown _ -> do
                          landed <- reconcileUnderGate store full
                          if landed
                            then do
                              _ <- storeReload store
                              pure (Right (Just m'))
                            else do
                              reloadAfterFull store res
                              pure (Left (initTokenStoreFault res))
                _ -> pure (Left (FaultInternal "init-token projection reload failed")))
    (pure ())
  busy <- readIORef busyVar
  pure (if busy then InitTokenBusy else either InitTokenFault (const InitTokenDone) r)
  where
    initTokenStoreFault = commitFault "init-token store commit: "

-- | Build the InitToken durable half: the token-row
-- replacement (same identity and slot, generation bumped, new
-- label, cleared post-state auth), the drops of every object
-- and job the token owns, the fresh SO credential with the
-- user PIN uninitialized, and the id/revision high-water marks
-- (the object-projection precedent). Scoped to exactly this
-- token: no other token's rows are named. 'Nothing' fails
-- closed: a missing token row or post-model auth is an
-- internal inconsistency, and the publish refuses instead of
-- fabricating a row.
buildInitTokenDelta
  :: SlotId -> TokenId -> String -> ByteString
  -> [(TokenRecord, [ObjectRecord])] -> [JobRecord] -> Model
  -> Maybe StoreDelta
buildInitTokenDelta slot tid newLabel newSoPin loaded jobs m' = do
  (row, _) <- find ((== tid) . trId . fst) loaded
  after <- Map.lookup slot (mTokenAuth m')
  let Generation g = trGeneration row
      replacement = row
        { trGeneration = Generation (g + 1)
        , trLabel = newLabel
        , trAuth = clearTransientAuth after
        }
      objDrops = [orId o | (t, os) <- loaded, trId t == tid, o <- os]
      jobDrops = [jrPersistentId j | j <- jobs, jrToken j == tid]
      cred = CredentialRecord tid newSoPin Nothing
  pure emptyDelta
    { sdPutTokens = [replacement]
    , sdDropObjects = objDrops
    , sdDropJobs = jobDrops
    , sdPutCredentials = [cred]
    , sdPutMeta = counterRows m'
    }


foreign export ccall "haskoki_std_close_all_sessions" haskokiStdCloseAllSessions
  :: StablePtr StdInstance -> CULong -> IO CULong

-- | Close every session on a seated slot (unseated slots refuse).
-- Each close plans against a fresh snapshot so last-close logout
-- fires exactly once, on the final close.
haskokiStdCloseAllSessions :: StablePtr StdInstance -> CULong -> IO CULong
haskokiStdCloseAllSessions ctx slot =
  withLiveStdCtx ctx $ \inst -> do
    (m0, slots) <- snapshotPresence (siEnv inst) (siSlots inst)
    case slotSnapshot slots slot of
      Left rv -> pure rv
      Right entry -> do
        let slotId = ssSlotId entry
            sids = map ssId (sessionsOnSlot m0 slotId)
        results <- forM sids $ \sid ->
          haskokiStdCloseSession ctx (fromIntegral (unSessionId sid))
        pure $ fromMaybe ckrOk (find (/= ckrOk) results)

-- | Cancel a session's active operations under its CKF_* selector
-- mask (unknown handles refuse; the planner clears the selected
-- slots and drains a cancelled live digest stream). The
-- CKF_FIND_OBJECTS bit (0x40, pinned header) drops the session's
-- find cursor. No flags, no change.


foreign export ccall "haskoki_std_close_session" haskokiStdCloseSession
  :: StablePtr StdInstance -> CULong -> IO CULong

-- | Close one session (unknown handles refuse; the engine also
-- destroys the session's objects and applies last-close logout).
haskokiStdCloseSession :: StablePtr StdInstance -> CULong -> IO CULong
haskokiStdCloseSession ctx (CULong h) =
  withStdCtx ctx $ \inst -> mask_ $ (`finally` syncSessionMarks inst) $ do
    m0 <- snapshotModel (siEnv inst)
    let req = Request Pkcs11_3_2 F_CloseSession (Just (SessionId (fromIntegral h)))
          Nothing BS.empty []
    case planCall (envRules (siEnv inst)) m0 req of
      Immediate pc -> do
        when (pcCode pc == CKR_OK) $
          abandonStdAsyncJobs inst (SessionId (fromIntegral h))
        pr <- publishCommit inst pc `finally` retireClosedSession inst (SessionId (fromIntegral h))
        case pr of
          Left fault -> pure (faultRv fault)
          Right ()
            | pcCode pc == CKR_OK -> do
                mPost <- snapshotModel (siEnv inst)
                let sid = SessionId (fromIntegral h)
                usdtFlushAbandoned inst m0 mPost sid
                usdtPurgeSession inst sid
                pure ckrOk
            | otherwise -> pure (stdRvOf (pcCode pc))
      Reject rej -> do
        publishRejection inst rej
        pure (stdRvOf (rejCode rej))
      Execute _ _ -> pure ckrGeneralError


-- Native-width comparison before converting a caller's slot to the core ID.
-- Existence is independent of presence and parked token auth metadata.
slotSnapshot :: [SlotSnapshot] -> CULong -> Either CULong SlotSnapshot
slotSnapshot snapshots native = case
    [entry | entry <- snapshots, fromIntegral (unSlotId (ssSlotId entry)) == native] of
  entry : _ -> Right entry
  [] -> Left ckrSlotIdInvalid


-- | Public slot/token calls hold the C state lock from owner resolution through
-- output publication. Reject closure before inspecting the retained snapshot.
-- Reuse the existing rollback-only preview; it never publishes or acknowledges,
-- even when the chosen slot is present, absent, fixed, or missing.
withLiveStdCtx :: StablePtr StdInstance -> (StdInstance -> IO CULong) -> IO CULong
withLiveStdCtx ctx k = withStdCtx ctx $ \inst -> do
  live <- previewPresence (siSlots inst) (SlotId 0) True
  case live of
    Left PresenceClosed -> pure (stdRvOf CKR_CRYPTOKI_NOT_INITIALIZED)
    _ -> k inst


-- | Release failures after model close cannot retain a callable association or
-- borrowed view. A failed publication with a still-live session retains both.
-- Async enablement retires here too, under the same guard: only a
-- session the model no longer holds is disabled, so rollback (a
-- faulted close publish) leaves the enabled set intact.
retireClosedSession :: StdInstance -> SessionId -> IO ()
retireClosedSession inst sid = do
  model <- snapshotModel (siEnv inst)
  when (isNothing (lookupSession model sid)) $ finishAll
    [ retireSessionNotify inst sid
    , clearCursor inst sid
    , freeStdAsyncView inst sid
    , disableAsyncSession (siAsyncTable inst) sid
    ]


terminateOperation :: StdInstance -> SessionId -> Operation -> IO CULong
terminateOperation inst sid op = do
  m0 <- snapshotModel (siEnv inst)
  case planTerminate m0 sid op of
    Immediate pc -> do
      bRv <- case op of
        OpDigest -> cancelStdAsyncBinding inst sid JobDigest
        OpSign -> cancelStdAsyncBinding inst sid JobSign
        _ -> pure ckrOk
      if bRv /= ckrOk
        then pure bRv
        else do
          pr <- publishCommit inst pc
          case pr of
            Left fault -> pure (faultRv fault)
            Right () -> do
              mPost <- snapshotModel (siEnv inst)
              usdtFlushAbandoned inst m0 mPost sid
              pure ckrOk
    Reject rej -> do
      publishRejection inst rej
      pure (stdRvOf (rejCode rej))
    Execute _ _ -> pure ckrGeneralError


-- | Cancel a session's live async binding, keeping it when the
-- cancel could not take effect (its durable mark failed): the
-- retry re-drives the mark instead of answering OK over a live
-- durable row. Any other outcome drops the binding and answers
-- OK, as before.
cancelStdAsyncBinding :: StdInstance -> SessionId -> JobFunction -> IO CULong
cancelStdAsyncBinding inst sid function = mask_ $ do
  bindings <- readIORef (siAsyncBindings inst)
  case lookupStdAsyncBinding sid function bindings of
    Nothing -> pure ckrOk
    Just binding -> do
      views <- readIORef (siAsyncViews inst)
      case Map.lookup sid views of
        Nothing -> do
          removeStdAsyncBinding inst sid function
          pure ckrOk
        Just view -> do
          rv <- cancelStdAsyncHandle view (sabHandle binding)
          if rv == stdRvOf CKR_OPERATION_CANCEL_FAILED
            then pure rv
            else do
              removeStdAsyncBinding inst sid function
              pure ckrOk

-- | Remember one GetID-issued persistent id under its detaching
-- session, so a later matching C_SessionCancel can resolve the
-- idle record (#97). Entries are consumed by cancel and dropped
-- by close (which never resolves records itself).


-- | Cancel a session's detached (GetID-issued, still idle) jobs
-- (#97). Jobs already attached elsewhere stay intact, terminal
-- records stay terminal; idle records resolve canceled, durably,
-- so a later join reports CKR_SAVED_STATE_INVALID instead of
-- delivering (#112). Answers CKR_OK when nothing needed canceling; a
-- failed store write is reported so cancel never claims an effect
-- it did not take. Jobs another process holds are skipped
-- without a write, and a refused cancel keeps the ids queued so
-- the retry refuses again (#97 follow-up).
cancelStdAsyncDetached :: StdInstance -> SessionId -> JobFunction -> IO CULong
cancelStdAsyncDetached inst sid function = mask_ $ do
  model <- snapshotModel (siEnv inst)
  -- The session's own token owns its detached ids (#124). No
  -- session or no context for its token means no durable records
  -- exist: drop any tracked ids, as before.
  let mDc = do
        st <- lookupSession model sid
        Map.lookup (slotTokenId inst (ssSlot st)) (siDetach inst)
  case mDc of
    Nothing -> do
      _ <- atomicModifyIORef' (siAsyncDetached inst) $ \m ->
        (Map.delete (sid, function) m, ())
      pure ckrOk
    Just dc -> do
      -- Taken before any writability check: a GetID racing this
      -- cancel must land either in this batch or in the next cancel,
      -- never in a dropped entry. A session-only cancel carries no
      -- ids and touches memory only, so write protection must not
      -- block it; a refused cancel requeues the ids instead, so the
      -- retry refuses again instead of answering OK with nothing
      -- canceled. Each id's state and attachment are read first: an
      -- id that needs no write drops silently even under write
      -- protection, and only ids whose cancellation still needs a
      -- write meet the writability gate.
      pids <- atomicModifyIORef' (siAsyncDetached inst) $ \m ->
        (Map.delete (sid, function) m, Map.findWithDefault [] (sid, function) m)
      case pids of
        [] -> pure ckrOk
        _ -> cancelRecords dc pids
  where
    cancelRecords dc pids = do
      -- Each id takes the store's write lock itself, like join: one
      -- commit consumes the held transaction ('beginTxn'), so a
      -- batch-wide lock would leave every id after the first
      -- unprotected. A refused lock fails the id, which requeues
      -- for the retry like any other failed write (#97 follow-up).
      -- Probing and writing stay under the same per-id lock, so a
      -- job another process completes mid-batch is seen terminal
      -- instead of canceled.
      protected <- storeWriteProtected inst sid
      blocked <- newIORef False
      failed <- fmap catMaybes $ forM pids $ \pid ->
        withWriteLock inst (const (Just pid)) (cancelOne dc protected blocked pid)
      unless (null failed) (requeue failed)
      refused <- readIORef blocked
      -- Cancel's published list (v3.2 5.6.5) carries the
      -- cancel-failed code for a cancel that cannot land, not
      -- the protection code.
      pure (if refused then stdRvOf CKR_OPERATION_CANCEL_FAILED
            else if null failed then ckrOk else ckrGeneralError)
    cancelOne dc protected blocked pid = do
      eJobs <- storeLoadJobs (dcStore dc)
      case eJobs of
        Left _ -> pure (Just pid)
        Right jobs ->
          case [r | r <- jobs, jrPersistentId r == pid] of
            [] -> pure Nothing
            (rec : _) -> case jrState rec of
              JobQueued -> cancelIfIdle dc protected blocked pid rec
              JobReady -> cancelIfIdle dc protected blocked pid rec
              _ -> pure Nothing
    cancelIfIdle dc protected blocked pid rec = do
      mAtt <- lookupAttachment dc pid
      case mAtt of
        Just (AttActive _ _) -> pure Nothing
        Just (AttTerminal _) -> pure Nothing
        Just (AttClaim {}) -> pure Nothing
        _ -> do
          -- Idle here says nothing about other processes (the join
          -- gate already says so): a job marked WorkingOn elsewhere
          -- belongs to them, and canceling it would steal their
          -- live job, so it is skipped without a write.
          elsewhere <- storeMarkedElsewhere (dcStore dc) (WorkingOn pid)
          if elsewhere
            then pure Nothing
            else if protected
              then writeIORef blocked True >> pure (Just pid)
              else do
                merr <- markStateCancel dc pid rec JobCanceled
                pure (pid <$ merr)
    requeue pids = atomicModifyIORef' (siAsyncDetached inst) $ \m ->
      (Map.insertWith (++) (sid, function) pids m, ())


-- | Select only the requested session and function, without invoking a worker.
lookupStdAsyncBinding
  :: SessionId -> JobFunction -> Map (SessionId, JobFunction) a -> Maybe a
lookupStdAsyncBinding sid function = Map.lookup (sid, function)


removeStdAsyncBinding :: StdInstance -> SessionId -> JobFunction -> IO ()
removeStdAsyncBinding inst sid function =
  atomicModifyIORef' (siAsyncBindings inst) $ \bindings ->
    (Map.delete (sid, function) bindings, ())

-- A worker may already have freed its opaque token. Membership is the only
-- permitted liveness test; cancellation goes through the worker (including
-- cancelJoined), never a native-token dereference in this adapter.


cancelStdAsyncHandle :: StablePtr AsyncCtx -> StablePtr JobHandle -> IO CULong
cancelStdAsyncHandle view handle = do
  c <- deRefStablePtr view
  live <- readIORef (acLive c)
  if Set.member (castStablePtrToPtr handle) live
    then haskokiAsyncCancel view handle
    else pure ckrOk

tokenSlot :: [SlotSnapshot] -> CULong -> Either CULong SlotId
tokenSlot snapshots native = do
  entry <- slotSnapshot snapshots native
  if ssPresent entry then Right (ssSlotId entry) else Left (stdRvOf CKR_TOKEN_NOT_PRESENT)
