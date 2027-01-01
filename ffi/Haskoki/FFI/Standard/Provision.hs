{- | Standard surface: init-token, init-pin, set-pin.

Split from 'Haskoki.FFI.Standard'; behaviour unchanged.
-}
{-# LANGUAGE ForeignFunctionInterface #-}
{-# LANGUAGE OverloadedStrings #-}

module Haskoki.FFI.Standard.Provision
  ( haskokiStdInitPin
  , haskokiStdInitToken
  , haskokiStdSetPin
  , refreshServing
  , refuseBlank
  ) where

import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import qualified Data.ByteString.Char8 as BC8
import Data.List (find)
import Data.IORef ( atomicModifyIORef', readIORef)
import qualified Data.Map.Strict as Map
import Data.Maybe ( fromMaybe)
import Data.Word ( Word8)
import Foreign.C.Types ( CULong (..))
import Foreign.Ptr ( Ptr, castPtr, nullPtr)
import Foreign.StablePtr
  ( StablePtr
  )

import Haskoki.FFI.Guards (rvOf)
import Haskoki.FFI.Memory (ifThere, readable)
import Haskoki.Model
  ( Model (..)
  , SessionState (..)
  , lookupSession
  , tokenProtected
  , sessionsOnSlot
  )
import Haskoki.Outcome
  ( PlanResult (..)
  , PreparedCommit (..)
  , Rejection (..)
  )
import Haskoki.Request
  ( FunctionId (..)
  , Request (..)
  )
import Haskoki.Runtime.Lifecycle
  ( envRules
  , snapshotModel
  , snapshotPresence
  )
import Haskoki.Runtime.Storage
  ( CredentialRecord (..)
  , Store (..)
  , StoreMark (..)
  , TokenRecord (..)
  )
import Haskoki.Session
  ( SessionLogin (..)
  , checkPinLength
  , effectivePolicy
  )
import Haskoki.Transition ( planCall)
import Haskoki.Types
  ( Pkcs11Version (..)
  , ReturnCode (..)
  , SessionId (..)
  , SlotId (..)
  )


import Haskoki.FFI.Standard.Instance
import Haskoki.FFI.Standard.Store
import Haskoki.FFI.Standard.Crypto
import Haskoki.FFI.Standard.Pure
import Haskoki.FFI.Standard.Publish

-- ---------------------------------------------------------------------------
-- provisioning (init-token/init-pin/set-pin)
-- ---------------------------------------------------------------------------

foreign export ccall "haskoki_std_init_token" haskokiStdInitToken
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8
  -> IO CULong
foreign export ccall "haskoki_std_init_pin" haskokiStdInitPin
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong
  -> IO CULong
foreign export ccall "haskoki_std_set_pin" haskokiStdSetPin
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8
  -> CULong -> IO CULong

updateServingCredential :: StdInstance -> SlotId -> (ServingCredential -> ServingCredential) -> IO ()
updateServingCredential inst slot f =
  atomicModifyIORef' (siServing inst) (\m -> (Map.insert slot (f (servingFor m slot)) m, ()))

-- | Mark one slot's serving entry dirty: its authority is
-- unknown (a provisioning write failed, so the commit may or
-- may not have landed). Authentication consults a dirty entry
-- only after 'refreshServing' re-syncs it.
markServingDirty :: StdInstance -> SlotId -> IO ()
markServingDirty inst slot =
  atomicModifyIORef' (siDirty inst) (\s -> (if slot `elem` s then s else slot : s, ()))

-- | Re-sync one slot's serving entry from the store: the token
-- row carries the authoritative label and the credential row
-- the authoritative PINs. The durable row is the only
-- authority: a missing token or credential row never falls
-- back to the catalog PINs. 'True' means the entry is
-- authoritative again (the slot clears); 'False' means the
-- re-read failed or found no row, and the caller must fail
-- closed without consulting the view. Memory instances have no durable half,
-- so the view is trivially authoritative there.
resyncServing :: StdInstance -> SlotId -> IO Bool
resyncServing inst slot = case siStore inst of
  Nothing -> pure True
  Just (StdStore store _ ids) -> do
    eToks <- storeLoadTokens store
    eCreds <- storeLoadCredentials store
    case (eToks, eCreds) of
      (Right loaded, Right creds) ->
        let tid = Map.findWithDefault (tokenIdForSlot slot) slot ids
        in case (find ((== tid) . trId . fst) loaded, find ((== tid) . crToken) creds) of
          -- The durable row is the only authority for a stored
          -- token: no row means no credential to serve, never a
          -- fallback to the configured PINs.
          (Just (row, _), Just cred) -> do
            let entry = ServingCredential
                  { scLabel = trLabel row
                  , scSoPin = crSoPin cred
                  , scUserPin = crUserPin cred
                  }
            atomicModifyIORef' (siServing inst) (\m -> (Map.insert slot entry m, ()))
            atomicModifyIORef' (siDirty inst) (\s -> (filter (/= slot) s, ()))
            pure True
          _ -> pure False
      _ -> pure False

-- | Settle one slot's serving entry before use: clean entries
-- answer immediately, dirty ones re-sync first. 'False' means
-- the view is unusable and the caller fails closed.
refreshServing :: StdInstance -> SlotId -> IO Bool
refreshServing inst slot = do
  dirty <- readIORef (siDirty inst)
  if slot `elem` dirty then resyncServing inst slot else pure True

-- | Settle one slot after a failed provisioning write: a
-- successful re-sync restores authority (the write either
-- landed, and the view picks it up, or did not, and the view
-- is confirmed); a failed re-sync marks the slot dirty so
-- later authentication fails closed instead of consulting a
-- possibly stale view.
settleServingAfterFailure :: StdInstance -> SlotId -> IO ()
settleServingAfterFailure inst slot = do
  ok <- resyncServing inst slot
  if ok then pure () else markServingDirty inst slot

-- | Go on, unless the token is blank. One whose credentials cannot be read
-- goes on too: the login refuses.
refuseBlank :: StdInstance -> SlotId -> IO CULong -> IO CULong
refuseBlank inst slot act = do
  _ <- refreshServing inst slot
  blank <- scBlank . (`servingFor` slot) <$> readIORef (siServing inst)
  if blank then pure ckrTokenNotInitialized else act

-- | Decode the fixed 32-byte InitToken label: trailing spaces
-- and NULs strip, and 1..32 remaining bytes become the stored
-- label (byte-preserving). An all-blank label refuses.
parseInitLabel :: ByteString -> Maybe String
parseInitLabel raw =
  let stripped = BS.dropWhileEnd (\w -> w == 0x20 || w == 0x00) raw
  in if BS.null stripped || BS.length stripped > 32
    then Nothing
    else Just (BC8.unpack stripped)

-- | Resolve the SetPIN role from a snapshot: the session's
-- slot plus whether the session is an SO session (the role
-- comes from the session state: read/write SO sessions
-- change the SO PIN, every other read/write session the user
-- PIN). 'Nothing' when the session is unknown or read-only
-- (the plan refuses both; this resolves the granted shape
-- only).
setPinRole :: Model -> SessionId -> Maybe (SlotId, Bool)
setPinRole m sid = do
  st <- lookupSession m sid
  if ssReadOnly st
    then Nothing
    else Just (ssSlot st, ssLogin st == LoginSO)

-- | Reinitialize the token in a slot: the SO PIN becomes the
-- caller bytes, the label becomes the caller label, every
-- object and detached job on the token is destroyed, the
-- generation bumps (stale job references refuse), the auth
-- state goes fresh, and the user PIN becomes uninitialized
-- (the SO sets it with 'C_InitPIN'). Every seated token
-- carries an SO PIN (on SQLite its durable credential row,
-- seeded with the token; in memory mode the catalog's), so this call always
-- takes the reinitialization path: the caller PIN is checked
-- against the token's existing SO PIN with the
-- position-constant 'pinsMatch' fold, and a mismatch consumes
-- one SO strike - the refusal carries the bumped counter and
-- locks deterministically at the policy limit (objects, jobs,
-- and credentials stay as they were; a locked SO denies with
-- @CKR_PIN_LOCKED@, consuming nothing). The SO PIN becomes
-- the caller bytes, which equal the existing SO PIN on this
-- path - rotate the SO PIN itself with 'C_SetPIN' from a
-- read/write SO session. The label pointer must offer 32 readable bytes
-- (NULL refuses); the PIN pointer must be non-null and offer
-- the passed length. Check order: bad slot first (the
-- universal discipline), then the SO-PIN length
-- (@CKR_PIN_LEN_RANGE@ outside the effective policy), then
-- the label shape and cross-token uniqueness (clients choose a
-- token by its label),
-- then the sessions-empty precondition
-- (@CKR_SESSION_EXISTS@, re-checked under the gate; sessions of other
-- processes count: "any application has an open session"), and
-- last the existing-PIN check (a state conflict refuses
-- before PIN evaluation, the login check-order precedent).
-- Only this token's rows commit; a refused call persists
-- its strike alone, and a durable write that does not land
-- fails with @CKR_GENERAL_ERROR@ (fail-closed: the denial
-- code never answers for an uncounted attempt).
-- A blank token ('scBlank') has no SO PIN yet: it takes the
-- caller's, and has @CKF_TOKEN_INITIALIZED@ from then on.
-- The new label is durable: later opens serve it whatever
-- @tokens.labels@ says.
haskokiStdInitToken
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8
  -> IO CULong
haskokiStdInitToken ctx slot pPin (CULong pinLen) pLabel =
  withLiveStdCtx ctx (\inst -> withWriteLock inst id (initTokenAs inst))
  where
    initTokenAs inst
      | pPin == nullPtr = pure ckrArgsBad
      | pinLen > maxPinBytes = pure ckrArgsBad
      | otherwise = do
          (m0, slots) <- snapshotPresence (siEnv inst) (siSlots inst)
          case tokenSlot slots slot of
            Left rv -> pure rv
            Right slotId
              -- Bad slots refuse first (the token-info
              -- discipline); a label that is not there refuses next.
              | otherwise -> ifThere (readable pLabel 32) $ do
              soPin <- BS.packCStringLen (castPtr pPin, fromIntegral pinLen)
              labelRaw <- BS.packCStringLen (castPtr pLabel, 32)
              let policy = effectivePolicy (envRules (siEnv inst))
              case checkPinLength policy (BS.length soPin) of
                Just _ -> pure ckrPinLenRange
                Nothing -> case parseInitLabel labelRaw of
                  Nothing -> pure ckrArgsBad
                  Just newLabel -> do
                    -- The uniqueness check needs an
                    -- authoritative view; a dirty entry that
                    -- would not re-sync fails the call.
                    clean <- refreshServing inst slotId
                    if not clean
                      then pure ckrGeneralError
                      else do
                        serving <- readIORef (siServing inst)
                        elsewhere <- maybe (pure False)
                          (\ss -> storeMarkedElsewhere (stdStore ss) (SessionsOn (slotTokenId inst slotId)))
                          (siStore inst)
                        if newLabel `elem` [scLabel e | (sl, e) <- Map.toList serving, sl /= slotId]
                          then pure ckrArgsBad
                          else if elsewhere || (not . null) (sessionsOnSlot m0 slotId)
                            then pure ckrSessionExists
                            else do
                              -- The reinit authorization: the
                              -- caller PIN must match the
                              -- token's existing SO PIN (the
                              -- post-refresh serving view, so
                              -- a dirty entry never
                              -- authorizes). The verdict rides
                              -- the request (the SetPIN
                              -- precedent); a bad verdict
                              -- consumes one SO strike (the
                              -- refusal persists its counter
                              -- delta, fail-closed).
                              -- A blank token takes any PIN.
                              let entry = servingFor serving slotId
                                  verdict
                                    | scBlank entry = ""
                                    | pinsMatch soPin (scSoPin entry) = ",so:ok"
                                    | otherwise = ",so:bad"
                              let req = Request Pkcs11_3_2 F_InitToken Nothing Nothing
                                    (BC8.pack ("slot=" ++ show (unSlotId slotId) ++ verdict)) []
                              case planCall (envRules (siEnv inst)) m0 req of
                                Immediate pc
                                  | pcCode pc == CKR_OK -> do
                                      out <- publishStdInitToken inst slotId
                                        (slotTokenId inst slotId) newLabel soPin (pcDelta pc)
                                      case out of
                                        InitTokenDone -> do
                                          updateServingCredential inst slotId
                                            (\e -> e { scLabel = newLabel
                                                     , scSoPin = soPin
                                                     , scUserPin = Nothing
                                                     })
                                          pure ckrOk
                                        InitTokenBusy -> pure ckrSessionExists
                                        InitTokenFault fault -> do
                                          settleServingAfterFailure inst slotId
                                          pure (faultRv fault)
                                  | otherwise -> pure ckrGeneralError
                                Reject rej -> do
                                  pr <- publishRejectionE inst rej
                                  case pr of
                                    -- Fail closed: the counter
                                    -- did not move, so the
                                    -- denial code (with its
                                    -- remaining-attempts
                                    -- implication) must not
                                    -- answer (the SetPIN shape).
                                    Left fault -> pure (faultRv fault)
                                    Right () -> pure (rvOf (rejCode rej))
                                Execute _ _ -> pure ckrGeneralError

-- | Set the user PIN from a read/write SO session (the SO
-- recovery shape: it also resets the user attempt counter
-- and clears a user lock). The PIN pointer must be non-null.
-- Check order: the new-PIN length (@CKR_PIN_LEN_RANGE@)
-- first, then the session (@CKR_SESSION_HANDLE_INVALID@ for
-- unknown sessions, @CKR_USER_NOT_LOGGED_IN@ unless the
-- session is a read/write SO session). The grant commits the
-- new user PIN with its auth half store-first
-- ('publishStdWithCred'); a durable write that does not land
-- fails with @CKR_GENERAL_ERROR@, and a refused call persists
-- nothing.
haskokiStdInitPin
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong
  -> IO CULong
haskokiStdInitPin ctx (CULong h) pPin (CULong pinLen) =
  withStdWrite ctx $ \inst -> initPinAs inst >>= usdtPolicyOnly F_InitPIN
  where
    initPinAs inst
      | pPin == nullPtr = pure ckrArgsBad
      | pinLen > maxPinBytes = pure ckrArgsBad
      | otherwise = do
          newPin <- BS.packCStringLen (castPtr pPin, fromIntegral pinLen)
          m0 <- snapshotModel (siEnv inst)
          let policy = effectivePolicy (envRules (siEnv inst))
          case checkPinLength policy (BS.length newPin) of
            Just _ -> pure ckrPinLenRange
            Nothing ->
              let sid = SessionId (fromIntegral h)
                  req = Request Pkcs11_3_2 F_InitPIN (Just sid) Nothing BS.empty []
              in case planCall (envRules (siEnv inst)) m0 req of
                Immediate pc
                  | pcCode pc == CKR_OK ->
                      case lookupSession m0 sid of
                        Nothing -> pure ckrGeneralError
                        Just st -> do
                          -- The seed must come from an
                          -- authoritative view: refuse rather
                          -- than seed from a dirty entry.
                          clean <- refreshServing inst (ssSlot st)
                          if not clean
                            then pure ckrGeneralError
                            else do
                              serving <- readIORef (siServing inst)
                              let slot = ssSlot st
                                  tid = slotTokenId inst slot
                                  cur = servingFor serving slot
                                  upd = CredentialUpdate tid
                                    (CredentialRecord tid (scSoPin cur) (scUserPin cur))
                                    (\c -> c { crUserPin = Just newPin })
                              pr <- publishCommitWithCred inst (Just upd) pc
                              case pr of
                                Left fault -> do
                                  settleServingAfterFailure inst slot
                                  pure (faultRv fault)
                                Right () -> do
                                  updateServingCredential inst slot
                                    (\e -> e { scUserPin = Just newPin })
                                  pure ckrOk
                  | otherwise -> pure ckrGeneralError
                Reject rej -> do
                  publishRejection inst rej
                  pure (rvOf (rejCode rej))
                Execute _ _ -> pure ckrGeneralError

-- | Change the session role's own PIN: a read/write SO
-- session changes the SO PIN, while a read/write public,
-- user, or context-acting-for-user session changes the user
-- PIN (the old PIN authenticates, so no login is required -
-- the reference session-state rule). Both PIN pointers must
-- be non-null. Check order: the new-PIN length
-- (@CKR_PIN_LEN_RANGE@) first, then the session
-- (@CKR_SESSION_HANDLE_INVALID@ for unknown sessions,
-- @CKR_SESSION_READ_ONLY@ for read-only ones), then the
-- old-PIN verdict. A locked role denies with @CKR_PIN_LOCKED@
-- before the verdict, consuming nothing; a wrong old PIN
-- consumes one role attempt and locks deterministically at
-- the policy limit (a SetPIN strike counts exactly like a
-- login strike). The grant commits the new PIN with its auth
-- half store-first; a durable write that does not land fails
-- with @CKR_GENERAL_ERROR@ instead of the denial code, and a
-- refused call persists nothing. Sessions stay logged in
-- across a PIN change, granted or denied.
haskokiStdSetPin
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8
  -> CULong -> IO CULong
haskokiStdSetPin ctx (CULong h) pOld (CULong oldLen) pNew (CULong newLen) =
  withStdWrite ctx $ \inst -> setPinAs inst >>= usdtPolicyOnly F_SetPIN
  where
    setPinAs inst
      | pOld == nullPtr || pNew == nullPtr = pure ckrArgsBad
      | oldLen > maxPinBytes || newLen > maxPinBytes = pure ckrArgsBad
      | otherwise = do
          oldPin <- BS.packCStringLen (castPtr pOld, fromIntegral oldLen)
          newPin <- BS.packCStringLen (castPtr pNew, fromIntegral newLen)
          m0 <- snapshotModel (siEnv inst)
          let policy = effectivePolicy (envRules (siEnv inst))
          case checkPinLength policy (BS.length newPin) of
            Just _ -> pure ckrPinLenRange
            Nothing -> do
              let sid = SessionId (fromIntegral h)
              mRole <- case lookupSession m0 sid of
                -- Unknown or read-only session: the plan
                -- refuses below, so the verdict is moot;
                -- compare against home (read-only and
                -- write-protected refuse before the kind
                -- check, so any kind agrees here).
                Nothing ->
                  pure (Right (Just ("user", fromMaybe BS.empty (scUserPin homeServing))))
                Just st
                  | ssReadOnly st || tokenProtected m0 (ssSlot st) ->
                      pure (Right (Just ("user", fromMaybe BS.empty (scUserPin homeServing))))
                  | otherwise -> do
                      -- The view re-reads after the refresh (a
                      -- re-sync may have replaced the entry).
                      clean <- refreshServing inst (ssSlot st)
                      if not clean
                        then pure (Left ckrGeneralError)
                        else do
                          serving <- readIORef (siServing inst)
                          let entry = servingFor serving (ssSlot st)
                          pure (if ssLogin st == LoginSO
                            then Right (Just ("so", scSoPin entry))
                            else case scUserPin entry of
                              -- Uninitialized user PIN: nothing
                              -- to change, so no attempt is
                              -- consumed.
                              Nothing -> Right Nothing
                              Just userPin -> Right (Just ("user", userPin)))
              case mRole of
                -- Dirty view that would not re-sync: fail
                -- closed rather than verify against it.
                Left rv -> pure rv
                Right Nothing -> pure ckrUserPinNotInitialized
                Right (Just (who, current)) -> do
                  let verdict
                        | pinsMatch oldPin current = "ok"
                        | otherwise = "bad"
                      req = Request Pkcs11_3_2 F_SetPIN (Just sid) Nothing
                        (who <> ":" <> verdict) []
                  case planCall (envRules (siEnv inst)) m0 req of
                    Immediate pc
                      | pcCode pc == CKR_OK ->
                          case setPinRole m0 sid of
                            Nothing -> pure ckrGeneralError
                            Just (slot, isSO) -> do
                              -- The seed must come from an
                              -- authoritative view (re-check:
                              -- the verdict read it above, but
                              -- authority is per-use).
                              clean <- refreshServing inst slot
                              if not clean
                                then pure ckrGeneralError
                                else do
                                  serving <- readIORef (siServing inst)
                                  let tid = slotTokenId inst slot
                                      cur = servingFor serving slot
                                      upd = CredentialUpdate tid
                                        (CredentialRecord tid (scSoPin cur) (scUserPin cur))
                                        (if isSO
                                          then \c -> c { crSoPin = newPin }
                                          else \c -> c { crUserPin = Just newPin })
                                  pr <- publishCommitWithCred inst (Just upd) pc
                                  case pr of
                                    Left fault -> do
                                      settleServingAfterFailure inst slot
                                      pure (faultRv fault)
                                    Right () -> do
                                      updateServingCredential inst slot
                                        (if isSO
                                          then \e -> e { scSoPin = newPin }
                                          else \e -> e { scUserPin = Just newPin })
                                      pure ckrOk
                      | otherwise -> pure ckrGeneralError
                    Reject rej -> do
                      pr <- publishRejectionE inst rej
                      case pr of
                        -- Fail closed: the counter did not move,
                        -- so the denial code (with its
                        -- remaining-attempts implication) must not
                        -- answer.
                        Left fault -> pure (faultRv fault)
                        Right () -> pure (rvOf (rejCode rej))
                    Execute _ _ -> pure ckrGeneralError
