{- | The planners that change sessions and logins: open, close, cancel,
login, logout, and the token and PIN set-up. They commit at once; no
engine work follows. -}
module Haskoki.Transition.Session
  ( planOpenSession
  , planCloseSession
  , planSessionCancel
  , planTerminate
  , planLogin
  , planLogout
  , planInitToken
  , planSetPin
  ) where

import qualified Data.ByteString as BS
import qualified Data.ByteString.Char8 as BC8
import qualified Data.Map.Strict as Map
import Data.Maybe (isJust, isNothing)

import qualified Haskoki.HandleTable as Handles
import Haskoki.Model
  ( Model (..)
  , ObjectState (..)
  , SessionState (..)
  , lookupTokenAuth
  , sessionsOnSlot
  , tokenProtected
  )
import Haskoki.Outcome
  ( DeltaOp (..)
  , PlanResult (..)
  , PreparedCommit (..)
  , Rejection (..)
  , ResourceRelease (..)
  , StateDelta (..)
  , refusal
  , success
  )
import Haskoki.Object
  ( objectPrivate
  )
import Haskoki.Operation
  ( SessionOps
  , cancelDropsPendingAuth
  , cancelOperation
  , cancelOps
  , commonKey
  , commonOf
  , hasAuthPendingOp
  , hasSingleAuthPendingOp
  , liveResourceOf
  , lookupSingle
  , removeSingle
  )
import Haskoki.Operation.Codec
  ( decodeCancelInput
  )
import Haskoki.Registry (Operation (..))
import Haskoki.Request
  ( Request (..)
  )
import Haskoki.Rules (Rules (..))
import Haskoki.Transition.InitPin
import Haskoki.Transition.Refuse
import Haskoki.Session
  ( ActiveLogin (..)
  , EffectivePolicy (epMaxPinAttempts)
  , LoginKind (..)
  , LoginOutcome (..)
  , PinCheck (..)
  , SessionLogin (..)
  , TokenAuth (taLogin, taPinChanged, taSoAttempts, taSoLocked, taUserAttempts, taUserLocked)
  , admitCode
  , admitSession
  , admitWritable
  , closeSessionAuth
  , denyCode
  , effectivePolicy
  , locksAt
  , loginAttempt
  , logoutToken
  , parseLoginArgs
  , parseNat
  , parseOpenArgs
  , tokenAuthNew
  )
import Haskoki.Types
  ( ExternalHandle
  , ReturnCode (..)
  , SessionId (..)
  , SlotId (..)
  )

-- | Plan OpenSession: decode @(slot, read-only)@ from the input,
-- admit against token presence, the session bound, and the SO/RO
-- exclusion, then commit the open immediately. The new session id is
-- allocated deterministically from the model counter.
planOpenSession :: Rules -> Model -> Request -> PlanResult
planOpenSession rules model req =
  case parseOpenArgs (reqInput req) of
    Nothing -> badArgs "malformed open-session arguments"
    Just (slot, readOnly) ->
      let mAuth = lookupTokenAuth model slot
          openCount = Map.size (mSessions model)
          -- Presence first, then write protection ("only read-only
          -- sessions may be opened", section 5.6.1).
          admitted = admitSession rules mAuth openCount readOnly
            *> admitWritable (tokenProtected model slot) False (not readOnly)
      in case admitted of
        Left deny -> Reject (refusal (admitCode deny) ["admission denied: " ++ show deny])
        Right () ->
          let sid = SessionId (mNextSession model)
          in Immediate (success [DeltaOpenSession sid slot readOnly] ["opened session " ++ show sid])

-- | Releases for the session's live backend contexts, if any
-- (closing a session mid-stream drains its contexts instead of
-- leaking them).
streamReleases :: SessionOps -> [ResourceRelease]
streamReleases ops =
  [ ReleaseEngineResource rid
  | kind <- [minBound .. maxBound]
  , Just active <- [lookupSingle ops kind]
  , Just rid <- [liveResourceOf (commonOf active)]
  ]

-- | Plan CloseSession: remove the session and destroy its session
-- objects (ownership, not visibility, decides destruction); when it
-- is the last session on its slot, the token logs out
-- (last-session-close logout rule) in the same atomic delta.
planCloseSession :: Model -> SessionState -> PlanResult
planCloseSession model st =
  let slot = ssSlot st
      remaining = length (sessionsOnSlot model slot) - 1
      closeOp = DeltaCloseSession (ssId st)
      ops = case lookupTokenAuth model slot of
        Nothing -> [closeOp]
        Just auth -> closeOp : logoutOps
          where
            auth' = closeSessionAuth auth remaining
            logoutOps
              | auth' /= auth = [DeltaSetTokenAuth slot auth']
              | otherwise = []
      destroys =
        [ DeltaDestroyObject oid
        | (oid, ost) <- Map.toAscList (mObjects model)
        , osOwner ost == Just (ssId st)
        ]
  in Immediate (success (ops ++ destroys) ["closed session " ++ show (ssId st)])
    { pcReleases = streamReleases (ssOps st)
    }

-- | Plan SessionCancel: decode the CKF_* selector mask and drop the
-- selected operations immediately (pure state transition, no engine
-- effect - the MCT recovery path depends on cancel clearing
-- CKR_OPERATION_ACTIVE). A cancelled live digest stream drains its
-- backend context, exactly as session close drains it; cancelling
-- an idle selection commits an empty delta. Cancelling the granted
-- operation invalidates the session's context grant (a grant for
-- one operation never authorizes the next); cancelling anything
-- else leaves it alone. Unknown sessions
-- reject (via 'withSession'); malformed flags refuse.
planSessionCancel :: Request -> SessionState -> PlanResult
planSessionCancel req st = case decodeCancelInput (reqInput req) of
  Nothing -> badArgs "malformed session-cancel flags"
  Just flags -> Immediate (cancelCommit st
    (cancelOps flags (ssOps st))
    (cancelDropsPendingAuth flags (ssOps st))
    ("cancelled session operations: " ++ show flags))

-- | Plan the termination of one function's operation (an Init call
-- with a NULL mechanism). With none active nothing changes.
planTerminate :: Model -> SessionId -> Operation -> PlanResult
planTerminate model sid op = withSessionSid model sid $ \st ->
  let before = ssOps st
      after = cancelOperation op before
  in Immediate (cancelCommit st after
       (hasAuthPendingOp before && not (hasAuthPendingOp after))
       ("terminated " ++ show op))

-- | Commit a session's surviving operations after a cancellation.
cancelCommit :: SessionState -> SessionOps -> Bool -> String -> PreparedCommit
cancelCommit st after dropsGrant why =
  let before = ssOps st
      delta = [DeltaSetSessionOps (ssId st) after | after /= before]
      loginDelta = [DeltaSetSessionLogin (ssId st) LoginUser
        | ssLogin st == LoginContextUser
        , dropsGrant
        ]
  in (success (delta ++ loginDelta) [why]) { pcReleases = retiredReleases before after }

-- | Plan Login: decode @(kind, principal, PIN verdict)@, run the
-- attempt, and commit. A denied attempt still persists its counter
-- movement (a rejection carrying a state delta); a token-wide grant
-- updates every session on the slot so a login through A is visible
-- through B, while a context grant touches only the calling session.
-- A context grant needs exactly one eligible active marked
-- operation on the calling session (binding by uniqueness), and a
-- context-PIN lockout while the user is logged in performs the full
-- logout transition rather than leaving ordinary login in place.
planLogin :: Rules -> Model -> Request -> SessionState -> PlanResult
planLogin rules model req st =
  case parseLoginArgs (reqInput req) of
    Nothing -> badArgs "malformed login arguments"
    Just (kind, mName, pin) ->
      let slot = ssSlot st
      in case lookupTokenAuth model slot of
        Nothing -> noToken
        Just auth ->
          let roExists = any ssReadOnly (sessionsOnSlot model slot)
          in case loginAttempt rules auth roExists
              (hasSingleAuthPendingOp (ssOps st)) kind mName pin of
            LoginDenied deny auth'
              | contextLockout kind auth' ->
                  let (authOut, _) = logoutToken auth'
                      (lops, lrels) = logoutTransition model slot authOut
                  in Reject (refusal (denyCode deny) ["login denied: " ++ show deny])
                    { rejDelta = StateDelta lops
                    , rejReleases = lrels
                    }
              | otherwise -> Reject (refusal (denyCode deny) ["login denied: " ++ show deny])
                { rejDelta = StateDelta (counterOps slot auth auth')
                }
            LoginGranted auth' granted ->
              let others = case kind of
                    LoginAsContext -> [ssId st]
                    _ -> map ssId (sessionsOnSlot model slot)
                  ops = DeltaSetTokenAuth slot auth'
                    : map (`DeltaSetSessionLogin` granted) others
              in Immediate (success ops ["login granted: " ++ show kind])
  where
    counterOps slot before after
      | before /= after = [DeltaSetTokenAuth slot after]
      | otherwise = []
    -- A context-PIN lockout while the user is logged in performs
    -- the full logout transition (PKCS #11 3.2 section 4.10): the
    -- locked role must not leave ordinary login in place.
    contextLockout :: LoginKind -> TokenAuth -> Bool
    contextLockout kind auth' =
      kind == LoginAsContext
        && taLogin auth' == Just AuthUser
        && taUserLocked auth'

-- | Plan Logout: clear the token login, return every session on
-- the slot to public, delete every handle bound to a live
-- private object on the slot, destroy every private session object
-- on the slot (PKCS #11 3.2 section 5.6.10 - token objects and
-- public session objects survive), and retire every cached
-- operation bound to a private key on the slot
-- ('retirePrivateKeyOps'). Invalidated handles never resurrect: a
-- later login mints fresh bindings through discovery, and only for
-- objects that survived. Logging out a public token rejects with
-- 'CKR_USER_NOT_LOGGED_IN' and no mutation.
planLogout :: Model -> SessionState -> PlanResult
planLogout model st =
  let slot = ssSlot st
  in case lookupTokenAuth model slot of
    Nothing -> noToken
    Just auth -> case logoutToken auth of
      (_, False) -> Reject (refusal CKR_USER_NOT_LOGGED_IN ["token not logged in"])
      (auth', True) ->
        let (ops, releases) = logoutTransition model slot auth'
        in Immediate (success ops ["logout"]) { pcReleases = releases }

-- | The full logout transition for a slot from an already-cleared
-- token auth: public sessions, deleted private handles, destroyed
-- private session objects, and retired private-key operations
-- (plus the live-stream releases retirement strands). Shared by
-- 'planLogout' and context-PIN lockout ('planLogin').
logoutTransition :: Model -> SlotId -> TokenAuth -> ([DeltaOp], [ResourceRelease])
logoutTransition model slot auth' =
  let sessions = sessionsOnSlot model slot
      retired s = retirePrivateKeyOps model (ssOps s)
      ops = DeltaSetTokenAuth slot auth'
        : map ((`DeltaSetSessionLogin` LoginPublic) . ssId) sessions
        ++ map DeltaUnbindHandle (privateHandlesOnSlot model slot)
        ++ [ DeltaSetSessionOps (ssId s) (retired s)
           | s <- sessions, retired s /= ssOps s
           ]
        ++ [ DeltaDestroyObject oid
           | (oid, ost) <- Map.toAscList (mObjects model)
           , osSlot ost == slot
           , objectPrivate ost
           , isJust (osOwner ost)
           ]
      releases = concat
        [ retiredReleases (ssOps s) (retired s)
        | s <- sessions
        ]
  in (ops, releases)

-- | Plan InitToken: the pure half of token reinitialization -
-- fresh authentication state ('tokenAuthNew': public, epoch
-- zero, counters zero, nothing locked) plus the destruction of
-- every object on the slot. Handles bound to destroyed objects
-- go with them in 'publishDelta', so no
-- invalidated handle can resurrect. The durable half (token-row
-- replacement with the bumped generation and new label, owned
-- job drops, the new SO credential) commits alongside this
-- delta on the FFI's gate-held path; the new PIN bytes never
-- ride the request.
--
-- Authorization rides the request as the FFI's old-PIN verdict
-- (the SetPIN precedent: @so:ok|bad@, never the PIN bytes).
-- A bare slot argument is a first initialization - the token
-- carries no SO PIN yet, so there is nothing to check against
-- - and plans the wipe. A good verdict plans the wipe; a bad
-- verdict consumes one SO strike, exactly like a wrong SO
-- login (the reinit check is an authorization oracle, not a
-- free guess): the refusal carries the bumped SO counter and
-- locks deterministically at the policy limit, while objects
-- and every other auth half survive untouched. A locked SO
-- denies a bad verdict with @CKR_PIN_LOCKED@ and an empty
-- delta (the login/SetPIN locked-first order: a locked role
-- consumes nothing); the good verdict still grants through
-- the lock. The token check precedes the verdict either way:
-- a missing token reports @CKR_TOKEN_NOT_PRESENT@, since
-- there is no existing PIN to check against. A granted reinit
-- clears locks as part of the fresh-auth reset - presenting
-- the SO PIN authorizes the reset, which is the locked-SO
-- recovery path (besides the offline @store unlock@ repair,
-- no other call clears an SO lock).
--
-- Precondition: zero sessions on the slot. The FFI enforces it
-- (a snapshot pre-check plus a gate-held re-check, both
-- answering the FFI-owned @CKR_SESSION_EXISTS@): the core has
-- no slot universe for that code, the slot-scoped FFI
-- precedent, so the planner takes the precondition as given.
-- With zero sessions the login is necessarily already clear
-- (last-session-close logout), but the plan overwrites with
-- fresh state unconditionally rather than asserting it.
planInitToken :: Rules -> Model -> Request -> PlanResult
planInitToken rules model req =
  case parseInitTokenArgs (reqInput req) of
    Nothing -> badArgs "malformed init-token arguments"
    Just (slot, verdict) -> case lookupTokenAuth model slot of
      Nothing -> noToken
      -- Before the PIN: a refused call must not cost an attempt.
      Just _
        | Left deny <- admitWritable (tokenProtected model slot) False True ->
            Reject (writeProtected deny)
      Just auth -> case verdict of
        Just PinIncorrect
          | taSoLocked auth -> Reject (refusal CKR_PIN_LOCKED ["SO PIN mismatch: reinit refused; role locked"])
          | otherwise ->
              let limit = epMaxPinAttempts (effectivePolicy rules)
                  n' = taSoAttempts auth + 1
                  code = if locksAt limit n' then CKR_PIN_LOCKED else CKR_PIN_INCORRECT
                  auth' = auth { taSoAttempts = n', taSoLocked = locksAt limit n' }
              in Reject (refusal code ["SO PIN mismatch: reinit refused"])
                { rejDelta = StateDelta [DeltaSetTokenAuth slot auth']
                }
        _ ->
          let destroys =
                [ DeltaDestroyObject oid
                | (oid, ost) <- Map.toAscList (mObjects model)
                , osSlot ost == slot
                ]
          in Immediate (success (DeltaSetTokenAuth slot tokenAuthNew : destroys) ["token reinitialized"])

-- | Decode InitToken arguments: @slot=\<nat\>@ with an
-- optional @,so:ok|bad@ reinit verdict (the FFI's old-PIN
-- check outcome; absent on a first initialization).
parseInitTokenArgs :: BS.ByteString -> Maybe (SlotId, Maybe PinCheck)
parseInitTokenArgs bs = case BC8.split ',' bs of
  [slotPart] -> (, Nothing) <$> parseSlotPart slotPart
  [slotPart, verdictPart] ->
    (,) <$> parseSlotPart slotPart <*> (Just <$> parseVerdict verdictPart)
  _ -> Nothing
  where
    parseSlotPart part = do
      rest <- BS.stripPrefix (BC8.pack "slot=") part
      SlotId <$> parseNat rest
    parseVerdict part
      | part == BC8.pack "so:ok" = Just PinCorrect
      | part == BC8.pack "so:bad" = Just PinIncorrect
      | otherwise = Nothing

-- | Plan SetPIN: the session's role changes its own PIN. The
-- request reuses the login-argument shape (@user:ok|bad@,
-- @so:ok|bad@: role plus the FFI's old-PIN verdict - never the
-- PIN bytes); a context kind refuses (a one-operation grant
-- never changes credentials). The role comes from the SESSION
-- state, exactly like the reference state machine: a
-- read/write SO session changes the SO PIN, while a
-- read/write public, user, or context-acting-for-user session
-- changes the user PIN (the old PIN authenticates, so no
-- login is required); a read-only session refuses with
-- 'CKR_SESSION_READ_ONLY'. Check order: read-only first,
-- then the kind must agree with the session role (a
-- contradiction refuses with 'CKR_ARGUMENTS_BAD' - the FFI
-- never sends one), then a locked role denies with
-- 'CKR_PIN_LOCKED' (consuming nothing), then the verdict
-- decides. A wrong
-- old PIN bumps the role counter and locks deterministically
-- at the policy limit (a SetPIN strike counts exactly like a
-- login strike); a correct old PIN resets the role counter
-- (never unlocking a locked role - unreachable here, since
-- locked denies above). The new PIN bytes commit as the
-- durable credential fragment alongside this delta. Sessions
-- stay logged in: a PIN change, granted or denied, never logs
-- the token out.
planSetPin :: Rules -> Model -> Request -> SessionState -> PlanResult
planSetPin rules model req st =
  case parseLoginArgs (reqInput req) of
    Nothing -> badArgs "malformed set-pin arguments"
    Just (kind, _, pin) -> case kind of
      LoginAsContext -> badArgs "context sessions never change PINs"
      _ ->
        let slot = ssSlot st
        in case lookupTokenAuth model slot of
          Nothing -> noToken
          Just auth ->
            let limit = epMaxPinAttempts (effectivePolicy rules)
                kindIsSO = case kind of
                  LoginAsSO -> True
                  _ -> False
                (roleLocked, roleAttempts) = case kind of
                  LoginAsSO -> (taSoLocked auth, taSoAttempts auth)
                  _ -> (taUserLocked auth, taUserAttempts auth)
            in case admitWritable (tokenProtected model (ssSlot st)) (ssReadOnly st) True of
              Left deny -> Reject (refusal (admitCode deny) ["set-pin denied: " ++ show deny])
              Right () -> if kindIsSO /= (ssLogin st == LoginSO)
                then badArgs "set-pin role contradicts the session login"
                else if roleLocked
                  then Reject (refusal CKR_PIN_LOCKED ["set-pin denied: role locked"])
                  else case pin of
                    PinIncorrect ->
                      let n' = roleAttempts + 1
                          code = if locksAt limit n' then CKR_PIN_LOCKED else CKR_PIN_INCORRECT
                          auth' = case kind of
                            LoginAsSO -> auth
                              { taSoAttempts = n', taSoLocked = locksAt limit n' }
                            _ -> auth
                              { taUserAttempts = n', taUserLocked = locksAt limit n' }
                      in Reject (refusal code ["set-pin denied: old PIN incorrect"])
                        { rejDelta = StateDelta [DeltaSetTokenAuth slot auth']
                        }
                    PinCorrect ->
                      let auth' = case kind of
                            LoginAsSO -> auth { taSoAttempts = 0 }
                            _ -> auth { taUserAttempts = 0, taPinChanged = True }
                          ops = [DeltaSetTokenAuth slot auth' | auth' /= auth]
                      in Immediate (success ops ["PIN changed"])

-- | Handles bound to live private objects on a slot, ascending.
privateHandlesOnSlot :: Model -> SlotId -> [ExternalHandle]
privateHandlesOnSlot model slot =
  [ h
  | (h, oid) <- Handles.toList (mHandles model)
  , Just ost <- [Map.lookup oid (mObjects model)]
  , osSlot ost == slot
  , objectPrivate ost
  ]

-- | Retire the cached operations a logout strands: every slot bound
-- to a private key object drops (its staged output retires with it
-- - staged bytes live in the same slot), as does every slot whose
-- key no longer resolves to a live object (destroy leaves 'ssOps'
-- intact, and staged recalls deliver without key resolution, so an
-- unresolvable key fails closed - its original classification is
-- unknowable and its staged bytes may be sensitive). Unkeyed
-- operations (digest) and live public-key operations survive: logout
-- ends private-key use, nothing else.
retirePrivateKeyOps :: Model -> SessionOps -> SessionOps
retirePrivateKeyOps model ops =
  foldr removeSingle ops [ kind | kind <- [minBound .. maxBound], killSingle kind ]
  where
    killSingle kind = case lookupSingle ops kind of
      Just active -> killKey (commonOf active)
      Nothing -> False
    killKey sc = case commonKey sc of
      Just oid -> case Map.lookup oid (mObjects model) of
        Just ost -> objectPrivate ost
        Nothing -> True
      Nothing -> False

-- | Releases for the live backend contexts retirement strands:
-- every dropped slot holding a live digest or HMAC context drains
-- with the commit, as the retired slot no longer references it
-- ('planSessionCancel', logout). Slots that survive keep theirs:
-- their finishers already released what they consumed.
retiredReleases :: SessionOps -> SessionOps -> [ResourceRelease]
retiredReleases before after =
  [ ReleaseEngineResource rid
  | kind <- [minBound .. maxBound]
  , Just active <- [lookupSingle before kind]
  , isNothing (lookupSingle after kind)
  , Just rid <- [liveResourceOf (commonOf active)]
  ]
