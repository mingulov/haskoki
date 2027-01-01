{- | Session/token/authentication lifecycle model (pure).

Login state is per token (slot); sessions observe it. 'TokenAuth'
carries the active login, the authentication epoch (bumped on every
login/logout transition so dependent reservations can key off it),
per-role PIN-attempt counters with deterministic lockout, and the
optional named-user principal.

Check order inside 'loginAttempt' (documented, tested): state
conflicts (already/another logged in, SO/RO exclusion,
context-requires-user-login, context-needs-single-pending-op) are decided
BEFORE PIN evaluation, so a call that cannot succeed never consumes
an attempt. A locked role denies everything for that role,
including conflict-shaped calls.
-}
{-# LANGUAGE OverloadedStrings #-}
module Haskoki.Session
  ( -- * Login state
    SessionLogin (..)
  , ActiveLogin (..)
  , LoginKind (..)
  , PinCheck (..)
  , TokenAuth (..)
  , tokenAuthNew
    -- * Durable/transient split
  , DurableAuth (..)
  , durableAuthOf
  , clearTransientAuth
  , authDurableChanged
    -- * Login attempts
  , LoginDeny (..)
  , denyCode
  , LoginOutcome (..)
  , locksAt
  , loginAttempt
  , logoutToken
  , closeSessionAuth
    -- * Session admission
  , AdmitDeny (..)
  , admitCode
  , admitSession
  , admitObjects
  , admitToken
  , admitWritable
  , admitPrivate
    -- * Effective session/PIN policy
  , EffectivePolicy (..)
  , effectivePolicy
  , policyPinMinLen
  , policyPinMaxLen
  , PinLengthDeny (..)
  , checkPinLength
    -- * Request-argument codecs
  , parseOpenArgs
  , parseLoginArgs
  , parseNat
  ) where

import Data.ByteString (ByteString)
import qualified Data.ByteString as BS
import qualified Data.ByteString.Char8 as BC8

import Haskoki.Rules (Rules (..))
import Haskoki.Types (ReturnCode (..), SlotId (..))

-- | What one session observes: public, logged in as user or SO, or
-- holding a one-session context-specific grant.
data SessionLogin
  = LoginPublic
  | LoginUser
  | LoginSO
  | LoginContextUser
  deriving (Eq, Show)

-- | Token-level active login. A context-specific grant never changes
-- this; it touches exactly one session.
data ActiveLogin
  = AuthUser
  | AuthSO
  deriving (Eq, Show)

-- | Which role a login call targets. 'LoginAsContext' re-authenticates
-- the user for a single session while the token stays user-logged-in.
data LoginKind
  = LoginAsUser
  | LoginAsSO
  | LoginAsContext
  deriving (Eq, Show)

-- | Modeled PIN verdict. Real PIN verification is a runtime/engine
-- concern (later tasks); the core counts attempts deterministically
-- off this verdict.
data PinCheck
  = PinCorrect
  | PinIncorrect
  deriving (Eq, Show)

-- | Per-token authentication state.
data TokenAuth = TokenAuth
  { taLogin :: !(Maybe ActiveLogin)
  , taPrincipal :: !(Maybe String)
  , taAuthEpoch :: !Int
  , taUserAttempts :: !Int
  , taSoAttempts :: !Int
  , taUserLocked :: !Bool
  , taSoLocked :: !Bool
  , taPinChanged :: !Bool
    -- ^ The user changed the PIN since a PIN change was last asked
    -- for (the @pin_change_required@ setting). Never stored.
  } deriving (Eq, Show)

-- | Whether the @n@th consecutive wrong PIN locks a role. A limit of
-- zero never locks.
locksAt :: Int -> Int -> Bool
locksAt limit n = limit > 0 && n >= limit

-- | Fresh token: public, epoch zero, counters zero, nothing locked.
tokenAuthNew :: TokenAuth
tokenAuthNew = TokenAuth
  { taLogin = Nothing
  , taPrincipal = Nothing
  , taAuthEpoch = 0
  , taUserAttempts = 0
  , taSoAttempts = 0
  , taUserLocked = False
  , taSoLocked = False
  , taPinChanged = False
  }

-- | The DURABLE half of 'TokenAuth': per-role PIN retry counters
-- and lock flags. This is the only authentication state the store
-- persists; everything else in 'TokenAuth' is transient.
data DurableAuth = DurableAuth
  { daUserAttempts :: !Int
  , daSoAttempts :: !Int
  , daUserLocked :: !Bool
  , daSoLocked :: !Bool
  } deriving (Eq, Show)

-- | Project a token auth onto its durable half.
durableAuthOf :: TokenAuth -> DurableAuth
durableAuthOf a = DurableAuth
  { daUserAttempts = taUserAttempts a
  , daSoAttempts = taSoAttempts a
  , daUserLocked = taUserLocked a
  , daSoLocked = taSoLocked a
  }

-- | Clear the TRANSIENT half of a token auth: the active
-- application login, the named-user principal, and the session
-- epoch. Counters and locks pass through untouched. Stored
-- records always carry the cleared form, so reopening never
-- restores an authenticated application session, a principal, or
-- a stale epoch; per-operation context grants live on sessions
-- alone and are never stored either.
clearTransientAuth :: TokenAuth -> TokenAuth
clearTransientAuth a = a
  { taLogin = Nothing
  , taPrincipal = Nothing
  , taAuthEpoch = 0
  }

-- | Whether the durable half changed between two token auths.
-- The commit-before-return rule keys off exactly this: a login,
-- logout, or session-close transition commits its token row
-- before the caller observes the return code if and only if the
-- durable projection moved. In particular:
--
-- * a failed attempt (counter bump, possibly locking the role)
--   commits before @CKR_PIN_INCORRECT@\/@CKR_PIN_LOCKED@;
-- * a granted login commits before @CKR_OK@ exactly when it
--   resets a nonzero attempt counter, and bypasses the store
--   when the durable half is already settled (fresh token);
-- * a logout, a last-session-close logout, and a conflict denial
--   that moves nothing are transient-only and bypass the store;
-- * a context grant commits before @CKR_OK@ exactly when it
--   resets a nonzero user counter (the one-session grant itself
--   stays transient);
-- * a context-PIN lockout commits the lock before
--   @CKR_PIN_LOCKED@ (the forced logout transition rides along
--   in memory only).
authDurableChanged :: TokenAuth -> TokenAuth -> Bool
authDurableChanged before after = durableAuthOf before /= durableAuthOf after

-- | Why a login attempt was denied. 'DenyPinIncorrect' carries the
-- attempts remaining before lockout.
data LoginDeny
  = DenyAlreadyLoggedIn
  | DenyAnotherLoggedIn
  | DenyPinIncorrect { denyRemaining :: !Int }
  | DenyPinLocked
  | DenyReadOnlyExists
  | DenyUserNotLoggedIn
  | DenyNoActiveOp
  deriving (Eq, Show)

-- | Source-defined return code for each denial.
denyCode :: LoginDeny -> ReturnCode
denyCode d = case d of
  DenyAlreadyLoggedIn -> CKR_USER_ALREADY_LOGGED_IN
  DenyAnotherLoggedIn -> CKR_USER_ANOTHER_ALREADY_LOGGED_IN
  DenyPinIncorrect _ -> CKR_PIN_INCORRECT
  DenyPinLocked -> CKR_PIN_LOCKED
  DenyReadOnlyExists -> CKR_SESSION_READ_ONLY_EXISTS
  DenyUserNotLoggedIn -> CKR_USER_NOT_LOGGED_IN
  DenyNoActiveOp -> CKR_OPERATION_NOT_INITIALIZED

-- | A login attempt always yields the token state to persist (failed
-- attempts move counters) plus either the denial or the granted
-- session login.
data LoginOutcome
  = LoginDenied !LoginDeny !TokenAuth
  | LoginGranted !TokenAuth !SessionLogin
  deriving (Eq, Show)

-- | Attempt a login. State conflicts are decided before PIN
-- evaluation; a locked role denies before anything else for that
-- role. Counters reset on success and lock deterministically at
-- 'rulesMaxPinAttempts' failures (default 3, 0 never locks).
loginAttempt
  :: Rules
  -> TokenAuth
  -> Bool -- ^ a read-only session is open on this slot
  -> Bool -- ^ the session holds exactly one eligible pending-auth operation
  -> LoginKind
  -> Maybe String -- ^ named-user principal ('Nothing' = default)
  -> PinCheck
  -> LoginOutcome
loginAttempt rules auth roExists hasEligible kind mName pin =
  let limit = epMaxPinAttempts (effectivePolicy rules)
      locked = case kind of
        LoginAsUser -> taUserLocked auth
        LoginAsContext -> taUserLocked auth
        LoginAsSO -> taSoLocked auth
  in if locked
    then LoginDenied DenyPinLocked auth
    else case checkConflict auth roExists hasEligible kind of
      Just deny -> LoginDenied deny auth
      Nothing -> case pin of
        PinIncorrect -> LoginDenied (bump limit) (bumpAuth limit)
        PinCorrect -> LoginGranted (grantAuth kind mName) (grantLogin kind)
  where
    -- State conflicts first: a doomed call consumes no attempts.
    -- A context grant needs exactly one always-authenticate
    -- operation still awaiting its first data call (binding by
    -- uniqueness) - zero, a merely active plain operation, or two
    -- pending operations refuse before PIN evaluation.
    checkConflict :: TokenAuth -> Bool -> Bool -> LoginKind -> Maybe LoginDeny
    checkConflict a ro hasPending k = case k of
      LoginAsUser -> case taLogin a of
        Just AuthSO -> Just DenyAnotherLoggedIn
        Just AuthUser -> Just DenyAlreadyLoggedIn
        Nothing -> Nothing
      LoginAsSO -> case taLogin a of
        Just AuthUser -> Just DenyAnotherLoggedIn
        Just AuthSO -> Just DenyAlreadyLoggedIn
        Nothing
          | ro -> Just DenyReadOnlyExists
          | otherwise -> Nothing
      LoginAsContext -> case taLogin a of
        Just AuthUser
          | hasPending -> Nothing
          | otherwise -> Just DenyNoActiveOp
        Just AuthSO -> Just DenyAnotherLoggedIn
        Nothing -> Just DenyUserNotLoggedIn
    -- Failed attempt: bump the role counter, lock at the limit.
    bump :: Int -> LoginDeny
    bump limit =
      let n' = attemptsOf kind auth + 1
      in if locksAt limit n' then DenyPinLocked else DenyPinIncorrect (max 0 (limit - n'))
    bumpAuth :: Int -> TokenAuth
    bumpAuth limit = case kind of
      LoginAsSO ->
        let n' = taSoAttempts auth + 1
        in auth { taSoAttempts = n', taSoLocked = locksAt limit n' }
      _ ->
        let n' = taUserAttempts auth + 1
        in auth { taUserAttempts = n', taUserLocked = locksAt limit n' }
    grantAuth :: LoginKind -> Maybe String -> TokenAuth
    grantAuth k name = case k of
      LoginAsUser -> auth
        { taLogin = Just AuthUser
        , taPrincipal = name
        , taAuthEpoch = taAuthEpoch auth + 1
        , taUserAttempts = 0
        }
      LoginAsSO -> auth
        { taLogin = Just AuthSO
        , taPrincipal = Nothing
        , taAuthEpoch = taAuthEpoch auth + 1
        , taSoAttempts = 0
        }
      LoginAsContext -> auth { taUserAttempts = 0 }
    grantLogin :: LoginKind -> SessionLogin
    grantLogin k = case k of
      LoginAsUser -> LoginUser
      LoginAsSO -> LoginSO
      LoginAsContext -> LoginContextUser

-- | Attempts consumed so far for the role behind a login kind.
attemptsOf :: LoginKind -> TokenAuth -> Int
attemptsOf kind auth = case kind of
  LoginAsSO -> taSoAttempts auth
  _ -> taUserAttempts auth

-- | Log the token out. Returns the updated auth plus whether a login
-- was actually cleared. Epoch bumps only on a real transition.
logoutToken :: TokenAuth -> (TokenAuth, Bool)
logoutToken auth = case taLogin auth of
  Nothing -> (auth, False)
  Just _ ->
    ( auth { taLogin = Nothing
           , taPrincipal = Nothing
           , taAuthEpoch = taAuthEpoch auth + 1
           }
    , True
    )

-- | Last-session-close logout rule: when the final session on a slot
-- closes (remaining count zero), any active login is cleared and the
-- epoch bumps. Otherwise the auth state is unchanged.
closeSessionAuth :: TokenAuth -> Int -> TokenAuth
closeSessionAuth auth remaining
  | remaining <= 0 = fst (logoutToken auth)
  | otherwise = auth

-- | Why admission was denied (sessions, objects, or token seating).
data AdmitDeny
  = AdmitTokenAbsent
  | AdmitSessionsFull
  | AdmitReadOnlyWhileSO
  | AdmitObjectsFull
  | AdmitTokensFull
  | AdmitReadOnly
  | AdmitWriteProtected
  | AdmitLoginRequired
  deriving (Eq, Show)

-- | Source-defined return code for each admission denial: a full
-- token reports @CKR_DEVICE_MEMORY@ for objects and
-- @CKR_SESSION_COUNT@ for sessions; a full provider has no room for
-- another token (@CKR_HOST_MEMORY@).
admitCode :: AdmitDeny -> ReturnCode
admitCode d = case d of
  AdmitTokenAbsent -> CKR_TOKEN_NOT_PRESENT
  AdmitSessionsFull -> CKR_SESSION_COUNT
  AdmitReadOnlyWhileSO -> CKR_SESSION_READ_WRITE_SO_EXISTS
  AdmitObjectsFull -> CKR_DEVICE_MEMORY
  AdmitTokensFull -> CKR_HOST_MEMORY
  AdmitReadOnly -> CKR_SESSION_READ_ONLY
  AdmitWriteProtected -> CKR_TOKEN_WRITE_PROTECTED
  AdmitLoginRequired -> CKR_USER_NOT_LOGGED_IN

-- | Admit a session open: the slot must hold a token, the session
-- bound must not be exhausted, and a read-only session must not open
-- while the SO is logged in (SO/RO exclusion, both directions).
-- The bound is the effective provider capacity ('epProviderMaxSessions'):
-- callers pass the PROVIDER-wide open count, so one token's opens
-- consume capacity shared with every other token.
admitSession :: Rules -> Maybe TokenAuth -> Int -> Bool -> Either AdmitDeny ()
admitSession rules mAuth openCount readOnly =
  case mAuth of
    Nothing -> Left AdmitTokenAbsent
    Just auth
      | openCount >= epProviderMaxSessions (effectivePolicy rules) ->
          Left AdmitSessionsFull
      | readOnly && taLogin auth == Just AuthSO -> Left AdmitReadOnlyWhileSO
      | otherwise -> Right ()

-- | Admit the creation of @newCount@ objects against the object
-- bound: @openCount@ live objects plus the newcomers must fit. Pair
-- generation admits with @newCount = 2@; every other creation seam
-- admits with 1.
admitObjects :: Rules -> Int -> Int -> Either AdmitDeny ()
admitObjects rules openCount newCount
  | openCount + newCount > rulesMaxObjects rules = Left AdmitObjectsFull
  | otherwise = Right ()

-- | Admit seating one more token against the slot bound:
-- @seatedCount@ already-seated tokens must leave room.
admitToken :: Rules -> Int -> Either AdmitDeny ()
admitToken rules seatedCount
  | seatedCount >= rulesMaxTokens rules = Left AdmitTokensFull
  | otherwise = Right ()

-- | Admit a mutation against the token's write protection, the
-- session's read-only flag and whether the target lives on the
-- token: the ONE pure writability decision. Whatever changes the
-- token itself (a read/write session, a PIN, a reinitialization)
-- asks with a token target.
-- A write-protected token denies every token target with
-- 'AdmitWriteProtected', and that wins over the session mode
-- (PKCS #11 v3.2 section 5.1.6: CKR_TOKEN_WRITE_PROTECTED "has higher
-- priority than CKR_SESSION_READ_ONLY"). Otherwise:
-- Read/write sessions admit everything; read-only sessions admit
-- session objects and deny token objects with 'AdmitReadOnly'
-- (PKCS #11 Base v3.0 section 5.7.1-5.7.3: "only session objects
-- can be created/destroyed during a read-only session"). Every
-- creation path (create, copy, generate, keypair, unwrap, derive,
-- encapsulate, decapsulate) and every mutation of an existing
-- object (set-attributes, destroy) enforces this where the owner
-- is decided: the object planners decide inline, and the key-plan
-- runner decides over the pending work ('admitPending') before
-- any effect runs. Reads,
-- pure crypto, wrap (no object created), session lifecycle, and
-- random generation are ungated (no object mutation). Public
-- token objects stay mutable from public read/write sessions: the
-- selected standard baseline (PKCS #11 3.2 sections 5.7.1-5.7.3
-- and usage guide 2.6.3-2.6.4) restricts only private
-- creation/destruction to the normal user and token changes to
-- read/write sessions, so no universal login check belongs here.
admitWritable :: Bool -> Bool -> Bool -> Either AdmitDeny ()
admitWritable protected readOnly isToken
  | protected && isToken = Left AdmitWriteProtected
  | readOnly && isToken = Left AdmitReadOnly
  | otherwise = Right ()

-- | Admit private-object creation against the session login: only
-- the normal user (plain or holding a context grant) admits; public
-- and SO sessions creating a private object deny with
-- 'AdmitLoginRequired' (PKCS #11 3.2 section 5.7.1-5.7.2: private
-- objects are created under a user login - SO authentication is a
-- distinct role that administers public objects only). Checked
-- before 'admitWritable': authentication outranks the session mode.
admitPrivate :: SessionLogin -> Bool -> Either AdmitDeny ()
admitPrivate login wantsPrivate
  | not wantsPrivate = Right ()
  | login == LoginUser || login == LoginContextUser = Right ()
  | otherwise = Left AdmitLoginRequired

-- | The ONE effective session/PIN policy: the single source native
-- metadata ('CK_TOKEN_INFO' maxima and PIN bounds) and session
-- admission ('admitSession') both read, so reported limits and
-- enforced limits cannot drift apart.
--
-- Three session quantities stay distinct:
--
-- * provider-wide capacity ('epProviderMaxSessions'): the admission
--   gate. Callers count EVERY open session on the provider, so one
--   token's opens consume capacity shared with all tokens.
-- * per-token maxima ('epTokenMaxSessions', 'epTokenMaxRwSessions'):
--   what one token reports. The gate is global, so any single token
--   may use the full provider capacity: the per-token maxima equal
--   the provider cap. They are separate fields (not one reused
--   number) so metadata keeps the concepts distinct if the gate
--   ever splits per token.
-- * live counts: current open sessions, projected separately per
--   slot ('tokenScalars' in the FFI layer), never stored here.
--
-- PIN bounds ('epPinMinLen'\/'epPinMaxLen') are policy constants:
-- configured catalog bytes MUST satisfy them at load
-- ('Haskoki.Runtime.Config' refuses out-of-range PINs with an
-- actionable message), login compares entered bytes exactly
-- against the seated catalog PIN, and metadata reports this same
-- range. No second hand-maintained table: the C surface fetches
-- these numbers through the @haskoki_std_token_policy@ export.
data EffectivePolicy = EffectivePolicy
  { epProviderMaxSessions :: !Int
    -- ^ Provider-wide admission capacity (@>= 1@).
  , epTokenMaxSessions :: !Int
    -- ^ Per-token @ulMaxSessionCount@ (@>= 1@; equals the
    -- provider cap while the gate is global).
  , epTokenMaxRwSessions :: !Int
    -- ^ Per-token @ulMaxRwSessionCount@ (@>= 1@; equals the
    -- provider cap while the gate is global).
  , epPinMinLen :: !Int
    -- ^ Minimum configured PIN length in bytes ('policyPinMinLen').
  , epPinMaxLen :: !Int
    -- ^ Maximum configured PIN length in bytes ('policyPinMaxLen').
  , epMaxPinAttempts :: !Int
    -- ^ Consecutive failures before a role locks (0: never).
  } deriving (Eq, Show)

-- | Minimum configured PIN length in bytes. Shorter catalog PINs
-- (including empty) are refused at config load, never silently
-- accepted: a one-byte fixture PIN is a provisioning error, and
-- the refusal names the token, the role, and the supported range.
policyPinMinLen :: Int
policyPinMinLen = 4

-- | Maximum configured PIN length in bytes. Longer catalog PINs are
-- refused at config load with the same actionable refusal; the
-- login path keeps its wider defensive read bound and exact-match
-- comparison, so an over-long ENTERED PIN simply never matches.
policyPinMaxLen :: Int
policyPinMaxLen = 32

-- | Derive the effective policy from planning rules. Session
-- capacity comes from the rules bound (native instances take it
-- from @limits.sessions@ via @rulesFromConfig@); PIN bounds are
-- the policy constants; the lockout threshold is the rules
-- threshold. Every bound is clamped to @>= 1@ so a degenerate
-- rules value degrades to a one-slot gate, never an open or
-- negative one (a lockout threshold of zero means no lockout).
effectivePolicy :: Rules -> EffectivePolicy
effectivePolicy rules = EffectivePolicy
  { epProviderMaxSessions = max 1 (rulesMaxSessions rules)
  , epTokenMaxSessions = max 1 (rulesMaxSessions rules)
  , epTokenMaxRwSessions = max 1 (rulesMaxSessions rules)
  , epPinMinLen = policyPinMinLen
  , epPinMaxLen = policyPinMaxLen
  , epMaxPinAttempts = max 0 (rulesMaxPinAttempts rules)
  }

-- | Why a configured PIN length was denied: too short or too long.
-- Carries the observed byte length and the violated bound so the
-- config refusal can name both.
data PinLengthDeny
  = PinTooShort !Int !Int
  | PinTooLong !Int !Int
  deriving (Eq, Show)

-- | Check a configured PIN byte length against the effective
-- policy: 'Nothing' admits, 'Just' denies with the violated
-- bound. Pure and total; the config loader maps denials to
-- actionable @CfgInvalid@ refusals.
checkPinLength :: EffectivePolicy -> Int -> Maybe PinLengthDeny
checkPinLength policy nBytes
  | nBytes < epPinMinLen policy = Just (PinTooShort nBytes (epPinMinLen policy))
  | nBytes > epPinMaxLen policy = Just (PinTooLong nBytes (epPinMaxLen policy))
  | otherwise = Nothing

-- | Decode OpenSession arguments: @slot=\<nat\>,rw@ or @slot=\<nat\>,ro@.
parseOpenArgs :: ByteString -> Maybe (SlotId, Bool)
parseOpenArgs bs = do
  rest <- BS.stripPrefix "slot=" bs
  let (numBs, flagBs) = BC8.break (== ',') rest
  n <- parseNat numBs
  flag <- case BC8.unpack flagBs of
    ",rw" -> Just False
    ",ro" -> Just True
    _ -> Nothing
  pure (SlotId n, flag)

-- | Decode Login arguments: @user[:name]:ok|bad@, @so:ok|bad@,
-- @context:ok|bad@.
parseLoginArgs :: ByteString -> Maybe (LoginKind, Maybe String, PinCheck)
parseLoginArgs bs = case BC8.split ':' bs of
  [who, pin] -> do
    kind <- kindOf who
    check <- pinOf pin
    pure (kind, Nothing, check)
  [who, name, pin]
    | who == BC8.pack "user" && not (BS.null name) -> do
        check <- pinOf pin
        pure (LoginAsUser, Just (BC8.unpack name), check)
    | otherwise -> Nothing
  _ -> Nothing
  where
    kindOf :: ByteString -> Maybe LoginKind
    kindOf who
      | who == BC8.pack "user" = Just LoginAsUser
      | who == BC8.pack "so" = Just LoginAsSO
      | who == BC8.pack "context" = Just LoginAsContext
      | otherwise = Nothing
    pinOf :: ByteString -> Maybe PinCheck
    pinOf pin
      | pin == BC8.pack "ok" = Just PinCorrect
      | pin == BC8.pack "bad" = Just PinIncorrect
      | otherwise = Nothing

-- | Parse a non-negative decimal integer; rejects empty and
-- non-digit input.
parseNat :: ByteString -> Maybe Int
parseNat bs
  | BS.null bs = Nothing
  | BC8.all (`elem` ['0' .. '9']) bs =
      case BC8.readInt bs of
        Just (n, rest) | BS.null rest -> Just n
        _ -> Nothing
  | otherwise = Nothing
