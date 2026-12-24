{- | Transition InitPIN planner: the SO sets the user PIN.

Split child of 'Haskoki.Transition' (a pure planner leaf:
no request codec, no shared shell helper); imported by the
shell only.
-}
module Haskoki.Transition.InitPin
  ( planInitPin
  , writeProtected
  ) where

import Haskoki.Model
  ( Model (..)
  , SessionState (..)
  , lookupTokenAuth
  , tokenProtected
  )
import Haskoki.Outcome
  ( DeltaOp (..)
  , PlanResult (..)
  , PreparedCommit (..)
  , Rejection (..)
  , StateDelta (..)
  )
import Haskoki.Session
  ( AdmitDeny
  , SessionLogin (..)
  , TokenAuth (..)
  , admitCode
  , admitWritable
  )
import Haskoki.Types
  ( ReturnCode (..)
  )

-- | Plan InitPIN: the SO sets the user PIN. Requires a
-- read/write SO session (the session-state rule: a read-only
-- session, or any non-SO session, refuses with
-- 'CKR_USER_NOT_LOGGED_IN' and no mutation - a read-only
-- session observes as public while the SO is logged in
-- elsewhere, exactly like the reference state machine). A
-- grant resets the user attempt counter and clears the user
-- lock (SO recovery: the locked-out user serves again once
-- the SO sets a fresh PIN); the SO half, the login, and the
-- epoch are untouched. The new user PIN bytes commit as the
-- durable credential fragment alongside this delta; the
-- length check lives on the FFI (it owns the PIN bytes and
-- the @CKR_PIN_LEN_RANGE@ code).
planInitPin :: Model -> SessionState -> PlanResult
planInitPin model st =
  let slot = ssSlot st
  in case lookupTokenAuth model slot of
    Nothing -> Reject Rejection
      { rejCode = CKR_TOKEN_NOT_PRESENT
      , rejOutputs = []
      , rejDelta = StateDelta []
      , rejReleases = []
      , rejReasons = ["no token in slot"]
      , rejCause = Nothing
      }
    Just auth
      | Left deny <- admitWritable (tokenProtected model slot) False True ->
          Reject (writeProtected deny)
      | ssReadOnly st || ssLogin st /= LoginSO -> Reject Rejection
          { rejCode = CKR_USER_NOT_LOGGED_IN
          , rejOutputs = []
          , rejDelta = StateDelta []
          , rejReleases = []
          , rejReasons = ["init-pin requires a read/write SO session"]
          , rejCause = Nothing
          }
      | otherwise ->
          let auth' = auth { taUserAttempts = 0, taUserLocked = False }
              ops = [DeltaSetTokenAuth slot auth' | auth' /= auth]
          in Immediate PreparedCommit
            { pcCode = CKR_OK
            , pcDelta = StateDelta ops
            , pcPersist = []
            , pcOutputs = []
            , pcReleases = []
            , pcReasons = ["user PIN initialized"]
            }

-- | The refusal of a call that would change the token's PINs or the
-- token itself while it is write-protected.
writeProtected :: AdmitDeny -> Rejection
writeProtected deny = Rejection
  { rejCode = admitCode deny
  , rejOutputs = []
  , rejDelta = StateDelta []
  , rejReleases = []
  , rejReasons = ["the token is write-protected"]
  , rejCause = Nothing
  }
