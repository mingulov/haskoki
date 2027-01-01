{- | The refusals that every planner shares. -}
module Haskoki.Transition.Refuse
  ( missingSession
  , badArgs
  , admissionDenied
  , noToken
  , withSessionSid
  ) where

import Haskoki.Model (Model, SessionState, lookupSession)
import Haskoki.Outcome (PlanResult (Reject), refusal)
import Haskoki.Session (AdmitDeny, admitCode)
import Haskoki.Types (ReturnCode (..), SessionId)

-- | Reject for an unknown session (shared by 'planCall' and
-- 'planDecoded'): no fabricated output, no mutation.
missingSession :: PlanResult
missingSession = Reject (refusal CKR_SESSION_HANDLE_INVALID ["unknown session"])

-- | Reject malformed arguments (shared by 'planCall' and
-- 'planDecoded'): malformed requests never touch state.
badArgs :: String -> PlanResult
badArgs why = Reject (refusal CKR_ARGUMENTS_BAD [why])

-- | Reject an admission denial (shared by 'planCall' and
-- 'planDecoded').
admissionDenied :: AdmitDeny -> PlanResult
admissionDenied deny = Reject (refusal (admitCode deny) ["admission denied: " ++ show deny])

-- | The slot has no token.
noToken :: PlanResult
noToken = Reject (refusal CKR_TOKEN_NOT_PRESENT ["no token in slot"])

-- | Run a decoded step against a known session id: unknown
-- sessions reject exactly as 'planCall' would.
withSessionSid :: Model -> SessionId -> (SessionState -> PlanResult) -> PlanResult
withSessionSid model sid k = case lookupSession model sid of
  Nothing -> missingSession
  Just st -> k st
