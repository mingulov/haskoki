{- | Object plan rejection constructors.
-}
{-# LANGUAGE OverloadedStrings #-}
module Haskoki.Object.PlanReject
  ( templateReject
  , templateRejection
  , invalidHandle
  ) where

import Haskoki.Outcome
  ( PlanResult (..)
  , Rejection (..)
  , refusal
  )
import Haskoki.Types
  ( ReturnCode (..)
  )

-- | A template rejection: no outputs, no delta, no partial object.
templateReject :: ReturnCode -> String -> PlanResult
templateReject code why = Reject (templateRejection code why)

-- | The rejection inside 'templateReject'.
templateRejection :: ReturnCode -> String -> Rejection
templateRejection code why = refusal code [why]

-- | An unresolvable-handle rejection.
invalidHandle :: String -> PlanResult
invalidHandle why = Reject (refusal CKR_OBJECT_HANDLE_INVALID [why])
