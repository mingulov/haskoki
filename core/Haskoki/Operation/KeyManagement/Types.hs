{- | KeyManagement plan-currency types: denials, plans, and the
pending objects/work the finishers publish.

Leaf module: data only, shared by Template, the planners, and the
shell (re-exported).
-}
module Haskoki.Operation.KeyManagement.Types
  ( KeyDeny (..)
  , deniedTemplate
  , eachTemplate
  , KeyPlan (..)
  , PendingObject (..)
  , PendingWork (..)
  , WrapIdentity (..)
  ) where

import Control.Monad (zipWithM)
import Data.Bifunctor (first)
import Data.Map.Strict (Map)
import Data.Word (Word64)

import Haskoki.Attribute (AttributeType, AttributeValue)
import Haskoki.Operation.Effect (CryptoEffect)
import Haskoki.Outcome (PlanResult)
import Haskoki.Types (ReturnCode, SessionId, SlotId)

-- | Why a key-management call was denied. 'TemplateDeny' says which of
-- several templates is wrong, counted from 0.
data KeyDeny
  = KeyDeny { kdCode :: !ReturnCode, kdReason :: !String }
  | TemplateDeny { _kdTemplate :: !Int, kdCode :: !ReturnCode, kdReason :: !String }
  deriving (Eq, Show)

-- | The wrong template, when a call has more than one.
deniedTemplate :: KeyDeny -> Maybe Int
deniedTemplate deny = case deny of
  TemplateDeny i _ _ -> Just i
  KeyDeny {} -> Nothing

-- | Check the templates of a call one after the other.
eachTemplate :: (a -> Either KeyDeny b) -> [a] -> Either KeyDeny [b]
eachTemplate check templates = case templates of
  [one] -> pure <$> check one
  _ -> zipWithM (\i -> first (at i) . check) [0 ..] templates
  where at i deny = TemplateDeny i (kdCode deny) (kdReason deny)

-- | One key-management plan: a denial (no objects, no outputs), an
-- immediate outcome (length queries and short buffers, likewise
-- object-free), or exactly one effect plus the pending work its
-- answer completes.
data KeyPlan
  = KeyDenied !KeyDeny
  | KeyImmediate !PlanResult
  | KeyEffect !PendingWork !CryptoEffect
  deriving (Eq, Show)

-- | One object awaiting publication: its full attributes, its
-- lifetime owner ('Nothing' = token object) and its home slot.
data PendingObject = PendingObject
  { poAttrs :: !(Map AttributeType AttributeValue)
  , poOwner :: !(Maybe SessionId)
  , poSlot :: !SlotId
  } deriving (Eq, Show)

-- | Which C entry a wrap/unwrap pending work belongs to. The
-- blob-out and unwrap shapes are shared between the ordinary
-- planners ('planWrapKey'/'planUnwrapKey') and the authenticated
-- planners ('planAuthWrapKey'/'planAuthUnwrapKey'); the identity
-- rides on the work itself so the finishers ('workFunction',
-- 'finishWork', the FFI terminal event) attribute each call to
-- its own entry instead of relabeling one family as the other.
data WrapIdentity
  = WrapOrdinary
  | WrapAuthenticated
  deriving (Eq, Show)

-- | The pending work one driver answer completes. Every variant
-- carries fully validated templates; 'finishWork' only adds the
-- driver-supplied material and publishes.
data PendingWork
  = PwGeneratePair
      { pwPub :: !PendingObject
      , pwPriv :: !PendingObject
      }
  | PwGenerateKey
      { pwKey :: !PendingObject
      }
  | PwGenerateKeyIv
      { pwKey :: !PendingObject
      , pwKeyLen :: !Int
      }
  | PwEncaps
      { pwSecret :: !PendingObject
      , pwCtLen :: !Int
      , pwSsLen :: !Int
      }
  | PwDecaps
      { pwSecret :: !PendingObject
      }
  | PwBlobOut
      { pwRegion :: !String
      , pwWrapIdentity :: !WrapIdentity
      }
  | PwUnwrap
      { pwKey :: !PendingObject
      , pwWrapIdentity :: !WrapIdentity
      }
  | PwUnwrapRaw
      { pwKey :: !PendingObject
      }
  | PwUnwrapZeros
      { pwKey :: !PendingObject
      , pwWidth :: !Int
      }
  | PwUnwrapPad8
      { pwKey :: !PendingObject
      }
  | PwUnwrapTail
      { pwKey :: !PendingObject
      , pwWidth :: !Int
      , pwLen :: !Int
      }
  | PwDerive
      { pwKeys :: ![PendingObject]
      , pwLens :: ![Int]
      }
  | PwDeriveIv
      { pwKeys :: ![PendingObject]
      , pwLens :: ![Int]
      , pwIvLens :: !(Int, Int)
      }
  | PwDerivePub
      { pwKey :: !PendingObject
      , pwPubKty :: !Word64
      }
  deriving (Eq, Show)
