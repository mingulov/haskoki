{- | Object lifecycle planning and the external-handle map (pure).

Stable internal 'ObjectId's, caller-visible 'ExternalHandle's, and
bindings between them. Handles are never reused: destroy leaves no
object for the handle, and resolution faults forever after. Discovery
(find) mints fresh bindings for objects that lack a current one.

Request arguments ride the 'Request.reqInput' 'ByteString' via
tiny documented codecs ('encodeTemplate'/'parseTemplate',
'encodeWanted'/'parseWanted'); real decode lives in the FFI layer.
-}
module Haskoki.Object
  ( TemplateError (..)
  , validateTemplate
  , readTemplate
  , Origin (..)
  , stampKey
  , ownsCheckValue
  , TemplateRule (..)
  , RuleDeny (..)
  , findRule
  , checkRules
  , encodeTemplate
  , parseTemplate
  , maxTemplateEntries
  , encodeWanted
  , parseWanted
  , encodeHandle
  , decodeHandle
  , resolveHandle
  , isStorageObject
  , isKeyClass
  , isSecretKey
  , keyDefaults
  , stampUsageDefaults
  , effectiveAttrs
  , effectiveSensitive
  , effectiveExtractable
  , flagOr
  , objectToken
  , objectPrivate
  , mergedIsToken
  , mergedIsPrivate
  , objectCopyable
  , objectDestroyable
  , objectVisible
  , planCreateObject
  , ImportCheck (..)
  , importCheck
  , pqcExpandedOfPkcs8
  , pqcSeedPkcs8
  , exportPrivateKeyInfo
  , importPrivateKeyInfo
  , planDestroyObject
  , planCopyObject
  , planSetAttributes
  , planFindObjects
  , matchesTemplate
  , planGetAttributes
  , planGetObjectSize
  , readView
  , viewForFind
  , isAsymmetricKeyType
  ) where


import Haskoki.Object.TemplateValidation
import Haskoki.Object.TemplateRules
import Haskoki.Object.Codecs
import Haskoki.Object.Handles
import Haskoki.Object.NewKey
import Haskoki.Object.StorageAttrs
import Haskoki.Object.PlanCerts
import Haskoki.Object.PlanCreate
import Haskoki.Object.PlanDestroy
import Haskoki.Object.PlanMutation
import Haskoki.Object.PlanQuery
