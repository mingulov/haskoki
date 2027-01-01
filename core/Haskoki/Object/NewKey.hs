{- | What every new object goes through: the check of its template and
the attributes that the token itself writes on a new key.

Creating, generating, unwrapping, deriving, encapsulating and
decapsulating all use 'readTemplate' and 'stampKey', so a rule about
templates, key defaults or key history has this one place.
-}
module Haskoki.Object.NewKey
  ( templateFault
  , readTemplate
  , Origin (..)
  , stampKey
  ) where

import Control.Monad (when)
import Data.Bifunctor (first)
import Data.Foldable (for_)
import Data.List (find)
import Data.Map.Strict (Map)
import qualified Data.Map.Strict as Map
import Data.Word (Word64)

import Haskoki.Attribute
import Haskoki.Object.Otp (otpTemplateFault)
import Haskoki.Object.PlanCerts (checkCertificateDates)
import Haskoki.Object.StorageAttrs
import Haskoki.Object.TemplateValidation
import Haskoki.Registry.Types (MechanismId (..))
import Haskoki.Types (ReturnCode (..))

-- | The return code and the reason for a template that does not read.
templateFault :: TemplateError -> (ReturnCode, String)
templateFault e = case e of
  TemplateContradiction t -> (CKR_TEMPLATE_INCONSISTENT, "contradictory attribute: " ++ show t)
  TemplateWrongType t -> (CKR_ATTRIBUTE_VALUE_INVALID, "wrong shape for attribute: " ++ show t)
  TemplateBadValue t -> (CKR_ATTRIBUTE_VALUE_INVALID, "undefined value for attribute: " ++ show t)
  TemplateIncomplete -> (CKR_TEMPLATE_INCOMPLETE, "template is missing the class")

-- | Read the template of a new object. The attributes that only the
-- token writes refuse first, then contradictions, wrong shapes and a
-- missing class, then malformed dates and key-usage flags on something
-- that is not a key. A mechanism implies the class of the key it makes,
-- so its template may leave the class out.
readTemplate
  :: Maybe Word64 -> [(AttributeType, AttributeValue)]
  -> Either (ReturnCode, String) (Map AttributeType AttributeValue)
readTemplate implied tmpl = do
  for_ (find (`elem` historyAttrs) (map fst tmpl)) $ \t ->
    Left (CKR_ATTRIBUTE_READ_ONLY, "only the token writes this attribute: " ++ show t)
  attrs <- first templateFault (validateTemplate classed)
  for_ (otpTemplateFault attrs) Left
  first (\e -> (CKR_ATTRIBUTE_VALUE_INVALID, "date: " ++ show e)) (checkCertificateDates attrs)
  when (not (isKeyClass attrs)) $
    for_ (find (`elem` keyUsageAttrs) (Map.keys attrs)) $ \t ->
      Left ( CKR_TEMPLATE_INCONSISTENT
           , "key usage attribute does not apply to this object: " ++ show t)
  Right attrs
  where
    classed = case implied of
      Just c | AttrClass `notElem` map fst tmpl -> (AttrClass, ValULong c) : tmpl
      _ -> tmpl

-- | Where a new key comes from.
data Origin
  = Generated !MechanismId
  | Imported
  | Unwrapped
  | KemSecret
  | DerivedFrom [Map AttributeType AttributeValue]
    -- ^ the attributes of every key that goes into the derivation

-- | Complete the attributes of a new key. What the template says always
-- wins. Otherwise:
--
-- * every usage that the token can serve is on ('stampUsageDefaults');
-- * the key is not sensitive, and extractable only when it is public,
--   unwrapped or a KEM secret (the standard asks for that one). A
--   derived key is as protected as its sources: sensitive if one of
--   them is, extractable if all of them are;
-- * only a generated key is local and names its mechanism. It was always
--   sensitive and never extractable when it starts so. A derived key
--   also needs that history from all its sources; the value of any
--   other key was outside the token.
--
-- Objects that are not keys stay as they are.
stampKey :: Origin -> Map AttributeType AttributeValue -> Map AttributeType AttributeValue
stampKey origin attrs = case Map.lookup AttrClass attrs of
  Just (ValULong cls) | isKeyClass attrs ->
    let filled = stampUsageDefaults (stampKeyDefaults cls (attrs `Map.union` protection))
        sensitive = Map.lookup AttrSensitive filled == Just (ValBool True)
        sealed = Map.lookup AttrExtractable filled /= Just (ValBool True)
    in case origin of
      Generated (MechanismId m) -> stampHistory cls (Just m) sensitive sealed filled
      DerivedFrom sources -> stampHistory cls Nothing
        (sensitive && all (holds AttrAlwaysSensitive) sources)
        (sealed && all (holds AttrNeverExtractable) sources) filled
      _ -> stampHistory cls Nothing False False filled
  _ -> attrs
  where
    holds t source = Map.lookup t source == Just (ValBool True)
    protection = Map.fromList $ case origin of
      Unwrapped -> [(AttrExtractable, ValBool True)]
      KemSecret -> [(AttrExtractable, ValBool True)]
      DerivedFrom sources ->
        [ (AttrSensitive, ValBool (any effectiveSensitive sources))
        , (AttrExtractable, ValBool (all effectiveExtractable sources)) ]
      _ -> []
