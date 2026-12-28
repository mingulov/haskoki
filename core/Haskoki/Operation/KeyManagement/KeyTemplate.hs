{- | The templates that a key carries for the keys that it wraps, unwraps,
derives, encapsulates and decapsulates (@CKA_WRAP_TEMPLATE@ and its
relatives, PKCS#11 v3.2 sections 5.18.3 to 5.18.7), and
@CKA_WRAP_WITH_TRUSTED@.
-}
module Haskoki.Operation.KeyManagement.KeyTemplate
  ( withKeyTemplate
  , obeyWrapTemplate
  , wrapTemplateNames
  ) where

import qualified Data.Map.Strict as Map
import Data.Maybe (fromMaybe, isNothing)
import Haskoki.Attribute (AttributeType (..), AttributeValue (..))
import Haskoki.Model (Model, ObjectState (..), SessionState)
import Haskoki.Object (matchesTemplate, objectVisible, parseTemplate, resolveHandle)
import Haskoki.Operation.KeyManagement.Types
import Haskoki.Types (ExternalHandle, ReturnCode (..))

-- | Plan with the template of the key added to each template of the
-- caller. An attribute that both name must have the same value.
-- The token assigns @CKA_UNIQUE_ID@ itself (PKCS#11 v3.2 section
-- 4.4.1), so an effective template naming it refuses read-only,
-- whether the caller supplied it or inherited it from the key:
-- the caller frame is checked before this merge, the inherited
-- entries only here.
withKeyTemplate
  :: AttributeType -> Model -> SessionState -> ExternalHandle
  -> [[(AttributeType, AttributeValue)]]
  -> ([[(AttributeType, AttributeValue)]] -> KeyPlan) -> KeyPlan
withKeyTemplate t model st h callers plan = case mapM merge callers of
  Just merged
    | any (any ((== AttrUniqueId) . fst)) merged -> KeyDenied (KeyDeny CKR_ATTRIBUTE_READ_ONLY
        ("the effective template names the token-assigned CKA_UNIQUE_ID"))
    | otherwise -> plan merged
  Nothing -> KeyDenied (KeyDeny CKR_TEMPLATE_INCONSISTENT
    ("the template contradicts " ++ show t ++ " of the key"))
  where
    own = maybe [] (templateOf t) (visible model st h)
    merge caller
      | and [v == w | (a, v) <- own, Just w <- [lookup a caller]] =
          Just (caller ++ [e | e@(a, _) <- own, isNothing (lookup a caller)])
      | otherwise = Nothing

-- | A wrap plan, unless the wrapping key may not wrap the target. The
-- target matches by the rules of a search: an attribute that it does
-- not have, or does not reveal, is a mismatch.
obeyWrapTemplate
  :: Model -> SessionState -> ExternalHandle -> ExternalHandle -> KeyPlan -> KeyPlan
obeyWrapTemplate model st wrapH targetH plan = case plan of
  KeyDenied _ -> plan
  _ | Just key <- visible model st wrapH, Just target <- visible model st targetH ->
        deny key target
    | otherwise -> plan
  where
    deny key target
      | true AttrWrapWithTrusted target, not (true AttrTrusted key) =
          KeyDenied (KeyDeny CKR_KEY_NOT_WRAPPABLE
            "only a trusted key may wrap this key")
      | not (matchesTemplate (Map.fromList (templateOf AttrWrapTemplate key)) target) =
          KeyDenied (KeyDeny CKR_KEY_HANDLE_INVALID
            "the key does not match the wrap template")
      | otherwise = plan
    true t = (== Just (ValBool True)) . Map.lookup t . osAttrs

-- | The attributes that the wrap template of a key names.
wrapTemplateNames :: Model -> SessionState -> ExternalHandle -> [AttributeType]
wrapTemplateNames model st = maybe [] (map fst . templateOf AttrWrapTemplate) . visible model st

visible :: Model -> SessionState -> ExternalHandle -> Maybe ObjectState
visible model st h = case resolveHandle model h of
  Just ost | objectVisible st ost -> Just ost
  _ -> Nothing

templateOf :: AttributeType -> ObjectState -> [(AttributeType, AttributeValue)]
templateOf t ost = case Map.lookup t (osAttrs ost) of
  Just (ValBytes bs) -> fromMaybe [] (parseTemplate bs)
  _ -> []
