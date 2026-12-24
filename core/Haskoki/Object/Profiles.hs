{- | The built-in profile objects: the PKCS#11 profiles that every token
of this module fulfils. They are read-only and never stored; each
slot has its own.
-}
{-# LANGUAGE OverloadedStrings #-}
module Haskoki.Object.Profiles
  ( profileObjects
  , profileOfHandle
  ) where

import qualified Data.Map.Strict as Map
import Data.Word (Word64)
import Haskoki.Attribute (AttributeType (..), AttributeValue (..))
import Haskoki.Attribute.Generated (mustClassId)
import Haskoki.Model (Model (..), ObjectState (..))
import Haskoki.Types
  (ExternalHandle (..), Generation (..), ObjectId (..), Revision (..), SlotId (..))

-- | The profile objects of the token in a slot, with their handles.
-- The conditions are those of PKCS#11 Profiles v3.2 section 5. Not
-- claimed: the complete provider, which needs every mechanism.
profileObjects :: Model -> SlotId -> [(ExternalHandle, ObjectState)]
profileObjects model slot@(SlotId n)
  | n < 0 || n >= 2 ^ (32 :: Int) = []
  | otherwise = [object p | p <- claimed]
  where
    claimed =
      [1, 2, 3] -- baseline provider, extended provider, authentication token
        ++ [4 | publicCertificates model slot]
        ++ [6] -- HKDF TLS token
    object p =
      ( ExternalHandle (firstProfile + 16 * n + fromIntegral p)
      , ObjectState
          { osId = ObjectId (firstProfile + 16 * n + fromIntegral p)
          , osRevision = Revision 1
          , osGeneration = Generation 1
          , osAttrs = Map.fromList
              [ (AttrClass, ValULong (mustClassId "CKO_PROFILE"))
              , (AttrProfileId, ValULong (p :: Word64))
              , (AttrToken, ValBool True)
              , (AttrPrivate, ValBool False)
              , (AttrModifiable, ValBool False)
              , (AttrCopyable, ValBool False)
              , (AttrDestroyable, ValBool False)
              ]
          , osOwner = Nothing
          , osSlot = slot
          } )

-- | The profile object a handle names. The handles lie above all that
-- the counter gives out.
profileOfHandle :: Model -> ExternalHandle -> Maybe ObjectState
profileOfHandle model h@(ExternalHandle n)
  | n < firstProfile = Nothing
  | otherwise = lookup h (profileObjects model (SlotId ((n - firstProfile) `div` 16)))

firstProfile :: Int
firstProfile = 2 ^ (48 :: Int)

-- | The conditions of the public certificates token: every certificate
-- on the token is readable without a login, and so is a key with the
-- same CKA_ID, if the certificate has a private key here.
publicCertificates :: Model -> SlotId -> Bool
publicCertificates model slot = all (\a -> public a && keyFound a) (ofClass "CKO_CERTIFICATE")
  where
    keyFound cert = case Map.lookup AttrId cert of
      Just i | i /= ValBytes "", mine@(_ : _) <- withId i (ofClass "CKO_PRIVATE_KEY") ->
        any public (mine ++ withId i (ofClass "CKO_PUBLIC_KEY"))
      _ -> True
    withId i = filter ((== Just i) . Map.lookup AttrId)
    public a = Map.lookup AttrPrivate a /= Just (ValBool True)
    ofClass c =
      [ osAttrs o | o <- Map.elems (mObjects model), osSlot o == slot
      , Map.lookup AttrToken (osAttrs o) == Just (ValBool True)
      , Map.lookup AttrClass (osAttrs o) == Just (ValULong (mustClassId c)) ]
