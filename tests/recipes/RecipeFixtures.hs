{- | Key objects, derive templates and the IKE policy cases that the
recipe specs share.
-}
{-# LANGUAGE OverloadedStrings #-}
module RecipeFixtures
  ( derivedTmpl
  , derivedTmplNoLen
  , defaultTmpl
  , secretModel
  , mkSecret
  , mkUnsealedSecret
  , casePrfCodes
  , caseBaseTypes
  ) where

import qualified Data.ByteString as BS
import Test.Tasty.HUnit (assertBool, assertEqual)

import Data.Word (Word64)
import qualified Haskoki.HandleTable as Handles
import Haskoki.Attribute (AttributeType (..), AttributeValue (..))
import Haskoki.Model
  ( Model (..)
  , ObjectState (..)
  , emptyModel
  )
import Haskoki.Operation.KeyManagement (ckkGenericSecret, ckoSecretKey)
import Haskoki.Registry (MechanismId (..))
import Haskoki.Types
  ( ExternalHandle (..)
  , ObjectId (..)
  , Revision (..)
  , SlotId (..)
  )
import qualified Data.Map.Strict as Map
import Haskoki.Operation.KeyManagement (ckkEc, ckkSha256Hmac)
import Haskoki.Recipe.Ike
import Haskoki.Registry.Generated
  ( ckm_AES_ECB
  , ckm_MD2_HMAC
  , ckm_SHA256
  , ckm_SHA256_HMAC
  , ckm_SHA384_HMAC
  )

derivedTmpl :: Int -> [(AttributeType, AttributeValue)]
derivedTmpl n =
  [ (AttrClass, ValULong ckoSecretKey)
  , (AttrKeyType, ValULong ckkGenericSecret)
  , (AttrValueLen, ValULong (fromIntegral n))
  , (AttrToken, ValBool False)
  ]

-- | A model holding one secret key object under the given handle.
secretModel :: ObjectId -> ExternalHandle -> BS.ByteString -> Bool -> Model
secretModel baseOid baseHandle mat canDerive = emptyModel
  { mObjects = Map.fromList [(baseOid, ost)]
  , mHandles = Handles.fromList [(baseHandle, baseOid)]
  }
  where
    ost = ObjectState
      { osId = baseOid
      , osRevision = Revision 1
      , osAttrs = Map.fromList
          [ (AttrClass, ValULong ckoSecretKey)
          , (AttrKeyType, ValULong ckkGenericSecret)
          , (AttrPrivate, ValBool False)
          , (AttrDerive, ValBool canDerive)
          , (AttrValue, ValBytes mat)
          ]
      , osOwner = Nothing
      , osSlot = SlotId 7
      }

-- | A default derive template: booleans only, no class, key type, or
-- length (the lane's test_blake2 default-template shape).
defaultTmpl :: [(AttributeType, AttributeValue)]
defaultTmpl =
  [ (AttrToken, ValBool False)
  , (AttrSensitive, ValBool False)
  , (AttrExtractable, ValBool True)
  ]

mkSecret :: ObjectId -> Word64 -> BS.ByteString -> Bool -> ObjectState
mkSecret oid kty mat canDerive = ObjectState
  { osId = oid
  , osRevision = Revision 1
  , osAttrs = Map.fromList
      [ (AttrClass, ValULong ckoSecretKey)
      , (AttrKeyType, ValULong kty)
      , (AttrPrivate, ValBool False)
      , (AttrDerive, ValBool canDerive)
      , (AttrValue, ValBytes mat)
      ]
  , osOwner = Nothing
  , osSlot = SlotId 7
  }

casePrfCodes :: IO ()
casePrfCodes = do
  assertEqual "SHA256_HMAC code" (Just 4) (ikePrfCodeFor (MechanismId ckm_SHA256_HMAC))
  assertEqual "SHA384_HMAC code" (Just 5) (ikePrfCodeFor (MechanismId ckm_SHA384_HMAC))
  assertEqual "bare digest refused" Nothing (ikePrfCodeFor (MechanismId ckm_SHA256))
  assertEqual "AES is no PRF" Nothing (ikePrfCodeFor (MechanismId ckm_AES_ECB))
  assertEqual "unserved HMAC is no PRF" Nothing (ikePrfCodeFor (MechanismId ckm_MD2_HMAC))

caseBaseTypes :: IO ()
caseBaseTypes = do
  assertBool "generic secret ok" (ikeBaseKeyOk ckkGenericSecret)
  assertBool "hmac ok" (ikeBaseKeyOk ckkSha256Hmac)
  assertBool "ec refused" (not (ikeBaseKeyOk ckkEc))

derivedTmplNoLen :: [(AttributeType, AttributeValue)]
derivedTmplNoLen =
  [ (AttrClass, ValULong ckoSecretKey)
  , (AttrKeyType, ValULong ckkGenericSecret)
  , (AttrToken, ValBool False)
  ]

-- | 'mkSecret' marked not sensitive and extractable, for the derives
-- that shorten a key: sealed inputs refuse those.
mkUnsealedSecret :: ObjectId -> Word64 -> BS.ByteString -> Bool -> ObjectState
mkUnsealedSecret oid kty mat canDerive =
  let ost = mkSecret oid kty mat canDerive
  in ost
    { osAttrs = Map.insert AttrSensitive (ValBool False)
        (Map.insert AttrExtractable (ValBool True) (osAttrs ost))
    }
