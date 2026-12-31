{- | ObjectTests fixtures: sessions, requests and runners.
-}
{-# LANGUAGE OverloadedStrings #-}
module ObjectTests.Fixtures
  ( slot0
  , seeded
  , mkRequest
  , openSession
  , openSessionOn
  , openSessionMode
  , createReq
  , destroyReq
  , copyReq
  , findReq
  , getReq
  , setReq
  , loginReq
  , logoutReq
  , loginAs
  , isToken
  , isPrivate
  , runCommit
  , runReject
  , runRejectFull
  , commitHandle
  , findHandles
  , classData
  , label
  , soLoginReq
  , mustResolve
  , secretAes
  , publicRsa
  , privateRsaLegacy
  ) where

import Test.Tasty.HUnit (assertFailure)

import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import qualified Data.ByteString.Char8 as BC8

import Haskoki.Attribute
  ( AttributeType (..)
  , AttributeValue (..)
  )
import Haskoki.Attribute.Generated
  ( mustClassId
  , mustKeyTypeId
  )
import Haskoki.Model
  ( Model (..)
  , ObjectState (..)
  , addToken
  , emptyModel
  )
import Haskoki.Object
  ( decodeHandle
  , encodeTemplate
  , encodeWanted
  , resolveHandle
  )
import Haskoki.Outcome
  ( NativeOutput (..)
  , PlanResult (..)
  , PreparedCommit (..)
  , Rejection (..)
  )
import Haskoki.Request
  ( FunctionId (..)
  , Request (..)
  )
import Haskoki.Rules (defaultRules)
import Haskoki.Transition
  ( planCall
  , publishDelta
  )
import Haskoki.Types
  ( ExternalHandle (..)
  , Pkcs11Version (..)
  , ReturnCode (..)
  , SessionId (..)
  , SlotId (..)
  )

slot0 :: SlotId
slot0 = SlotId 0

seeded :: Model
seeded = addToken emptyModel slot0

mkRequest :: FunctionId -> Maybe SessionId -> Request
mkRequest fun mSid = Request
  { reqVersion = Pkcs11_3_2
  , reqFunction = fun
  , reqSession = mSid
  , reqHandle = Nothing
  , reqInput = mempty
  , reqRegions = []
  }

openSession :: Model -> IO (SessionId, Model)
openSession = openSessionOn slot0

openSessionOn :: SlotId -> Model -> IO (SessionId, Model)
openSessionOn slot model = openSessionMode slot False model

openSessionMode :: SlotId -> Bool -> Model -> IO (SessionId, Model)
openSessionMode (SlotId n) readOnly model = do
  let req = (mkRequest F_OpenSession Nothing)
        { reqInput = BC8.pack ("slot=" ++ show n ++ (if readOnly then ",ro" else ",rw")) }
  case planCall defaultRules model req of
    Immediate pc -> case publishDelta model (pcDelta pc) of
      Left fault -> assertFailure ("open delta fault: " ++ show fault)
      Right m' ->
        let sid = SessionId (mNextSession model)
        in pure (sid, m')
    other -> assertFailure ("open failed: " ++ show other)

createReq :: SessionId -> [(AttributeType, AttributeValue)] -> Request
createReq sid tmpl =
  (mkRequest F_CreateObject (Just sid)) { reqInput = encodeTemplate tmpl }

destroyReq :: SessionId -> ExternalHandle -> Request
destroyReq sid h =
  (mkRequest F_DestroyObject (Just sid)) { reqHandle = Just h }

copyReq :: SessionId -> ExternalHandle -> [(AttributeType, AttributeValue)] -> Request
copyReq sid h tmpl =
  (mkRequest F_CopyObject (Just sid))
    { reqHandle = Just h, reqInput = encodeTemplate tmpl }

findReq :: SessionId -> [(AttributeType, AttributeValue)] -> Request
findReq sid tmpl =
  (mkRequest F_FindObjects (Just sid)) { reqInput = encodeTemplate tmpl }

getReq :: SessionId -> ExternalHandle -> [AttributeType] -> Request
getReq sid h wanted =
  (mkRequest F_GetAttributeValue (Just sid))
    { reqHandle = Just h, reqInput = encodeWanted wanted }

setReq :: SessionId -> ExternalHandle -> [(AttributeType, AttributeValue)] -> Request
setReq sid h tmpl =
  (mkRequest F_SetAttributeValue (Just sid))
    { reqHandle = Just h, reqInput = encodeTemplate tmpl }

loginReq :: SessionId -> Request
loginReq sid = (mkRequest F_Login (Just sid)) { reqInput = "user:ok" }

logoutReq :: SessionId -> Request
logoutReq sid = mkRequest F_Logout (Just sid)

loginAs :: Model -> SessionId -> IO Model
loginAs model sid = snd <$> runCommit model (loginReq sid)

isToken :: Bool -> (AttributeType, AttributeValue)
isToken b = (AttrToken, ValBool b)

isPrivate :: Bool -> (AttributeType, AttributeValue)
isPrivate b = (AttrPrivate, ValBool b)

-- | Plan and publish an Immediate commit; fail otherwise.
runCommit :: Model -> Request -> IO (PreparedCommit, Model)
runCommit model req =
  case planCall defaultRules model req of
    Immediate pc -> case publishDelta model (pcDelta pc) of
      Left fault -> assertFailure ("delta fault: " ++ show fault)
      Right m' -> pure (pc, m')
    Reject rej -> assertFailure ("expected commit, rejected: " ++ show (rejCode rej))
    Execute _ _ -> assertFailure "expected commit, got Execute"

-- | Plan a rejection; publish its delta and return code + model.
runReject :: Model -> Request -> IO (ReturnCode, Model)
runReject model req = do
  (rej, m') <- runRejectFull model req
  pure (rejCode rej, m')

-- | Plan a rejection; publish its delta and return the full outcome.
runRejectFull :: Model -> Request -> IO (Rejection, Model)
runRejectFull model req =
  case planCall defaultRules model req of
    Reject rej -> case publishDelta model (rejDelta rej) of
      Left fault -> assertFailure ("rejection delta fault: " ++ show fault)
      Right m' -> pure (rej, m')
    Immediate pc -> assertFailure ("expected reject, committed: " ++ show (pcCode pc))
    Execute _ _ -> assertFailure "expected reject, got Execute"

-- | The single handle carried by a create/copy commit's outputs.
commitHandle :: PreparedCommit -> IO ExternalHandle
commitHandle pc = case pcOutputs pc of
  [NativeOutput _ bs] -> case decodeHandle bs of
    Just h -> pure h
    Nothing -> assertFailure "handle output undecodable"
  outs -> assertFailure ("expected one handle output, got: " ++ show outs)

-- | Every handle carried by a find commit's outputs, in order, without
-- the built-in profile objects, which have numbers from 2^48 up.
findHandles :: PreparedCommit -> IO [ExternalHandle]
findHandles pc = filter (< ExternalHandle (2 ^ (48 :: Int))) <$> mapM outHandle (pcOutputs pc)
  where
    outHandle (NativeOutput _ bs) = case decodeHandle bs of
      Just h -> pure h
      Nothing -> assertFailure "find handle output undecodable"

classData :: (AttributeType, AttributeValue)
classData = (AttrClass, ValULong 0)

label :: ByteString -> (AttributeType, AttributeValue)
label s = (AttrLabel, ValBytes s)

-- ---------------------------------------------------------------------------
-- Part 3 cases
-- ---------------------------------------------------------------------------

soLoginReq :: SessionId -> Request
soLoginReq sid = (mkRequest F_Login (Just sid)) { reqInput = "so:ok" }

-- | Resolve a setup handle or fail the case.
mustResolve :: Model -> ExternalHandle -> IO ObjectState
mustResolve m h = case resolveHandle m h of
  Nothing -> assertFailure "setup handle lost"
  Just ost -> pure ost

secretAes :: ByteString -> [(AttributeType, AttributeValue)]
secretAes keyBytes =
  [ (AttrClass, ValULong (mustClassId "CKO_SECRET_KEY"))
  , (AttrKeyType, ValULong (mustKeyTypeId "CKK_AES"))
  , (AttrValue, ValBytes keyBytes)
  , (AttrToken, ValBool False)
  ]

-- | A minimal RSA public-key template: class, key type, the two
-- import components and the session mark. No protection flags.
publicRsa :: [(AttributeType, AttributeValue)]
publicRsa =
  [ (AttrClass, ValULong (mustClassId "CKO_PUBLIC_KEY"))
  , (AttrKeyType, ValULong (mustKeyTypeId "CKK_RSA"))
  , (AttrModulus, ValBytes (BS.pack [0xDE, 0xAD, 0xBE, 0xEF]))
  , (AttrPublicExponent, ValBytes (BS.pack [1, 0, 1]))
  , (AttrToken, ValBool False)
  ]

-- | A minimal RSA private-key template without protection flags:
-- class, key type, the eight import components and the session
-- mark. The import assembles the value; the absent flags seal it.
privateRsaLegacy :: [(AttributeType, AttributeValue)]
privateRsaLegacy =
  [ (AttrClass, ValULong (mustClassId "CKO_PRIVATE_KEY"))
  , (AttrKeyType, ValULong (mustKeyTypeId "CKK_RSA"))
  , (AttrModulus, ValBytes "legacy-modulus")
  , (AttrPublicExponent, ValBytes "legacy-pubexp")
  , (AttrPrivateExponent, ValBytes "legacy-privexp-guess")
  , (AttrPrime1, ValBytes "legacy-prime1")
  , (AttrPrime2, ValBytes "legacy-prime2")
  , (AttrExponent1, ValBytes "legacy-exp1")
  , (AttrExponent2, ValBytes "legacy-exp2")
  , (AttrCoefficient, ValBytes "legacy-coeff")
  , (AttrToken, ValBool False)
  ]
