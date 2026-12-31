{- | MessageTests fixtures: envs, args and toy runners.
-}
{-# LANGUAGE OverloadedStrings #-}
module MessageTests.Fixtures
  ( aesCbcMech
  , sha256Mech
  , hmacMech
  , modelWithKey
  , testEnv
  , aesKey
  , encryptArgs
  , runMessageEffect
  , toyTag
  , runMessageSignEffect
  , decryptArgs
  , signKey
  , signArgs
  , deliveredCount
  , innerOf
  , stagedPayload
  , x931Mech
  , pkcsMech
  , pkcsEncArgs
  , pkcsDecArgs
  , prehashMlGenMech
  , prehashMlVarMech
  , prehashSlhGenMech
  , prehashSlhVarMech
  ) where

import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import qualified Data.Map.Strict as Map

import Haskoki.Attribute (AttributeType (..), AttributeValue (..))
import Haskoki.Model
  ( HandleBinding (..)
  , Model (..)
  , ObjectState (..)
  , emptyModel
  )
import Haskoki.Operation
  ( CipherSpec (..)
  , CryptoEffect (..)
  , CryptoResult (..)
  , InitArgs (..)
  , KeyPolicy (..)
  , MsgInner (..)
  , MsgState (..)
  , OpEnv (..)
  , StepOutcome (..)
  )
import Haskoki.Output (OutputPlan (..), TypedWrite (..), WritePayload (..))
import Haskoki.Registry
  ( MechanismId (..)
  , Operation (..)
  , curatedRegistry
  , mkCapabilities
  )
import Haskoki.Registry.Generated (mustGeneratedId)
import Haskoki.Types
  ( ExternalHandle (..)
  , ObjectId (..)
  , Revision (..)
  , SlotId (..)
  )

aesCbcMech :: MechanismId
aesCbcMech = MechanismId 0x1082

sha256Mech :: MechanismId
sha256Mech = MechanismId 0x250

hmacMech :: MechanismId
hmacMech = MechanismId 0x251

testSlot :: SlotId
testSlot = SlotId 7

modelWithKey :: Model
modelWithKey =
  let ost = ObjectState
        { osId = ObjectId 9
        , osRevision = Revision 1
        , osAttrs = Map.fromList
            [ (AttrClass, ValULong 4)
            , (AttrPrivate, ValBool False)
            ]
        , osOwner = Nothing
        , osSlot = testSlot
        }
  in emptyModel
    { mObjects = Map.singleton (ObjectId 9) ost
    , mHandles = Map.singleton (ExternalHandle 3)
        (HandleBinding (ObjectId 9))
    }

testEnv :: OpEnv
testEnv = OpEnv
  { oeRegistry = curatedRegistry
  , oeCaps = mkCapabilities
      [ (sha256Mech, OpDigest)
      , (hmacMech, OpSign)
      , (hmacMech, OpVerify)
      , (aesCbcMech, OpEncrypt)
      , (aesCbcMech, OpDecrypt)
      , (x931Mech, OpSign)
      , (x931Mech, OpVerify)
      ]
  , oeModel = modelWithKey
  }

aesKey :: KeyPolicy
aesKey = KeyPolicy
  { kpHandle = ExternalHandle 3
  , kpPermits = [OpEncrypt, OpDecrypt]
  , kpAlwaysAuth = False
  }

encryptArgs :: InitArgs
encryptArgs = InitArgs
  { iaOp = OpEncrypt
  , iaMech = aesCbcMech
  , iaParams = BS.replicate 16 0
  , iaKey = Just aesKey
  , iaCipher = Just (CipherSpec 16 True)
  , iaRecover = Nothing
  }

-- | Toy cipher executor: byte reversal (an involution, so encrypt
-- and decrypt roundtrip through the same driver).
toyCipher :: ByteString -> ByteString
toyCipher = BS.reverse

runMessageEffect :: CryptoEffect -> CryptoResult
runMessageEffect fx = case fx of
  FxMessageCipher _ _ _ _ _ input -> GotBytes (toyCipher input)
  _ -> GotBytes BS.empty

-- | Toy tag executor: byte reversal stands in for the MAC.
toyTag :: ByteString -> ByteString
toyTag = BS.reverse

runMessageSignEffect :: CryptoEffect -> CryptoResult
runMessageSignEffect fx = case fx of
  FxMessageSign _ _ _ input -> GotBytes (toyTag input)
  _ -> GotBytes BS.empty

decryptArgs :: InitArgs
decryptArgs = InitArgs
  { iaOp = OpDecrypt
  , iaMech = aesCbcMech
  , iaParams = BS.replicate 16 0
  , iaKey = Just aesKey
  , iaCipher = Just (CipherSpec 16 True)
  , iaRecover = Nothing
  }

signKey :: KeyPolicy
signKey = aesKey { kpPermits = [OpSign, OpVerify] }

signArgs :: InitArgs
signArgs = InitArgs OpSign hmacMech BS.empty (Just signKey) Nothing Nothing

deliveredCount :: Maybe MsgState -> Maybe Int
deliveredCount = fmap msMessages

innerOf :: Maybe MsgState -> Maybe MsgInner
innerOf = fmap msInner

-- | The staged payload bytes of a finished message step, if the
-- outcome carries exactly one byte write.
stagedPayload :: StepOutcome -> Maybe ByteString
stagedPayload out = case soPlan out of
  Just plan -> case opWrites plan of
    [TypedWrite _ _ (PayloadBytes bs)] -> Just bs
    _ -> Nothing
  Nothing -> Nothing

pkcsKey :: KeyPolicy
pkcsKey = KeyPolicy
  { kpHandle = ExternalHandle 3
  , kpPermits = [OpEncrypt, OpDecrypt]
  , kpAlwaysAuth = False
  }

pkcsEncArgs, pkcsDecArgs :: InitArgs
pkcsEncArgs = InitArgs
  { iaOp = OpEncrypt
  , iaMech = pkcsMech
  , iaParams = BS.empty
  , iaKey = Just pkcsKey
  , iaCipher = Just (CipherSpec 16 False)
  , iaRecover = Nothing
  }
pkcsDecArgs = pkcsEncArgs { iaOp = OpDecrypt }

x931Mech :: MechanismId
x931Mech = MechanismId 0x0B


-- ---------------------------------------------------------------------------
-- Part B: pre-hash message paths run on the init parameters
-- ---------------------------------------------------------------------------

prehashMlGenMech, prehashMlVarMech, prehashSlhGenMech, prehashSlhVarMech :: MechanismId
prehashMlGenMech = MechanismId (mustGeneratedId "CKM_HASH_ML_DSA")
prehashMlVarMech = MechanismId (mustGeneratedId "CKM_HASH_ML_DSA_SHA256")
prehashSlhGenMech = MechanismId (mustGeneratedId "CKM_HASH_SLH_DSA")
prehashSlhVarMech = MechanismId (mustGeneratedId "CKM_HASH_SLH_DSA_SHA256")


pkcsMech :: MechanismId
pkcsMech = MechanismId 0x1
