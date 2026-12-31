{- | OperationTests fixtures: envs, args and toy runners.
-}
{-# LANGUAGE OverloadedStrings #-}
module OperationTests.Fixtures
  ( sha256Mech
  , hmacMech
  , aesCbcMech
  , aesGcmMech
  , dsaSha256Mech
  , recMech
  , recEnv
  , testSlot
  , modelWithKey
  , testEnv
  , digestArgs
  , aesKey
  , encryptArgs
  , streamRid
  , withDigestStream
  , toyDigest
  , runDigestEffect
  , decryptArgs
  , runCipherEffect
  , stagedBytes
  , signEnv
  , signKey
  , signArgs
  , verifyArgs
  , dsaSignEnv
  , dsaSignArgs
  , dsaVerifyArgs
  , dsaSha256SignArgs
  , toyTag
  , pkcsMech
  , pkcsEncArgs
  , pkcsDecArgs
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
  , CryptoError (..)
  , CryptoResult (..)
  , DigestStream (..)
  , InitArgs (..)
  , KeyPolicy (..)
  , OpEnv (..)
  , SessionOps
  , SlotKind (..)
  , StepOutcome (..)
  , activeDigest
  , insertOp
  , lookupSingle
  , mkActiveDigest
  , setLive
  )
import Haskoki.Output (OutputPlan (..), TypedWrite (..), WritePayload (..))
import Haskoki.Registry
  ( Descriptor (..)
  , Family (..)
  , KeySizeUnit (..)
  , MechanismId (..)
  , Operation (..)
  , ParameterCodec (..)
  , Registry
  , RoutePolicy (..)
  , SourceRef (..)
  , curatedRegistry
  , mkCapabilities
  , registerDescriptor
  )
import Haskoki.Types
  ( EngineResourceId (..)
  , ExternalHandle (..)
  , ObjectId (..)
  , Pkcs11Version (..)
  , Revision (..)
  , SlotId (..)
  )

sha256Mech :: MechanismId
sha256Mech = MechanismId 0x250

hmacMech :: MechanismId
hmacMech = MechanismId 0x251

aesCbcMech :: MechanismId
aesCbcMech = MechanismId 0x1082

aesGcmMech :: MechanismId
aesGcmMech = MechanismId 0x1087

dsaMech :: MechanismId
dsaMech = MechanismId 0x11

dsaSha256Mech :: MechanismId
dsaSha256Mech = MechanismId 0x14

-- | Test-local recover-capable mechanism. The family tag is
-- descriptive only (init keys off operation routes, never family).
recMech :: MechanismId
recMech = MechanismId 0x4711

recRegistry :: Registry
recRegistry = case registerDescriptor curatedRegistry recDesc of
  Right r -> r
  Left err -> error ("recRegistry: " ++ show err)
  where
    recDesc = Descriptor
      { descId = recMech
      , descCanonical = "CKM_TEST_RECOVER"
      , descAliases = []
      , descBaseline = [Pkcs11_2_40]
      , descFamily = FamilyMac
      , descCodec = Just (ParameterCodec "no-params" 1)
      , descRoutes =
          [ RoutePolicy OpSignRecover [SourceRef "S-TEST" "recover"] ["CLASSIC"]
          , RoutePolicy OpVerifyRecover [SourceRef "S-TEST" "recover"] ["CLASSIC"]
          ]
      , descKeyUnit = KeyBytes
      , descMinKey = 32
      , descMaxKey = 64
      }

recEnv :: OpEnv
recEnv = testEnv
  { oeRegistry = recRegistry
  , oeCaps = mkCapabilities [(recMech, OpSignRecover), (recMech, OpVerifyRecover)]
  }

testSlot :: SlotId
testSlot = SlotId 7

-- | Model holding one public AES key object bound to handle 3.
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
      , (aesCbcMech, OpEncrypt)
      , (aesCbcMech, OpDecrypt)
      ]
  , oeModel = modelWithKey
  }

digestArgs :: InitArgs
digestArgs = InitArgs
  { iaOp = OpDigest
  , iaMech = sha256Mech
  , iaParams = BS.empty
  , iaKey = Nothing
  , iaCipher = Nothing
  , iaRecover = Nothing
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

-- | Fake stream resource for planner-level tests, which bypass the
-- init-alloc finish that records the real one.
streamRid :: EngineResourceId
streamRid = EngineResourceId 7

-- | Install a fake live (unfed) stream on the digest slot.
withDigestStream :: SessionOps -> SessionOps
withDigestStream ops = case lookupSingle ops SlotDigest of
  Just active -> case activeDigest active of
    Just sc -> insertOp
      (mkActiveDigest (setLive (DigestStream streamRid False) sc)) ops
    Nothing -> ops
  _ -> ops

-- | Toy digest executor: length-prefixed byte reversal. Sequencing is
-- what is under test, not the hash.
toyDigest :: ByteString -> ByteString
toyDigest bs = BS.pack [fromIntegral (BS.length bs)] <> BS.reverse bs

runDigestEffect :: CryptoEffect -> CryptoResult
runDigestEffect (FxDigest _ input) = GotBytes (toyDigest input)
runDigestEffect fx = GotCryptoError (CryptoFailed ("unexpected effect: " ++ show fx))

decryptArgs :: InitArgs
decryptArgs = InitArgs
  { iaOp = OpDecrypt
  , iaMech = aesCbcMech
  , iaParams = BS.replicate 16 0
  , iaKey = Just aesKey
  , iaCipher = Just (CipherSpec 16 True)
  , iaRecover = Nothing
  }

-- | Toy block cipher: byte reversal, self-inverse, length-preserving.
toyCrypt :: ByteString -> ByteString
toyCrypt = BS.reverse

runCipherEffect :: CryptoEffect -> CryptoResult
runCipherEffect (FxCipher _ _ _ _ input) = GotBytes (toyCrypt input)
runCipherEffect fx = GotCryptoError (CryptoFailed ("unexpected effect: " ++ show fx))

-- | The first staged payload bytes of a finished step, if any.
stagedBytes :: StepOutcome -> Maybe ByteString
stagedBytes out = case soPlan out of
  Just plan -> case opWrites plan of
    [TypedWrite _ _ (PayloadBytes bs)] -> Just bs
    _ -> Nothing
  Nothing -> Nothing

signEnv :: OpEnv
signEnv = testEnv
  { oeCaps = mkCapabilities [(hmacMech, OpSign), (hmacMech, OpVerify)]
  }

signKey :: KeyPolicy
signKey = aesKey { kpPermits = [OpSign, OpVerify] }

signArgs :: InitArgs
signArgs = InitArgs OpSign hmacMech BS.empty (Just signKey) Nothing Nothing

verifyArgs :: InitArgs
verifyArgs = InitArgs OpVerify hmacMech BS.empty (Just signKey) Nothing Nothing

dsaSignEnv :: OpEnv
dsaSignEnv = testEnv
  { oeCaps = mkCapabilities
      [ (dsaMech, OpSign), (dsaMech, OpVerify)
      , (dsaSha256Mech, OpSign), (dsaSha256Mech, OpVerify)
      ]
  }

dsaSignArgs :: InitArgs
dsaSignArgs = InitArgs OpSign dsaMech BS.empty (Just signKey) Nothing Nothing

dsaVerifyArgs :: InitArgs
dsaVerifyArgs = InitArgs OpVerify dsaMech BS.empty (Just signKey) Nothing Nothing

dsaSha256SignArgs :: InitArgs
dsaSha256SignArgs = InitArgs OpSign dsaSha256Mech BS.empty (Just signKey) Nothing Nothing

-- | Toy MAC: 8-byte length tag over the reversal. Verify recomputes.
toyTag :: ByteString -> ByteString
toyTag bs = BS.take 8 (BS.reverse bs <> BS.replicate 8 0)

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


pkcsMech :: MechanismId
pkcsMech = MechanismId 0x1
