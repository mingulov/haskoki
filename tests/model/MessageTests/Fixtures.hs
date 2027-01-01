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

import Haskoki.Operation
  ( CryptoEffect (..)
  , CryptoResult (..)
  , MsgInner (..)
  , MsgState (..)
  , OpEnv (..)
  , StepOutcome (..)
  )
import Haskoki.Output (OutputPlan (..), TypedWrite (..))
import Haskoki.Registry
  ( MechanismId (..)
  , Operation (..)
  , curatedRegistry
  , mkCapabilities
  )
import Haskoki.Registry.Generated (mustGeneratedId)
import OperationTests.Fixtures
  ( modelWithKey
  , aesKey
  , encryptArgs
  , decryptArgs
  , signKey
  , signArgs
  , sha256Mech
  , hmacMech
  , aesCbcMech
  , pkcsMech
  , pkcsEncArgs
  , pkcsDecArgs
  )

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

deliveredCount :: Maybe MsgState -> Maybe Int
deliveredCount = fmap msMessages

innerOf :: Maybe MsgState -> Maybe MsgInner
innerOf = fmap msInner

-- | The staged payload bytes of a finished message step, if the
-- outcome carries exactly one byte write.
stagedPayload :: StepOutcome -> Maybe ByteString
stagedPayload out = case soPlan out of
  Just plan -> case opWrites plan of
    [TypedWrite _ _ bs] -> Just bs
    _ -> Nothing
  Nothing -> Nothing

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
