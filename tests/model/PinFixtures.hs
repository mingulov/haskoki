{- | The environment and arguments the error pin suites share: SHA-256
digest and AES-CBC encrypt on one session.
-}
{-# LANGUAGE OverloadedStrings #-}
module PinFixtures
  ( pinEnv
  , pinSession
  , encryptArgs
  ) where

import qualified Data.ByteString as BS

import Haskoki.Model (SessionState (..), emptyModel, initialOpRevs)
import Haskoki.Operation
  ( CipherSpec (..)
  , InitArgs (..)
  , OpEnv (..)
  , emptySessionOps
  )
import Haskoki.Registry (Operation (..), curatedRegistry, mkCapabilities)
import Haskoki.Session (SessionLogin (..))
import Haskoki.Types
  ( Generation (..)
  , Revision (..)
  , SessionId (..)
  , SlotId (..)
  )
import OperationTests.Fixtures (aesCbcMech, sha256Mech)

pinEnv :: OpEnv
pinEnv = OpEnv
  { oeRegistry = curatedRegistry
  , oeCaps = mkCapabilities [(sha256Mech, OpDigest), (aesCbcMech, OpEncrypt)]
  , oeModel = emptyModel
  }

pinSession :: SessionState
pinSession = SessionState
  { ssId = SessionId 1
  , ssSlot = SlotId 7
  , ssRevision = Revision 1
  , ssGeneration = Generation 1
  , ssReadOnly = False
  , ssLogin = LoginPublic
  , ssOps = emptySessionOps
  , ssOpRevs = initialOpRevs (Revision 1)
  }

encryptArgs :: InitArgs
encryptArgs = InitArgs
  { iaOp = OpEncrypt
  , iaMech = aesCbcMech
  , iaParams = BS.replicate 16 0
  , iaKey = Nothing
  , iaCipher = Just (CipherSpec 16 True)
  , iaRecover = Nothing
  }
