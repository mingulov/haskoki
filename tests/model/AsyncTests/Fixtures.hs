{- | AsyncTests fixtures: tables, captures and runners.
-}
{-# LANGUAGE OverloadedStrings #-}
module AsyncTests.Fixtures
  ( sid1
  , cannedSig
  , goldenBytes
  , signRequest
  , Capture (capNeeded)
  , newCapture
  , captureDelivery
  , writesOf
  , countingRunner
  , mkTable
  , assertWrites
  , openEnvSession
  , keyReservation
  , aesTmpl
  , kemPubTmpl
  , kemPrivTmpl
  ) where

import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import Data.IORef
  ( IORef
  , newIORef
  , readIORef
  , modifyIORef'
  )
import Data.Word (Word64)
import Test.Tasty.HUnit
  ( assertEqual
  , assertFailure
  )

import Haskoki.Attribute (AttributeType (..), AttributeValue (..))
import Haskoki.CallWork (mkFixtureCallWork)
import Haskoki.Model
  ( Model (..)
  , SessionState (..)
  , lookupSession
  )
import Haskoki.Operation
  ( CryptoEffect (..)
  , CryptoResult (..)
  )
import Haskoki.Operation.KeyManagement
  ( ckkAes
  , ckkMlKem
  , ckoPrivateKey
  , ckoPublicKey
  , ckoSecretKey
  )
import Haskoki.Outcome
  ( EffectRequest (..)
  , PlanResult (..)
  , PreparedCommit (..)
  , Reservation (..)
  , RevisionDep (..)
  )
import Haskoki.Registry
  ( MechanismId (..)
  )
import Haskoki.Request
  ( FunctionId (..)
  , Request (..)
  )
import Haskoki.Rules (defaultRules)
import Haskoki.Runtime.Async
  ( Delivery (..)
  , JobFunction (..)
  , JobRequest (..)
  , AsyncWork (..)
  , AsyncTable
  , enableAsyncSession
  , newAsyncTable
  )
import Haskoki.Runtime.Lifecycle
  ( Env
  , defaultInitArgs
  , initialize
  , newEnv
  , publish
  , seatToken
  , snapshotModel
  )
import Haskoki.Transition (planCall)
import Haskoki.Types
  ( Outcome (..)
  , Pkcs11Version (..)
  , SessionId (..)
  , SlotId (..)
  )

sid1 :: SessionId
sid1 = SessionId 1

-- | Canned 64-byte "signature" the stub runner returns.
cannedSig :: ByteString
cannedSig = BS.replicate 64 0x51

-- | Hand-derived golden: tag 0x01 (bytes), u32BE length 64, payload.
goldenBytes :: ByteString
goldenBytes = BS.pack [0x01, 0x00, 0x00, 0x00, 0x40] <> cannedSig

-- | A planned async sign: hand-built reservation (no pinned deps) and
-- an HMAC-shaped sign effect. The stub runner answers it.
signRequest :: SessionId -> Int -> JobRequest
signRequest sid ticks = JobRequest
  { jrSession = sid
  , jrFunction = JobSign
  , jrWork = WorkCall (mkFixtureCallWork sid
      (Reservation "async-sign-test" [] Nothing Nothing)
      (EffectCrypto (FxSign (MechanismId 0x251) Nothing BS.empty "hello")))
  , jrTicks = ticks
  , jrCapacity = 64
  }

-- | Captured delivery writes + sizing reports.
data Capture = Capture
  { capWrites :: !(IORef [ByteString])
  , capNeeded :: !(IORef [Word64])
  }

newCapture :: IO Capture
newCapture = Capture <$> newIORef [] <*> newIORef []

captureDelivery :: Word64 -> Capture -> Delivery
captureDelivery cap c = Delivery
  { dCapacity = cap
  , dWrite = \bs -> modifyIORef' (capWrites c) (++ [bs])
  , dReportNeeded = \n -> modifyIORef' (capNeeded c) (++ [n])
  }

writesOf :: Capture -> IO [ByteString]
writesOf = readIORef . capWrites

-- | Counting stub runner: records invocations, answers canned bytes.
countingRunner :: IORef Int -> CryptoEffect -> IO CryptoResult
countingRunner ref _fx = do
  modifyIORef' ref (+ 1)
  pure (GotBytes cannedSig)

mkTable :: IO (AsyncTable, Env)
mkTable = do
  table <- newAsyncTable 8
  env <- newEnv defaultRules
  enableAsyncSession table sid1
  pure (table, env)

assertWrites :: String -> Capture -> [ByteString] -> IO ()
assertWrites msg c want = do
  got <- writesOf c
  assertEqual msg want got

-- ---------------------------------------------------------------------------
-- Checked call-work submission (H1)
-- ---------------------------------------------------------------------------

openEnvSession :: IO (Env, Model, SessionState)
openEnvSession = do
  env <- newEnv defaultRules
  ini <- initialize env defaultInitArgs
  case ini of
    OutcomeOk () -> pure ()
    OutcomeErr c -> assertFailure ("init failed: " ++ show c)
  seatToken env (SlotId 0) >>= assertEqual "seat ok" (Right ())
  m0 <- snapshotModel env
  let sid = SessionId (mNextSession m0)
      req = Request Pkcs11_3_2 F_OpenSession Nothing Nothing "slot=0,rw" []
  case planCall defaultRules m0 req of
    Immediate pc -> do
      pr <- publish env (pcDelta pc)
      case pr of
        Right () -> pure ()
        Left f -> assertFailure ("open publish failed: " ++ show f)
    other -> assertFailure ("open did not plan immediate: " ++ show other)
  m1 <- snapshotModel env
  case lookupSession m1 sid of
    Just st -> pure (env, m1, st)
    Nothing -> assertFailure "seed session missing"

keyReservation :: SessionState -> String -> Reservation
keyReservation st op = Reservation op
  [DepSession (ssId st) (ssRevision st) (ssGeneration st)] Nothing Nothing

aesTmpl :: Int -> [(AttributeType, AttributeValue)]
aesTmpl n =
  [ (AttrClass, ValULong ckoSecretKey)
  , (AttrKeyType, ValULong ckkAes)
  , (AttrValueLen, ValULong (fromIntegral n))
  , (AttrToken, ValBool False)
  , (AttrPrivate, ValBool True)
  , (AttrSensitive, ValBool True)
  , (AttrExtractable, ValBool True)
  , (AttrEncrypt, ValBool True)
  , (AttrDecrypt, ValBool True)
  ]

kemPubTmpl :: [(AttributeType, AttributeValue)]
kemPubTmpl =
  [ (AttrClass, ValULong ckoPublicKey)
  , (AttrKeyType, ValULong ckkMlKem)
  , (AttrKemAlg, ValULong 768)
  , (AttrToken, ValBool False)
  , (AttrPrivate, ValBool False)
  , (AttrEncapsulate, ValBool True)
  ]

kemPrivTmpl :: [(AttributeType, AttributeValue)]
kemPrivTmpl =
  [ (AttrClass, ValULong ckoPrivateKey)
  , (AttrKeyType, ValULong ckkMlKem)
  , (AttrKemAlg, ValULong 768)
  , (AttrToken, ValBool False)
  , (AttrPrivate, ValBool True)
  , (AttrSensitive, ValBool True)
  , (AttrExtractable, ValBool False)
  , (AttrDecapsulate, ValBool True)
  ]
