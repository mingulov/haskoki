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
  , startDigestFinal
  , startDigestFinalWith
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

import Haskoki.CallWork (mkFixtureCallWork)
import Haskoki.Operation
  ( CryptoEffect (..)
  , CryptoResult (..)
  )
import Haskoki.Outcome (EffectRequest (..), PlanResult (..), Reservation (..))
import Haskoki.Registry
  ( MechanismId (..)
  )
import Haskoki.CallWork (checkedCallWork)
import Haskoki.Request
  ( FunctionId (..)
  , OutputIntent (..)
  , OutputRegion (..)
  , Request (..)
  )
import Haskoki.Rules (defaultRules)
import Haskoki.Transition (planCall)
import Haskoki.Runtime.Async
  ( Delivery (..)
  , JobFunction (..)
  , JobRequest (..)
  , AsyncWork (..)
  , AsyncTable
  , enableAsyncSession
  , newAsyncTable
  , startJob
  )
import Haskoki.Runtime.Lifecycle
  ( Env
  , newEnv
  , snapshotModel
  )
import Haskoki.Types
  ( JobId
  , Pkcs11Version (..)
  , SessionId (..)
  )
import SessionEnv
import KeyTemplates (aesTmpl, kemPubTmpl, kemPrivTmpl, keyReservation)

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
  , jrWork = WorkCall (mkFixtureCallWork (Reservation "async-sign-test" [] Nothing Nothing)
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

-- | Plan a digest final on a live digest stream and start it as a
-- job of the given capacity. The finish carries the stream release.
startDigestFinal :: Env -> AsyncTable -> SessionId -> Word64 -> IO JobId
startDigestFinal = startDigestFinalWith id

-- | 'startDigestFinal' with the planned reservation adjusted before
-- the call work is checked.
startDigestFinalWith
  :: (Reservation -> Reservation)
  -> Env -> AsyncTable -> SessionId -> Word64 -> IO JobId
startDigestFinalWith adjust env table sid cap = do
  m <- snapshotModel env
  let finReq = Request Pkcs11_3_2 F_DigestFinal (Just sid) Nothing BS.empty
        [RegionBytes "digest" (IntentBuffer 64)]
  case planCall defaultRules m finReq of
    Execute resF eff -> do
      cw <- case checkedCallWork sid (adjust resF) eff of
        Right c -> pure c
        Left mm -> assertFailure ("final pair must check: " ++ show mm)
      let jr = JobRequest
            { jrSession = sid
            , jrFunction = JobDigest
            , jrWork = WorkCall cw
            , jrTicks = 1
            , jrCapacity = cap
            }
      started <- startJob table jr
      case started of
        Right jid -> pure jid
        Left deny -> assertFailure ("final start denied: " ++ show deny)
    other -> assertFailure ("final did not plan execute: " ++ show other)
