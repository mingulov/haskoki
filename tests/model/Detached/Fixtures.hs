{- | Detached fixtures: live generations, stores, contexts and join helpers.
-}
{-# LANGUAGE OverloadedStrings #-}
module Detached.Fixtures
  ( tokHome
  , slotHome
  , cannedDigest
  , countingRunner
  , LiveGen (lgEnv, lgSession, lgTable)
  , openLiveGen
  , openLiveGenCap
  , digestRequest
  , startDigestJob
  , mkWorld
  , mkDetached
  , loadJobs
  , openColdSession
  , openSecondSession
  , openSecondSessionMech
  , joinBounded
  , nJoinRaceRounds
  , assertBool
  , reopenWorld
  , newCapture
  , mkDetachedFor
  , seatSecondToken
  , loadCounter
  , TwoCtx (tcDcA, tcDcB, tcGen, tcStore, tcTableB, tcWorld)
  , mkTwoCtx
  , digestJoin
  , deliverOnce
  , durableState
  ) where

import Control.Concurrent
  ( MVar
  , takeMVar
  )
import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import Data.IORef (IORef, modifyIORef', readIORef)
import Data.Word (Word64)
import System.Timeout (timeout)
import Test.Tasty.HUnit
  ( assertEqual
  , assertFailure
  )

import StormBudget (stormScaleBudget)
import Haskoki.Operation
  ( CryptoEffect (..)
  , CryptoResult (..)
  )
import Haskoki.Model
  ( Model (..)
  , SessionState (..)
  , lookupSession
  )
import Haskoki.CallWork (checkedCallWork)
import Haskoki.Outcome (PlanResult (..), PreparedCommit (..))
import Haskoki.Output (maxOutputBytes)
import Haskoki.Registry
  ( MechanismId (..)
  )
import Haskoki.Request
  ( FunctionId (..)
  , OutputIntent (..)
  , OutputRegion (..)
  , Request (..)
  )
import Haskoki.Rules (defaultRules)
import Haskoki.Runtime.Async
  ( AsyncTable
  , AsyncWork (..)
  , CompleteOutcome (..)
  , Completion (..)
  , Delivery (..)
  , JobFunction (..)
  , JobRequest (..)
  , enableAsyncSession
  , isAsyncSession
  , newAsyncTable
  , startJob
  )
import Haskoki.Runtime.Detached
  ( DetachCtx
  , JoinRequest (..)
  , JoinedComplete (..)
  , completeJoined
  , openDetached
  )
import Haskoki.Runtime.Lifecycle (publish, snapshotModel)
import Haskoki.Runtime.Storage
  ( CommitResult (..)
  , JobExecState (..)
  , JobRecord (..)
  , Store (..)
  , StoreDelta (..)
  , TokenRecord (..)
  , emptyDelta
  , jobIdCounterKey
  )
import Memory (MemoryWorld)
import Haskoki.Session (tokenAuthNew)
import Haskoki.Transition (planCall)
import Haskoki.Types
  ( EngineResourceId (..)
  , Generation (..)
  , JobId (..)
  , Pkcs11Version (..)
  , SessionId (..)
  , SlotId (..)
  , TokenId (..)
  )
import DetachedWorld
import SessionEnv

sha256Mech :: MechanismId
sha256Mech = MechanismId 0x250

cannedDigest :: ByteString
cannedDigest = BS.replicate 32 0xD1

countingRunner :: IORef Int -> CryptoEffect -> IO CryptoResult
countingRunner ref _fx = do
  modifyIORef' ref (+ 1)
  pure (GotBytes cannedDigest)

openLiveGen :: IO LiveGen
openLiveGen = openLiveGenCap 8

-- | A live generation whose session has a digest initialized.
openLiveGenCap :: Int -> IO LiveGen
openLiveGenCap cap = do
  (env, _, st) <- openEnvSession
  let sid = ssId st
  seatDigest env sid sha256Mech (EngineResourceId 21)
  table <- newAsyncTable cap
  enableAsyncSession table sid
  isAsync <- isAsyncSession table sid
  assertEqual "session async-enabled" True isAsync
  pure LiveGen { lgEnv = env, lgTable = table, lgSession = st }

-- | Plan a real digest request (the recipe source for detach),
-- without starting it.
digestRequest :: LiveGen -> ByteString -> Word64 -> Int -> IO JobRequest
digestRequest gen input cap ticks = do
  m <- snapshotModel (lgEnv gen)
  let sid = ssId (lgSession gen)
      req = Request Pkcs11_3_2 F_Digest (Just sid) Nothing input
        [RegionBytes "async" (IntentBuffer maxOutputBytes)]
  case planCall defaultRules m req of
    Execute res eff -> do
      cw <- case checkedCallWork sid res eff of
        Right c -> pure c
        Left mm -> assertFailure ("digest pair must check: " ++ show mm)
      pure JobRequest
        { jrSession = sid
        , jrFunction = JobDigest
        , jrWork = WorkCall cw
        , jrTicks = ticks
        , jrCapacity = cap
        }
    other -> assertFailure ("digest did not plan execute: " ++ show other)

-- | Start a real planned digest job (the recipe source for detach).
startDigestJob :: LiveGen -> ByteString -> Word64 -> Int -> IO JobId
startDigestJob gen input cap ticks = do
  jr <- digestRequest gen input cap ticks
  started <- startJob (lgTable gen) jr
  case started of
    Right jid -> pure jid
    Left deny -> assertFailure ("digest start denied: " ++ show deny)

mkWorld :: IO (MemoryWorld, Store)
mkWorld = mkTokenWorld "detach-test"

-- | Open a second session on a live generation's env WITHOUT a
-- digest init, async-enabled on the generation's table: a fresh
-- join target. Returns the fresh session state.
openColdSession :: LiveGen -> IO SessionState
openColdSession gen = do
  m <- snapshotModel (lgEnv gen)
  let sid = SessionId (mNextSession m)
      openReq = Request Pkcs11_3_2 F_OpenSession Nothing Nothing "slot=0,rw" []
  case planCall defaultRules m openReq of
    Immediate pc -> do
      pr <- publish (lgEnv gen) (pcDelta pc)
      case pr of
        Right () -> pure ()
        Left f -> assertFailure ("cold open publish failed: " ++ show f)
    other -> assertFailure ("cold open did not plan immediate: " ++ show other)
  m2 <- snapshotModel (lgEnv gen)
  st <- case lookupSession m2 sid of
    Just s -> pure s
    Nothing -> assertFailure "cold session missing"
  enableAsyncSession (lgTable gen) sid
  pure st

-- | Open a second session on a live generation's env, digest-
-- initialized (so it can replay digest recipes) and async-enabled
-- on the generation's table. Returns the fresh session state.
openSecondSession :: LiveGen -> IO SessionState
openSecondSession = openSecondSessionMech sha256Mech

-- | 'openSecondSession' with a chosen digest mechanism (a
-- mismatched init still refuses the join it cannot replay).
openSecondSessionMech :: MechanismId -> LiveGen -> IO SessionState
openSecondSessionMech mech gen = do
  st <- openColdSession gen
  seatDigest (lgEnv gen) (ssId st) mech (EngineResourceId 22)
  pure st

-- | No-wedge join for race workers: a lock inversion would hang the
-- take, so the storm-scale backstop fails loudly instead of
-- wedging the suite.
joinBounded :: String -> MVar a -> IO a
joinBounded name mv = do
  r <- timeout stormScaleBudget (takeMVar mv)
  case r of
    Nothing -> assertFailure ("wedged (>300s): " ++ name)
    Just v -> pure v

-- | Simultaneous-join rounds: the exactly-one-winner property
-- holds on every round under every interleaving (the atomic
-- claim decides), so the loop exercises overlap rather than
-- betting on it.
nJoinRaceRounds :: Int
nJoinRaceRounds = 50

assertBool :: String -> Bool -> IO ()
assertBool _ True = pure ()
assertBool msg False = assertFailure msg

-- | Captured delivery writes.
newCapture :: IO (Delivery, IORef [ByteString])
newCapture = captureWrites 32

-- | Open a detach context homed to an arbitrary token.
mkDetachedFor :: Store -> TokenId -> IO DetachCtx
mkDetachedFor store tok = do
  eDc <- openDetached store tok
  case eDc of
    Right dc -> pure dc
    Left err -> assertFailure ("openDetached failed: " ++ show err)

-- | Seat a second token (id 2, slot 1, generation 0) next to the
-- home token; return its record.
seatSecondToken :: Store -> IO TokenRecord
seatSecondToken store = do
  let tok = TokenRecord
        { trId = TokenId 2
        , trSlot = SlotId 1
        , trGeneration = Generation 0
        , trLabel = "detach-test-2"
        , trAuth = tokenAuthNew
        }
  res <- storeCommit store emptyDelta { sdPutTokens = [tok] }
  case res of
    Committed -> pure tok
    other -> assertFailure ("second token seat failed: " ++ show other)

-- | Read the durable job-id mark ('Nothing' = the key is absent).
loadCounter :: Store -> IO (Maybe String)
loadCounter store = do
  eMeta <- storeLoadMeta store
  meta <- case eMeta of
    Right m -> pure m
    Left err -> assertFailure ("loadMeta failed: " ++ show err)
  pure (lookup jobIdCounterKey meta)

-- | Two detach contexts over ONE store handle plus two tables
-- sharing one live generation's env and source session: table A
-- is the generation's own table, table B a fresh sibling with
-- the source session async-enabled.
data TwoCtx = TwoCtx
  { tcWorld :: !MemoryWorld
  , tcStore :: !Store
  , tcGen :: !LiveGen
  , tcDcA :: !DetachCtx
  , tcDcB :: !DetachCtx
  , tcTableB :: !AsyncTable
  }

mkTwoCtx :: IO TwoCtx
mkTwoCtx = do
  (world, store) <- mkWorld
  gen <- openLiveGen
  dcA <- mkDetached store
  dcB <- mkDetached store
  tableB <- newAsyncTable 8
  enableAsyncSession tableB (ssId (lgSession gen))
  pure TwoCtx
    { tcWorld = world
    , tcStore = store
    , tcGen = gen
    , tcDcA = dcA
    , tcDcB = dcB
    , tcTableB = tableB
    }

-- | A digest join of one persistent id on a session.
digestJoin :: Word64 -> SessionId -> JoinRequest
digestJoin pid sid = JoinRequest
  { jqPid = pid
  , jqFunction = JobDigest
  , jqSession = sid
  , jqCapacity = 32
  }

-- | Complete a joined job through its own context and table,
-- asserting one clean delivery of the canned digest and exactly
-- one captured write.
deliverOnce :: DetachCtx -> LiveGen -> AsyncTable -> JobId -> IO ()
deliverOnce dc gen table jid = do
  (del, writes) <- newCapture
  jc <- completeJoined dc (lgEnv gen) table JobDigest jid del (\_ -> pure ())
  assertEqual "durable mark clean" Nothing (jcMarkError jc)
  case jcOutcome jc of
    CompleteDelivered (CompBytes bs) ->
      assertEqual "delivered digest" cannedDigest bs
    other -> assertFailure ("expected delivery, got " ++ show other)
  got <- readIORef writes
  assertEqual "exactly one write" 1 (length got)

-- | The durable state of one persistent id.
durableState :: Store -> Word64 -> IO JobExecState
durableState store pid = do
  jobs <- loadJobs store
  case [jrState r | r <- jobs, jrPersistentId r == pid] of
    [st] -> pure st
    other -> assertFailure ("expected one record, got " ++ show other)
