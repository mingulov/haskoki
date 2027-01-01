{- | Detached Persistence: rejoin delivery, ambiguous commits, transfers and re-detach.
-}
{-# LANGUAGE OverloadedStrings #-}
module Detached.Persistence
  ( caseRejoinHappy
  , caseRejoinReady
  , caseJoinAfterDelivered
  , caseJoinAfterCancel
  , caseAmbiguousPresent
  , caseAmbiguousInsertPresent
  , caseAmbiguousAbsent
  , caseTokenMismatchBeforeReplan
  , caseTokenMismatchTerminalUnknown
  , caseTwoContextsQueuedRefused
  , caseTwoContextsReadyRefused
  , caseTwoContextsParkedTransfer
  , caseTwoContextsJoinRace
  , caseReopenAfterRetire
  , caseDetachKeepsRacedJoin
  , caseTwoContextsClaimAfterGate
  , caseJoinedPollFailed
  , caseJoinedCompleteCanceled
  , caseJoinedPollTerminalMarks
  , caseRedetachRetires
  , caseRedetachAmbiguousPresent
  , caseRedetachCommitRefused
  , caseSupersededLoadBurnsNoId
  , caseFullJobStoreMakesRoom
  , caseFullJobStoreKeepsOpenJobs
  ) where

import Control.Concurrent
  ( forkIO
  , newEmptyMVar
  , putMVar
  , takeMVar
  )
import Control.Exception
  ( SomeException
  , try
  )
import Control.Monad
  ( forM_
  , when
  )
import qualified Data.ByteString as BS
import Data.IORef (IORef, atomicModifyIORef', newIORef, modifyIORef', readIORef, writeIORef)
import System.Timeout (timeout)
import Test.Tasty.HUnit
  ( assertEqual
  , assertFailure
  )

import Haskoki.Operation (CryptoEffect (..), CryptoError (..), CryptoResult (..))
import Haskoki.Model
  ( SessionState (..)
  )
import Haskoki.Runtime.Async
  ( CancelOutcome (..)
  , CompleteOutcome (..)
  , Completion (..)
  , JobFunction (..)
  , PollOutcome (..)
  , TerminalState (..)
  , asyncTableId
  , cancelJob
  , completeJob
  , enableAsyncSession
  , newAsyncTable
  , pollJob
  , tableStats
  )
import Haskoki.Runtime.Detached
  ( AttachmentView (..)
  , DetachOutcome (..)
  , JoinOutcome (..)
  , JoinRequest (..)
  , JoinedComplete (..)
  , cancelJoined
  , completeJoined
  , detachJob
  , noDetachEffect
  , inspectAttachment
  , inspectReverse
  , joinJob
  , joinPolicyName
  , pollJoined
  , retireLiveTable
  , setJoinTestHook
  )
import Haskoki.Runtime.Storage
  ( CommitResult (..)
  , FaultPoint (..)
  , JobBody (..)
  , JobExecState (..)
  , JobRecord (..)
  , Store (..)
  , StoreDelta (..)
  , StoreError (..)
  , StoreLimits (..)
  , StoreStats (..)
  , TokenRecord (..)
  , defaultLimits
  , emptyDelta
  , noFaults
  , scriptedFaults
  )
import Memory
  ( newMemoryWorld
  , openMemoryStore
  , openMemoryStoreWith
  )
import Haskoki.Session (tokenAuthNew)
import Haskoki.Types
  ( Generation (..)
  , ReturnCode (..)
  )
import Detached.Fixtures

-- Detach pending, restart the world, rejoin on a fresh provider
-- generation, and deliver exactly once. The attach is recorded
-- before completion can use the new binding.
caseRejoinHappy :: IO ()
caseRejoinHappy = do
  (world, storeA) <- mkWorld
  genA <- openLiveGen
  dcA <- mkDetached storeA
  _ <- pure dcA
  runs <- newIORef 0
  let run = countingRunner runs
  j0 <- startDigestJob genA "abc" 32 2
  DetachOk pid <- detachJob dcA (lgTable genA) j0 JobDigest noDetachEffect
  -- Restart: new store handle, new provider generation, same world.
  storeB <- reopenWorld world storeA
  genB <- openLiveGen
  dcB <- mkDetached storeB
  let sidB = ssId (lgSession genB)
      req = JoinRequest
        { jqPid = pid
        , jqFunction = Just JobDigest
        , jqSession = sidB
        , jqCapacity = 32
        }
  out <- joinJob dcB (lgEnv genB) (lgTable genB) req
  jid <- case out of
    JoinOk j -> pure j
    other -> assertFailure ("expected JoinOk, got " ++ show other)
  av <- inspectAttachment dcB pid
  assertEqual "attach recorded before completion" (Just (AvActive jid)) av
  -- The rejoined job drives its replayed recipe exactly once.
  p1 <- pollJob run (lgEnv genB) (lgTable genB) JobDigest jid
  assertEqual "rejoin poll 1 pending" (PollPending 1) p1
  p2 <- pollJob run (lgEnv genB) (lgTable genB) JobDigest jid
  assertEqual "rejoin poll 2 ready" PollReady p2
  (del, writes) <- newCapture
  jc <- completeJoined dcB (lgEnv genB) (lgTable genB) JobDigest jid del (\_ -> pure ())
  assertEqual "durable mark clean" Nothing (jcMarkError jc)
  case jcOutcome jc of
    CompleteDelivered (CompBytes bs) ->
      assertEqual "delivered replay bytes" cannedDigest bs
    other -> assertFailure ("expected delivery, got " ++ show other)
  got <- readIORef writes
  assertEqual "exactly one write" 1 (length got)
  nRuns <- readIORef runs
  assertEqual "effect ran once across detach+rejoin" 1 nRuns
  -- Durable record resolved delivered; attachment terminal.
  jobs <- loadJobs storeB
  case [r | r <- jobs, jrPersistentId r == pid] of
    [rec] -> assertEqual "record delivered" JobDelivered (jrState rec)
    other -> assertFailure ("expected one record, got " ++ show other)
  avFinal <- inspectAttachment dcB pid
  assertEqual "attachment terminal" (Just (AvTerminal JobDelivered)) avFinal
  storeClose storeB

-- A ready detach stores the prepared result; the rejoin seeds it and
-- delivers WITHOUT polling or re-running the effect.
caseRejoinReady :: IO ()
caseRejoinReady = do
  (world, storeA) <- mkWorld
  genA <- openLiveGen
  dcA <- mkDetached storeA
  runs <- newIORef 0
  let run = countingRunner runs
  j0 <- startDigestJob genA "abc" 32 1
  p <- pollJob run (lgEnv genA) (lgTable genA) JobDigest j0
  assertEqual "drive ready" PollReady p
  DetachOk pid <- detachJob dcA (lgTable genA) j0 JobDigest noDetachEffect
  jobsA <- loadJobs storeA
  case [r | r <- jobsA, jrPersistentId r == pid] of
    [rec] -> do
      assertEqual "record ready" JobReady (jrState rec)
      case jrBody rec of
        JobResult code bs -> do
          assertEqual "result code" CKR_OK code
          -- Framed recipe + result (byte-exactness is proven by the
          -- seeded delivery below, not by frame internals).
          assertBool "result body framed" (not (BS.null bs))
        JobPending {} -> assertFailure "ready detach must store a result"
    other -> assertFailure ("expected one record, got " ++ show other)
  storeB <- reopenWorld world storeA
  genB <- openLiveGen
  dcB <- mkDetached storeB
  let req = JoinRequest
        { jqPid = pid
        , jqFunction = Just JobDigest
        , jqSession = ssId (lgSession genB)
        , jqCapacity = 32
        }
  JoinOk jid <- joinJob dcB (lgEnv genB) (lgTable genB) req
  (del, writes) <- newCapture
  jc <- completeJoined dcB (lgEnv genB) (lgTable genB) JobDigest jid del (\_ -> pure ())
  case jcOutcome jc of
    CompleteDelivered (CompBytes bs) ->
      assertEqual "seeded bytes delivered" cannedDigest bs
    other -> assertFailure ("expected delivery, got " ++ show other)
  got <- readIORef writes
  assertEqual "exactly one write" 1 (length got)
  nRuns <- readIORef runs
  assertEqual "effect never re-ran" 1 nRuns
  storeClose storeB

-- A delivered job never rejoins: clean typed error, record retained,
-- never recompleted.
caseJoinAfterDelivered :: IO ()
caseJoinAfterDelivered = do
  (world, storeA) <- mkWorld
  genA <- openLiveGen
  dcA <- mkDetached storeA
  j0 <- startDigestJob genA "abc" 32 1
  DetachOk pid <- detachJob dcA (lgTable genA) j0 JobDigest noDetachEffect
  storeB <- reopenWorld world storeA
  genB <- openLiveGen
  dcB <- mkDetached storeB
  let req = JoinRequest
        { jqPid = pid
        , jqFunction = Just JobDigest
        , jqSession = ssId (lgSession genB)
        , jqCapacity = 32
        }
  JoinOk j1 <- joinJob dcB (lgEnv genB) (lgTable genB) req
  runs <- newIORef 0
  _ <- pollJob (countingRunner runs) (lgEnv genB) (lgTable genB) JobDigest j1
  (del, _) <- newCapture
  jc <- completeJoined dcB (lgEnv genB) (lgTable genB) JobDigest j1 del (\_ -> pure ())
  case jcOutcome jc of
    CompleteDelivered _ -> pure ()
    other -> assertFailure ("expected delivery, got " ++ show other)
  again <- joinJob dcB (lgEnv genB) (lgTable genB) req
  assertEqual "delivered never rejoins" (JoinTerminal JobDelivered) again
  nRuns <- readIORef runs
  assertEqual "never recompleted" 1 nRuns
  jobs <- loadJobs storeB
  assertEqual "record retained" 1
    (length [r | r <- jobs, jrPersistentId r == pid])
  storeClose storeB

-- Canceling a joined job resolves the durable record canceled; the
-- job never rejoins afterwards.
caseJoinAfterCancel :: IO ()
caseJoinAfterCancel = do
  (world, storeA) <- mkWorld
  genA <- openLiveGen
  dcA <- mkDetached storeA
  j0 <- startDigestJob genA "abc" 32 5
  DetachOk pid <- detachJob dcA (lgTable genA) j0 JobDigest noDetachEffect
  storeB <- reopenWorld world storeA
  genB <- openLiveGen
  dcB <- mkDetached storeB
  let req = JoinRequest
        { jqPid = pid
        , jqFunction = Just JobDigest
        , jqSession = ssId (lgSession genB)
        , jqCapacity = 32
        }
  JoinOk j1 <- joinJob dcB (lgEnv genB) (lgTable genB) req
  (cout, cerr) <- cancelJoined dcB (lgTable genB) j1
  assertEqual "cancel wins" CancelOk cout
  assertEqual "cancel mark clean" Nothing cerr
  again <- joinJob dcB (lgEnv genB) (lgTable genB) req
  assertEqual "canceled never rejoins" (JoinTerminal JobCanceled) again
  jobs <- loadJobs storeB
  case [r | r <- jobs, jrPersistentId r == pid] of
    [rec] -> assertEqual "record canceled" JobCanceled (jrState rec)
    other -> assertFailure ("expected one record, got " ++ show other)
  storeClose storeB

-- Ambiguous durable commits reload and reconcile: detach runs
-- two commits (reservation, then insertion) and the script
-- faults both; each reconciles present (the backend applied
-- before verification), so detach succeeds exactly once - one
-- record, old binding gone, nothing duplicated. Real fault
-- injection, no fakes.
caseAmbiguousPresent :: IO ()
caseAmbiguousPresent = do
  world <- newMemoryWorld
  eClean <- openMemoryStore world
  clean <- case eClean of
    Right s -> pure s
    Left err -> assertFailure ("clean open failed: " ++ show err)
  let tok = TokenRecord
        { trId = tokHome
        , trSlot = slotHome
        , trGeneration = Generation 0
        , trLabel = "detach-test"
        , trAuth = tokenAuthNew
        }
  res <- storeCommit clean emptyDelta { sdPutTokens = [tok] }
  case res of
    Committed -> pure ()
    other -> assertFailure ("token seat failed: " ++ show other)
  storeClose clean
  inj <- scriptedFaults [FaultAmbiguousCommit, FaultAmbiguousCommit]
  eFaulty <- openMemoryStoreWith world defaultLimits inj
  faulty <- case eFaulty of
    Right s -> pure s
    Left err -> assertFailure ("faulty open failed: " ++ show err)
  gen <- openLiveGen
  dc <- mkDetached faulty
  runs <- newIORef 0
  j0 <- startDigestJob gen "abc" 32 2
  out <- detachJob dc (lgTable gen) j0 JobDigest noDetachEffect
  pid <- case out of
    DetachOk p -> pure p
    other -> assertFailure ("expected DetachOk, got " ++ show other)
  -- Exactly-once across the ambiguity: one durable record, no live
  -- job left to double-deliver.
  jobs <- loadJobs faulty
  case jobs of
    [rec] -> assertEqual "the reconciled record" pid (jrPersistentId rec)
    other -> assertFailure ("expected one record, got " ++ show (length other))
  p <- pollJob (countingRunner runs) (lgEnv gen) (lgTable gen) JobDigest j0
  assertEqual "old binding revoked" PollUnknown p
  -- And the reconciled record rejoins normally.
  av <- inspectAttachment dc pid
  assertEqual "attachment idle" (Just AvIdle) av
  storeClose faulty

-- A clean reservation followed by an unknown-but-durable
-- insertion: the insert really lands, only its outcome is
-- hidden, so the detach layer reloads and reconciles present -
-- exactly once, with the old binding revoked. (A shared fault
-- script cannot stage this shape: its entries match in any
-- probe order, so a verification fault would be consumed by
-- the reservation's own probe first. The Store record itself
-- is scripted instead; the reload-then-decide logic is what is
-- pinned.)
caseAmbiguousInsertPresent :: IO ()
caseAmbiguousInsertPresent = do
  (_world, backing) <- mkWorld
  gen <- openLiveGen
  let fake = backing
        { storeCommit = \delta -> do
            res <- storeCommit backing delta
            case res of
              Committed -> pure (CommitUnknown (StoreIO "scripted ambiguity"))
              other -> pure other
        }
  dc <- mkDetached fake
  runs <- newIORef 0
  j0 <- startDigestJob gen "abc" 32 2
  out <- detachJob dc (lgTable gen) j0 JobDigest noDetachEffect
  pid <- case out of
    DetachOk p -> pure p
    other -> assertFailure ("expected DetachOk, got " ++ show other)
  jobs <- loadJobs backing
  case jobs of
    [rec] -> assertEqual "the reconciled record" pid (jrPersistentId rec)
    other -> assertFailure ("expected one record, got " ++ show (length other))
  p <- pollJob (countingRunner runs) (lgEnv gen) (lgTable gen) JobDigest j0
  assertEqual "old binding revoked" PollUnknown p
  av <- inspectAttachment dc pid
  assertEqual "attachment idle" (Just AvIdle) av
  storeClose backing

-- The other reconcile branch, via a scripted store: the commit
-- outcome is unknown AND the reload shows nothing was written, so
-- detach reports the store failure with the live attachment
-- preserved. (No backend produces this shape on demand - the memory
-- backend applies before it can go ambiguous - so the Store record
-- itself is scripted; the reload-then-decide logic is what is pinned.
-- The reservation is pinned explicitly: a fixed scripted id, so
-- the test never depends on the backing store's live counter.)
caseAmbiguousAbsent :: IO ()
caseAmbiguousAbsent = do
  (_world, backing) <- mkWorld
  gen <- openLiveGen
  captured <- newIORef (emptyDelta :: StoreDelta)
  let fake = backing
        { storeReserveJobId = pure (Right 42)
        , storeCommit = \delta -> do
            modifyIORef' captured (const delta)
            pure (CommitUnknown (StoreIO "scripted ambiguity"))
        , storeLoadJobs = pure (Right [])
        , storeReload = pure (Right ())
        }
  dc <- mkDetached fake
  runs <- newIORef 0
  j0 <- startDigestJob gen "abc" 32 2
  out <- detachJob dc (lgTable gen) j0 JobDigest noDetachEffect
  case out of
    DetachStore _ -> pure ()
    other -> assertFailure ("expected DetachStore, got " ++ show other)
  p <- pollJob (countingRunner runs) (lgEnv gen) (lgTable gen) JobDigest j0
  assertEqual "live job preserved" (PollPending 1) p
  delta <- readIORef captured
  assertEqual "one commit attempted" 1 (length (sdPutJobs delta))
  case sdPutJobs delta of
    [rec] -> assertEqual "scripted reservation id used" 42 (jrPersistentId rec)
    _ -> assertFailure "expected exactly one captured job put"
  storeClose backing

-- A token-identity mismatch refuses before any replan, even
-- at an equal generation: the record names the second token
-- at generation 0 (as does the home token) and carries an
-- unknown recipe version (which would refuse as
-- 'JoinUnknownVersion' if the body ran first). The join
-- reports the id unknown to this home token, with nothing
-- claimed and the record intact.
caseTokenMismatchBeforeReplan :: IO ()
caseTokenMismatchBeforeReplan = do
  (_world, store) <- mkWorld
  tok2 <- seatSecondToken store
  gen <- openLiveGen
  dc <- mkDetached store
  let rec = JobRecord
        { jrPersistentId = 41
        , jrToken = trId tok2
        , jrTokenGeneration = Generation 0
        , jrFunction = "digest"
        , jrState = JobQueued
        , jrBody = JobPending "bogus/v9" "xx"
        , jrReport = Nothing
        , jrFlip = False
        , jrFlipRule = Nothing
        }
  res <- storeCommit store emptyDelta { sdPutJobs = [rec] }
  case res of
    Committed -> pure ()
    other -> assertFailure ("hand-commit failed: " ++ show other)
  out <- joinJob dc (lgEnv gen) (lgTable gen) JoinRequest
    { jqPid = 41
    , jqFunction = Just JobDigest
    , jqSession = ssId (lgSession gen)
    , jqCapacity = 32
    }
  assertEqual "token mismatch refuses first" JoinUnknown out
  av <- inspectAttachment dc 41
  assertEqual "nothing claimed" Nothing av
  jobs <- loadJobs store
  assertEqual "record intact" 1 (length jobs)
  storeClose store

-- A wrong-token join of a TERMINAL record is unknown to this
-- token (#124): the token check runs before the attachment gate,
-- so the foreign terminal never heals into this token's claim
-- map. Pre-fix the gate healed first and reported the terminal
-- fate with a cross-bucket write.
caseTokenMismatchTerminalUnknown :: IO ()
caseTokenMismatchTerminalUnknown = do
  (_world, store) <- mkWorld
  tok2 <- seatSecondToken store
  gen <- openLiveGen
  dc <- mkDetached store
  let rec = JobRecord
        { jrPersistentId = 42
        , jrToken = trId tok2
        , jrTokenGeneration = Generation 0
        , jrFunction = "digest"
        , jrState = JobDelivered
        , jrBody = JobResult CKR_OK "xx"
        , jrReport = Nothing
        , jrFlip = False
        , jrFlipRule = Nothing
        }
  res <- storeCommit store emptyDelta { sdPutJobs = [rec] }
  case res of
    Committed -> pure ()
    other -> assertFailure ("hand-commit failed: " ++ show other)
  out <- joinJob dc (lgEnv gen) (lgTable gen) JoinRequest
    { jqPid = 42
    , jqFunction = Just JobDigest
    , jqSession = ssId (lgSession gen)
    , jqCapacity = 32
    }
  assertEqual "terminal foreign record unknown" JoinUnknown out
  av <- inspectAttachment dc 42
  assertEqual "no cross-bucket heal" Nothing av
  jobs <- loadJobs store
  assertEqual "record intact" 1 (length jobs)
  storeClose store

-- Two contexts over one store, a queued id: context A joins on
-- table A; context B's join of the SAME id on table B is refused
-- under the named policy, starts nothing in table B, and sees
-- A's active binding. A then runs and delivers exactly once.
-- Pre-fix each context kept its own attachment map, so B's join
-- also returned JoinOk and started a second live job.
caseTwoContextsQueuedRefused :: IO ()
caseTwoContextsQueuedRefused = do
  tc <- mkTwoCtx
  let gen = tcGen tc
      tableA = lgTable gen
      tableB = tcTableB tc
      sid = ssId (lgSession gen)
  runs <- newIORef 0
  j0 <- startDigestJob gen "abc" 32 1
  DetachOk pid <- detachJob (tcDcA tc) tableA j0 JobDigest noDetachEffect
  outA <- joinJob (tcDcA tc) (lgEnv gen) tableA (digestJoin pid sid)
  jA <- case outA of
    JoinOk j -> pure j
    other -> assertFailure ("context A join failed: " ++ show other)
  outB <- joinJob (tcDcB tc) (lgEnv gen) tableB (digestJoin pid sid)
  assertEqual "second context refused"
    (JoinAlreadyAttached joinPolicyName) outB
  statsB <- tableStats tableB
  assertEqual "loser table started nothing" (0, 0, 0) statsB
  avB <- inspectAttachment (tcDcB tc) pid
  assertEqual "loser sees the winner's binding" (Just (AvActive jA)) avB
  p <- pollJob (countingRunner runs) (lgEnv gen) tableA JobDigest jA
  assertEqual "winner ready" PollReady p
  deliverOnce (tcDcA tc) gen tableA jA
  nRuns <- readIORef runs
  assertEqual "exactly one engine run" 1 nRuns
  durableState (tcStore tc) pid >>= assertEqual "record delivered" JobDelivered
  avEnd <- inspectAttachment (tcDcB tc) pid
  assertEqual "both views see the terminal fate"
    (Just (AvTerminal JobDelivered)) avEnd
  storeClose (tcStore tc)

-- The same for a ready (prepared-result) row: A's seeded join
-- wins, B is refused with no start, and the engine ran only
-- once (before the detach).
caseTwoContextsReadyRefused :: IO ()
caseTwoContextsReadyRefused = do
  tc <- mkTwoCtx
  let gen = tcGen tc
      tableA = lgTable gen
      tableB = tcTableB tc
      sid = ssId (lgSession gen)
  runs <- newIORef 0
  j0 <- startDigestJob gen "abc" 32 1
  p0 <- pollJob (countingRunner runs) (lgEnv gen) tableA JobDigest j0
  assertEqual "drive ready" PollReady p0
  DetachOk pid <- detachJob (tcDcA tc) tableA j0 JobDigest noDetachEffect
  durableState (tcStore tc) pid >>= assertEqual "record ready" JobReady
  outA <- joinJob (tcDcA tc) (lgEnv gen) tableA (digestJoin pid sid)
  jA <- case outA of
    JoinOk j -> pure j
    other -> assertFailure ("context A join failed: " ++ show other)
  outB <- joinJob (tcDcB tc) (lgEnv gen) tableB (digestJoin pid sid)
  assertEqual "second context refused"
    (JoinAlreadyAttached joinPolicyName) outB
  statsB <- tableStats tableB
  assertEqual "loser table started nothing" (0, 0, 0) statsB
  avB <- inspectAttachment (tcDcB tc) pid
  assertEqual "loser sees the winner's binding" (Just (AvActive jA)) avB
  deliverOnce (tcDcA tc) gen tableA jA
  nRuns <- readIORef runs
  assertEqual "engine ran once, before the detach" 1 nRuns
  durableState (tcStore tc) pid >>= assertEqual "record delivered" JobDelivered
  storeClose (tcStore tc)

-- Barrier: context A parks inside its transfer window (claimed
-- and started, pre-commit); context B's join of the same id is
-- refused and starts nothing in table B. Released, A commits
-- and delivers exactly once.
caseTwoContextsParkedTransfer :: IO ()
caseTwoContextsParkedTransfer = do
  tc <- mkTwoCtx
  let gen = tcGen tc
      tableA = lgTable gen
      tableB = tcTableB tc
      sid = ssId (lgSession gen)
  runs <- newIORef 0
  j0 <- startDigestJob gen "abc" 32 1
  DetachOk pid <- detachJob (tcDcA tc) tableA j0 JobDigest noDetachEffect
  entered <- newEmptyMVar
  proceed <- newEmptyMVar
  done <- newEmptyMVar
  setJoinTestHook (tcDcA tc) (putMVar entered () >> takeMVar proceed)
  _ <- forkIO $ do
    r <- try (joinJob (tcDcA tc) (lgEnv gen) tableA (digestJoin pid sid))
    putMVar done (r :: Either SomeException JoinOutcome)
  mEntered <- timeout 10000000 (takeMVar entered)
  case mEntered of
    Nothing -> assertFailure "context A never entered the transfer window"
    Just () -> pure ()
  outB <- joinJob (tcDcB tc) (lgEnv gen) tableB (digestJoin pid sid)
  statsB <- tableStats tableB
  avMid <- inspectAttachment (tcDcB tc) pid
  -- Release A before asserting, so a failure never strands it.
  putMVar proceed ()
  assertEqual "parked claim refuses the other context"
    (JoinAlreadyAttached joinPolicyName) outB
  assertEqual "no start in the loser table" (0, 0, 0) statsB
  assertEqual "claim projects to idle" (Just AvIdle) avMid
  rA <- joinBounded "parked context A joiner" done
  jA <- case rA of
    Right (JoinOk j) -> pure j
    Right other -> assertFailure ("context A join failed: " ++ show other)
    Left e -> assertFailure ("context A joiner threw: " ++ show e)
  setJoinTestHook (tcDcA tc) (pure ())
  p <- pollJob (countingRunner runs) (lgEnv gen) tableA JobDigest jA
  assertEqual "winner ready" PollReady p
  deliverOnce (tcDcA tc) gen tableA jA
  nRuns <- readIORef runs
  assertEqual "exactly one engine run" 1 nRuns
  storeClose (tcStore tc)

-- Simultaneous joins of one id through two contexts (each on
-- its own table): exactly one wins on every round, the loser's
-- table starts nothing, both contexts see the one binding, and
-- the winner delivers exactly once through its own context.
caseTwoContextsJoinRace :: IO ()
caseTwoContextsJoinRace = do
  tc <- mkTwoCtx
  let gen = tcGen tc
      tableA = lgTable gen
      tableB = tcTableB tc
  runs <- newIORef 0
  forM_ [1 .. nJoinRaceRounds :: Int] $ \_ -> do
    -- A fresh join session per round (the winning complete
    -- consumes its digest operation), async on both tables.
    st <- openSecondSession gen
    let sid = ssId st
    enableAsyncSession tableB sid
    j0 <- startDigestJob gen "abc" 32 1
    DetachOk pid <- detachJob (tcDcA tc) tableA j0 JobDigest noDetachEffect
    statsA0 <- tableStats tableA
    statsB0 <- tableStats tableB
    go <- newEmptyMVar
    outA <- newEmptyMVar
    outB <- newEmptyMVar
    let racer dc table out = forkIO $ do
          takeMVar go
          r <- joinJob dc (lgEnv gen) table (digestJoin pid sid)
          putMVar out r
    _ <- racer (tcDcA tc) tableA outA
    _ <- racer (tcDcB tc) tableB outB
    putMVar go ()
    putMVar go ()
    rA <- joinBounded "context A racer" outA
    rB <- joinBounded "context B racer" outB
    (dcW, tableW, jW, tableL, statsL0) <- case (rA, rB) of
      (JoinOk j, JoinAlreadyAttached p) -> do
        assertEqual "named policy" joinPolicyName p
        pure (tcDcA tc, tableA, j, tableB, statsB0)
      (JoinAlreadyAttached p, JoinOk j) -> do
        assertEqual "named policy" joinPolicyName p
        pure (tcDcB tc, tableB, j, tableA, statsA0)
      _ -> assertFailure ("race must split winner/loser, got " ++ show (rA, rB))
    statsL <- tableStats tableL
    assertEqual "loser table started nothing" statsL0 statsL
    avA <- inspectAttachment (tcDcA tc) pid
    avB <- inspectAttachment (tcDcB tc) pid
    assertEqual "context A sees the one binding" (Just (AvActive jW)) avA
    assertEqual "context B sees the one binding" (Just (AvActive jW)) avB
    p <- pollJob (countingRunner runs) (lgEnv gen) tableW JobDigest jW
    assertEqual "winner ready" PollReady p
    deliverOnce dcW gen tableW jW
  nRuns <- readIORef runs
  assertEqual "one engine run per round" nJoinRaceRounds nRuns
  storeClose (tcStore tc)

-- Retire everything (both contexts), restart, and a fresh
-- context on a fresh generation: the retired actives stay
-- canceled for good, while an id nobody joined joins exactly
-- once (a second fresh context is refused) and delivers once.
caseReopenAfterRetire :: IO ()
caseReopenAfterRetire = do
  tc <- mkTwoCtx
  let gen = tcGen tc
      tableA = lgTable gen
      tableB = tcTableB tc
      sid = ssId (lgSession gen)
      dcA = tcDcA tc
      dcB = tcDcB tc
  jA0 <- startDigestJob gen "abc" 32 1
  jB0 <- startDigestJob gen "def" 32 1
  jC0 <- startDigestJob gen "ghi" 32 1
  DetachOk pidA <- detachJob dcA tableA jA0 JobDigest noDetachEffect
  DetachOk pidB <- detachJob dcB tableA jB0 JobDigest noDetachEffect
  DetachOk pidC <- detachJob dcA tableA jC0 JobDigest noDetachEffect
  JoinOk _ <- joinJob dcA (lgEnv gen) tableA (digestJoin pidA sid)
  JoinOk _ <- joinJob dcB (lgEnv gen) tableB (digestJoin pidB sid)
  retA <- retireLiveTable dcA
  retB <- retireLiveTable dcB
  assertEqual "A retired its one active" [(pidA, Nothing)] retA
  assertEqual "B retired its one active" [(pidB, Nothing)] retB
  durableState (tcStore tc) pidC >>= assertEqual "idle id still queued" JobQueued
  store2 <- reopenWorld (tcWorld tc) (tcStore tc)
  gen2 <- openLiveGen
  tableX <- newAsyncTable 8
  let sid2 = ssId (lgSession gen2)
      table2 = lgTable gen2
  enableAsyncSession tableX sid2
  dcX <- mkDetached store2
  dcY <- mkDetached store2
  commits0 <- ssCommits <$> storeStats store2
  stats0 <- tableStats table2
  outA <- joinJob dcX (lgEnv gen2) table2 (digestJoin pidA sid2)
  outB <- joinJob dcX (lgEnv gen2) table2 (digestJoin pidB sid2)
  assertEqual "retired A stays canceled" (JoinTerminal JobCanceled) outA
  assertEqual "retired B stays canceled" (JoinTerminal JobCanceled) outB
  stats1 <- tableStats table2
  commits1 <- ssCommits <$> storeStats store2
  assertEqual "refusals start nothing" stats0 stats1
  assertEqual "refusals write nothing" commits0 commits1
  outC <- joinJob dcX (lgEnv gen2) table2 (digestJoin pidC sid2)
  jC <- case outC of
    JoinOk j -> pure j
    other -> assertFailure ("fresh context must join the idle id: " ++ show other)
  commits2 <- ssCommits <$> storeStats store2
  outC2 <- joinJob dcY (lgEnv gen2) tableX (digestJoin pidC sid2)
  assertEqual "a second fresh context is refused"
    (JoinAlreadyAttached joinPolicyName) outC2
  statsX <- tableStats tableX
  assertEqual "loser table started nothing" (0, 0, 0) statsX
  commits3 <- ssCommits <$> storeStats store2
  assertEqual "loser wrote nothing durable" commits2 commits3
  statsW <- tableStats table2
  assertEqual "one start in the winner's table" (1, 0, 1) statsW
  runs <- newIORef 0
  p <- pollJob (countingRunner runs) (lgEnv gen2) table2 JobDigest jC
  assertEqual "winner ready" PollReady p
  deliverOnce dcX gen2 table2 jC
  nRuns <- readIORef runs
  assertEqual "exactly one engine run" 1 nRuns
  durableState store2 pidC >>= assertEqual "record delivered" JobDelivered
  storeClose store2

-- A join through another context can land between a detach's
-- durable insert and its idle record (the next persistent id is
-- guessable). The detach must not reset that live binding to
-- idle: the binding stands, a third join is refused instead of
-- starting a second live job, and the job runs and delivers once.
caseDetachKeepsRacedJoin :: IO ()
caseDetachKeepsRacedJoin = do
  (_world, store) <- mkWorld
  gen <- openLiveGen
  dcB <- mkDetached store
  tableB <- newAsyncTable 8
  let tableA = lgTable gen
      sid = ssId (lgSession gen)
  enableAsyncSession tableB sid
  armed <- newIORef False
  raced <- newIORef Nothing
  let racing = store
        { storeCommit = \delta -> do
            res <- storeCommit store delta
            case (res, sdPutJobs delta) of
              (Committed, [rec]) -> do
                fire <- atomicModifyIORef' armed (\a -> (False, a))
                when fire $ do
                  out <- joinJob dcB (lgEnv gen) tableB
                    (digestJoin (jrPersistentId rec) sid)
                  writeIORef raced (Just out)
              _ -> pure ()
            pure res
        }
  dcA <- mkDetached racing
  runs <- newIORef 0
  j0 <- startDigestJob gen "abc" 32 1
  writeIORef armed True
  DetachOk pid <- detachJob dcA tableA j0 JobDigest noDetachEffect
  mOut <- readIORef raced
  jB <- case mOut of
    Just (JoinOk j) -> pure j
    other -> assertFailure ("the raced join must land: " ++ show other)
  avA <- inspectAttachment dcA pid
  assertEqual "the raced binding stands" (Just (AvActive jB)) avA
  revB <- inspectReverse dcA (asyncTableId tableB) jB
  assertEqual "its reverse entry stands" (Just pid) revB
  statsA0 <- tableStats tableA
  third <- joinJob dcA (lgEnv gen) tableA (digestJoin pid sid)
  assertEqual "a third join is refused"
    (JoinAlreadyAttached joinPolicyName) third
  statsA1 <- tableStats tableA
  assertEqual "no second live job" statsA0 statsA1
  p <- pollJob (countingRunner runs) (lgEnv gen) tableB JobDigest jB
  assertEqual "winner ready" PollReady p
  deliverOnce dcB gen tableB jB
  nRuns <- readIORef runs
  assertEqual "exactly one engine run" 1 nRuns
  durableState store pid >>= assertEqual "record delivered" JobDelivered
  storeClose store

-- The atomic claim, not the advisory attachment gate, arbitrates
-- across contexts: context B passes the gate while the id is
-- idle and parks before claiming (in its token check); context A
-- joins and commits; released, B's claim is refused with nothing
-- started in table B and A's binding intact.
caseTwoContextsClaimAfterGate :: IO ()
caseTwoContextsClaimAfterGate = do
  (_world, store) <- mkWorld
  gen <- openLiveGen
  armed <- newIORef False
  entered <- newEmptyMVar
  proceed <- newEmptyMVar
  let parkOnce = do
        fire <- atomicModifyIORef' armed (\a -> (False, a))
        when fire $ putMVar entered () >> takeMVar proceed
      parked = store { storeLoadTokens = parkOnce >> storeLoadTokens store }
  dcA <- mkDetached store
  dcB <- mkDetached parked
  tableB <- newAsyncTable 8
  let tableA = lgTable gen
      sid = ssId (lgSession gen)
  enableAsyncSession tableB sid
  runs <- newIORef 0
  j0 <- startDigestJob gen "abc" 32 1
  DetachOk pid <- detachJob dcA tableA j0 JobDigest noDetachEffect
  writeIORef armed True
  done <- newEmptyMVar
  _ <- forkIO $ do
    r <- try (joinJob dcB (lgEnv gen) tableB (digestJoin pid sid))
    putMVar done (r :: Either SomeException JoinOutcome)
  mEntered <- timeout 10000000 (takeMVar entered)
  case mEntered of
    Nothing -> assertFailure "context B never parked past the gate"
    Just () -> pure ()
  outA <- try (joinJob dcA (lgEnv gen) tableA (digestJoin pid sid))
  -- Release B before asserting, so a failure never strands it.
  putMVar proceed ()
  jA <- case outA :: Either SomeException JoinOutcome of
    Right (JoinOk j) -> pure j
    other -> assertFailure ("context A join failed: " ++ show other)
  rB <- joinBounded "parked context B joiner" done
  case rB of
    Right out -> assertEqual "the claim refuses B"
      (JoinAlreadyAttached joinPolicyName) out
    Left e -> assertFailure ("context B joiner threw: " ++ show e)
  statsB <- tableStats tableB
  assertEqual "loser table started nothing" (0, 0, 0) statsB
  av <- inspectAttachment dcB pid
  assertEqual "A's binding stands" (Just (AvActive jA)) av
  p <- pollJob (countingRunner runs) (lgEnv gen) tableA JobDigest jA
  assertEqual "winner ready" PollReady p
  deliverOnce dcA gen tableA jA
  nRuns <- readIORef runs
  assertEqual "exactly one engine run" 1 nRuns
  storeClose store

-- ---------------------------------------------------------------------------
-- Joined failure resolution (poll failure marks failed, complete observes it)
-- ---------------------------------------------------------------------------

-- | A runner that always fails the drive with a general error.
failingRunner :: IORef Int -> CryptoEffect -> IO CryptoResult
failingRunner ref _fx = do
  modifyIORef' ref (+ 1)
  pure (GotCryptoError (CryptoFailed "synthetic drive failure"))

-- A joined digest job that fails on poll resolves failed: the joined
-- poll drives the failure and marks the durable record failed, the
-- joined complete observes the same fate, a join from another context
-- sees the failed code (not active), and after close plus reopen the
-- later join still sees failed (not canceled), with no replay.
caseJoinedPollFailed :: IO ()
caseJoinedPollFailed = do
  tc <- mkTwoCtx
  let gen = tcGen tc
      store = tcStore tc
      tableA = lgTable gen
      tableB = tcTableB tc
      dcA = tcDcA tc
      dcB = tcDcB tc
      sid = ssId (lgSession gen)
  j0 <- startDigestJob gen "abc" 32 1
  DetachOk pid <- detachJob dcA tableA j0 JobDigest noDetachEffect
  outA <- joinJob dcA (lgEnv gen) tableA (digestJoin pid sid)
  jA <- case outA of
    JoinOk j -> pure j
    other -> assertFailure ("join failed: " ++ show other)
  runs <- newIORef 0
  let run = failingRunner runs
  (p2, merr0) <- pollJoined dcA run (lgEnv gen) tableA JobDigest jA
  case p2 of
    PollTerminal (TermFailed code _) ->
      assertEqual "poll fails failed" CKR_GENERAL_ERROR code
    other -> assertFailure ("expected poll failure, got " ++ show other)
  assertEqual "poll mark clean" Nothing merr0
  (del, _) <- newCapture
  jc <- completeJoined dcA (lgEnv gen) tableA JobDigest jA del (\_ -> pure ())
  case jcOutcome jc of
    CompleteAlready (TermFailed code _) ->
      assertEqual "complete observes failed" CKR_GENERAL_ERROR code
    other -> assertFailure ("expected already-failed, got " ++ show other)
  assertEqual "mark clean" Nothing (jcMarkError jc)
  outB <- joinJob dcB (lgEnv gen) tableB (digestJoin pid sid)
  assertEqual "other context sees failed"
    (JoinTerminal JobFailed) outB
  durableState store pid >>= assertEqual "durable failed" JobFailed
  av <- inspectAttachment dcA pid
  assertEqual "attachment terminal failed"
    (Just (AvTerminal JobFailed)) av
  _ <- retireLiveTable dcA
  storeB <- reopenWorld (tcWorld tc) store
  genB <- openLiveGen
  dcB2 <- mkDetached storeB
  let sidB = ssId (lgSession genB)
  again <- joinJob dcB2 (lgEnv genB) (lgTable genB)
    (JoinRequest pid (Just JobDigest) sidB 32)
  assertEqual "later interval sees failed, not canceled"
    (JoinTerminal JobFailed) again
  jobs <- loadJobs storeB
  case [r | r <- jobs, jrPersistentId r == pid] of
    [rec] -> assertEqual "no replay: still failed" JobFailed (jrState rec)
    other -> assertFailure ("expected one record, got " ++ show other)
  storeClose storeB

-- A joined digest job canceled outside the wrapper, then observed
-- via the joined complete, resolves canceled durably.
caseJoinedCompleteCanceled :: IO ()
caseJoinedCompleteCanceled = do
  tc <- mkTwoCtx
  let gen = tcGen tc
      store = tcStore tc
      tableA = lgTable gen
      tableB = tcTableB tc
      dcA = tcDcA tc
      dcB = tcDcB tc
      sid = ssId (lgSession gen)
  j0 <- startDigestJob gen "abc" 32 1
  DetachOk pid <- detachJob dcA tableA j0 JobDigest noDetachEffect
  outA <- joinJob dcA (lgEnv gen) tableA (digestJoin pid sid)
  jA <- case outA of
    JoinOk j -> pure j
    other -> assertFailure ("join failed: " ++ show other)
  cout <- cancelJob tableA jA
  assertEqual "raw cancel wins" CancelOk cout
  (del, _) <- newCapture
  jc <- completeJoined dcA (lgEnv gen) tableA JobDigest jA del (\_ -> pure ())
  case jcOutcome jc of
    CompleteAlready TermCanceled -> pure ()
    other -> assertFailure ("expected already-canceled, got " ++ show other)
  assertEqual "mark clean" Nothing (jcMarkError jc)
  outB <- joinJob dcB (lgEnv gen) tableB (digestJoin pid sid)
  assertEqual "other context sees canceled"
    (JoinTerminal JobCanceled) outB
  durableState store pid >>= assertEqual "durable canceled" JobCanceled
  storeClose store

-- Re-detaching a joined job retires the superseded id in the same
-- detach: the old id goes terminal canceled durably (recipe bytes
-- unchanged) and the new id stays idle. After a crash (reopen
-- without retire) only the new id replays.
caseRedetachRetires :: IO ()
caseRedetachRetires = do
  tc <- mkTwoCtx
  let gen = tcGen tc
      store = tcStore tc
      tableA = lgTable gen
      tableB = tcTableB tc
      dcA = tcDcA tc
      dcB = tcDcB tc
      sid = ssId (lgSession gen)
  j0 <- startDigestJob gen "abc" 32 1
  DetachOk pid1 <- detachJob dcA tableA j0 JobDigest noDetachEffect
  assertEqual "first id" 1 pid1
  outA <- joinJob dcA (lgEnv gen) tableA (digestJoin pid1 sid)
  jA <- case outA of
    JoinOk j -> pure j
    other -> assertFailure ("join failed: " ++ show other)
  jobsBefore <- loadJobs store
  bodyBefore <- case [jrBody r | r <- jobsBefore, jrPersistentId r == pid1] of
    [b] -> pure b
    other -> assertFailure ("expected one record, got " ++ show other)
  DetachOk pid2 <- detachJob dcA tableA jA JobDigest noDetachEffect
  assertEqual "second id" 2 pid2
  av1 <- inspectAttachment dcA pid1
  assertEqual "superseded id terminal"
    (Just (AvTerminal JobCanceled)) av1
  durableState store pid1 >>= assertEqual "superseded durable canceled" JobCanceled
  jobsAfter <- loadJobs store
  case [jrBody r | r <- jobsAfter, jrPersistentId r == pid1] of
    [b] -> assertEqual "recipe bytes unchanged" bodyBefore b
    other -> assertFailure ("expected one record, got " ++ show other)
  av2 <- inspectAttachment dcA pid2
  assertEqual "new id idle" (Just AvIdle) av2
  durableState store pid2 >>= assertEqual "new durable queued" JobQueued
  outB1 <- joinJob dcB (lgEnv gen) tableB (digestJoin pid1 sid)
  assertEqual "other context sees superseded canceled"
    (JoinTerminal JobCanceled) outB1
  outA1 <- joinJob dcA (lgEnv gen) tableA (digestJoin pid1 sid)
  assertEqual "same context sees superseded canceled"
    (JoinTerminal JobCanceled) outA1
  outB2 <- joinJob dcB (lgEnv gen) tableB (digestJoin pid2 sid)
  case outB2 of
    JoinOk _ -> pure ()
    other -> assertFailure ("new id must join, got " ++ show other)
  -- Crash: reopen without retire; only the new id replays.
  storeC <- reopenWorld (tcWorld tc) store
  genC <- openLiveGen
  dcC <- mkDetached storeC
  let sidC = ssId (lgSession genC)
  again1 <- joinJob dcC (lgEnv genC) (lgTable genC) (digestJoin pid1 sidC)
  assertEqual "crashed pid1 stays canceled"
    (JoinTerminal JobCanceled) again1
  -- pid2 was joined above (active in the old authority) but the
  -- crash dropped attachments; durably it is still queued, so it
  -- replays once in the new interval.
  jobsC <- loadJobs storeC
  case [jrState r | r <- jobsC, jrPersistentId r == pid2] of
    [JobQueued] -> pure ()
    other -> assertFailure ("pid2 must stay queued, got " ++ show other)
  again2 <- joinJob dcC (lgEnv genC) (lgTable genC) (digestJoin pid2 sidC)
  case again2 of
    JoinOk _ -> pure ()
    other -> assertFailure ("new id must replay, got " ++ show other)
  storeClose storeC

-- An ambiguous re-detach that reconciles present retires the
-- superseded id in the same atomic insert: the one delta carries
-- both the new record and the old record canceled, so pid1 ends
-- terminal and durably canceled (recipe bytes unchanged), the new
-- id stays idle and queued, and the old binding is revoked -
-- exactly one store commit, with no store I/O between the insert
-- decision and the revoke.
caseRedetachAmbiguousPresent :: IO ()
caseRedetachAmbiguousPresent = do
  (_world, backing) <- mkWorld
  gen <- openLiveGen
  commits <- newIORef ([] :: [StoreDelta])
  let fake = backing
        { storeCommit = \delta -> do
            modifyIORef' commits (++ [delta])
            res <- storeCommit backing delta
            case res of
              Committed -> pure (CommitUnknown (StoreIO "scripted ambiguity"))
              other -> pure other
        }
  dc <- mkDetached fake
  let table = lgTable gen
      sid = ssId (lgSession gen)
  j0 <- startDigestJob gen "abc" 32 1
  DetachOk pid1 <- detachJob dc table j0 JobDigest noDetachEffect
  outA <- joinJob dc (lgEnv gen) table (digestJoin pid1 sid)
  jA <- case outA of
    JoinOk j -> pure j
    other -> assertFailure ("join failed: " ++ show other)
  jobsBefore <- loadJobs backing
  bodyBefore <- case [jrBody r | r <- jobsBefore, jrPersistentId r == pid1] of
    [b] -> pure b
    other -> assertFailure ("expected one record, got " ++ show other)
  writeIORef commits []
  out <- detachJob dc table jA JobDigest noDetachEffect
  pid2 <- case out of
    DetachOk p -> pure p
    other -> assertFailure ("expected DetachOk, got " ++ show other)
  assertBool "ids distinct" (pid1 /= pid2)
  av1 <- inspectAttachment dc pid1
  assertEqual "superseded id terminal"
    (Just (AvTerminal JobCanceled)) av1
  durableState backing pid1 >>= assertEqual "superseded durable canceled" JobCanceled
  jobsAfter <- loadJobs backing
  case [jrBody r | r <- jobsAfter, jrPersistentId r == pid1] of
    [b] -> assertEqual "recipe bytes unchanged" bodyBefore b
    other -> assertFailure ("expected one record, got " ++ show other)
  av2 <- inspectAttachment dc pid2
  assertEqual "new id idle" (Just AvIdle) av2
  durableState backing pid2 >>= assertEqual "new durable queued" JobQueued
  runs <- newIORef 0
  p <- pollJob (countingRunner runs) (lgEnv gen) table JobDigest jA
  assertEqual "old binding revoked" PollUnknown p
  deltas <- readIORef commits
  assertEqual "one atomic commit" 1 (length deltas)
  case deltas of
    [d] -> assertEqual "both records in one delta" 2 (length (sdPutJobs d))
    _ -> assertFailure "expected exactly one captured delta"
  storeClose backing

-- A refused re-detach commit leaves everything untouched: the
-- scripted store refuses the two-record atomic delta, so detach
-- answers DetachStore with pid1 still active and queued, no orphan
-- record, and the old handle still live - exactly one commit
-- attempted.
caseRedetachCommitRefused :: IO ()
caseRedetachCommitRefused = do
  (_world, backing) <- mkWorld
  gen <- openLiveGen
  commits <- newIORef ([] :: [StoreDelta])
  let fake = backing
        { storeCommit = \delta -> do
            modifyIORef' commits (++ [delta])
            if length (sdPutJobs delta) > 1
              then pure (NotCommitted (StoreIO "scripted refusal"))
              else storeCommit backing delta
        }
  dc <- mkDetached fake
  let table = lgTable gen
      sid = ssId (lgSession gen)
  j0 <- startDigestJob gen "abc" 32 1
  DetachOk pid1 <- detachJob dc table j0 JobDigest noDetachEffect
  outA <- joinJob dc (lgEnv gen) table (digestJoin pid1 sid)
  jA <- case outA of
    JoinOk j -> pure j
    other -> assertFailure ("join failed: " ++ show other)
  writeIORef commits []
  out <- detachJob dc table jA JobDigest noDetachEffect
  case out of
    DetachStore _ -> pure ()
    other -> assertFailure ("expected DetachStore, got " ++ show other)
  av1 <- inspectAttachment dc pid1
  assertEqual "superseded id still active" (Just (AvActive jA)) av1
  durableState backing pid1 >>= assertEqual "superseded durable still queued" JobQueued
  jobs <- loadJobs backing
  assertEqual "no orphan record" 1 (length jobs)
  runs <- newIORef 0
  p <- pollJob (countingRunner runs) (lgEnv gen) table JobDigest jA
  assertEqual "old handle still live" PollReady p
  deltas <- readIORef commits
  assertEqual "one commit attempted" 1 (length deltas)
  storeClose backing

-- A superseded-record load failure burns no id: the load runs
-- before the reservation, so detach answers DetachStore with no
-- reservation attempted, pid1 still active and queued, no orphan
-- record, the old handle still live, and the durable counter
-- mark untouched.
caseSupersededLoadBurnsNoId :: IO ()
caseSupersededLoadBurnsNoId = do
  (_world, backing) <- mkWorld
  gen <- openLiveGen
  armed <- newIORef False
  reserves <- newIORef (0 :: Int)
  let fake = backing
        { storeLoadJobs = do
            arm <- readIORef armed
            if arm
              then do
                writeIORef armed False
                pure (Left (StoreIO "scripted load failure"))
              else storeLoadJobs backing
        , storeReserveJobId = do
            modifyIORef' reserves (+ 1)
            storeReserveJobId backing
        }
  dc <- mkDetached fake
  let table = lgTable gen
      sid = ssId (lgSession gen)
  j0 <- startDigestJob gen "abc" 32 1
  DetachOk pid1 <- detachJob dc table j0 JobDigest noDetachEffect
  outA <- joinJob dc (lgEnv gen) table (digestJoin pid1 sid)
  jA <- case outA of
    JoinOk j -> pure j
    other -> assertFailure ("join failed: " ++ show other)
  markBefore <- loadCounter backing
  writeIORef reserves 0
  writeIORef armed True
  out <- detachJob dc table jA JobDigest noDetachEffect
  case out of
    DetachStore _ -> pure ()
    other -> assertFailure ("expected DetachStore, got " ++ show other)
  nRes <- readIORef reserves
  assertEqual "no id reserved" 0 nRes
  markAfter <- loadCounter backing
  assertEqual "counter mark untouched" markBefore markAfter
  av1 <- inspectAttachment dc pid1
  assertEqual "superseded id still active" (Just (AvActive jA)) av1
  durableState backing pid1 >>= assertEqual "superseded durable still queued" JobQueued
  jobs <- loadJobs backing
  assertEqual "no orphan record" 1 (length jobs)
  runs <- newIORef 0
  p <- pollJob (countingRunner runs) (lgEnv gen) table JobDigest jA
  assertEqual "old handle still live" PollReady p
  storeClose backing

-- | A world whose store holds at most three job records, filled with
-- the given states under the ids 1, 2 and 3 (the id counter follows).
fullJobWorld :: [JobExecState] -> IO Store
fullJobWorld states = do
  (world, first) <- mkWorld
  recs <- mapM (\st -> do
    pid <- storeReserveJobId first >>= either (assertFailure . show) pure
    pure JobRecord
      { jrPersistentId = pid
      , jrToken = tokHome
      , jrTokenGeneration = Generation 0
      , jrFunction = "C_Digest"
      , jrState = st
      , jrBody = JobPending "digest" BS.empty
      , jrReport = Nothing
      , jrFlip = False
      , jrFlipRule = Nothing
      }) states
  storeCommit first emptyDelta { sdPutJobs = recs } >>= assertEqual "jobs seated" Committed
  storeClose first
  openMemoryStoreWith world defaultLimits { limMaxJobs = length states } noFaults
    >>= either (assertFailure . show) pure

-- Finished job records stay stored, so a token that lives long enough
-- fills the job table. A further detach then drops the oldest finished
-- records; jobs that can still be joined stay.
caseFullJobStoreMakesRoom :: IO ()
caseFullJobStoreMakesRoom = do
  store <- fullJobWorld [JobQueued, JobDelivered, JobFailed]
  gen <- openLiveGen
  dc <- mkDetached store
  j0 <- startDigestJob gen "abc" 32 2
  out <- detachJob dc (lgTable gen) j0 JobDigest noDetachEffect
  assertEqual "detach on a full job table" (DetachOk 4) out
  jobs <- loadJobs store
  assertEqual "the oldest finished record made room"
    [(1, JobQueued), (3, JobFailed), (4, JobQueued)]
    [(jrPersistentId j, jrState j) | j <- jobs]
  storeClose store

-- With nothing finished to drop the limit still refuses, and the live
-- job and the stored jobs stay as they were.
caseFullJobStoreKeepsOpenJobs :: IO ()
caseFullJobStoreKeepsOpenJobs = do
  store <- fullJobWorld [JobQueued, JobReady]
  gen <- openLiveGen
  dc <- mkDetached store
  j0 <- startDigestJob gen "abc" 32 1
  out <- detachJob dc (lgTable gen) j0 JobDigest noDetachEffect
  case out of
    DetachStore (StoreLimit _) -> pure ()
    other -> assertFailure ("expected the job limit, got " ++ show other)
  jobs <- loadJobs store
  assertEqual "open jobs stay" [1, 2] (map jrPersistentId jobs)
  runs <- newIORef 0
  p <- pollJob (countingRunner runs) (lgEnv gen) (lgTable gen) JobDigest j0
  assertEqual "the live job goes on" PollReady p
  storeClose store

-- A joined poll that observes an already-terminal job marks the
-- observed fate, not just failures: a job canceled outside the
-- wrapper (as token removal cancels) resolves canceled when the
-- joined poll sees it - the FFI frees the handle on a terminal
-- poll, so the owner has no later chance - and a raw-delivered job
-- resolves delivered the same way.
caseJoinedPollTerminalMarks :: IO ()
caseJoinedPollTerminalMarks = do
  tc <- mkTwoCtx
  let gen = tcGen tc
      store = tcStore tc
      tableA = lgTable gen
      tableB = tcTableB tc
      dcA = tcDcA tc
      dcB = tcDcB tc
      sid = ssId (lgSession gen)
  runs <- newIORef 0
  -- Canceled outside the wrapper, then observed via a joined poll.
  j0 <- startDigestJob gen "abc" 32 1
  DetachOk pid <- detachJob dcA tableA j0 JobDigest noDetachEffect
  outA <- joinJob dcA (lgEnv gen) tableA (digestJoin pid sid)
  jA <- case outA of
    JoinOk j -> pure j
    other -> assertFailure ("join failed: " ++ show other)
  cout <- cancelJob tableA jA
  assertEqual "raw cancel wins" CancelOk cout
  (p, merr) <- pollJoined dcA (countingRunner runs) (lgEnv gen) tableA JobDigest jA
  case p of
    PollTerminal TermCanceled -> pure ()
    other -> assertFailure ("expected terminal canceled, got " ++ show other)
  assertEqual "mark clean" Nothing merr
  outB <- joinJob dcB (lgEnv gen) tableB (digestJoin pid sid)
  assertEqual "other context sees canceled"
    (JoinTerminal JobCanceled) outB
  durableState store pid >>= assertEqual "durable canceled" JobCanceled
  -- Delivered outside the wrapper, then observed via a joined poll.
  j1 <- startDigestJob gen "abc" 32 1
  DetachOk pid2 <- detachJob dcA tableA j1 JobDigest noDetachEffect
  outA2 <- joinJob dcA (lgEnv gen) tableA (digestJoin pid2 sid)
  jA2 <- case outA2 of
    JoinOk j -> pure j
    other -> assertFailure ("second join failed: " ++ show other)
  pReady <- pollJob (countingRunner runs) (lgEnv gen) tableA JobDigest jA2
  assertEqual "drive ready" PollReady pReady
  (del, _) <- newCapture
  cout2 <- completeJob (lgEnv gen) tableA JobDigest jA2 del (\_ -> pure ())
  case cout2 of
    CompleteDelivered _ -> pure ()
    other -> assertFailure ("expected delivery, got " ++ show other)
  (p2, merr2) <- pollJoined dcA (countingRunner runs) (lgEnv gen) tableA JobDigest jA2
  case p2 of
    PollTerminal (TermDelivered _) -> pure ()
    other -> assertFailure ("expected terminal delivered, got " ++ show other)
  assertEqual "mark clean" Nothing merr2
  durableState store pid2 >>= assertEqual "durable delivered" JobDelivered
  storeClose store
