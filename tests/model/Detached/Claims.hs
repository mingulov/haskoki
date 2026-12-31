{- | Detached Claims: claims, retirement, cancellation and opaque marks.
-}
{-# LANGUAGE OverloadedStrings #-}
module Detached.Claims
  ( caseOpaqueUnsaveable
  , caseOpaqueKeyedByTable
  , caseOpaqueRetireKeepsOther
  , caseOpaqueSharedAcrossContexts
  , caseOpaqueTerminalAlready
  , caseRetireCancels
  , caseRetireScopedKeepsOther
  , caseRetireRollsBackClaim
  , caseRetiredTableRefusesLateClaim
  , caseLoserCannotRetireOrCancel
  , caseFailedCancelHoldsClaim
  , casePollAfterFailedCancelHoldsClaim
  , caseCompleteAfterFailedCancelHoldsClaim
  , caseLookupFailureHoldsCanceledClaim
  , caseLookupFailureReleasesDeliveredClaim
  , caseSameTableJoinHoldsCanceledClaim
  , caseRetryRedrivesCancelPastEviction
  , caseGetIdRefusesWhileCancelOutstanding
  , caseRetryObservesJoinSettledCancel
  , caseWrongSelectorMarksNothingPastEviction
  , caseWrongSelectorRefusesPastReset
  , caseGetIdResolvesPastEviction
  , caseSettledCancelReusesVerdict
  , caseFailedRetireAdoptable
  , caseSettledCancelDetection
  , caseRetiredUnservedRefuses
  , caseRetireRacesPreClaimJoin
  , caseCancelledClaimFreesId
  , caseNonOwnerRetireSparesOwner
  , caseCrossTokenIsolated
  , caseOpaqueClearedAfterDetach
  , caseRetireAllOwnersLeavesNoMarks
  ) where

import Control.Concurrent
  ( MVar
  , ThreadId
  , forkIO
  , killThread
  , newEmptyMVar
  , putMVar
  , takeMVar
  )
import Control.Exception (AsyncException (..), SomeException, fromException, try)
import Control.Monad (forM_, replicateM_, when)
import Data.IORef
  ( atomicModifyIORef'
  , newIORef
  , modifyIORef'
  , readIORef
  , writeIORef
  )
import System.Timeout (timeout)
import Test.Tasty.HUnit
  ( assertEqual
  , assertFailure
  )

import OwnershipCounters (assertZero)
import Haskoki.Model
  ( SessionState (..)
  )
import Haskoki.Runtime.Async
  ( AsyncTable
  , CancelOutcome (..)
  , CompleteOutcome (..)
  , Completion (..)
  , Delivery (..)
  , JobFunction (..)
  , PollOutcome (..)
  , TerminalState (..)
  , asyncTableId
  , cancelJob
  , completeJob
  , enableAsyncSession
  , newAsyncTable
  , pollJob
  , snapshotJob
  , startJob
  , tableStats
  )
import Haskoki.Runtime.Detached
  ( AttachmentView (..)
  , DetachCtx
  , DetachOutcome (..)
  , JoinOutcome (..)
  , JoinRequest (..)
  , JoinedComplete (..)
  , cancelJoined
  , claimSettledCancel
  , completeJoined
  , detachCode
  , detachJob
  , noDetachEffect
  , detachStats
  , inspectAttachment
  , inspectReverse
  , joinJob
  , joinPolicyName
  , markJobOpaque
  , pollJoined
  , retireLiveTable
  , retireLiveTableFor
  , setJoinTestHook
  )
import Haskoki.Runtime.Lifecycle (Env)
import Haskoki.Runtime.Storage
  ( CommitResult (..)
  , FaultPoint (..)
  , JobExecState (..)
  , JobRecord (..)
  , Store (..)
  , StoreDelta (..)
  , StoreError (..)
  , StoreMark (..)
  , StoreStats (..)
  , TokenRecord (..)
  , defaultLimits
  , markCensus
  , noFaults
  , scriptedFaults
  )
import Haskoki.Runtime.Storage.Memory
  ( openMemoryStore
  , openMemoryStoreWith
  )
import Haskoki.Session (tokenAuthNew)
import Haskoki.Types
  ( Generation (..)
  , JobId (..)
  , ReturnCode (..)
  , SessionId (..)
  )
import Detached.Fixtures

-- Adapter-flagged opaque work takes the permitted unsaveable
-- outcome: no record, no revocation, job still live.
caseOpaqueUnsaveable :: IO ()
caseOpaqueUnsaveable = do
  (_world, store) <- mkWorld
  gen <- openLiveGen
  dc <- mkDetached store
  runs <- newIORef 0
  j0 <- startDigestJob gen "abc" 32 2
  markJobOpaque dc (lgTable gen) j0 "live EVP_MD_CTX (test double)"
  out <- detachJob dc (lgTable gen) j0 JobDigest noDetachEffect
  case out of
    DetachUnsaveable reason ->
      assertEqual "reason carried" "live EVP_MD_CTX (test double)" reason
    other -> assertFailure ("expected DetachUnsaveable, got " ++ show other)
  assertEqual "unsaveable code" CKR_STATE_UNSAVEABLE (detachCode out)
  p <- pollJob (countingRunner runs) (lgEnv gen) (lgTable gen) JobDigest j0
  assertEqual "attachment preserved" (PollPending 1) p
  jobs <- loadJobs store
  assertEqual "no record stored" 0 (length jobs)
  -- The mark is kept until retirement: every retry refuses too,
  -- and the live job is still intact after each one.
  forM_ [1 :: Int .. 3] $ \_ -> do
    again <- detachJob dc (lgTable gen) j0 JobDigest noDetachEffect
    case again of
      DetachUnsaveable reason ->
        assertEqual "reason kept" "live EVP_MD_CTX (test double)" reason
      other -> assertFailure ("expected repeat DetachUnsaveable, got " ++ show other)
  p2 <- pollJob (countingRunner runs) (lgEnv gen) (lgTable gen) JobDigest j0
  -- The second tick of the two-tick job: still live, now ready.
  assertEqual "live job kept" PollReady p2
  storeClose store

-- Marks are keyed by table AND job: job zero on table A marked
-- leaves job zero on table B detachable.
caseOpaqueKeyedByTable :: IO ()
caseOpaqueKeyedByTable = do
  (_world, store) <- mkWorld
  genA <- openLiveGen
  genB <- openLiveGen
  dc <- mkDetached store
  jA <- startDigestJob genA "abc" 32 2
  jB <- startDigestJob genB "abc" 32 2
  assertEqual "both are job zero" (jA, jB) (JobId 0, JobId 0)
  markJobOpaque dc (lgTable genA) jA "table A native context"
  outB <- detachJob dc (lgTable genB) jB JobDigest noDetachEffect
  case outB of
    DetachOk _ -> pure ()
    other -> assertFailure ("B/0 must detach, got " ++ show other)
  outA <- detachJob dc (lgTable genA) jA JobDigest noDetachEffect
  assertEqual "A/0 refuses" (DetachUnsaveable "table A native context") outA
  storeClose store

-- Retiring table A drops A's marks and leaves table B's.
caseOpaqueRetireKeepsOther :: IO ()
caseOpaqueRetireKeepsOther = do
  (_world, store) <- mkWorld
  genA <- openLiveGen
  genB <- openLiveGen
  dc <- mkDetached store
  jA <- startDigestJob genA "abc" 32 2
  jB <- startDigestJob genB "abc" 32 2
  -- Make the context serve table A (a join claims through it).
  jX <- startDigestJob genA "abc" 32 2
  DetachOk pidX <- detachJob dc (lgTable genA) jX JobDigest noDetachEffect
  JoinOk _ <- joinJob dc (lgEnv genA) (lgTable genA) JoinRequest
    { jqPid = pidX
    , jqFunction = JobDigest
    , jqSession = ssId (lgSession genA)
    , jqCapacity = 32
    }
  markJobOpaque dc (lgTable genA) jA "A mark"
  markJobOpaque dc (lgTable genB) jB "B mark"
  _ <- retireLiveTableFor dc (asyncTableId (lgTable genA))
  outB <- detachJob dc (lgTable genB) jB JobDigest noDetachEffect
  assertEqual "B mark survives A retirement" (DetachUnsaveable "B mark") outB
  outA <- detachJob dc (lgTable genA) jA JobDigest noDetachEffect
  case outA of
    DetachUnsaveable _ -> assertFailure "A mark must drop with A"
    _ -> pure ()
  storeClose store

-- A mark set through one context is seen through a sibling
-- context over the same store.
caseOpaqueSharedAcrossContexts :: IO ()
caseOpaqueSharedAcrossContexts = do
  (_world, store) <- mkWorld
  gen <- openLiveGen
  dcA <- mkDetached store
  dcB <- mkDetached store
  j0 <- startDigestJob gen "abc" 32 2
  markJobOpaque dcA (lgTable gen) j0 "set via A"
  out <- detachJob dcB (lgTable gen) j0 JobDigest noDetachEffect
  assertEqual "seen via B" (DetachUnsaveable "set via A") out
  storeClose store

-- Marks apply to non-terminal jobs only: a marked terminal job
-- answers its terminal state.
caseOpaqueTerminalAlready :: IO ()
caseOpaqueTerminalAlready = do
  (_world, store) <- mkWorld
  gen <- openLiveGen
  dc <- mkDetached store
  j0 <- startDigestJob gen "abc" 32 5
  markJobOpaque dc (lgTable gen) j0 "stale mark"
  _ <- cancelJob (lgTable gen) j0
  out <- detachJob dc (lgTable gen) j0 JobDigest noDetachEffect
  assertEqual "terminal wins over mark" (DetachAlready TermCanceled) out
  storeClose store

-- Retiring the live table (provider close) cancels every active
-- attachment durably: rejoin is refused and the record is canceled.
caseRetireCancels :: IO ()
caseRetireCancels = do
  (_world, store) <- mkWorld
  gen <- openLiveGen
  dc <- mkDetached store
  j0 <- startDigestJob gen "abc" 32 5
  DetachOk pid <- detachJob dc (lgTable gen) j0 JobDigest noDetachEffect
  let req = JoinRequest
        { jqPid = pid
        , jqFunction = JobDigest
        , jqSession = ssId (lgSession gen)
        , jqCapacity = 32
        }
  JoinOk _ <- joinJob dc (lgEnv gen) (lgTable gen) req
  retired <- retireLiveTable dc
  assertEqual "one retired attachment" [(pid, Nothing)] retired
  again <- joinJob dc (lgEnv gen) (lgTable gen) req
  assertEqual "retired never rejoins" (JoinTerminal JobCanceled) again
  jobs <- loadJobs store
  case [r | r <- jobs, jrPersistentId r == pid] of
    [rec] -> assertEqual "record canceled" JobCanceled (jrState rec)
    other -> assertFailure ("expected one record, got " ++ show other)
  storeClose store

-- Scoped retirement: retiring table A cancels only A's
-- attachments; table B's active join keeps working and delivers.
caseRetireScopedKeepsOther :: IO ()
caseRetireScopedKeepsOther = do
  (_world, store) <- mkWorld
  gen <- openLiveGen
  let sid = ssId (lgSession gen)
  tableA <- newAsyncTable 8
  tableB <- newAsyncTable 8
  enableAsyncSession tableA sid
  enableAsyncSession tableB sid
  let tidA = asyncTableId tableA
      tidB = asyncTableId tableB
  assertBool "table identities distinct" (tidA /= tidB)
  dc <- mkDetached store
  -- Source jobs live on the generation's own table.
  j0 <- startDigestJob gen "abc" 32 1
  DetachOk pid1 <- detachJob dc (lgTable gen) j0 JobDigest noDetachEffect
  j1 <- startDigestJob gen "abc" 32 1
  DetachOk pid2 <- detachJob dc (lgTable gen) j1 JobDigest noDetachEffect
  let joinOn table pid = joinJob dc (lgEnv gen) table JoinRequest
        { jqPid = pid
        , jqFunction = JobDigest
        , jqSession = sid
        , jqCapacity = 32
        }
  JoinOk jA <- joinOn tableA pid1
  JoinOk jB <- joinOn tableB pid2
  assertEqual "A takes job zero" (JobId 0) jA
  assertEqual "B takes job zero" (JobId 0) jB
  av1 <- inspectAttachment dc pid1
  assertEqual "pid1 active" (Just (AvActive jA)) av1
  av2 <- inspectAttachment dc pid2
  assertEqual "pid2 active" (Just (AvActive jB)) av2
  -- Retire A: only pid1 resolves canceled.
  retiredA <- retireLiveTableFor dc tidA
  assertEqual "only A retired" [(pid1, Nothing)] retiredA
  av1r <- inspectAttachment dc pid1
  assertEqual "pid1 terminal" (Just (AvTerminal JobCanceled)) av1r
  av2r <- inspectAttachment dc pid2
  assertEqual "pid2 still active" (Just (AvActive jB)) av2r
  againA <- joinOn tableA pid1
  assertEqual "retired never rejoins" (JoinTerminal JobCanceled) againA
  -- B is unaffected: it drives and delivers exactly once.
  runs <- newIORef 0
  p <- pollJob (countingRunner runs) (lgEnv gen) tableB JobDigest jB
  assertEqual "B ready" PollReady p
  (del, writes) <- newCapture
  jc <- completeJoined dc (lgEnv gen) tableB JobDigest jB del (\_ -> pure ())
  assertEqual "B mark clean" Nothing (jcMarkError jc)
  case jcOutcome jc of
    CompleteDelivered (CompBytes bs) ->
      assertEqual "B bytes" cannedDigest bs
    other -> assertFailure ("expected B delivery, got " ++ show other)
  got <- readIORef writes
  assertEqual "B one write" 1 (length got)
  nRuns <- readIORef runs
  assertEqual "B one engine run" 1 nRuns
  -- The durable records agree: pid1 canceled, pid2 delivered.
  jobs <- loadJobs store
  let stateOf q = [jrState r | r <- jobs, jrPersistentId r == q]
  assertEqual "pid1 canceled" [JobCanceled] (stateOf pid1)
  assertEqual "pid2 delivered" [JobDelivered] (stateOf pid2)
  -- Whole-context retirement now finds nothing left to retire.
  retiredNone <- retireLiveTable dc
  assertEqual "nothing left" [] retiredNone
  storeClose store

-- Retirement racing a claimed join rolls the claim back: the
-- joiner parks in the transfer window (claimed and started,
-- pre-commit), the table retires, and the late commit is
-- refused - the fresh job retires, the durable job stands
-- untouched, the retired table cannot claim again, and a
-- sibling table still joins and delivers exactly once. Pre-fix
-- the commit succeeded after retirement and published a live
-- binding the drain had already missed.
caseRetireRollsBackClaim :: IO ()
caseRetireRollsBackClaim = do
  (_world, store) <- mkWorld
  gen <- openLiveGen
  dc <- mkDetached store
  let sid = ssId (lgSession gen)
      table = lgTable gen
      tid = asyncTableId table
  j0 <- startDigestJob gen "abc" 32 1
  DetachOk pid <- detachJob dc table j0 JobDigest noDetachEffect
  entered <- newEmptyMVar
  proceed <- newEmptyMVar
  done <- newEmptyMVar
  setJoinTestHook dc (putMVar entered () >> takeMVar proceed)
  _ <- forkIO $ do
    r <- try (joinJob dc (lgEnv gen) table JoinRequest
      { jqPid = pid
      , jqFunction = JobDigest
      , jqSession = sid
      , jqCapacity = 32
      })
    putMVar done (r :: Either SomeException JoinOutcome)
  mEntered <- timeout 10000000 (takeMVar entered)
  case mEntered of
    Nothing -> assertFailure "joiner never entered the transfer window"
    Just () -> pure ()
  (liveMid, _termMid, nextMid) <- tableStats table
  assertEqual "fresh job started" 1 liveMid
  let freshJid = JobId (nextMid - 1)
  -- Retire while the joiner parks: no actives, one claim rolled
  -- back, and the table records its retirement.
  retired <- retireLiveTableFor dc tid
  assertEqual "no actives to retire" [] retired
  avMid <- inspectAttachment dc pid
  assertEqual "claim rolled back to idle" (Just AvIdle) avMid
  putMVar proceed ()
  mDone <- timeout 10000000 (takeMVar done)
  r <- case mDone of
    Nothing -> assertFailure "joiner never reported after retire"
    Just x -> pure x
  case r of
    Right out -> assertEqual "late commit refused"
      (JoinAlreadyAttached joinPolicyName) out
    Left e -> assertFailure ("joiner failed: " ++ show e)
  rev <- inspectReverse dc tid freshJid
  assertEqual "fresh job unregistered" Nothing rev
  (liveAfter, termAfter, _nextAfter) <- tableStats table
  assertZero "live_jobs" "no live orphan" liveAfter
  assertEqual "one retired tombstone" 1 termAfter
  cout <- cancelJob table freshJid
  case cout of
    CancelAlready TermCanceled -> pure ()
    other -> assertFailure ("fresh job not canceled, got " ++ show other)
  jobs <- loadJobs store
  case [rec | rec <- jobs, jrPersistentId rec == pid] of
    [rec] -> assertEqual "durable job intact" JobQueued (jrState rec)
    other -> assertFailure ("expected one record, got " ++ show other)
  -- The retired table cannot claim again; a sibling generation
  -- still joins the untouched record and delivers exactly once.
  again <- joinJob dc (lgEnv gen) table JoinRequest
    { jqPid = pid
    , jqFunction = JobDigest
    , jqSession = sid
    , jqCapacity = 32
    }
  assertEqual "retired table cannot reclaim"
    (JoinAlreadyAttached joinPolicyName) again
  setJoinTestHook dc (pure ())
  tableB <- newAsyncTable 8
  enableAsyncSession tableB sid
  JoinOk j1 <- joinJob dc (lgEnv gen) tableB JoinRequest
    { jqPid = pid
    , jqFunction = JobDigest
    , jqSession = sid
    , jqCapacity = 32
    }
  runs <- newIORef 0
  p <- pollJob (countingRunner runs) (lgEnv gen) tableB JobDigest j1
  assertEqual "sibling ready" PollReady p
  (del, writes) <- newCapture
  jc <- completeJoined dc (lgEnv gen) tableB JobDigest j1 del (\_ -> pure ())
  case jcOutcome jc of
    CompleteDelivered (CompBytes bs) ->
      assertEqual "sibling bytes" cannedDigest bs
    other -> assertFailure ("expected delivery, got " ++ show other)
  got <- readIORef writes
  assertEqual "one write" 1 (length got)
  nRuns <- readIORef runs
  assertEqual "one engine run" 1 nRuns
  storeClose store

-- A retired table refuses a late claim on an untouched record,
-- while a sibling table joins it normally: retirement pins the
-- table, not the record. Fully sequential - no rendezvous.
caseRetiredTableRefusesLateClaim :: IO ()
caseRetiredTableRefusesLateClaim = do
  (_world, store) <- mkWorld
  gen <- openLiveGen
  let sid = ssId (lgSession gen)
  tableA <- newAsyncTable 8
  tableB <- newAsyncTable 8
  enableAsyncSession tableA sid
  enableAsyncSession tableB sid
  let tidA = asyncTableId tableA
      tidB = asyncTableId tableB
  assertBool "table identities distinct" (tidA /= tidB)
  dc <- mkDetached store
  j0 <- startDigestJob gen "abc" 32 1
  DetachOk pid1 <- detachJob dc (lgTable gen) j0 JobDigest noDetachEffect
  j1 <- startDigestJob gen "abc" 32 1
  DetachOk pid2 <- detachJob dc (lgTable gen) j1 JobDigest noDetachEffect
  let joinOn table pid = joinJob dc (lgEnv gen) table JoinRequest
        { jqPid = pid
        , jqFunction = JobDigest
        , jqSession = sid
        , jqCapacity = 32
        }
  JoinOk _ <- joinOn tableA pid1
  retiredA <- retireLiveTableFor dc tidA
  assertEqual "A retires its active" [(pid1, Nothing)] retiredA
  lateA <- joinOn tableA pid2
  assertEqual "retired table cannot claim"
    (JoinAlreadyAttached joinPolicyName) lateA
  av2 <- inspectAttachment dc pid2
  assertEqual "untouched record still idle" (Just AvIdle) av2
  JoinOk jB <- joinOn tableB pid2
  avB <- inspectAttachment dc pid2
  assertEqual "sibling active" (Just (AvActive jB)) avB
  revB <- inspectReverse dc tidB jB
  assertEqual "sibling reverse resolves" (Just pid2) revB
  storeClose store

-- ---------------------------------------------------------------------------
-- Cross-context exclusivity (one claim authority per open store)
-- ---------------------------------------------------------------------------

-- The refused context can neither retire nor cancel the
-- winner: whole-context and scoped retirement through it find
-- nothing it served, a cancel of the winner's local job id on
-- its own table is unknown with no durable mark, the winner's
-- binding and reverse entry stand, and the durable row stays
-- queued until the winner delivers.
caseLoserCannotRetireOrCancel :: IO ()
caseLoserCannotRetireOrCancel = do
  tc <- mkTwoCtx
  let gen = tcGen tc
      tableA = lgTable gen
      tableB = tcTableB tc
      tidA = asyncTableId tableA
      sid = ssId (lgSession gen)
      dcA = tcDcA tc
      dcB = tcDcB tc
  runs <- newIORef 0
  j0 <- startDigestJob gen "abc" 32 1
  DetachOk pid <- detachJob dcA tableA j0 JobDigest noDetachEffect
  outA <- joinJob dcA (lgEnv gen) tableA (digestJoin pid sid)
  jA <- case outA of
    JoinOk j -> pure j
    other -> assertFailure ("context A join failed: " ++ show other)
  outB <- joinJob dcB (lgEnv gen) tableB (digestJoin pid sid)
  assertEqual "second context refused"
    (JoinAlreadyAttached joinPolicyName) outB
  commits0 <- ssCommits <$> storeStats (tcStore tc)
  whole <- retireLiveTable dcB
  assertEqual "loser whole-context retire finds nothing" [] whole
  scoped <- retireLiveTableFor dcB tidA
  assertEqual "loser cannot retire the winner's table" [] scoped
  -- Make the loser's table hold its OWN unrelated job at the
  -- winner's local job id, so the cancel really lands on a live
  -- job: it must resolve through table B's identity, never the
  -- winner's (tidA, jA) binding.
  let genB = gen { lgTable = tableB }
      fillTo n
        | n > unJobId jA + 1 = assertFailure "table B never reached the winner's job id"
        | otherwise = do
            j <- startDigestJob genB "xyz" 32 1
            if j == jA then pure () else fillTo (n + 1)
  fillTo (0 :: Int)
  (cout, merr) <- cancelJoined dcB tableB jA
  assertEqual "loser cancels only its own colliding job" CancelOk cout
  assertEqual "no durable mark" Nothing merr
  revB <- inspectReverse dcB (asyncTableId tableB) jA
  assertEqual "the loser's job resolves to no persistent id" Nothing revB
  commits1 <- ssCommits <$> storeStats (tcStore tc)
  assertEqual "loser wrote nothing durable" commits0 commits1
  avA <- inspectAttachment dcA pid
  assertEqual "winner stays active" (Just (AvActive jA)) avA
  revA <- inspectReverse dcA tidA jA
  assertEqual "winner reverse entry stands" (Just pid) revA
  durableState (tcStore tc) pid >>= assertEqual "row stays queued" JobQueued
  p <- pollJob (countingRunner runs) (lgEnv gen) tableA JobDigest jA
  assertEqual "winner ready" PollReady p
  deliverOnce dcA gen tableA jA
  nRuns <- readIORef runs
  assertEqual "exactly one engine run" 1 nRuns
  durableState (tcStore tc) pid >>= assertEqual "record delivered" JobDelivered
  storeClose (tcStore tc)

-- A joined cancel whose durable mark fails (the store errors
-- mid-commit) reports the failure but holds everything for the
-- retry: the attachment stays active, the claim stays held so no
-- sibling joins the still-live row, and the retry lands the mark.
caseFailedCancelHoldsClaim :: IO ()
caseFailedCancelHoldsClaim = do
  (world, clean) <- mkWorld
  gen <- openLiveGen
  dcClean <- mkDetached clean
  j0 <- startDigestJob gen "abc" 32 1
  DetachOk pid <- detachJob dcClean (lgTable gen) j0 JobDigest noDetachEffect
  storeClose clean
  inj <- scriptedFaults [FaultBeforeCommit, FaultBeforeCommit]
  eFaulty <- openMemoryStoreWith world defaultLimits inj
  faulty <- case eFaulty of
    Right s -> pure s
    Left err -> assertFailure ("faulty open failed: " ++ show err)
  dcA <- mkDetached faulty
  dcB <- mkDetached faulty
  tableB <- newAsyncTable 8
  let tableA = lgTable gen
      sid = ssId (lgSession gen)
  enableAsyncSession tableB sid
  outA <- joinJob dcA (lgEnv gen) tableA (digestJoin pid sid)
  jA <- case outA of
    JoinOk j -> pure j
    other -> assertFailure ("context A join failed: " ++ show other)
  (cout, merr) <- cancelJoined dcA tableA jA
  assertEqual "cancel took effect locally" CancelOk cout
  case merr of
    Nothing -> assertFailure "mark failure not reported"
    Just _ -> pure ()
  avA <- inspectAttachment dcA pid
  assertEqual "attachment stays active" (Just (AvActive jA)) avA
  outB <- joinJob dcB (lgEnv gen) tableB (digestJoin pid sid)
  case outB of
    JoinAlreadyAttached _ -> pure ()
    other -> assertFailure ("sibling joined across the held claim: " ++ show other)
  durableState faulty pid >>= assertEqual "row stays queued" JobQueued
  -- The retry re-drives through the already-canceled local job
  -- and holds the claim across its own mark failure too.
  (cout2, merr2) <- cancelJoined dcA tableA jA
  case cout2 of
    CancelAlready _ -> pure ()
    other -> assertFailure ("retry did not re-drive: " ++ show other)
  case merr2 of
    Nothing -> assertFailure "retry mark failure not reported"
    Just _ -> pure ()
  inspectAttachment dcA pid >>=
    assertEqual "retry holds the attachment" (Just (AvActive jA))
  outB2 <- joinJob dcB (lgEnv gen) tableB (digestJoin pid sid)
  case outB2 of
    JoinAlreadyAttached _ -> pure ()
    other -> assertFailure ("sibling joined across the retry: " ++ show other)
  -- The two-shot fault is spent: the third cancel lands the mark.
  (cout3, merr3) <- cancelJoined dcA tableA jA
  case cout3 of
    CancelAlready _ -> pure ()
    other -> assertFailure ("third cancel did not re-drive: " ++ show other)
  assertEqual "third mark clean" Nothing merr3
  durableState faulty pid >>= assertEqual "row canceled" JobCanceled
  storeClose faulty

-- A poll that observes a local cancellation resolves it with
-- the same write-before-release rule as a cancel: while the
-- durable mark fails, the attachment stays active and the claim
-- stays held, so no sibling joins the still-live row; the next
-- poll lands the mark.
casePollAfterFailedCancelHoldsClaim :: IO ()
casePollAfterFailedCancelHoldsClaim = do
  (world, clean) <- mkWorld
  gen <- openLiveGen
  dcClean <- mkDetached clean
  j0 <- startDigestJob gen "abc" 32 1
  DetachOk pid <- detachJob dcClean (lgTable gen) j0 JobDigest noDetachEffect
  storeClose clean
  inj <- scriptedFaults [FaultBeforeCommit, FaultBeforeCommit]
  eFaulty <- openMemoryStoreWith world defaultLimits inj
  faulty <- case eFaulty of
    Right s -> pure s
    Left err -> assertFailure ("faulty open failed: " ++ show err)
  dcA <- mkDetached faulty
  dcB <- mkDetached faulty
  tableB <- newAsyncTable 8
  let tableA = lgTable gen
      sid = ssId (lgSession gen)
  enableAsyncSession tableB sid
  runs <- newIORef 0
  outA <- joinJob dcA (lgEnv gen) tableA (digestJoin pid sid)
  jA <- case outA of
    JoinOk j -> pure j
    other -> assertFailure ("context A join failed: " ++ show other)
  (_, merr) <- cancelJoined dcA tableA jA
  case merr of
    Nothing -> assertFailure "cancel mark failure not reported"
    Just _ -> pure ()
  (pout, pmerr) <- pollJoined dcA (countingRunner runs) (lgEnv gen) tableA JobDigest jA
  case pout of
    PollTerminal _ -> pure ()
    other -> assertFailure ("poll must observe terminal: " ++ show other)
  case pmerr of
    Nothing -> assertFailure "poll mark failure not reported"
    Just _ -> pure ()
  avA <- inspectAttachment dcA pid
  assertEqual "poll holds the attachment" (Just (AvActive jA)) avA
  outB <- joinJob dcB (lgEnv gen) tableB (digestJoin pid sid)
  case outB of
    JoinAlreadyAttached _ -> pure ()
    other -> assertFailure ("sibling joined across the poll: " ++ show other)
  durableState faulty pid >>= assertEqual "row stays queued" JobQueued
  -- The two-shot fault is spent: the next poll lands the mark.
  (pout2, pmerr2) <- pollJoined dcA (countingRunner runs) (lgEnv gen) tableA JobDigest jA
  case pout2 of
    PollTerminal _ -> pure ()
    other -> assertFailure ("second poll must observe terminal: " ++ show other)
  assertEqual "second poll mark clean" Nothing pmerr2
  durableState faulty pid >>= assertEqual "row canceled" JobCanceled
  storeClose faulty

-- A completion that observes a local cancellation resolves it with
-- the same write-before-release rule as a cancel or a poll: while
-- the durable mark fails, the attachment stays active and the claim
-- stays held, so no sibling joins the still-live row; the next
-- completion lands the mark.
caseCompleteAfterFailedCancelHoldsClaim :: IO ()
caseCompleteAfterFailedCancelHoldsClaim = do
  (world, clean) <- mkWorld
  gen <- openLiveGen
  dcClean <- mkDetached clean
  j0 <- startDigestJob gen "abc" 32 1
  DetachOk pid <- detachJob dcClean (lgTable gen) j0 JobDigest noDetachEffect
  storeClose clean
  inj <- scriptedFaults [FaultBeforeCommit, FaultBeforeCommit]
  eFaulty <- openMemoryStoreWith world defaultLimits inj
  faulty <- case eFaulty of
    Right s -> pure s
    Left err -> assertFailure ("faulty open failed: " ++ show err)
  dcA <- mkDetached faulty
  dcB <- mkDetached faulty
  tableB <- newAsyncTable 8
  let tableA = lgTable gen
      sid = ssId (lgSession gen)
      del = Delivery
        { dCapacity = 64
        , dWrite = \_ -> pure ()
        , dReportNeeded = \_ -> pure ()
        }
  enableAsyncSession tableB sid
  outA <- joinJob dcA (lgEnv gen) tableA (digestJoin pid sid)
  jA <- case outA of
    JoinOk j -> pure j
    other -> assertFailure ("context A join failed: " ++ show other)
  (_, merr) <- cancelJoined dcA tableA jA
  case merr of
    Nothing -> assertFailure "cancel mark failure not reported"
    Just _ -> pure ()
  jc <- completeJoined dcA (lgEnv gen) tableA JobDigest jA del (\_ -> pure ())
  case jcOutcome jc of
    CompleteAlready TermCanceled -> pure ()
    other -> assertFailure ("complete must observe cancel: " ++ show other)
  case jcMarkError jc of
    Nothing -> assertFailure "complete mark failure not reported"
    Just _ -> pure ()
  avA <- inspectAttachment dcA pid
  assertEqual "complete holds the attachment" (Just (AvActive jA)) avA
  outB <- joinJob dcB (lgEnv gen) tableB (digestJoin pid sid)
  case outB of
    JoinAlreadyAttached _ -> pure ()
    other -> assertFailure ("sibling joined across the complete: " ++ show other)
  durableState faulty pid >>= assertEqual "row stays queued" JobQueued
  -- The two-shot fault is spent: the next completion lands the mark.
  jc2 <- completeJoined dcA (lgEnv gen) tableA JobDigest jA del (\_ -> pure ())
  case jcOutcome jc2 of
    CompleteAlready TermCanceled -> pure ()
    other -> assertFailure ("second complete must observe cancel: " ++ show other)
  assertEqual "second complete mark clean" Nothing (jcMarkError jc2)
  durableState faulty pid >>= assertEqual "row canceled" JobCanceled
  storeClose faulty

-- A job lookup that fails behind a canceled observation holds
-- like a failed write: the row may still be live, so the
-- attachment stays active and the claim stays held for the retry
-- instead of releasing a possibly-live row to a sibling join.
caseLookupFailureHoldsCanceledClaim :: IO ()
caseLookupFailureHoldsCanceledClaim = do
  (world, clean) <- mkWorld
  gen <- openLiveGen
  dcClean <- mkDetached clean
  j0 <- startDigestJob gen "abc" 32 1
  DetachOk pid <- detachJob dcClean (lgTable gen) j0 JobDigest noDetachEffect
  storeClose clean
  inj <- scriptedFaults [FaultBeforeCommit]
  eFaulty <- openMemoryStoreWith world defaultLimits inj
  faulty <- case eFaulty of
    Right s -> pure s
    Left err -> assertFailure ("faulty open failed: " ++ show err)
  failLoad <- newIORef False
  let flaky = faulty
        { storeLoadJobs = do
            active <- readIORef failLoad
            if active then pure (Left (StoreIO "job load injection"))
            else storeLoadJobs faulty
        }
  dcA <- mkDetached flaky
  dcB <- mkDetached faulty
  tableB <- newAsyncTable 8
  let tableA = lgTable gen
      sid = ssId (lgSession gen)
  enableAsyncSession tableB sid
  runs <- newIORef 0
  outA <- joinJob dcA (lgEnv gen) tableA (digestJoin pid sid)
  jA <- case outA of
    JoinOk j -> pure j
    other -> assertFailure ("context A join failed: " ++ show other)
  (_, merr) <- cancelJoined dcA tableA jA
  case merr of
    Nothing -> assertFailure "cancel mark failure not reported"
    Just _ -> pure ()
  writeIORef failLoad True
  (pout, pmerr) <- pollJoined dcA (countingRunner runs) (lgEnv gen) tableA JobDigest jA
  case pout of
    PollTerminal _ -> pure ()
    other -> assertFailure ("poll must observe terminal: " ++ show other)
  case pmerr of
    Nothing -> assertFailure "poll lookup failure not reported"
    Just _ -> pure ()
  avA <- inspectAttachment dcA pid
  assertEqual "poll holds the attachment" (Just (AvActive jA)) avA
  outB <- joinJob dcB (lgEnv gen) tableB (digestJoin pid sid)
  case outB of
    JoinAlreadyAttached _ -> pure ()
    other -> assertFailure ("sibling joined across the lookup failure: " ++ show other)
  -- Loads heal: the next poll lands the mark.
  writeIORef failLoad False
  (pout2, pmerr2) <- pollJoined dcA (countingRunner runs) (lgEnv gen) tableA JobDigest jA
  case pout2 of
    PollTerminal _ -> pure ()
    other -> assertFailure ("second poll must observe terminal: " ++ show other)
  assertEqual "second poll mark clean" Nothing pmerr2
  durableState faulty pid >>= assertEqual "row canceled" JobCanceled
  storeClose faulty

-- A job lookup that fails behind a delivered observation still
-- releases: the job ran, so this generation never rejoins it,
-- and the error reports the lagging durable record.
caseLookupFailureReleasesDeliveredClaim :: IO ()
caseLookupFailureReleasesDeliveredClaim = do
  (world, clean) <- mkWorld
  gen <- openLiveGen
  dcClean <- mkDetached clean
  j0 <- startDigestJob gen "abc" 32 1
  DetachOk pid <- detachJob dcClean (lgTable gen) j0 JobDigest noDetachEffect
  storeClose clean
  eFaulty <- openMemoryStoreWith world defaultLimits noFaults
  faulty <- case eFaulty of
    Right s -> pure s
    Left err -> assertFailure ("faulty open failed: " ++ show err)
  failLoad <- newIORef False
  let flaky = faulty
        { storeLoadJobs = do
            active <- readIORef failLoad
            if active then pure (Left (StoreIO "job load injection"))
            else storeLoadJobs faulty
        }
  dcA <- mkDetached flaky
  let tableA = lgTable gen
      sid = ssId (lgSession gen)
  runs <- newIORef 0
  outA <- joinJob dcA (lgEnv gen) tableA (digestJoin pid sid)
  jA <- case outA of
    JoinOk j -> pure j
    other -> assertFailure ("context A join failed: " ++ show other)
  pReady <- pollJob (countingRunner runs) (lgEnv gen) tableA JobDigest jA
  assertEqual "drive ready" PollReady pReady
  (del, _) <- newCapture
  cout <- completeJob (lgEnv gen) tableA JobDigest jA del (\_ -> pure ())
  case cout of
    CompleteDelivered _ -> pure ()
    other -> assertFailure ("expected delivery, got " ++ show other)
  writeIORef failLoad True
  (pout, pmerr) <- pollJoined dcA (countingRunner runs) (lgEnv gen) tableA JobDigest jA
  case pout of
    PollTerminal (TermDelivered _) -> pure ()
    other -> assertFailure ("poll must observe delivery: " ++ show other)
  case pmerr of
    Nothing -> assertFailure "poll lookup failure not reported"
    Just _ -> pure ()
  avA <- inspectAttachment dcA pid
  assertEqual "poll releases the attachment" (Just (AvTerminal JobDelivered)) avA
  storeClose faulty

-- A competing join from the same table that finds the owner's
-- job locally canceled resolves it with the cancel rule: while
-- the durable mark fails, the competitor is refused and the
-- claim stays held instead of releasing a still-live row; once
-- the mark lands, the competitor observes terminal.
caseSameTableJoinHoldsCanceledClaim :: IO ()
caseSameTableJoinHoldsCanceledClaim = do
  (world, clean) <- mkWorld
  gen <- openLiveGen
  dcClean <- mkDetached clean
  j0 <- startDigestJob gen "abc" 32 1
  DetachOk pid <- detachJob dcClean (lgTable gen) j0 JobDigest noDetachEffect
  storeClose clean
  inj <- scriptedFaults [FaultBeforeCommit, FaultBeforeCommit]
  eFaulty <- openMemoryStoreWith world defaultLimits inj
  faulty <- case eFaulty of
    Right s -> pure s
    Left err -> assertFailure ("faulty open failed: " ++ show err)
  dcA <- mkDetached faulty
  let table = lgTable gen
      sid = ssId (lgSession gen)
      sid2 = SessionId (unSessionId sid + 1)
  enableAsyncSession table sid2
  outA <- joinJob dcA (lgEnv gen) table (digestJoin pid sid)
  jA <- case outA of
    JoinOk j -> pure j
    other -> assertFailure ("owner join failed: " ++ show other)
  (_, merr) <- cancelJoined dcA table jA
  case merr of
    Nothing -> assertFailure "cancel mark failure not reported"
    Just _ -> pure ()
  outB <- joinJob dcA (lgEnv gen) table (digestJoin pid sid2)
  case outB of
    JoinAlreadyAttached _ -> pure ()
    other -> assertFailure ("competitor must refuse, got: " ++ show other)
  avA <- inspectAttachment dcA pid
  assertEqual "gate holds the attachment" (Just (AvActive jA)) avA
  durableState faulty pid >>= assertEqual "row stays queued" JobQueued
  -- The two-shot fault is spent: the next join lands the mark
  -- and observes terminal.
  outC <- joinJob dcA (lgEnv gen) table (digestJoin pid sid2)
  case outC of
    JoinTerminal JobCanceled -> pure ()
    other -> assertFailure ("settled join must observe terminal, got: " ++ show other)
  durableState faulty pid >>= assertEqual "row canceled" JobCanceled
  storeClose faulty

-- A held cancel survives its table entry's eviction: the
-- pending-cancel marker lives with the claim, so a retry by any
-- verb re-drives the mark instead of reporting unknown. Three
-- joined digests cancel while the store fails, 4096 zombies
-- evict their entries, then cancel, poll, and complete each
-- re-drive one of them.
caseRetryRedrivesCancelPastEviction :: IO ()
caseRetryRedrivesCancelPastEviction = do
  (world, clean) <- mkWorld
  gen <- openLiveGen
  dcClean <- mkDetached clean
  let table = lgTable gen
      sid = ssId (lgSession gen)
      del = Delivery
        { dCapacity = 64
        , dWrite = \_ -> pure ()
        , dReportNeeded = \_ -> pure ()
        }
  j0 <- startDigestJob gen "abc" 32 1
  j1 <- startDigestJob gen "def" 32 1
  j2 <- startDigestJob gen "ghi" 32 1
  DetachOk pidA <- detachJob dcClean table j0 JobDigest noDetachEffect
  DetachOk pidB <- detachJob dcClean table j1 JobDigest noDetachEffect
  DetachOk pidC <- detachJob dcClean table j2 JobDigest noDetachEffect
  storeClose clean
  inj <- scriptedFaults
    [FaultBeforeCommit, FaultBeforeCommit, FaultBeforeCommit, FaultBeforeCommit]
  eFaulty <- openMemoryStoreWith world defaultLimits inj
  faulty <- case eFaulty of
    Right s -> pure s
    Left err -> assertFailure ("faulty open failed: " ++ show err)
  dcA <- mkDetached faulty
  let joinThem pid = joinJob dcA (lgEnv gen) table (digestJoin pid sid)
  outA <- joinThem pidA
  jA <- case outA of
    JoinOk j -> pure j
    other -> assertFailure ("join A failed: " ++ show other)
  outB <- joinThem pidB
  jB <- case outB of
    JoinOk j -> pure j
    other -> assertFailure ("join B failed: " ++ show other)
  outC <- joinThem pidC
  jC <- case outC of
    JoinOk j -> pure j
    other -> assertFailure ("join C failed: " ++ show other)
  forM_ [jA, jB, jC] $ \j -> do
    (cout, merr) <- cancelJoined dcA table j
    case cout of
      CancelOk -> pure ()
      other -> assertFailure ("cancel must take effect locally: " ++ show other)
    case merr of
      Nothing -> assertFailure "cancel mark failure not reported"
      Just _ -> pure ()
  -- 4096 canceled zombies evict the three held entries.
  jr <- digestRequest gen "z" 32 1
  replicateM_ 4096 $ do
    ej <- startJob table jr
    zj <- case ej of
      Right z -> pure z
      Left deny -> assertFailure ("zombie start denied: " ++ show deny)
    _ <- cancelJob table zj
    pure ()
  forM_ [jA, jB, jC] $ \j ->
    snapshotJob table j >>= assertEqual "entry evicted" Nothing
  -- Retry the cancel while writes still fail: cancel-failed,
  -- claim held.
  (cout2, merr2) <- cancelJoined dcA table jA
  case cout2 of
    CancelFailed -> pure ()
    other -> assertFailure ("retry must fail the cancel, got: " ++ show other)
  case merr2 of
    Nothing -> assertFailure "retry mark failure not reported"
    Just _ -> pure ()
  avA <- inspectAttachment dcA pidA
  assertEqual "retry holds the attachment" (Just (AvActive jA)) avA
  -- The four-shot fault is spent: every verb settles its job.
  (cout3, merr3) <- cancelJoined dcA table jA
  case cout3 of
    CancelAlready TermCanceled -> pure ()
    other -> assertFailure ("settled cancel must observe cancel, got: " ++ show other)
  assertEqual "settled cancel mark clean" Nothing merr3
  durableState faulty pidA >>= assertEqual "row A canceled" JobCanceled
  runs <- newIORef 0
  (pout, pmerr) <- pollJoined dcA (countingRunner runs) (lgEnv gen) table JobDigest jB
  case pout of
    PollTerminal TermCanceled -> pure ()
    other -> assertFailure ("settled poll must observe cancel, got: " ++ show other)
  assertEqual "settled poll mark clean" Nothing pmerr
  durableState faulty pidB >>= assertEqual "row B canceled" JobCanceled
  jc <- completeJoined dcA (lgEnv gen) table JobDigest jC del (\_ -> pure ())
  case jcOutcome jc of
    CompleteAlready TermCanceled -> pure ()
    other -> assertFailure ("settled complete must observe cancel, got: " ++ show other)
  assertEqual "settled complete mark clean" Nothing (jcMarkError jc)
  durableState faulty pidC >>= assertEqual "row C canceled" JobCanceled
  storeClose faulty

-- Detaching a locally-canceled job whose durable mark is still
-- outstanding refuses unsaveable instead of reporting the
-- not-yet-durable fate; once the mark lands, the detach reports
-- the settled cancellation as before.
caseGetIdRefusesWhileCancelOutstanding :: IO ()
caseGetIdRefusesWhileCancelOutstanding = do
  (world, clean) <- mkWorld
  gen <- openLiveGen
  dcClean <- mkDetached clean
  j0 <- startDigestJob gen "abc" 32 1
  DetachOk pid <- detachJob dcClean (lgTable gen) j0 JobDigest noDetachEffect
  storeClose clean
  inj <- scriptedFaults [FaultBeforeCommit]
  eFaulty <- openMemoryStoreWith world defaultLimits inj
  faulty <- case eFaulty of
    Right s -> pure s
    Left err -> assertFailure ("faulty open failed: " ++ show err)
  dcA <- mkDetached faulty
  let table = lgTable gen
      sid = ssId (lgSession gen)
  outA <- joinJob dcA (lgEnv gen) table (digestJoin pid sid)
  jA <- case outA of
    JoinOk j -> pure j
    other -> assertFailure ("owner join failed: " ++ show other)
  (_, merr) <- cancelJoined dcA table jA
  case merr of
    Nothing -> assertFailure "cancel mark failure not reported"
    Just _ -> pure ()
  outD <- detachJob dcA table jA JobDigest noDetachEffect
  case outD of
    DetachUnsaveable _ -> pure ()
    other -> assertFailure ("get-id must refuse, got: " ++ show other)
  -- The one-shot fault is spent: canceling again is a no-op
  -- observation that lands the mark, and the detach reports it.
  (cout, merr2) <- cancelJoined dcA table jA
  case cout of
    CancelAlready TermCanceled -> pure ()
    other -> assertFailure ("retry must observe cancel, got: " ++ show other)
  assertEqual "retry mark clean" Nothing merr2
  outD2 <- detachJob dcA table jA JobDigest noDetachEffect
  case outD2 of
    DetachAlready TermCanceled -> pure ()
    other -> assertFailure ("settled get-id must report cancel, got: " ++ show other)
  storeClose faulty

-- A held cancel whose entry is evicted and whose mark a
-- competitor's join then lands settles the owner's retry: the
-- retry observes the canceled verdict instead of unknown, so
-- the worker retires the handle normally.
caseRetryObservesJoinSettledCancel :: IO ()
caseRetryObservesJoinSettledCancel = do
  (world, clean) <- mkWorld
  gen <- openLiveGen
  dcClean <- mkDetached clean
  j0 <- startDigestJob gen "abc" 32 1
  DetachOk pid <- detachJob dcClean (lgTable gen) j0 JobDigest noDetachEffect
  storeClose clean
  inj <- scriptedFaults [FaultBeforeCommit]
  eFaulty <- openMemoryStoreWith world defaultLimits inj
  faulty <- case eFaulty of
    Right s -> pure s
    Left err -> assertFailure ("faulty open failed: " ++ show err)
  dcA <- mkDetached faulty
  let table = lgTable gen
      sid = ssId (lgSession gen)
      sid2 = SessionId (unSessionId sid + 1)
      del = Delivery
        { dCapacity = 64
        , dWrite = \_ -> pure ()
        , dReportNeeded = \_ -> pure ()
        }
  enableAsyncSession table sid2
  outA <- joinJob dcA (lgEnv gen) table (digestJoin pid sid)
  jA <- case outA of
    JoinOk j -> pure j
    other -> assertFailure ("owner join failed: " ++ show other)
  (_, merr) <- cancelJoined dcA table jA
  case merr of
    Nothing -> assertFailure "cancel mark failure not reported"
    Just _ -> pure ()
  jr <- digestRequest gen "z" 32 1
  replicateM_ 4096 $ do
    ej <- startJob table jr
    zj <- case ej of
      Right z -> pure z
      Left deny -> assertFailure ("zombie start denied: " ++ show deny)
    _ <- cancelJob table zj
    pure ()
  snapshotJob table jA >>= assertEqual "entry evicted" Nothing
  -- The one-shot fault is spent: the competitor's join lands
  -- the mark and settles the claim.
  outB <- joinJob dcA (lgEnv gen) table (digestJoin pid sid2)
  case outB of
    JoinTerminal JobCanceled -> pure ()
    other -> assertFailure ("competitor must settle, got: " ++ show other)
  durableState faulty pid >>= assertEqual "row canceled" JobCanceled
  (cout, merr2) <- cancelJoined dcA table jA
  case cout of
    CancelAlready TermCanceled -> pure ()
    other -> assertFailure ("retry must observe cancel, got: " ++ show other)
  assertEqual "settled retry mark clean" Nothing merr2
  runs <- newIORef 0
  (pout, pmerr) <- pollJoined dcA (countingRunner runs) (lgEnv gen) table JobDigest jA
  case pout of
    PollTerminal TermCanceled -> pure ()
    other -> assertFailure ("poll must observe cancel, got: " ++ show other)
  assertEqual "settled poll mark clean" Nothing pmerr
  jc <- completeJoined dcA (lgEnv gen) table JobDigest jA del (\_ -> pure ())
  case jcOutcome jc of
    CompleteAlready TermCanceled -> pure ()
    other -> assertFailure ("complete must observe cancel, got: " ++ show other)
  assertEqual "settled complete mark clean" Nothing (jcMarkError jc)
  storeClose faulty

-- A retry selector still validates against the saved function
-- after the table entry is evicted: a mismatch refuses without
-- touching the mark (the one-shot fault survives it for the
-- correctly-selected retry to hit).
caseWrongSelectorMarksNothingPastEviction :: IO ()
caseWrongSelectorMarksNothingPastEviction = do
  (world, clean) <- mkWorld
  gen <- openLiveGen
  dcClean <- mkDetached clean
  j0 <- startDigestJob gen "abc" 32 1
  DetachOk pid <- detachJob dcClean (lgTable gen) j0 JobDigest noDetachEffect
  storeClose clean
  inj <- scriptedFaults [FaultBeforeCommit, FaultBeforeCommit]
  eFaulty <- openMemoryStoreWith world defaultLimits inj
  faulty <- case eFaulty of
    Right s -> pure s
    Left err -> assertFailure ("faulty open failed: " ++ show err)
  dcA <- mkDetached faulty
  let table = lgTable gen
      sid = ssId (lgSession gen)
      del = Delivery
        { dCapacity = 64
        , dWrite = \_ -> pure ()
        , dReportNeeded = \_ -> pure ()
        }
  outA <- joinJob dcA (lgEnv gen) table (digestJoin pid sid)
  jA <- case outA of
    JoinOk j -> pure j
    other -> assertFailure ("owner join failed: " ++ show other)
  (_, merr) <- cancelJoined dcA table jA
  case merr of
    Nothing -> assertFailure "cancel mark failure not reported"
    Just _ -> pure ()
  jr <- digestRequest gen "z" 32 1
  replicateM_ 4096 $ do
    ej <- startJob table jr
    zj <- case ej of
      Right z -> pure z
      Left deny -> assertFailure ("zombie start denied: " ++ show deny)
    _ <- cancelJob table zj
    pure ()
  snapshotJob table jA >>= assertEqual "entry evicted" Nothing
  runs <- newIORef 0
  let pollAs f = pollJoined dcA (countingRunner runs) (lgEnv gen) table f jA
  (wout, wmerr) <- pollAs JobSign
  case wout of
    PollWrongFunction JobDigest JobSign -> pure ()
    other -> assertFailure ("wrong selector must refuse, got: " ++ show other)
  assertEqual "refusal marks nothing" Nothing wmerr
  durableState faulty pid >>= assertEqual "row stays queued" JobQueued
  -- The second one-shot fault is intact: the correctly-selected
  -- retry still hits it, then settles once it is spent.
  (pout, pmerr) <- pollAs JobDigest
  case pout of
    PollTerminal TermCanceled -> pure ()
    other -> assertFailure ("retry must observe cancel, got: " ++ show other)
  case pmerr of
    Nothing -> assertFailure "fault must survive the refusal"
    Just _ -> pure ()
  (pout2, pmerr2) <- pollAs JobDigest
  case pout2 of
    PollTerminal TermCanceled -> pure ()
    other -> assertFailure ("settled poll must observe cancel, got: " ++ show other)
  assertEqual "settled poll mark clean" Nothing pmerr2
  durableState faulty pid >>= assertEqual "row canceled" JobCanceled
  -- A wrong-selected completion refuses the same way (the claim
  -- is settled, but the selector still validates first).
  jc <- completeJoined dcA (lgEnv gen) table JobSign jA del (\_ -> pure ())
  case jcOutcome jc of
    CompleteWrongFunction JobDigest JobSign -> pure ()
    other -> assertFailure ("wrong complete must refuse, got: " ++ show other)
  storeClose faulty

-- The joined function lives with the claim, so a retry selector
-- still validates after a token reset drops the row: a mismatch
-- refuses without settling, and the correctly-selected retry
-- then settles through the row-gone path.
caseWrongSelectorRefusesPastReset :: IO ()
caseWrongSelectorRefusesPastReset = do
  (world, clean) <- mkWorld
  gen <- openLiveGen
  dcClean <- mkDetached clean
  j0 <- startDigestJob gen "abc" 32 1
  DetachOk pid <- detachJob dcClean (lgTable gen) j0 JobDigest noDetachEffect
  storeClose clean
  inj <- scriptedFaults [FaultBeforeCommit]
  eFaulty <- openMemoryStoreWith world defaultLimits inj
  faulty <- case eFaulty of
    Right s -> pure s
    Left err -> assertFailure ("faulty open failed: " ++ show err)
  dcA <- mkDetached faulty
  let table = lgTable gen
      sid = ssId (lgSession gen)
      del = Delivery
        { dCapacity = 64
        , dWrite = \_ -> pure ()
        , dReportNeeded = \_ -> pure ()
        }
  outA <- joinJob dcA (lgEnv gen) table (digestJoin pid sid)
  jA <- case outA of
    JoinOk j -> pure j
    other -> assertFailure ("owner join failed: " ++ show other)
  (_, merr) <- cancelJoined dcA table jA
  case merr of
    Nothing -> assertFailure "cancel mark failure not reported"
    Just _ -> pure ()
  jr <- digestRequest gen "z" 32 1
  replicateM_ 4096 $ do
    ej <- startJob table jr
    zj <- case ej of
      Right z -> pure z
      Left deny -> assertFailure ("zombie start denied: " ++ show deny)
    _ <- cancelJob table zj
    pure ()
  snapshotJob table jA >>= assertEqual "entry evicted" Nothing
  let replacement = TokenRecord
        { trId = tokHome
        , trSlot = slotHome
        , trGeneration = Generation 1
        , trLabel = "detach-test"
        , trAuth = tokenAuthNew
        }
  rr <- storeResetToken faulty tokHome (Generation 0) replacement
  case rr of
    Committed -> pure ()
    other -> assertFailure ("reset failed: " ++ show other)
  loadJobs faulty >>= assertEqual "reset drops jobs" [] . map jrPersistentId
  runs <- newIORef 0
  let pollAs f = pollJoined dcA (countingRunner runs) (lgEnv gen) table f jA
  (wout, wmerr) <- pollAs JobSign
  case wout of
    PollWrongFunction JobDigest JobSign -> pure ()
    other -> assertFailure ("wrong selector must refuse, got: " ++ show other)
  assertEqual "refusal settles nothing" Nothing wmerr
  avA <- inspectAttachment dcA pid
  assertEqual "refusal holds the attachment" (Just (AvActive jA)) avA
  (pout, pmerr) <- pollAs JobDigest
  case pout of
    PollTerminal TermCanceled -> pure ()
    other -> assertFailure ("retry must observe cancel, got: " ++ show other)
  assertEqual "settled poll mark clean" Nothing pmerr
  jc <- completeJoined dcA (lgEnv gen) table JobSign jA del (\_ -> pure ())
  case jcOutcome jc of
    CompleteWrongFunction JobDigest JobSign -> pure ()
    other -> assertFailure ("wrong complete must refuse, got: " ++ show other)
  storeClose faulty

-- A detach whose table entry was evicted resolves through the
-- claim like a retry: outstanding refuses unsaveable, settled
-- reports its fate, and a mismatched selector refuses without
-- resolving.
caseGetIdResolvesPastEviction :: IO ()
caseGetIdResolvesPastEviction = do
  (world, clean) <- mkWorld
  gen <- openLiveGen
  dcClean <- mkDetached clean
  j0 <- startDigestJob gen "abc" 32 1
  DetachOk pid <- detachJob dcClean (lgTable gen) j0 JobDigest noDetachEffect
  storeClose clean
  inj <- scriptedFaults [FaultBeforeCommit]
  eFaulty <- openMemoryStoreWith world defaultLimits inj
  faulty <- case eFaulty of
    Right s -> pure s
    Left err -> assertFailure ("faulty open failed: " ++ show err)
  dcA <- mkDetached faulty
  let table = lgTable gen
      sid = ssId (lgSession gen)
      sid2 = SessionId (unSessionId sid + 1)
  enableAsyncSession table sid2
  outA <- joinJob dcA (lgEnv gen) table (digestJoin pid sid)
  jA <- case outA of
    JoinOk j -> pure j
    other -> assertFailure ("owner join failed: " ++ show other)
  (_, merr) <- cancelJoined dcA table jA
  case merr of
    Nothing -> assertFailure "cancel mark failure not reported"
    Just _ -> pure ()
  outW <- detachJob dcA table jA JobSign noDetachEffect
  case outW of
    DetachWrongFunction JobDigest JobSign -> pure ()
    other -> assertFailure ("resident wrong selector must refuse, got: " ++ show other)
  jr <- digestRequest gen "z" 32 1
  replicateM_ 4096 $ do
    ej <- startJob table jr
    zj <- case ej of
      Right z -> pure z
      Left deny -> assertFailure ("zombie start denied: " ++ show deny)
    _ <- cancelJob table zj
    pure ()
  snapshotJob table jA >>= assertEqual "entry evicted" Nothing
  outD <- detachJob dcA table jA JobDigest noDetachEffect
  case outD of
    DetachUnsaveable _ -> pure ()
    other -> assertFailure ("evicted get-id must refuse, got: " ++ show other)
  outW2 <- detachJob dcA table jA JobSign noDetachEffect
  case outW2 of
    DetachWrongFunction JobDigest JobSign -> pure ()
    other -> assertFailure ("evicted wrong selector must refuse, got: " ++ show other)
  -- The one-shot fault is spent: the competitor's join settles
  -- the claim, and the detach reports its fate.
  outB <- joinJob dcA (lgEnv gen) table (digestJoin pid sid2)
  case outB of
    JoinTerminal JobCanceled -> pure ()
    other -> assertFailure ("competitor must settle, got: " ++ show other)
  outD2 <- detachJob dcA table jA JobDigest noDetachEffect
  case outD2 of
    DetachAlready TermCanceled -> pure ()
    other -> assertFailure ("settled get-id must report cancel, got: " ++ show other)
  storeClose faulty

-- A resident canceled job whose claim already settled reuses
-- its verdict instead of rewriting the row: even with commits
-- failing again, every verb reports clean and no commit runs.
caseSettledCancelReusesVerdict :: IO ()
caseSettledCancelReusesVerdict = do
  (world, clean) <- mkWorld
  gen <- openLiveGen
  dcClean <- mkDetached clean
  j0 <- startDigestJob gen "abc" 32 1
  DetachOk pid <- detachJob dcClean (lgTable gen) j0 JobDigest noDetachEffect
  storeClose clean
  eStore <- openMemoryStore world
  base <- case eStore of
    Right s -> pure s
    Left err -> assertFailure ("store open failed: " ++ show err)
  gate <- newIORef True
  commits <- newIORef (0 :: Int)
  let faulty = base
        { storeCommit = \delta -> do
            modifyIORef' commits (+ 1)
            active <- readIORef gate
            if active
              then pure (NotCommitted (StoreIO "commit injection"))
              else storeCommit base delta
        }
  dcA <- mkDetached faulty
  let table = lgTable gen
      sid = ssId (lgSession gen)
      sid2 = SessionId (unSessionId sid + 1)
      del = Delivery
        { dCapacity = 64
        , dWrite = \_ -> pure ()
        , dReportNeeded = \_ -> pure ()
        }
  enableAsyncSession table sid2
  outA <- joinJob dcA (lgEnv gen) table (digestJoin pid sid)
  jA <- case outA of
    JoinOk j -> pure j
    other -> assertFailure ("owner join failed: " ++ show other)
  (_, merr) <- cancelJoined dcA table jA
  case merr of
    Nothing -> assertFailure "cancel mark failure not reported"
    Just _ -> pure ()
  writeIORef gate False
  outB <- joinJob dcA (lgEnv gen) table (digestJoin pid sid2)
  case outB of
    JoinTerminal JobCanceled -> pure ()
    other -> assertFailure ("competitor must settle, got: " ++ show other)
  durableState faulty pid >>= assertEqual "row canceled" JobCanceled
  writeIORef gate True
  before <- readIORef commits
  runs <- newIORef 0
  (pout, pmerr) <- pollJoined dcA (countingRunner runs) (lgEnv gen) table JobDigest jA
  case pout of
    PollTerminal TermCanceled -> pure ()
    other -> assertFailure ("poll must observe cancel, got: " ++ show other)
  assertEqual "settled poll clean" Nothing pmerr
  jc <- completeJoined dcA (lgEnv gen) table JobDigest jA del (\_ -> pure ())
  case jcOutcome jc of
    CompleteAlready TermCanceled -> pure ()
    other -> assertFailure ("complete must observe cancel, got: " ++ show other)
  assertEqual "settled complete clean" Nothing (jcMarkError jc)
  (cout, cmerr) <- cancelJoined dcA table jA
  case cout of
    CancelAlready TermCanceled -> pure ()
    other -> assertFailure ("cancel must observe cancel, got: " ++ show other)
  assertEqual "settled cancel clean" Nothing cmerr
  after <- readIORef commits
  assertEqual "no rewrite runs" before after
  writeIORef gate False
  storeClose faulty

-- A retire whose durable mark fails relinquishes for adoption:
-- the working claim releases (a sibling process may join) and
-- the in-memory binding goes idle and cleared, so the next
-- context on this store adopts the live row. The mark calls are
-- recorded through the store record, the same calls that drive
-- the file locks on a SQLite store.
caseFailedRetireAdoptable :: IO ()
caseFailedRetireAdoptable = do
  (world, clean) <- mkWorld
  gen <- openLiveGen
  dcClean <- mkDetached clean
  j0 <- startDigestJob gen "abc" 32 1
  DetachOk pid <- detachJob dcClean (lgTable gen) j0 JobDigest noDetachEffect
  storeClose clean
  eStore <- openMemoryStore world
  base <- case eStore of
    Right s -> pure s
    Left err -> assertFailure ("store open failed: " ++ show err)
  gate <- newIORef True
  marks <- newIORef ([] :: [StoreMark])
  unmarks <- newIORef ([] :: [StoreMark])
  unmarkViews <- newIORef ([] :: [Maybe AttachmentView])
  dcRef <- newIORef (Nothing :: Maybe DetachCtx)
  let faulty = base
        { storeCommit = \delta -> do
            active <- readIORef gate
            if active
              then pure (NotCommitted (StoreIO "commit injection"))
              else storeCommit base delta
        , storeMark = \m -> modifyIORef' marks (m :) >> storeMark base m
        , storeUnmark = \m -> do
            modifyIORef' unmarks (m :)
            mDc <- readIORef dcRef
            av <- case mDc of
              Nothing -> pure Nothing
              Just dc -> inspectAttachment dc pid
            modifyIORef' unmarkViews (av :)
            storeUnmark base m
        }
  dcA <- mkDetached faulty
  writeIORef dcRef (Just dcA)
  let table = lgTable gen
      sid = ssId (lgSession gen)
  outA <- joinJob dcA (lgEnv gen) table (digestJoin pid sid)
  jA <- case outA of
    JoinOk j -> pure j
    other -> assertFailure ("owner join failed: " ++ show other)
  readIORef marks >>= assertEqual "join takes the claim" [WorkingOn pid]
  retired <- retireLiveTableFor dcA (asyncTableId table)
  case retired of
    [(p, Just _)] | p == pid -> pure ()
    other -> assertFailure ("retire must report its mark failure, got: " ++ show other)
  readIORef unmarks >>= assertEqual "failed retire releases the claim" [WorkingOn pid]
  readIORef unmarkViews >>= assertEqual "unmark precedes idle-publish" [Just (AvActive jA)]
  inspectAttachment dcA pid >>= assertEqual "binding idle for adoption" (Just AvIdle)
  -- A fresh context on the same store adopts the live row.
  writeIORef gate False
  genB <- openLiveGen
  dcB <- mkDetached faulty
  let sidB = ssId (lgSession genB)
  outB <- joinJob dcB (lgEnv genB) (lgTable genB) (digestJoin pid sidB)
  jB <- case outB of
    JoinOk j -> pure j
    other -> assertFailure ("adoption join failed: " ++ show other)
  durableState faulty pid >>= assertEqual "row still live" JobQueued
  inspectAttachment dcB pid >>= assertEqual "adopted binding active" (Just (AvActive jB))
  readIORef marks >>= assertEqual "adoption takes a fresh claim" [WorkingOn pid, WorkingOn pid]
  readIORef unmarks >>= assertEqual "adoption holds the fresh claim" [WorkingOn pid]
  storeClose faulty

-- Settled-cancel detection answers from the claim: only a
-- terminal-canceled binding with no pending cancel counts as
-- settled (active, held, and never-joined bindings do not).
caseSettledCancelDetection :: IO ()
caseSettledCancelDetection = do
  (world, clean) <- mkWorld
  gen <- openLiveGen
  dcClean <- mkDetached clean
  j0 <- startDigestJob gen "abc" 32 1
  j1 <- startDigestJob gen "def" 32 1
  j2 <- startDigestJob gen "ghi" 32 1
  DetachOk pidA <- detachJob dcClean (lgTable gen) j0 JobDigest noDetachEffect
  DetachOk pidB <- detachJob dcClean (lgTable gen) j1 JobDigest noDetachEffect
  DetachOk pidC <- detachJob dcClean (lgTable gen) j2 JobDigest noDetachEffect
  storeClose clean
  inj <- scriptedFaults [FaultBeforeCommit]
  eFaulty <- openMemoryStoreWith world defaultLimits inj
  faulty <- case eFaulty of
    Right s -> pure s
    Left err -> assertFailure ("faulty open failed: " ++ show err)
  dcA <- mkDetached faulty
  let table = lgTable gen
      sid = ssId (lgSession gen)
  outA <- joinJob dcA (lgEnv gen) table (digestJoin pidA sid)
  jA <- case outA of
    JoinOk j -> pure j
    other -> assertFailure ("join A failed: " ++ show other)
  outB <- joinJob dcA (lgEnv gen) table (digestJoin pidB sid)
  jB <- case outB of
    JoinOk j -> pure j
    other -> assertFailure ("join B failed: " ++ show other)
  outC <- joinJob dcA (lgEnv gen) table (digestJoin pidC sid)
  jC <- case outC of
    JoinOk j -> pure j
    other -> assertFailure ("join C failed: " ++ show other)
  -- A is settled (clean cancel), B is held (failing cancel), C
  -- stays active; j0 never joined (its detach revoked it). B
  -- consumes the one-shot fault first so A cancels clean.
  (_, merrB) <- cancelJoined dcA table jB
  case merrB of
    Nothing -> assertFailure "cancel B mark failure not reported"
    Just _ -> pure ()
  (coutA, merrA) <- cancelJoined dcA table jA
  case coutA of
    CancelOk -> pure ()
    other -> assertFailure ("cancel A must take effect: " ++ show other)
  assertEqual "cancel A mark clean" Nothing merrA
  claimSettledCancel dcA table jA >>= assertEqual "settled counts" True
  claimSettledCancel dcA table jB >>= assertEqual "held does not" False
  claimSettledCancel dcA table jC >>= assertEqual "active does not" False
  claimSettledCancel dcA table j0 >>= assertEqual "unjoined does not" False
  storeClose faulty

-- A context that retires a table it never claimed through
-- leaves the shared authority untouched but refuses its own late
-- claims through that table (the per-context late-join refusal):
-- no start, the record stays idle. A sibling context over the
-- same store is not bound by that refusal.
caseRetiredUnservedRefuses :: IO ()
caseRetiredUnservedRefuses = do
  (_world, store) <- mkWorld
  gen <- openLiveGen
  dc <- mkDetached store
  let sid = ssId (lgSession gen)
  tableX <- newAsyncTable 8
  enableAsyncSession tableX sid
  let tidX = asyncTableId tableX
  j0 <- startDigestJob gen "abc" 32 1
  DetachOk pid <- detachJob dc (lgTable gen) j0 JobDigest noDetachEffect
  retired <- retireLiveTableFor dc tidX
  assertEqual "nothing to retire" [] retired
  statsX0 <- tableStats tableX
  late <- joinJob dc (lgEnv gen) tableX (digestJoin pid sid)
  assertEqual "retired table refuses the late claim"
    (JoinAlreadyAttached joinPolicyName) late
  statsX1 <- tableStats tableX
  assertEqual "no start in the retired table" statsX0 statsX1
  av <- inspectAttachment dc pid
  assertEqual "record stays idle" (Just AvIdle) av
  dcOther <- mkDetached store
  out <- joinJob dcOther (lgEnv gen) tableX (digestJoin pid sid)
  case out of
    JoinOk _ -> pure ()
    other -> assertFailure ("sibling context must not be refused: " ++ show other)
  storeClose store

-- Retirement racing a join that is still before its claim: the
-- joiner parks in its token check (pre-claim) on a context that
-- has never claimed through the table; the table retires; on
-- release the join is refused with no start and the record idle.
caseRetireRacesPreClaimJoin :: IO ()
caseRetireRacesPreClaimJoin = do
  (_world, store) <- mkWorld
  gen <- openLiveGen
  armed <- newIORef False
  entered <- newEmptyMVar
  proceed <- newEmptyMVar
  let parkOnce = do
        fire <- atomicModifyIORef' armed (\a -> (False, a))
        when fire $ putMVar entered () >> takeMVar proceed
      parked = store { storeLoadTokens = parkOnce >> storeLoadTokens store }
  dc <- mkDetached parked
  let sid = ssId (lgSession gen)
  tableX <- newAsyncTable 8
  enableAsyncSession tableX sid
  let tidX = asyncTableId tableX
  j0 <- startDigestJob gen "abc" 32 1
  DetachOk pid <- detachJob dc (lgTable gen) j0 JobDigest noDetachEffect
  writeIORef armed True
  done <- newEmptyMVar
  _ <- forkIO $ do
    r <- try (joinJob dc (lgEnv gen) tableX (digestJoin pid sid))
    putMVar done (r :: Either SomeException JoinOutcome)
  mEntered <- timeout 10000000 (takeMVar entered)
  case mEntered of
    Nothing -> assertFailure "joiner never parked before its claim"
    Just () -> pure ()
  retired <- retireLiveTableFor dc tidX
  putMVar proceed ()
  assertEqual "nothing to retire" [] retired
  r <- joinBounded "pre-claim joiner" done
  case r of
    Right out -> assertEqual "late join refused"
      (JoinAlreadyAttached joinPolicyName) out
    Left e -> assertFailure ("joiner threw: " ++ show e)
  stats <- tableStats tableX
  assertEqual "no start in the retired table" (0, 0, 0) stats
  av <- inspectAttachment dc pid
  assertEqual "record stays idle" (Just AvIdle) av
  storeClose store

-- ---------------------------------------------------------------------------
-- Boundary cases of the shared claim authority
-- ---------------------------------------------------------------------------

-- | The counters every boundary case checks: both tables' stats
-- and the store handle's commit count.
data Snap = Snap
  { snA :: !(Int, Int, Int)
  , snB :: !(Int, Int, Int)
  , snCommits :: !Int
  } deriving (Eq, Show)

snapTwo :: TwoCtx -> IO Snap
snapTwo tc = do
  a <- tableStats (lgTable (tcGen tc))
  b <- tableStats (tcTableB tc)
  c <- ssCommits <$> storeStats (tcStore tc)
  pure (Snap a b c)

-- | Park a context's join in its transfer window (claimed and
-- started, pre-commit). The hook stays armed until the caller
-- clears it.
parkJoin
  :: DetachCtx -> Env -> AsyncTable -> JoinRequest
  -> IO (MVar (Either SomeException JoinOutcome), MVar (), ThreadId)
parkJoin dc env table req = do
  entered <- newEmptyMVar
  proceed <- newEmptyMVar
  done <- newEmptyMVar
  setJoinTestHook dc (putMVar entered () >> takeMVar proceed)
  tid <- forkIO $ do
    r <- try (joinJob dc env table req)
    putMVar done r
  mEntered <- timeout 10000000 (takeMVar entered)
  case mEntered of
    Nothing -> assertFailure "joiner never entered the transfer window"
    Just () -> pure (done, proceed, tid)

-- A joiner parked in its transfer window is killed: its claim
-- rolls back in the shared authority, so the other context joins
-- the same id exactly once and delivers exactly once, with the
-- cancelled side writing nothing durable and its table left
-- with no live job.
caseCancelledClaimFreesId :: IO ()
caseCancelledClaimFreesId = do
  tc <- mkTwoCtx
  let gen = tcGen tc
      tableA = lgTable gen
      tableB = tcTableB tc
      sid = ssId (lgSession gen)
      dcA = tcDcA tc
      dcB = tcDcB tc
  runs <- newIORef 0
  j0 <- startDigestJob gen "abc" 32 1
  DetachOk pid <- detachJob dcA tableA j0 JobDigest noDetachEffect
  before <- snapTwo tc
  (done, _proceed, joinerTid) <-
    parkJoin dcA (lgEnv gen) tableA (digestJoin pid sid)
  parked <- snapTwo tc
  -- Kill the parked joiner before asserting anything, so a failing
  -- assertion never strands it.
  killThread joinerTid
  r <- joinBounded "killed joiner" done
  setJoinTestHook dcA (pure ())
  let (liveP, _, _) = snA parked
  assertEqual "claimed job started in A" 1 liveP
  assertEqual "table B untouched while parked" (snB before) (snB parked)
  assertEqual "nothing durable while parked" (snCommits before) (snCommits parked)
  case r of
    Left e -> case fromException e of
      Just ThreadKilled -> pure ()
      _ -> assertFailure ("expected ThreadKilled, got " ++ show e)
    Right out -> assertFailure ("kill swallowed, join returned " ++ show out)
  after <- snapTwo tc
  let (liveA, termA, _) = snA after
  assertZero "live_jobs" "no live orphan in A" liveA
  assertEqual "one retired tombstone in A" 1 termA
  assertEqual "table B untouched" (snB before) (snB after)
  assertEqual "cancelled side wrote nothing durable"
    (snCommits before) (snCommits after)
  avMid <- inspectAttachment dcB pid
  assertEqual "claim rolled back to idle" (Just AvIdle) avMid
  outB <- joinJob dcB (lgEnv gen) tableB (digestJoin pid sid)
  jB <- case outB of
    JoinOk j -> pure j
    other -> assertFailure ("context B must join after the kill: " ++ show other)
  statsB <- tableStats tableB
  assertEqual "exactly one start in B" (1, 0, 1) statsB
  p <- pollJob (countingRunner runs) (lgEnv gen) tableB JobDigest jB
  assertEqual "winner ready" PollReady p
  deliverOnce dcB gen tableB jB
  nRuns <- readIORef runs
  assertEqual "exactly one engine run" 1 nRuns
  durableState (tcStore tc) pid >>= assertEqual "record delivered" JobDelivered
  late <- joinJob dcA (lgEnv gen) tableA (digestJoin pid sid)
  assertEqual "a delivered id never rejoins" (JoinTerminal JobDelivered) late
  storeClose (tcStore tc)

-- A context that does not own table B retires it (scoped and
-- whole-context) while B's claim is parked and again once B is
-- active: nothing of B's changes, B's join commits, and the
-- non-owner is itself refused on B's table afterwards, for an
-- idle id the attachment gate would admit (its own refused set
-- refuses it).
caseNonOwnerRetireSparesOwner :: IO ()
caseNonOwnerRetireSparesOwner = do
  tc <- mkTwoCtx
  let gen = tcGen tc
      tableA = lgTable gen
      tableB = tcTableB tc
      tidA = asyncTableId tableA
      tidB = asyncTableId tableB
      sid = ssId (lgSession gen)
      dcA = tcDcA tc
      dcB = tcDcB tc
  runs <- newIORef 0
  j0 <- startDigestJob gen "abc" 32 1
  jFresh <- startDigestJob gen "def" 32 1
  DetachOk pid <- detachJob dcA tableA j0 JobDigest noDetachEffect
  -- An idle id nobody joins: only dcA's refused set can refuse it.
  DetachOk pidFresh <- detachJob dcA tableA jFresh JobDigest noDetachEffect
  before <- snapTwo tc
  (done, proceed, _) <-
    parkJoin dcB (lgEnv gen) tableB (digestJoin pid sid)
  parked <- snapTwo tc
  rScoped <- retireLiveTableFor dcA tidB
  rWhole <- retireLiveTable dcA
  rOwnTable <- retireLiveTableFor dcA tidA
  afterRetire <- snapTwo tc
  avParked <- inspectAttachment dcA pid
  putMVar proceed ()
  assertEqual "non-owner scoped retire finds nothing" [] rScoped
  assertEqual "non-owner whole retire finds nothing" [] rWhole
  assertEqual "a table nobody claimed through retires nothing" [] rOwnTable
  assertEqual "the parked claim and its tables are untouched" parked afterRetire
  assertEqual "claim projects to idle while parked" (Just AvIdle) avParked
  rB <- joinBounded "parked owner" done
  jB <- case rB of
    Right (JoinOk j) -> pure j
    other -> assertFailure ("owner's join must still commit: " ++ show other)
  setJoinTestHook dcB (pure ())
  snapActive <- snapTwo tc
  assertEqual "owner's start stands" (1, 0, 1) (snB snapActive)
  assertEqual "table A started nothing" (snA before) (snA snapActive)
  rActive <- retireLiveTableFor dcA tidB
  assertEqual "non-owner retire of an active finds nothing" [] rActive
  snapEnd <- snapTwo tc
  assertEqual "active retire changed nothing" snapActive snapEnd
  avB <- inspectAttachment dcA pid
  assertEqual "binding stands" (Just (AvActive jB)) avB
  revB <- inspectReverse dcA tidB jB
  assertEqual "reverse entry stands" (Just pid) revB
  -- The fresh id is idle (the gate admits it), so the refusal
  -- comes from dcA's refused set, recorded by its unserved
  -- retire of table B.
  avFresh <- inspectAttachment dcA pidFresh
  assertEqual "fresh id idle" (Just AvIdle) avFresh
  lateA <- joinJob dcA (lgEnv gen) tableB (digestJoin pidFresh sid)
  assertEqual "the non-owner is refused on that table"
    (JoinAlreadyAttached joinPolicyName) lateA
  snapLate <- snapTwo tc
  assertEqual "refusal started and wrote nothing" snapEnd snapLate
  avFresh2 <- inspectAttachment dcA pidFresh
  assertEqual "fresh id still idle" (Just AvIdle) avFresh2
  p <- pollJob (countingRunner runs) (lgEnv gen) tableB JobDigest jB
  assertEqual "owner ready" PollReady p
  deliverOnce dcB gen tableB jB
  nRuns <- readIORef runs
  assertEqual "exactly one engine run" 1 nRuns
  storeClose (tcStore tc)

-- A context homed to another token sees none of this token's
-- claims: its join of this token's active id is unknown, its
-- retirements find nothing, and the first token's binding,
-- reverse entry and durable row are unchanged until it delivers.
caseCrossTokenIsolated :: IO ()
caseCrossTokenIsolated = do
  tc <- mkTwoCtx
  tok2 <- seatSecondToken (tcStore tc)
  dcT2 <- mkDetachedFor (tcStore tc) (trId tok2)
  let gen = tcGen tc
      tableA = lgTable gen
      tableB = tcTableB tc
      tidA = asyncTableId tableA
      sid = ssId (lgSession gen)
      dcT1 = tcDcA tc
  runs <- newIORef 0
  j0 <- startDigestJob gen "abc" 32 1
  DetachOk pid <- detachJob dcT1 tableA j0 JobDigest noDetachEffect
  JoinOk jA <- joinJob dcT1 (lgEnv gen) tableA (digestJoin pid sid)
  before <- snapTwo tc
  out <- joinJob dcT2 (lgEnv gen) tableB (digestJoin pid sid)
  assertEqual "other token's join is unknown" JoinUnknown out
  rWhole <- retireLiveTable dcT2
  rScoped <- retireLiveTableFor dcT2 tidA
  assertEqual "other token retires nothing (whole)" [] rWhole
  assertEqual "other token retires nothing (scoped)" [] rScoped
  after <- snapTwo tc
  assertEqual "nothing changed in either table or the store" before after
  avT2 <- inspectAttachment dcT2 pid
  assertEqual "other token sees no attachment" Nothing avT2
  avT1 <- inspectAttachment dcT1 pid
  assertEqual "first token's binding stands" (Just (AvActive jA)) avT1
  revT1 <- inspectReverse dcT1 tidA jA
  assertEqual "first token's reverse entry stands" (Just pid) revT1
  durableState (tcStore tc) pid >>= assertEqual "row stays queued" JobQueued
  p <- pollJob (countingRunner runs) (lgEnv gen) tableA JobDigest jA
  assertEqual "first token ready" PollReady p
  deliverOnce dcT1 gen tableA jA
  nRuns <- readIORef runs
  assertEqual "exactly one engine run" 1 nRuns
  durableState (tcStore tc) pid >>= assertEqual "record delivered" JobDelivered
  storeClose (tcStore tc)

-- A mark that arrives while a detach is already committing (it
-- missed the check) does not outlive the successful detach: the
-- detach still succeeds, the live job is revoked, and the table's
-- bookkeeping shows exactly the one durable record. A mark
-- raised during a failing commit, by contrast, is kept and
-- refuses the retry.
caseOpaqueClearedAfterDetach :: IO ()
caseOpaqueClearedAfterDetach = do
  (_world, store) <- mkWorld
  gen <- openLiveGen
  dcRef <- newIORef Nothing
  failNext <- newIORef False
  target <- newIORef Nothing
  let table = lgTable gen
      racing = store
        { storeCommit = \delta -> do
            mDc <- readIORef dcRef
            mJid <- readIORef target
            case (mDc, mJid, null (sdPutJobs delta)) of
              (Just dc, Just jid, False) -> do
                markJobOpaque dc table jid "raced in"
                fl <- readIORef failNext
                if fl
                  then do
                    writeIORef failNext False
                    pure (NotCommitted (StoreIO "scripted insert failure"))
                  else storeCommit store delta
              _ -> storeCommit store delta
        }
  dc <- mkDetached racing
  writeIORef dcRef (Just dc)
  runs <- newIORef 0
  jFail <- startDigestJob gen "abc" 32 2
  jOk <- startDigestJob gen "def" 32 2
  -- A mark raised during a failing insert is kept.
  writeIORef target (Just jFail)
  writeIORef failNext True
  outFail <- detachJob dc table jFail JobDigest noDetachEffect
  case outFail of
    DetachStore _ -> pure ()
    other -> assertFailure ("expected DetachStore, got " ++ show other)
  again <- detachJob dc table jFail JobDigest noDetachEffect
  assertEqual "the kept mark refuses the retry"
    (DetachUnsaveable "raced in") again
  p <- pollJob (countingRunner runs) (lgEnv gen) table JobDigest jFail
  assertEqual "live job preserved" (PollPending 1) p
  -- A mark raised during a succeeding insert does not survive it.
  writeIORef target (Just jOk)
  commits0 <- ssCommits <$> storeStats store
  out <- detachJob dc table jOk JobDigest noDetachEffect
  pid <- case out of
    DetachOk x -> pure x
    other -> assertFailure ("detach must succeed: " ++ show other)
  commits1 <- ssCommits <$> storeStats store
  assertEqual "one insertion commit past the reservation" 2 (commits1 - commits0)
  jobs <- loadJobs store
  assertEqual "exactly the one record" [pid] (map jrPersistentId jobs)
  detachStats dc >>= assertEqual "one idle entry" (0, 1, 0)
  markCensus (storeClaims store) tokHome
    >>= assertEqual "only the failed insert's mark remains" 1
  next <- detachJob dc table jOk JobDigest noDetachEffect
  assertEqual "the revoked job is unknown, not unsaveable" DetachUnknown next
  storeClose store

-- Retiring every owner of a table leaves no opaque marks, even
-- when no context ever joined through it (the common adapter
-- sequence: mark, refused detach, close). A context that marked a
-- job on a table drops that table's marks when it retires it,
-- scoped or whole-context; a context that neither marked nor
-- served the table drops nothing. Dropping marks never writes the
-- shared retired set: a sibling context still joins through the
-- table afterwards.
caseRetireAllOwnersLeavesNoMarks :: IO ()
caseRetireAllOwnersLeavesNoMarks = do
  (_world, store) <- mkWorld
  gen <- openLiveGen
  dcA <- mkDetached store
  dcB <- mkDetached store
  dcOther <- mkDetached store
  tableX <- newAsyncTable 8
  let tableA = lgTable gen
      tidA = asyncTableId tableA
      sid = ssId (lgSession gen)
      genX = gen { lgTable = tableX }
      marks = markCensus (storeClaims store) tokHome
  enableAsyncSession tableX sid
  jA <- startDigestJob gen "abc" 32 2
  jIdleA <- startDigestJob gen "def" 32 2
  jIdleX <- startDigestJob gen "ghi" 32 2
  jX <- startDigestJob genX "jkl" 32 2
  DetachOk pidA <- detachJob dcA tableA jIdleA JobDigest noDetachEffect
  DetachOk pidX <- detachJob dcA tableA jIdleX JobDigest noDetachEffect
  markJobOpaque dcA tableA jA "native A"
  markJobOpaque dcB tableX jX "native X"
  outA <- detachJob dcA tableA jA JobDigest noDetachEffect
  assertEqual "A refuses" (DetachUnsaveable "native A") outA
  outX <- detachJob dcB tableX jX JobDigest noDetachEffect
  assertEqual "X refuses" (DetachUnsaveable "native X") outX
  marks >>= assertEqual "both marks held" 2
  -- Neither marked nor served: a retire through it drops nothing.
  rOther <- retireLiveTableFor dcOther tidA
  rOtherAll <- retireLiveTable dcOther
  assertEqual "the non-owner retires nothing" ([], []) (rOther, rOtherAll)
  marks >>= assertEqual "a non-owner retire keeps every mark" 2
  -- Scoped retire through the marking context (never joined via A).
  rA <- retireLiveTableFor dcA tidA
  assertEqual "nothing active on A" [] rA
  marks >>= assertEqual "A's mark drops with its table" 1
  -- Whole-context retire through the context that marked X.
  rB <- retireLiveTable dcB
  assertEqual "nothing active through B" [] rB
  marks >>= assertEqual "retiring every owner leaves no marks" 0
  -- The shared retired set is untouched: siblings still join.
  dcY <- mkDetached store
  outJA <- joinJob dcB (lgEnv gen) tableA (digestJoin pidA sid)
  case outJA of
    JoinOk _ -> pure ()
    other -> assertFailure ("table A must still accept a sibling join: " ++ show other)
  outJX <- joinJob dcY (lgEnv gen) tableX (digestJoin pidX sid)
  case outJX of
    JoinOk _ -> pure ()
    other -> assertFailure ("table X must still accept a sibling join: " ++ show other)
  storeClose store
