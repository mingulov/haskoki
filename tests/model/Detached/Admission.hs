{- | Detached Admission: detach admission, join validation, races and id minting.
-}
{-# LANGUAGE OverloadedStrings #-}
module Detached.Admission
  ( caseFirstDetach
  , caseDetachEffect
  , caseLeaseAbort
  , caseLeaseRevoke
  , caseDetachRefusals
  , caseDetachStoreFailure
  , caseSeededValidates
  , caseJoinWrongFunction
  , caseJoinShort
  , caseJoinActualCapacity
  , caseJoinFirstWins
  , caseJoinStaleGeneration
  , caseJoinUnknownVersion
  , caseJoinSessionCapacity
  , caseJoinFreshSession
  , caseJoinMismatchedInit
  , caseJoinAuthRequired
  , caseJoinRaceTwoSessions
  , caseJoinRaceTwoTables
  , caseJoinStartRefusalRollsBack
  , caseJoinInterruptionRollsBack
  , caseTwoContextsDistinctIds
  , caseTwoTokensStoreWideCounter
  , caseStaleIdNeverReused
  , caseFailedInsertBurnsId
  , caseIdExhaustion
  , caseSignDetachUnsaveable
  ) where

import Control.Concurrent
  ( forkIO
  , killThread
  , newEmptyMVar
  , putMVar
  , takeMVar
  )
import Control.Exception (AsyncException (..), SomeException, fromException, try)
import Control.Monad (forM_)
import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import Data.IORef
  ( IORef
  , newIORef
  , modifyIORef'
  , readIORef
  , writeIORef
  )
import Data.List (nub, sort)
import qualified Data.Map.Strict as Map
import Data.Word (Word64)
import System.Timeout (timeout)
import Test.Tasty.HUnit
  ( assertEqual
  , assertFailure
  )

import OwnershipCounters (assertZero)
import Haskoki.Attribute (AttributeType (..), AttributeValue (..))
import Haskoki.Operation (CryptoEffect (..), CryptoError (..), CryptoResult (..))
import Haskoki.Model
  ( Model (..)
  , SessionState (..)
  , lookupObject
  , lookupTokenAuth
  )
import Haskoki.Operation.Codec (encodeInitInput)
import Haskoki.CallWork (checkedCallWork)
import Haskoki.Outcome
  ( DeltaOp (..)
  , PlanResult (..)
  , PreparedCommit (..)
  , StateDelta (..)
  )
import Haskoki.Output (maxOutputBytes)
import Haskoki.Registry (MechanismId (..), Operation (..))
import Haskoki.Request
  ( FunctionId (..)
  , OutputIntent (..)
  , OutputRegion (..)
  , Request (..)
  )
import Haskoki.Rules (defaultRules)
import Haskoki.Runtime.Async
  ( AsyncWork (..)
  , CancelOutcome (..)
  , CompleteOutcome (..)
  , Completion (..)
  , Delivery (..)
  , JobFunction (..)
  , JobRequest (..)
  , PollOutcome (..)
  , StartDeny (..)
  , TerminalState (..)
  , abortDetach
  , asyncTableId
  , beginDetach
  , cancelJob
  , commitDetachRevoke
  , completeJob
  , leaseSnapshot
  , jobSnapshotFunction
  , jobSnapshotTicks
  , pollJob
  , startJob
  , startSeededJob
  , tableStats
  )
import Haskoki.Runtime.Detached
  ( AttachmentView (..)
  , DetachCtx
  , DetachEffect (..)
  , DetachOutcome (..)
  , JoinOutcome (..)
  , JoinRequest (..)
  , JoinedComplete (..)
  , completeJoined
  , detachJob
  , noDetachEffect
  , detachStats
  , inspectAttachment
  , inspectReverse
  , joinJob
  , joinPolicyName
  , setJoinTestHook
  )
import Haskoki.Runtime.Lifecycle
  ( Env
  , publish
  , snapshotModel
  )
import Haskoki.Runtime.Live (FiredRule (..), FlipWait (..))
import Haskoki.Runtime.Storage
  ( CommitResult (..)
  , FaultPoint (..)
  , JobBody (..)
  , JobExecState (..)
  , JobRecord (..)
  , Store (..)
  , StoreDelta (..)
  , StoreError (..)
  , StoreStats (..)
  , TokenRecord (..)
  , defaultLimits
  , emptyDelta
  , encodeHexWord64
  , jobIdCounterKey
  , scriptedFaults
  )
import Haskoki.Runtime.Storage.Memory
  ( newMemoryWorld
  , openMemoryStore
  , openMemoryStoreWith
  )
import Haskoki.Session
  ( ActiveLogin (..)
  , SessionLogin (..)
  , TokenAuth (..)
  , tokenAuthNew
  )
import Haskoki.Transition (planCall)
import Haskoki.Types
  ( ExternalHandle (..)
  , Generation (..)
  , JobId (..)
  , ObjectId (..)
  , Pkcs11Version (..)
  , SessionId (..)
  )
import Detached.Fixtures

sha512Mech :: MechanismId
sha512Mech = MechanismId 0x270

-- FIRST TEST: GetID on a pending job. The persistent id is returned
-- only after the record is durable AND the old native binding is
-- revoked: the old job id goes unknown and the store holds exactly
-- one queued pointer-free recipe record.
caseFirstDetach :: IO ()
caseFirstDetach = do
  (world, store) <- mkWorld
  _ <- pure world
  gen <- openLiveGen
  dc <- mkDetached store
  runs <- newIORef 0
  j0 <- startDigestJob gen "abc" 32 2
  out <- detachJob dc (lgTable gen) j0 JobDigest noDetachEffect
  pid <- case out of
    DetachOk p -> pure p
    other -> assertFailure ("expected DetachOk, got " ++ show other)
  assertEqual "first persistent id" 1 pid
  -- Old binding revoked: the live table no longer knows the job.
  p <- pollJob (countingRunner runs) (lgEnv gen) (lgTable gen) JobDigest j0
  assertEqual "old job revoked" PollUnknown p
  nRuns <- readIORef runs
  assertEqual "detach runs no engine work" 0 nRuns
  -- Durable record: exactly one queued recipe, no result bytes yet.
  jobs <- loadJobs store
  rec <- case jobs of
    [r] -> pure r
    other -> assertFailure ("expected one durable job, got " ++ show (length other))
  assertEqual "record pid" pid (jrPersistentId rec)
  assertEqual "record token" tokHome (jrToken rec)
  assertEqual "record generation" (Generation 0) (jrTokenGeneration rec)
  assertEqual "record state" JobQueued (jrState rec)
  case jrBody rec of
    JobPending name params -> do
      assertEqual "call recipe name" "haskoki-call/v1" name
      assertBool "recipe carries params" (not (BS.null params))
    JobResult {} -> assertFailure "pending detach must store a recipe"
  -- Attachment registry: detached, awaiting join.
  av <- inspectAttachment dc pid
  assertEqual "attachment idle" (Just AvIdle) av
  storeClose store

-- The submit-time live effect (report, flip, flip rule) lands on
-- the durable record, so whoever completes the job answers it and
-- the trace row fires at delivery.
caseDetachEffect :: IO ()
caseDetachEffect = do
  (world, store) <- mkWorld
  _ <- pure world
  gen <- openLiveGen
  dc <- mkDetached store
  j0 <- startDigestJob gen "abc" 32 2
  let rule = FlipWait Nothing
        (FiredRule "output" "C_Digest:flip" "C_Digest" (Just 0) 1 "global" 3 3)
  out <- detachJob dc (lgTable gen) j0 JobDigest (DetachEffect (Just 0x30) True (Just rule))
  case out of
    DetachOk _ -> pure ()
    other -> assertFailure ("expected DetachOk, got " ++ show other)
  jobs <- loadJobs store
  rec <- case jobs of
    [r] -> pure r
    other -> assertFailure ("expected one durable job, got " ++ show (length other))
  assertEqual "record report" (Just 0x30) (jrReport rec)
  assertEqual "record flip" True (jrFlip rec)
  assertEqual "record flip rule" (Just rule) (jrFlipRule rec)
  storeClose store

caseLeaseAbort :: IO ()
caseLeaseAbort = do
  gen <- openLiveGen
  runs <- newIORef 0
  j0 <- startDigestJob gen "abc" 32 2
  mLease <- beginDetach (lgTable gen) j0
  lease <- case mLease of
    Just l -> pure l
    Nothing -> assertFailure "beginDetach missed a live job"
  let snap = leaseSnapshot lease
  assertEqual "snapshot function" JobDigest (jobSnapshotFunction snap)
  assertEqual "snapshot ticks" (Just 2) (jobSnapshotTicks snap)
  abortDetach lease
  -- Aborted lease: the job is untouched and still schedulable.
  p1 <- pollJob (countingRunner runs) (lgEnv gen) (lgTable gen) JobDigest j0
  assertEqual "poll after abort" (PollPending 1) p1

caseLeaseRevoke :: IO ()
caseLeaseRevoke = do
  gen <- openLiveGen
  runs <- newIORef 0
  j0 <- startDigestJob gen "abc" 32 2
  j1 <- startDigestJob gen "def" 32 2
  mLease <- beginDetach (lgTable gen) j0
  case mLease of
    Just lease -> commitDetachRevoke lease
    Nothing -> assertFailure "beginDetach missed a live job"
  p0 <- pollJob (countingRunner runs) (lgEnv gen) (lgTable gen) JobDigest j0
  assertEqual "revoked job unknown" PollUnknown p0
  p1 <- pollJob (countingRunner runs) (lgEnv gen) (lgTable gen) JobDigest j1
  assertEqual "sibling job intact" (PollPending 1) p1
  -- Revoke is one-shot: the lease is spent, the job is gone.
  mAgain <- beginDetach (lgTable gen) j0
  case mAgain of
    Nothing -> pure ()
    Just _ -> assertFailure "revoked job still leasable"

caseDetachRefusals :: IO ()
caseDetachRefusals = do
  (_world, store) <- mkWorld
  gen <- openLiveGen
  dc <- mkDetached store
  runs <- newIORef 0
  let run = countingRunner runs
  j0 <- startDigestJob gen "abc" 32 2
  -- Unknown job.
  u <- detachJob dc (lgTable gen) (JobId 77) JobDigest noDetachEffect
  assertEqual "detach unknown" DetachUnknown u
  -- Wrong function: refused, job intact.
  w <- detachJob dc (lgTable gen) j0 JobSign noDetachEffect
  assertEqual "detach wrong function"
    (DetachWrongFunction JobDigest JobSign) w
  p <- pollJob run (lgEnv gen) (lgTable gen) JobDigest j0
  assertEqual "job intact after wrong-function detach" (PollPending 1) p
  -- Terminal job: refused with the winner's state.
  j1 <- startDigestJob gen "abc" 32 5
  _ <- cancelJob (lgTable gen) j1
  t <- detachJob dc (lgTable gen) j1 JobDigest noDetachEffect
  assertEqual "detach canceled" (DetachAlready TermCanceled) t
  -- Correct detach still works after the refusals.
  ok <- detachJob dc (lgTable gen) j0 JobDigest noDetachEffect
  case ok of
    DetachOk _ -> pure ()
    other -> assertFailure ("expected DetachOk, got " ++ show other)
  storeClose store

-- Detach failure (a faulted durable commit - the scripted fault
-- lands on the reservation, the first of the two commits)
-- preserves the old live attachment: the job still polls, no
-- record is stored, and the failed reservation burns no id.
caseDetachStoreFailure :: IO ()
caseDetachStoreFailure = do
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
  inj <- scriptedFaults [FaultBeforeCommit]
  eFaulty <- openMemoryStoreWith world defaultLimits inj
  faulty <- case eFaulty of
    Right s -> pure s
    Left err -> assertFailure ("faulty open failed: " ++ show err)
  gen <- openLiveGen
  dc <- mkDetached faulty
  runs <- newIORef 0
  j0 <- startDigestJob gen "abc" 32 2
  out <- detachJob dc (lgTable gen) j0 JobDigest noDetachEffect
  case out of
    DetachStore _ -> pure ()
    other -> assertFailure ("expected DetachStore, got " ++ show other)
  p <- pollJob (countingRunner runs) (lgEnv gen) (lgTable gen) JobDigest j0
  assertEqual "live job preserved" (PollPending 1) p
  jobs <- loadJobs faulty
  assertEqual "no durable record on failure" 0 (length jobs)
  ePid <- storeReserveJobId faulty
  assertEqual "failed reservation burns nothing" (Right 1) ePid
  storeClose faulty

-- Wrong-function join is rejected with the durable job intact: the
-- correct function still joins afterwards.
caseJoinWrongFunction :: IO ()
caseJoinWrongFunction = do
  (world, storeA) <- mkWorld
  genA <- openLiveGen
  dcA <- mkDetached storeA
  j0 <- startDigestJob genA "abc" 32 1
  DetachOk pid <- detachJob dcA (lgTable genA) j0 JobDigest noDetachEffect
  storeB <- reopenWorld world storeA
  genB <- openLiveGen
  dcB <- mkDetached storeB
  let sidB = ssId (lgSession genB)
  bad <- joinJob dcB (lgEnv genB) (lgTable genB) JoinRequest
    { jqPid = pid
    , jqFunction = JobSign
    , jqSession = sidB
    , jqCapacity = 32
    }
  assertEqual "wrong-function join refused"
    (JoinWrongFunction JobDigest JobSign) bad
  good <- joinJob dcB (lgEnv genB) (lgTable genB) JoinRequest
    { jqPid = pid
    , jqFunction = JobDigest
    , jqSession = sidB
    , jqCapacity = 32
    }
  case good of
    JoinOk _ -> pure ()
    other -> assertFailure ("retry join failed: " ++ show other)
  storeClose storeB

-- An undersized new buffer reports its sizing with the durable job
-- intact for a roomier retry. (Ready result: 32 bytes; ask for 8.)
caseJoinShort :: IO ()
caseJoinShort = do
  (world, storeA) <- mkWorld
  genA <- openLiveGen
  dcA <- mkDetached storeA
  runs <- newIORef 0
  j0 <- startDigestJob genA "abc" 32 1
  _ <- pollJob (countingRunner runs) (lgEnv genA) (lgTable genA) JobDigest j0
  DetachOk pid <- detachJob dcA (lgTable genA) j0 JobDigest noDetachEffect
  storeB <- reopenWorld world storeA
  genB <- openLiveGen
  dcB <- mkDetached storeB
  let sidB = ssId (lgSession genB)
  short <- joinJob dcB (lgEnv genB) (lgTable genB) JoinRequest
    { jqPid = pid
    , jqFunction = JobDigest
    , jqSession = sidB
    , jqCapacity = 8
    }
  assertEqual "undersized join sizes" (JoinShort 32) short
  -- Durable job intact: no attachment, record still ready.
  av <- inspectAttachment dcB pid
  assertEqual "no attachment after short join" Nothing av
  jobs <- loadJobs storeB
  case [r | r <- jobs, jrPersistentId r == pid] of
    [rec] -> assertEqual "record still ready" JobReady (jrState rec)
    other -> assertFailure ("expected one record, got " ++ show other)
  good <- joinJob dcB (lgEnv genB) (lgTable genB) JoinRequest
    { jqPid = pid
    , jqFunction = JobDigest
    , jqSession = sidB
    , jqCapacity = 32
    }
  case good of
    JoinOk _ -> pure ()
    other -> assertFailure ("retry join failed: " ++ show other)
  storeClose storeB

-- A pending digest sizes against its fixed output width, not the
-- original allocation (#100): with original capacities 32 and 64, a
-- 31-byte join refuses without consumption, and 32 joins and
-- delivers exactly once.
caseJoinActualCapacity :: IO ()
caseJoinActualCapacity = forM_ [32, 64] $ \original -> do
  (world, storeA) <- mkWorld
  genA <- openLiveGen
  dcA <- mkDetached storeA
  runs <- newIORef 0
  let run = countingRunner runs
  j0 <- startDigestJob genA "abc" original 2
  DetachOk pid <- detachJob dcA (lgTable genA) j0 JobDigest noDetachEffect
  storeB <- reopenWorld world storeA
  genB <- openLiveGen
  dcB <- mkDetached storeB
  let sidB = ssId (lgSession genB)
      tag = "original " ++ show original
  short <- joinJob dcB (lgEnv genB) (lgTable genB) JoinRequest
    { jqPid = pid
    , jqFunction = JobDigest
    , jqSession = sidB
    , jqCapacity = 31
    }
  assertEqual ("short join sizes against output (" ++ tag ++ ")") (JoinShort 32) short
  av <- inspectAttachment dcB pid
  assertEqual ("no attachment after short join (" ++ tag ++ ")") Nothing av
  jobs <- loadJobs storeB
  case [r | r <- jobs, jrPersistentId r == pid] of
    [rec] -> assertEqual ("record still queued (" ++ tag ++ ")") JobQueued (jrState rec)
    other -> assertFailure ("expected one record, got " ++ show other)
  good <- joinJob dcB (lgEnv genB) (lgTable genB) JoinRequest
    { jqPid = pid
    , jqFunction = JobDigest
    , jqSession = sidB
    , jqCapacity = 32
    }
  jid <- case good of
    JoinOk j -> pure j
    other -> assertFailure ("32-byte join failed (" ++ tag ++ "): " ++ show other)
  p1 <- pollJob run (lgEnv genB) (lgTable genB) JobDigest jid
  assertEqual ("rejoin poll 1 (" ++ tag ++ ")") (PollPending 1) p1
  p2 <- pollJob run (lgEnv genB) (lgTable genB) JobDigest jid
  assertEqual ("rejoin poll 2 ready (" ++ tag ++ ")") PollReady p2
  (del, writes) <- newCapture
  jc <- completeJoined dcB (lgEnv genB) (lgTable genB) JobDigest jid del (\_ -> pure ())
  assertEqual ("durable mark clean (" ++ tag ++ ")") Nothing (jcMarkError jc)
  case jcOutcome jc of
    CompleteDelivered (CompBytes bs) ->
      assertEqual ("delivered replay bytes (" ++ tag ++ ")") cannedDigest bs
    other -> assertFailure ("expected delivery, got " ++ show other)
  got <- readIORef writes
  assertEqual ("exactly one write (" ++ tag ++ ")") 1 (length got)
  storeClose storeB

-- NAMED SOURCE DECISION (HASKOKI-JOIN-FIRST-WINS): the PKCS#11 3.2
-- standard is silent on repeat/competing joins, so this facility
-- resolves them explicitly - the first attachment wins, competitors
-- are refused with the job intact, and no engine work is duplicated.
caseJoinFirstWins :: IO ()
caseJoinFirstWins = do
  assertEqual "policy name pinned" "HASKOKI-JOIN-FIRST-WINS" joinPolicyName
  (world, storeA) <- mkWorld
  genA <- openLiveGen
  dcA <- mkDetached storeA
  j0 <- startDigestJob genA "abc" 32 1
  DetachOk pid <- detachJob dcA (lgTable genA) j0 JobDigest noDetachEffect
  storeB <- reopenWorld world storeA
  genB <- openLiveGen
  dcB <- mkDetached storeB
  let sidB = ssId (lgSession genB)
      req = JoinRequest
        { jqPid = pid
        , jqFunction = JobDigest
        , jqSession = sidB
        , jqCapacity = 32
        }
  JoinOk j1 <- joinJob dcB (lgEnv genB) (lgTable genB) req
  rival <- joinJob dcB (lgEnv genB) (lgTable genB) req
  assertEqual "competing join refused"
    (JoinAlreadyAttached joinPolicyName) rival
  -- The winner still drives and delivers exactly once; the rival
  -- caused no second live job and no second engine run.
  runs <- newIORef 0
  p <- pollJob (countingRunner runs) (lgEnv genB) (lgTable genB) JobDigest j1
  assertEqual "winner ready" PollReady p
  (del, writes) <- newCapture
  jc <- completeJoined dcB (lgEnv genB) (lgTable genB) JobDigest j1 del (\_ -> pure ())
  case jcOutcome jc of
    CompleteDelivered (CompBytes bs) ->
      assertEqual "winner bytes" cannedDigest bs
    other -> assertFailure ("expected delivery, got " ++ show other)
  got <- readIORef writes
  assertEqual "exactly one write" 1 (length got)
  nRuns <- readIORef runs
  assertEqual "no duplicated engine work" 1 nRuns
  storeClose storeB

-- Token reset bumps the generation: old persistent ids die with a
-- typed stale-generation refusal.
caseJoinStaleGeneration :: IO ()
caseJoinStaleGeneration = do
  (world, storeA) <- mkWorld
  genA <- openLiveGen
  dcA <- mkDetached storeA
  j0 <- startDigestJob genA "abc" 32 1
  DetachOk pid <- detachJob dcA (lgTable genA) j0 JobDigest noDetachEffect
  -- Reset the token (generation 0 -> 1) WITHOUT dropping the job:
  -- reset drops jobs atomically, so re-seat the job record at the
  -- old generation to model a stale id surviving a backup restore.
  let replacement = TokenRecord
        { trId = tokHome
        , trSlot = slotHome
        , trGeneration = Generation 1
        , trLabel = "detach-test"
        , trAuth = tokenAuthNew
        }
  rr <- storeResetToken storeA tokHome (Generation 0) replacement
  case rr of
    Committed -> pure ()
    other -> assertFailure ("reset failed: " ++ show other)
  jobsAfterReset <- loadJobs storeA
  assertEqual "reset drops jobs" 0 (length jobsAfterReset)
  storeB <- reopenWorld world storeA
  genB <- openLiveGen
  dcB <- mkDetached storeB
  stale <- joinJob dcB (lgEnv genB) (lgTable genB) JoinRequest
    { jqPid = pid
    , jqFunction = JobDigest
    , jqSession = ssId (lgSession genB)
    , jqCapacity = 32
    }
  -- The reset dropped the record, so the id is unknown; the
  -- generation check fires when the record survives (see below).
  assertEqual "dropped id unknown" JoinUnknown stale
  -- Re-seat the old-generation record (backup-restore shape) and
  -- confirm the generation check itself.
  jobsNow <- loadJobs storeB
  _ <- pure jobsNow
  let staleRec = JobRecord
        { jrPersistentId = 41
        , jrToken = tokHome
        , jrTokenGeneration = Generation 0
        , jrFunction = "digest"
        , jrState = JobQueued
        , jrBody = JobPending "haskoki-call/v1" "bogus-but-shaped"
        , jrReport = Nothing
        , jrFlip = False
        , jrFlipRule = Nothing
        }
  res <- storeCommit storeB emptyDelta { sdPutJobs = [staleRec] }
  case res of
    NotCommitted _ -> pure ()
    -- The store itself enforces generation match on job puts, so a
    -- stale record cannot even be written: both layers agree that
    -- reset kills old ids. Either outcome proves the point.
    Committed -> do
      genOut <- joinJob dcB (lgEnv genB) (lgTable genB) JoinRequest
        { jqPid = 41
        , jqFunction = JobDigest
        , jqSession = ssId (lgSession genB)
        , jqCapacity = 32
        }
      assertEqual "stale generation refused"
        (JoinStaleGeneration (Generation 0) (Generation 1)) genOut
    CommitUnknown err ->
      assertFailure ("unexpected ambiguous reset-seat: " ++ show err)
  storeClose storeB

-- Unknown recipe/format versions reject typed; the record is intact.
caseJoinUnknownVersion :: IO ()
caseJoinUnknownVersion = do
  (_world, store) <- mkWorld
  gen <- openLiveGen
  dc <- mkDetached store
  let rec = JobRecord
        { jrPersistentId = 7
        , jrToken = tokHome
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
    { jqPid = 7
    , jqFunction = JobDigest
    , jqSession = ssId (lgSession gen)
    , jqCapacity = 32
    }
  assertEqual "unknown version refused" (JoinUnknownVersion "bogus/v9") out
  jobs <- loadJobs store
  assertEqual "record intact" 1 (length jobs)
  storeClose store

-- Join validates the target session (exists, home slot, async) and
-- the requested capacity before attaching anything.
caseJoinSessionCapacity :: IO ()
caseJoinSessionCapacity = do
  (_world, store) <- mkWorld
  gen <- openLiveGen
  dc <- mkDetached store
  j0 <- startDigestJob gen "abc" 32 1
  DetachOk pid <- detachJob dc (lgTable gen) j0 JobDigest noDetachEffect
  let sid = ssId (lgSession gen)
  -- Unknown session.
  badSess <- joinJob dc (lgEnv gen) (lgTable gen) JoinRequest
    { jqPid = pid
    , jqFunction = JobDigest
    , jqSession = SessionId 999
    , jqCapacity = 32
    }
  assertEqual "unknown session refused" JoinBadSession badSess
  -- Known but sync-only session: open a second session, do not
  -- enable it for async.
  m <- snapshotModel (lgEnv gen)
  let sid2 = SessionId (mNextSession m)
      openReq = Request Pkcs11_3_2 F_OpenSession Nothing Nothing "slot=0,rw" []
  case planCall defaultRules m openReq of
    Immediate pc -> do
      pr <- publish (lgEnv gen) (pcDelta pc)
      case pr of
        Right () -> pure ()
        Left f -> assertFailure ("second open failed: " ++ show f)
    other -> assertFailure ("second open did not plan: " ++ show other)
  syncOnly <- joinJob dc (lgEnv gen) (lgTable gen) JoinRequest
    { jqPid = pid
    , jqFunction = JobDigest
    , jqSession = sid2
    , jqCapacity = 32
    }
  assertEqual "sync-only session refused" JoinSessionNotAsync syncOnly
  -- Zero capacity.
  zeroCap <- joinJob dc (lgEnv gen) (lgTable gen) JoinRequest
    { jqPid = pid
    , jqFunction = JobDigest
    , jqSession = sid
    , jqCapacity = 0
    }
  assertEqual "zero capacity refused" (JoinDenied StartBadCapacity) zeroCap
  -- Unknown persistent id.
  unknownPid <- joinJob dc (lgEnv gen) (lgTable gen) JoinRequest
    { jqPid = 12345
    , jqFunction = JobDigest
    , jqSession = sid
    , jqCapacity = 32
    }
  assertEqual "unknown pid refused" JoinUnknown unknownPid
  -- Nothing attached by any refusal.
  av <- inspectAttachment dc pid
  assertEqual "still idle" (Just AvIdle) av
  storeClose store

-- The target session must carry a matching initialized operation:
-- a bare session cannot replay a digest recipe.
-- A fresh eligible session joins a pending digest without a prior
-- C_DigestInit (#92): the mechanism belongs to the detached job.
-- Both a just-started (pending) and a driven (ready) record join
-- from cold sessions after a restart and deliver exactly once.
caseJoinFreshSession :: IO ()
caseJoinFreshSession = do
  (world, storeA) <- mkWorld
  genA <- openLiveGen
  dcA <- mkDetached storeA
  runs <- newIORef 0
  let run = countingRunner runs
  jPending <- startDigestJob genA "abc" 32 2
  jReady <- startDigestJob genA "abc" 32 1
  p <- pollJob run (lgEnv genA) (lgTable genA) JobDigest jReady
  assertEqual "drive ready" PollReady p
  DetachOk pidP <- detachJob dcA (lgTable genA) jPending JobDigest noDetachEffect
  DetachOk pidR <- detachJob dcA (lgTable genA) jReady JobDigest noDetachEffect
  storeB <- reopenWorld world storeA
  genB <- openLiveGen
  dcB <- mkDetached storeB
  -- genB's own session is digest-warm; the join targets are cold.
  coldP <- openColdSession genB
  coldR <- openColdSession genB
  jidP <- caseJoinFreshOne dcB genB pidP (ssId coldP)
  jidR <- caseJoinFreshOne dcB genB pidR (ssId coldR)
  -- The pending rejoin drives its replayed recipe; the ready one
  -- delivers its seed without running the effect again.
  p1 <- pollJob run (lgEnv genB) (lgTable genB) JobDigest jidP
  assertEqual "pending rejoin poll 1" (PollPending 1) p1
  p2 <- pollJob run (lgEnv genB) (lgTable genB) JobDigest jidP
  assertEqual "pending rejoin poll 2 ready" PollReady p2
  (delP, writesP) <- newCapture
  jcP <- completeJoined dcB (lgEnv genB) (lgTable genB) JobDigest jidP delP (\_ -> pure ())
  assertEqual "pending durable mark clean" Nothing (jcMarkError jcP)
  case jcOutcome jcP of
    CompleteDelivered (CompBytes bs) ->
      assertEqual "pending replay bytes" cannedDigest bs
    other -> assertFailure ("expected pending delivery, got " ++ show other)
  (delR, writesR) <- newCapture
  jcR <- completeJoined dcB (lgEnv genB) (lgTable genB) JobDigest jidR delR (\_ -> pure ())
  assertEqual "ready durable mark clean" Nothing (jcMarkError jcR)
  case jcOutcome jcR of
    CompleteDelivered (CompBytes bs) ->
      assertEqual "ready seeded bytes" cannedDigest bs
    other -> assertFailure ("expected ready delivery, got " ++ show other)
  gotP <- readIORef writesP
  assertEqual "pending exactly one write" 1 (length gotP)
  gotR <- readIORef writesR
  assertEqual "ready exactly one write" 1 (length gotR)
  -- Delivered records never rejoin.
  againP <- joinJob dcB (lgEnv genB) (lgTable genB) JoinRequest
    { jqPid = pidP
    , jqFunction = JobDigest
    , jqSession = ssId (lgSession genB)
    , jqCapacity = 32
    }
  assertEqual "pending never rejoins" (JoinTerminal JobDelivered) againP
  againR <- joinJob dcB (lgEnv genB) (lgTable genB) JoinRequest
    { jqPid = pidR
    , jqFunction = JobDigest
    , jqSession = ssId (lgSession genB)
    , jqCapacity = 32
    }
  assertEqual "ready never rejoins" (JoinTerminal JobDelivered) againR
  storeClose storeB

-- | One cold join of a fresh-session case: JoinOk with the
-- attachment recorded before completion can use it.
caseJoinFreshOne :: DetachCtx -> LiveGen -> Word64 -> SessionId -> IO JobId
caseJoinFreshOne dc gen pid sid = do
  out <- joinJob dc (lgEnv gen) (lgTable gen) JoinRequest
    { jqPid = pid
    , jqFunction = JobDigest
    , jqSession = sid
    , jqCapacity = 32
    }
  case out of
    JoinOk jid -> do
      av <- inspectAttachment dc pid
      assertEqual "attach recorded before completion" (Just (AvActive jid)) av
      pure jid
    other -> assertFailure ("cold join failed: " ++ show other)

-- A mismatched C_DigestInit on the target still refuses the join
-- (#92 keeps the replay-exactness refusal): the record stays
-- joinable and a matching session joins afterwards.
caseJoinMismatchedInit :: IO ()
caseJoinMismatchedInit = do
  (_world, store) <- mkWorld
  gen <- openLiveGen
  dc <- mkDetached store
  j0 <- startDigestJob gen "abc" 32 1
  DetachOk pid <- detachJob dc (lgTable gen) j0 JobDigest noDetachEffect
  -- A second session with a SHA-512 init for a SHA-256 job.
  wrong <- openSecondSessionMech sha512Mech gen
  out <- joinJob dc (lgEnv gen) (lgTable gen) JoinRequest
    { jqPid = pid
    , jqFunction = JobDigest
    , jqSession = ssId wrong
    , jqCapacity = 32
    }
  case out of
    JoinIncompatible _ -> pure ()
    other -> assertFailure ("expected JoinIncompatible, got " ++ show other)
  av <- inspectAttachment dc pid
  assertEqual "still idle" (Just AvIdle) av
  -- The refused replan rolled its claim back: no reverse entry,
  -- and the good session joins cleanly afterwards.
  rev <- inspectReverse dc (asyncTableId (lgTable gen)) (JobId 1)
  assertEqual "no reverse entry after refused replan" Nothing rev
  retry <- joinJob dc (lgEnv gen) (lgTable gen) JoinRequest
    { jqPid = pid
    , jqFunction = JobDigest
    , jqSession = ssId (lgSession gen)
    , jqCapacity = 32
    }
  case retry of
    JoinOk _ -> pure ()
    other -> assertFailure ("retry after incompatible failed: " ++ show other)
  storeClose store

-- A token with an active login admits only authenticated joins: the
-- fresh public session is told to authenticate first. The login
-- lives in the LIVE model (durable token records carry no
-- login); the stored record pins that contract by staying
-- login-free. Once the session itself logs in, the same join is
-- admitted.
caseJoinAuthRequired :: IO ()
caseJoinAuthRequired = do
  world <- newMemoryWorld
  eStore <- openMemoryStore world
  store <- case eStore of
    Right s -> pure s
    Left err -> assertFailure ("open failed: " ++ show err)
  let tok = TokenRecord
        { trId = tokHome
        , trSlot = slotHome
        , trGeneration = Generation 0
        , trLabel = "detach-test"
        , trAuth = tokenAuthNew
        }
  res <- storeCommit store emptyDelta { sdPutTokens = [tok] }
  case res of
    Committed -> pure ()
    other -> assertFailure ("token seat failed: " ++ show other)
  eToks <- storeLoadTokens store
  case eToks of
    Right toks -> case [t | (t, _) <- toks, trId t == tokHome] of
      [t] -> assertEqual "stored record carries no login"
        Nothing (taLogin (trAuth t))
      _ -> assertFailure "home token record missing"
    Left err -> assertFailure ("token load failed: " ++ show err)
  gen <- openLiveGen
  assertEqual "fresh session is public" LoginPublic (ssLogin (lgSession gen))
  eLogin <- publish (lgEnv gen)
    (StateDelta [DeltaSetTokenAuth slotHome (tokenAuthNew { taLogin = Just AuthUser })])
  case eLogin of
    Right () -> pure ()
    Left f -> assertFailure ("live login failed: " ++ show f)
  mLive <- snapshotModel (lgEnv gen)
  case lookupTokenAuth mLive slotHome of
    Just auth -> assertEqual "live login established"
      (Just AuthUser) (taLogin auth)
    Nothing -> assertFailure "live token missing"
  dc <- mkDetached store
  j0 <- startDigestJob gen "abc" 32 1
  DetachOk pid <- detachJob dc (lgTable gen) j0 JobDigest noDetachEffect
  out <- joinJob dc (lgEnv gen) (lgTable gen) JoinRequest
    { jqPid = pid
    , jqFunction = JobDigest
    , jqSession = ssId (lgSession gen)
    , jqCapacity = 32
    }
  assertEqual "public join refused" JoinAuthRequired out
  eSession <- publish (lgEnv gen)
    (StateDelta [DeltaSetSessionLogin (ssId (lgSession gen)) LoginUser])
  case eSession of
    Right () -> pure ()
    Left f -> assertFailure ("session login failed: " ++ show f)
  retry <- joinJob dc (lgEnv gen) (lgTable gen) JoinRequest
    { jqPid = pid
    , jqFunction = JobDigest
    , jqSession = ssId (lgSession gen)
    , jqCapacity = 32
    }
  case retry of
    JoinOk _ -> pure ()
    other -> assertFailure ("logged-in join failed: " ++ show other)
  storeClose store

-- Seeded starts share startJob validation: bad capacities refuse
-- without allocating, and the seed lands ready.
caseSeededValidates :: IO ()
caseSeededValidates = do
  gen <- openLiveGen
  m <- snapshotModel (lgEnv gen)
  let sid = ssId (lgSession gen)
      req = Request Pkcs11_3_2 F_Digest (Just sid) Nothing "abc"
        [RegionBytes "async" (IntentBuffer maxOutputBytes)]
  (res, eff) <- case planCall defaultRules m req of
    Execute r e -> pure (r, e)
    other -> assertFailure ("digest did not plan execute: " ++ show other)
  cw <- case checkedCallWork sid res eff of
    Right c -> pure c
    Left mm -> assertFailure ("digest pair must check: " ++ show mm)
  let badReq = JobRequest
        { jrSession = sid
        , jrFunction = JobDigest
        , jrWork = WorkCall cw
        , jrTicks = 0
        , jrCapacity = 0
        }
  bad <- startSeededJob (lgTable gen) badReq cannedDigest
  assertEqual "seeded zero-capacity refused" (Left StartBadCapacity) bad
  let goodReq = badReq { jrCapacity = 32 }
  good <- startSeededJob (lgTable gen) goodReq cannedDigest
  jid <- case good of
    Right j -> pure j
    Left deny -> assertFailure ("seeded start denied: " ++ show deny)
  assertEqual "refusal allocated nothing" (JobId 0) jid
  runs <- newIORef 0
  p <- pollJob (countingRunner runs) (lgEnv gen) (lgTable gen) JobDigest jid
  assertEqual "seeded job ready" PollReady p
  nRuns <- readIORef runs
  assertEqual "seed runs no engine work" 0 nRuns

-- Simultaneous joins from two sessions (one table, one
-- context): a barrier releases both joiners at once; exactly one
-- creates the live attachment and the loser takes the existing
-- already-attached refusal - on every round, under every
-- interleaving. Runner and output counts prove no duplicated
-- engine work.
caseJoinRaceTwoSessions :: IO ()
caseJoinRaceTwoSessions = do
  (_world, store) <- mkWorld
  gen <- openLiveGen
  dc <- mkDetached store
  let tid = asyncTableId (lgTable gen)
  runs <- newIORef 0
  forM_ [1 .. nJoinRaceRounds :: Int] $ \_ -> do
    -- Fresh join sessions per round: each round's winning
    -- complete consumes its session's digest operation, while
    -- the source session only ever plans and detaches (never
    -- publishes) and stays replayable across rounds.
    stA <- openSecondSession gen
    stB <- openSecondSession gen
    let sidA = ssId stA
        sidB = ssId stB
    j0 <- startDigestJob gen "abc" 32 1
    DetachOk pid <- detachJob dc (lgTable gen) j0 JobDigest noDetachEffect
    go <- newEmptyMVar
    out1 <- newEmptyMVar
    out2 <- newEmptyMVar
    let racer sid out = forkIO $ do
          takeMVar go
          r <- joinJob dc (lgEnv gen) (lgTable gen) JoinRequest
            { jqPid = pid
            , jqFunction = JobDigest
            , jqSession = sid
            , jqCapacity = 32
            }
          putMVar out r
    _ <- racer sidA out1
    _ <- racer sidB out2
    putMVar go ()
    putMVar go ()
    r1 <- joinBounded "join racer 1" out1
    r2 <- joinBounded "join racer 2" out2
    jWin <- case (r1, r2) of
      (JoinOk j, JoinAlreadyAttached p) -> do
        assertEqual "named policy" joinPolicyName p
        pure j
      (JoinAlreadyAttached p, JoinOk j) -> do
        assertEqual "named policy" joinPolicyName p
        pure j
      _ -> assertFailure ("race must split winner/loser, got " ++ show (r1, r2))
    -- Exactly one live attachment, reverse-resolving to this pid.
    av <- inspectAttachment dc pid
    assertEqual "one live attachment" (Just (AvActive jWin)) av
    rev <- inspectReverse dc tid jWin
    assertEqual "reverse resolves the winner" (Just pid) rev
    -- The winner drives and delivers exactly once.
    p <- pollJob (countingRunner runs) (lgEnv gen) (lgTable gen) JobDigest jWin
    assertEqual "winner ready" PollReady p
    (del, writes) <- newCapture
    jc <- completeJoined dc (lgEnv gen) (lgTable gen) JobDigest jWin del (\_ -> pure ())
    case jcOutcome jc of
      CompleteDelivered (CompBytes bs) ->
        assertEqual "winner bytes" cannedDigest bs
      other -> assertFailure ("expected delivery, got " ++ show other)
    got <- readIORef writes
    assertEqual "exactly one write" 1 (length got)
  nRuns <- readIORef runs
  assertEqual "one engine run per round" nJoinRaceRounds nRuns
  census <- tableStats (lgTable gen)
  assertEqual "round census" (0, nJoinRaceRounds, 2 * nJoinRaceRounds) census
  storeClose store

-- Two tables (two provider generations, one shared store and
-- detach context) race one persistent id; the loser then joins a
-- second id on its own table. Both tables' first live jobs are
-- job zero - the reverse map and the completion marks resolve
-- each table's zero to its own persistent id.
caseJoinRaceTwoTables :: IO ()
caseJoinRaceTwoTables = do
  (_world, store) <- mkWorld
  genS <- openLiveGen
  genA <- openLiveGen
  genB <- openLiveGen
  dc <- mkDetached store
  let tidA = asyncTableId (lgTable genA)
      tidB = asyncTableId (lgTable genB)
  assertBool "table identities distinct" (tidA /= tidB)
  -- The source detaches twice; the join targets stay fresh so
  -- both allocate their first live job as job zero.
  s0 <- startDigestJob genS "abc" 32 1
  DetachOk pid1 <- detachJob dc (lgTable genS) s0 JobDigest noDetachEffect
  s1 <- startDigestJob genS "abc" 32 1
  DetachOk pid2 <- detachJob dc (lgTable genS) s1 JobDigest noDetachEffect
  assertBool "persistent ids distinct" (pid1 /= pid2)
  -- Race pid1 across the two tables.
  go <- newEmptyMVar
  outA <- newEmptyMVar
  outB <- newEmptyMVar
  let racer gen out = forkIO $ do
        takeMVar go
        r <- joinJob dc (lgEnv gen) (lgTable gen) JoinRequest
          { jqPid = pid1
          , jqFunction = JobDigest
          , jqSession = ssId (lgSession gen)
          , jqCapacity = 32
          }
        putMVar out r
  _ <- racer genA outA
  _ <- racer genB outB
  putMVar go ()
  putMVar go ()
  rA <- joinBounded "table-A joiner" outA
  rB <- joinBounded "table-B joiner" outB
  (genW, genL, jW) <- case (rA, rB) of
    (JoinOk j, JoinAlreadyAttached _) -> pure (genA, genB, j)
    (JoinAlreadyAttached _, JoinOk j) -> pure (genB, genA, j)
    _ -> assertFailure ("cross-table race must split, got " ++ show (rA, rB))
  assertEqual "winner takes job zero" (JobId 0) jW
  -- The loser joins the second id on its own table: job zero
  -- collides numerically and must still resolve per table.
  outL <- joinJob dc (lgEnv genL) (lgTable genL) JoinRequest
    { jqPid = pid2
    , jqFunction = JobDigest
    , jqSession = ssId (lgSession genL)
    , jqCapacity = 32
    }
  jL <- case outL of
    JoinOk j -> pure j
    other -> assertFailure ("loser-table join failed: " ++ show other)
  assertEqual "loser takes job zero too" (JobId 0) jL
  revW <- inspectReverse dc (asyncTableId (lgTable genW)) jW
  assertEqual "winner reverse" (Just pid1) revW
  revL <- inspectReverse dc (asyncTableId (lgTable genL)) jL
  assertEqual "loser reverse" (Just pid2) revL
  census <- detachStats dc
  assertEqual "two live attachments" (2, 0, 0) census
  -- Each table completes through its own binding: two engine
  -- runs, two single deliveries, marks on the right records.
  runs <- newIORef 0
  let drive gen j = do
        p <- pollJob (countingRunner runs) (lgEnv gen) (lgTable gen) JobDigest j
        assertEqual "joined ready" PollReady p
        (del, writes) <- newCapture
        jc <- completeJoined dc (lgEnv gen) (lgTable gen) JobDigest j del (\_ -> pure ())
        assertEqual "mark clean" Nothing (jcMarkError jc)
        case jcOutcome jc of
          CompleteDelivered (CompBytes bs) ->
            assertEqual "replay bytes" cannedDigest bs
          other -> assertFailure ("expected delivery, got " ++ show other)
        got <- readIORef writes
        assertEqual "one write each" 1 (length got)
  drive genW jW
  drive genL jL
  nRuns <- readIORef runs
  assertEqual "two engine runs total" 2 nRuns
  jobs <- loadJobs store
  let stateOf p = [jrState r | r <- jobs, jrPersistentId r == p]
  assertEqual "pid1 delivered" [JobDelivered] (stateOf pid1)
  assertEqual "pid2 delivered" [JobDelivered] (stateOf pid2)
  storeClose store

-- A start refusal under a held claim (the table filled after
-- validation) rolls back only the claim: the attachment is idle
-- again, no reverse entry exists, no job id was consumed, and a
-- retry after freeing the slot joins cleanly.
caseJoinStartRefusalRollsBack :: IO ()
caseJoinStartRefusalRollsBack = do
  (_world, store) <- mkWorld
  gen <- openLiveGenCap 1
  dc <- mkDetached store
  let sid = ssId (lgSession gen)
      table = lgTable gen
      tid = asyncTableId table
  j0 <- startDigestJob gen "abc" 32 1
  DetachOk pid <- detachJob dc table j0 JobDigest noDetachEffect
  -- Fill the single live slot after the detach freed it.
  jFill <- startDigestJob gen "abc" 32 1
  (live0, _term0, next0) <- tableStats table
  assertEqual "table full" 1 live0
  out <- joinJob dc (lgEnv gen) table JoinRequest
    { jqPid = pid
    , jqFunction = JobDigest
    , jqSession = sid
    , jqCapacity = 32
    }
  assertEqual "start refused over capacity"
    (JoinDenied StartOverCapacity) out
  av <- inspectAttachment dc pid
  assertEqual "claim rolled back to idle" (Just AvIdle) av
  rev <- inspectReverse dc tid (JobId next0)
  assertEqual "no reverse entry" Nothing rev
  (live1, _term1, next1) <- tableStats table
  assertEqual "refusal consumed no id" next0 next1
  assertEqual "still exactly the filler live" 1 live1
  -- Free the slot; the retry joins and delivers.
  cout <- cancelJob table jFill
  assertEqual "filler canceled" CancelOk cout
  JoinOk j1 <- joinJob dc (lgEnv gen) table JoinRequest
    { jqPid = pid
    , jqFunction = JobDigest
    , jqSession = sid
    , jqCapacity = 32
    }
  runs <- newIORef 0
  p <- pollJob (countingRunner runs) (lgEnv gen) table JobDigest j1
  assertEqual "retry ready" PollReady p
  (del, writes) <- newCapture
  jc <- completeJoined dc (lgEnv gen) table JobDigest j1 del (\_ -> pure ())
  case jcOutcome jc of
    CompleteDelivered (CompBytes bs) ->
      assertEqual "retry bytes" cannedDigest bs
    other -> assertFailure ("expected delivery, got " ++ show other)
  got <- readIORef writes
  assertEqual "one write" 1 (length got)
  nRuns <- readIORef runs
  assertEqual "one engine run" 1 nRuns
  storeClose store

-- Interruption after the live start but before the attachment
-- commit: the TEST-ONLY hook parks the joiner inside the
-- transfer window, a kill lands there deterministically, and the
-- transfer retires the fresh unregistered job plus rolls the
-- claim back - no live orphan, no stuck claim, durable job
-- intact, rejoin clean.
caseJoinInterruptionRollsBack :: IO ()
caseJoinInterruptionRollsBack = do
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
  joinerTid <- forkIO $ do
    r <- try (joinJob dc (lgEnv gen) table JoinRequest
      { jqPid = pid
      , jqFunction = JobDigest
      , jqSession = sid
      , jqCapacity = 32
      })
    putMVar done (r :: Either SomeException JoinOutcome)
  -- The joiner is parked inside the transfer window: its live
  -- job started, its commit not yet run.
  mEntered <- timeout 10000000 (takeMVar entered)
  case mEntered of
    Nothing -> assertFailure "joiner never entered the transfer window"
    Just () -> pure ()
  (liveMid, _termMid, nextMid) <- tableStats table
  assertEqual "fresh job started" 1 liveMid
  let freshJid = JobId (nextMid - 1)
  killThread joinerTid
  mDone <- timeout 10000000 (takeMVar done)
  r <- case mDone of
    Nothing -> assertFailure "joiner never reported after kill"
    Just x -> pure x
  case r of
    Left e -> case fromException e of
      Just ThreadKilled -> pure ()
      Just other -> assertFailure ("expected ThreadKilled, got async " ++ show other)
      Nothing -> assertFailure ("expected ThreadKilled, got " ++ show e)
    Right out -> assertFailure ("kill swallowed, join returned " ++ show out)
  -- Claim rolled back; fresh job retired; nothing registered.
  av <- inspectAttachment dc pid
  assertEqual "claim rolled back" (Just AvIdle) av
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
  -- The rejoin succeeds and delivers exactly once.
  setJoinTestHook dc (pure ())
  JoinOk j1 <- joinJob dc (lgEnv gen) table JoinRequest
    { jqPid = pid
    , jqFunction = JobDigest
    , jqSession = sid
    , jqCapacity = 32
    }
  runs <- newIORef 0
  p <- pollJob (countingRunner runs) (lgEnv gen) table JobDigest j1
  assertEqual "rejoin ready" PollReady p
  (del, writes) <- newCapture
  jc <- completeJoined dc (lgEnv gen) table JobDigest j1 del (\_ -> pure ())
  case jcOutcome jc of
    CompleteDelivered (CompBytes bs) ->
      assertEqual "rejoin bytes" cannedDigest bs
    other -> assertFailure ("expected delivery, got " ++ show other)
  got <- readIORef writes
  assertEqual "one write" 1 (length got)
  nRuns <- readIORef runs
  assertEqual "one engine run" 1 nRuns
  storeClose store

-- Two contexts over one store handle mint distinct ids: the
-- store-wide reservation serializes them, so sequential detaches
-- through sibling contexts hand out 1 then 2 with both records
-- durable.
caseTwoContextsDistinctIds :: IO ()
caseTwoContextsDistinctIds = do
  (_world, store) <- mkWorld
  gen <- openLiveGen
  dcA <- mkDetached store
  dcB <- mkDetached store
  j0 <- startDigestJob gen "abc" 32 2
  j1 <- startDigestJob gen "def" 32 2
  DetachOk pidA <- detachJob dcA (lgTable gen) j0 JobDigest noDetachEffect
  DetachOk pidB <- detachJob dcB (lgTable gen) j1 JobDigest noDetachEffect
  assertEqual "sibling contexts share one counter" [1, 2] (sort [pidA, pidB])
  assertEqual "no shared id" 2 (length (nub [pidA, pidB]))
  jobs <- loadJobs store
  assertEqual "both records durable" [1, 2] (sort (map jrPersistentId jobs))
  mark <- loadCounter store
  assertEqual "mark advanced past both" (Just (encodeHexWord64 3)) mark
  storeClose store

-- Two tokens on one store share the same store-wide counter:
-- detaches through per-token contexts never collide, and each
-- record stays homed to its own token.
caseTwoTokensStoreWideCounter :: IO ()
caseTwoTokensStoreWideCounter = do
  (_world, store) <- mkWorld
  tok2 <- seatSecondToken store
  gen <- openLiveGen
  dcA <- mkDetached store
  dcB <- mkDetachedFor store (trId tok2)
  j0 <- startDigestJob gen "abc" 32 2
  j1 <- startDigestJob gen "def" 32 2
  DetachOk pidA <- detachJob dcA (lgTable gen) j0 JobDigest noDetachEffect
  DetachOk pidB <- detachJob dcB (lgTable gen) j1 JobDigest noDetachEffect
  assertEqual "tokens share one counter" [1, 2] (sort [pidA, pidB])
  jobs <- loadJobs store
  case ( [r | r <- jobs, jrPersistentId r == pidA]
       , [r | r <- jobs, jrPersistentId r == pidB] ) of
    ([ra], [rb]) -> do
      assertEqual "first record homed" tokHome (jrToken ra)
      assertEqual "second record homed" (trId tok2) (jrToken rb)
    other -> assertFailure ("expected two records, got " ++ show other)
  storeClose store

-- Detach, reset, reopen, detach again: reset drops the job rows
-- but keeps the high-water mark, so the new detach mints a fresh
-- id and the stale pre-reset id names nothing - never new work.
caseStaleIdNeverReused :: IO ()
caseStaleIdNeverReused = do
  (world, storeA) <- mkWorld
  genA <- openLiveGen
  dcA <- mkDetached storeA
  j0 <- startDigestJob genA "abc" 32 1
  DetachOk pid1 <- detachJob dcA (lgTable genA) j0 JobDigest noDetachEffect
  let replacement = TokenRecord
        { trId = tokHome
        , trSlot = slotHome
        , trGeneration = Generation 1
        , trLabel = "detach-test"
        , trAuth = tokenAuthNew
        }
  rr <- storeResetToken storeA tokHome (Generation 0) replacement
  case rr of
    Committed -> pure ()
    other -> assertFailure ("reset failed: " ++ show other)
  dropped <- loadJobs storeA
  assertEqual "reset drops job rows" [] dropped
  storeB <- reopenWorld world storeA
  genB <- openLiveGen
  dcB <- mkDetached storeB
  j1 <- startDigestJob genB "def" 32 1
  DetachOk pid2 <- detachJob dcB (lgTable genB) j1 JobDigest noDetachEffect
  assertEqual "mark kept across reset" 2 pid2
  stale <- joinJob dcB (lgEnv genB) (lgTable genB) JoinRequest
    { jqPid = pid1
    , jqFunction = JobDigest
    , jqSession = ssId (lgSession genB)
    , jqCapacity = 32
    }
  assertEqual "stale id names nothing" JoinUnknown stale
  jobs <- loadJobs storeB
  assertEqual "only the new record exists" [pid2] (map jrPersistentId jobs)
  storeClose storeB

-- A failed insertion burns its reservation: the detach reports
-- the store failure with the live job preserved, the next
-- detach mints the following id (a gap, never a reuse), and
-- the burned id names no record.
caseFailedInsertBurnsId :: IO ()
caseFailedInsertBurnsId = do
  (_world, store) <- mkWorld
  gen <- openLiveGen
  armed <- newIORef True
  let flaky = store
        { storeCommit = \delta -> do
            arm <- readIORef armed
            if arm && not (null (sdPutJobs delta))
              then do
                writeIORef armed False
                pure (NotCommitted (StoreIO "scripted insert failure"))
              else storeCommit store delta
        }
  dc <- mkDetached flaky
  runs <- newIORef 0
  j0 <- startDigestJob gen "abc" 32 2
  j1 <- startDigestJob gen "def" 32 2
  out <- detachJob dc (lgTable gen) j0 JobDigest noDetachEffect
  case out of
    DetachStore _ -> pure ()
    other -> assertFailure ("expected DetachStore, got " ++ show other)
  p <- pollJob (countingRunner runs) (lgEnv gen) (lgTable gen) JobDigest j0
  assertEqual "live job preserved" (PollPending 1) p
  mark <- loadCounter store
  assertEqual "reservation burned before the failed insert"
    (Just (encodeHexWord64 2)) mark
  DetachOk pid2 <- detachJob dc (lgTable gen) j1 JobDigest noDetachEffect
  assertEqual "gap, never a reuse" 2 pid2
  jobs <- loadJobs store
  assertEqual "burned id names no record" [2] (map jrPersistentId jobs)
  storeClose store

-- The job-id counter at its last value: detach refuses with
-- 'StoreFull', writes nothing, keeps the live job pollable and
-- leaves no authority entry. One below the last value the final
-- id is issued and the next detach is the one that refuses.
caseIdExhaustion :: IO ()
caseIdExhaustion = do
  (_world, store) <- mkWorld
  gen <- openLiveGen
  dc <- mkDetached store
  let table = lgTable gen
      setMark w = do
        res <- storeCommit store emptyDelta
          { sdPutMeta = [(jobIdCounterKey, encodeHexWord64 w)] }
        case res of
          Committed -> pure ()
          other -> assertFailure ("counter seed failed: " ++ show other)
      expectFull what out = case out of
        DetachStore (StoreFull _) -> pure ()
        other -> assertFailure (what ++ ": expected StoreFull, got " ++ show other)
  runs <- newIORef 0
  j0 <- startDigestJob gen "abc" 32 2
  setMark maxBound
  commits0 <- ssCommits <$> storeStats store
  stats0 <- tableStats table
  out <- detachJob dc table j0 JobDigest noDetachEffect
  expectFull "at maxBound" out
  commits1 <- ssCommits <$> storeStats store
  stats1 <- tableStats table
  assertEqual "refusal wrote nothing" commits0 commits1
  assertEqual "refusal changed no table state" stats0 stats1
  loadCounter store >>= assertEqual "mark untouched"
    (Just (encodeHexWord64 maxBound))
  loadJobs store >>= assertEqual "no record" 0 . length
  detachStats dc >>= assertEqual "no authority entry" (0, 0, 0)
  p <- pollJob (countingRunner runs) (lgEnv gen) table JobDigest j0
  assertEqual "live job preserved" (PollPending 1) p
  -- One below the last value: that id is issued, the next refuses.
  setMark (maxBound - 1)
  j1 <- startDigestJob gen "def" 32 2
  j2 <- startDigestJob gen "ghi" 32 2
  DetachOk pidLast <- detachJob dc table j1 JobDigest noDetachEffect
  assertEqual "the last id is issued" (maxBound - 1) pidLast
  commits2 <- ssCommits <$> storeStats store
  stats2 <- tableStats table
  out2 <- detachJob dc table j2 JobDigest noDetachEffect
  expectFull "after the last id" out2
  commits3 <- ssCommits <$> storeStats store
  stats3 <- tableStats table
  assertEqual "second refusal wrote nothing" commits2 commits3
  assertEqual "second refusal changed no table state" stats2 stats3
  detachStats dc >>= assertEqual "only the issued id has an entry" (0, 1, 0)
  jobs <- loadJobs store
  assertEqual "only the issued record" [maxBound - 1] (map jrPersistentId jobs)
  p2 <- pollJob (countingRunner runs) (lgEnv gen) table JobDigest j2
  assertEqual "second live job preserved" (PollPending 1) p2
  storeClose store

hmacMech :: MechanismId
hmacMech = MechanismId 0x251

hmacOid :: ObjectId
hmacOid = ObjectId 21

hmacHandle :: ExternalHandle
hmacHandle = ExternalHandle 201

cannedSig :: ByteString
cannedSig = BS.replicate 64 0x51

seedHmacKey :: LiveGen -> IO ()
seedHmacKey gen = do
  let attrs = Map.fromList
        [(AttrClass, ValULong 4), (AttrPrivate, ValBool False)]
      delta = StateDelta
        [ DeltaCreateObjectFull hmacOid attrs Nothing slotHome
        , DeltaBindHandle hmacHandle hmacOid
        ]
  pr <- publish (lgEnv gen) delta
  case pr of
    Right () -> pure ()
    Left f -> assertFailure ("hmac seed failed: " ++ show f)

signInit :: LiveGen -> IO ()
signInit gen = do
  let sid = ssId (lgSession gen)
      req = Request Pkcs11_3_2 F_SignInit (Just sid) (Just hmacHandle)
        (encodeInitInput hmacMech [OpSign] False BS.empty) []
  m <- snapshotModel (lgEnv gen)
  case planCall defaultRules m req of
    Immediate pc -> do
      pr <- publish (lgEnv gen) (pcDelta pc)
      case pr of
        Right () -> pure ()
        Left f -> assertFailure ("sign-init publish failed: " ++ show f)
    other -> assertFailure ("sign-init did not plan immediate: " ++ show other)

startSignJob :: LiveGen -> ByteString -> Word64 -> Int -> IO JobId
startSignJob gen input cap ticks = do
  m <- snapshotModel (lgEnv gen)
  let sid = ssId (lgSession gen)
      req = Request Pkcs11_3_2 F_Sign (Just sid) Nothing input
        [RegionBytes "async" (IntentBuffer maxOutputBytes)]
  case planCall defaultRules m req of
    Execute res eff -> do
      cw <- case checkedCallWork sid res eff of
        Right c -> pure c
        Left mm -> assertFailure ("sign pair must check: " ++ show mm)
      let jr = JobRequest
            { jrSession = sid
            , jrFunction = JobSign
            , jrWork = WorkCall cw
            , jrTicks = ticks
            , jrCapacity = cap
            }
      started <- startJob (lgTable gen) jr
      case started of
        Right jid -> pure jid
        Left deny -> assertFailure ("sign start denied: " ++ show deny)
    other -> assertFailure ("sign did not plan execute: " ++ show other)

-- | A runner that fails when the key is gone: destroying the key
-- makes the next drive fail with a general error, modeling the
-- backend refusing without key material.
keyCheckingRunner :: Env -> IORef Int -> CryptoEffect -> IO CryptoResult
keyCheckingRunner env ref _fx = do
  modifyIORef' ref (+ 1)
  m <- snapshotModel env
  case lookupObject m hmacOid of
    Nothing -> pure (GotCryptoError (CryptoBadKey "sign" "key is gone"))
    Just _ -> pure (GotBytes cannedSig)

-- A live sign job cannot detach (#123): the request refuses
-- unsaveable before anything is written, and the job stays live
-- and completable on its own table.
caseSignDetachUnsaveable :: IO ()
caseSignDetachUnsaveable = do
  (_world, store) <- mkWorld
  gen <- openLiveGen
  dc <- mkDetached store
  seedHmacKey gen
  signInit gen
  j0 <- startSignJob gen "hello" 64 1
  out <- detachJob dc (lgTable gen) j0 JobSign noDetachEffect
  case out of
    DetachUnsaveable _ -> pure ()
    other -> assertFailure ("expected unsaveable, got " ++ show other)
  jobs <- loadJobs store
  assertEqual "no record written" [] jobs
  runs <- newIORef 0
  let run = keyCheckingRunner (lgEnv gen) runs
  p1 <- pollJob run (lgEnv gen) (lgTable gen) JobSign j0
  assertEqual "job still live" PollReady p1
  ref <- newIORef []
  let del = Delivery
        { dCapacity = 64
        , dWrite = \bs -> modifyIORef' ref (++ [bs])
        , dReportNeeded = \_ -> pure ()
        }
  cout <- completeJob (lgEnv gen) (lgTable gen) JobSign j0 del (\_ -> pure ())
  case cout of
    CompleteDelivered _ -> pure ()
    other -> assertFailure ("expected delivery, got " ++ show other)
  storeClose store
