{- | Detached jobs: GetID (detach) + Join (rejoin) over the
attached table and the durable store.

The detach lease ('beginDetach' / 'commitDetachRevoke' /
'abortDetach'), GetID durability-before-success plus
revocation-before-success, and failure-preserves-attachment.
-}
{-# LANGUAGE OverloadedStrings #-}
module DetachedSpec (spec) where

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
import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import Data.IORef (IORef, atomicModifyIORef', newIORef, modifyIORef', readIORef, writeIORef)
import Data.List (nub, sort)
import qualified Data.Map.Strict as Map
import Data.Word (Word64)
import System.Timeout (timeout)
import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (assertEqual, assertFailure, testCase)

import OwnershipCounters (assertZero, counted)
import StormBudget (stormScaleBudget)
import Haskoki.Attribute (AttributeType (..), AttributeValue (..))
import Haskoki.Operation (CryptoEffect (..), CryptoError (..), CryptoResult (..))
import Haskoki.Model (Model (..), SessionState (..), lookupObject, lookupSession, lookupTokenAuth)
import Haskoki.Operation.Codec (encodeInitInput)
import Haskoki.CallWork (checkedCallWork)
import Haskoki.Outcome
  ( DeltaOp (..)
  , EffectRequest (..)
  , EngineResult (..)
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
  ( AsyncTable
  , AsyncWork (..)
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
  , enableAsyncSession
  , isAsyncSession
  , leaseSnapshot
  , jobSnapshotFunction
  , jobSnapshotTicks
  , newAsyncTable
  , pollJob
  , snapshotJob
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
  , openDetached
  , pollJoined
  , retireLiveTable
  , retireLiveTableFor
  , setJoinTestHook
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
  , StoreMark (..)
  , StoreStats (..)
  , TokenRecord (..)
  , defaultLimits
  , emptyDelta
  , encodeHexWord64
  , jobIdCounterKey
  , markCensus
  , noFaults
  , scriptedFaults
  )
import Haskoki.Runtime.Storage.Memory
  ( MemoryWorld
  , newMemoryWorld
  , openMemoryStore
  , openMemoryStoreWith
  )
import Haskoki.Session
  ( ActiveLogin (..)
  , SessionLogin (..)
  , TokenAuth (..)
  , tokenAuthNew
  )
import Haskoki.Transition (finishEffect, planCall)
import Haskoki.Types
  ( EngineResourceId (..)
  , ExternalHandle (..)
  , Generation (..)
  , JobId (..)
  , ObjectId (..)
  , Outcome (..)
  , Pkcs11Version (..)
  , ReturnCode (..)
  , SessionId (..)
  , SlotId (..)
  , TokenId (..)
  )

spec :: TestTree
spec = testGroup "Detached jobs"
  [ testCase "FIRST: detach pending digest is durable and revoked" (counted "m5-detached-jobs" "first-detach-pending-digest-is-durable-and-revoked" caseFirstDetach)
  , testCase "detach carries the submit-time live effect" (counted "m5-detached-jobs" "detach-carries-the-submit-time-live-effect" caseDetachEffect)
  , testCase "detach lease abort preserves the live job" (counted "m5-detached-jobs" "detach-lease-abort-preserves-the-live-job" caseLeaseAbort)
  , testCase "detach lease revoke removes exactly one job" (counted "m5-detached-jobs" "detach-lease-revoke-removes-exactly-one-job" caseLeaseRevoke)
  , testCase "detach refusals preserve state" (counted "m5-detached-jobs" "detach-refusals-preserve-state" caseDetachRefusals)
  , testCase "detach store failure preserves the live attachment" (counted "m5-detached-jobs" "detach-store-failure-preserves-the-live-attachment" caseDetachStoreFailure)
  , testCase "seeded start validates like start" (counted "m5-detached-jobs" "seeded-start-validates-like-start" caseSeededValidates)
  , testCase "rejoin delivers exactly once after restart" (counted "m5-detached-jobs" "rejoin-delivers-exactly-once-after-restart" caseRejoinHappy)
  , testCase "detach ready: join delivers without re-running" (counted "m5-detached-jobs" "detach-ready-join-delivers-without-re-running" caseRejoinReady)
  , testCase "wrong-function join rejected; job intact" (counted "m5-detached-jobs" "wrong-function-join-rejected-job-intact" caseJoinWrongFunction)
  , testCase "undersized join leaves the durable job intact" (counted "m5-detached-jobs" "undersized-join-leaves-the-durable-job-intact" caseJoinShort)
  , testCase "pending digest sizes against its output width" (counted "m5-detached-jobs" "pending-digest-sizes-against-its-output-width" caseJoinActualCapacity)
  , testCase "HASKOKI-JOIN-FIRST-WINS: competing join refused" (counted "m5-detached-jobs" "haskoki-join-first-wins-competing-join-refused" caseJoinFirstWins)
  , testCase "delivered jobs never rejoin" (counted "m5-detached-jobs" "delivered-jobs-never-rejoin" caseJoinAfterDelivered)
  , testCase "canceled joins stay canceled" (counted "m5-detached-jobs" "canceled-joins-stay-canceled" caseJoinAfterCancel)
  , testCase "token reset kills old ids" (counted "m5-detached-jobs" "token-reset-kills-old-ids" caseJoinStaleGeneration)
  , testCase "unknown recipe version rejected" (counted "m5-detached-jobs" "unknown-recipe-version-rejected" caseJoinUnknownVersion)
  , testCase "join validates session and capacity" (counted "m5-detached-jobs" "join-validates-session-and-capacity" caseJoinSessionCapacity)
  , testCase "fresh sessions join a pending digest" (counted "m5-detached-jobs" "fresh-sessions-join-a-pending-digest" caseJoinFreshSession)
  , testCase "mismatched init refuses the join" (counted "m5-detached-jobs" "mismatched-init-refuses-the-join" caseJoinMismatchedInit)
  , testCase "auth: logged-in token rejects a public join" (counted "m5-detached-jobs" "auth-logged-in-token-rejects-a-public-join" caseJoinAuthRequired)
  , testCase "opaque native work is unsaveable; attachment kept" (counted "m5-detached-jobs" "opaque-native-work-is-unsaveable-attachment-kept" caseOpaqueUnsaveable)
  , testCase "retireLiveTable cancels active attachments" (counted "m5-detached-jobs" "retirelivetable-cancels-active-attachments" caseRetireCancels)
  , testCase "ambiguous commit reconciles present: durable wins" (counted "m5-detached-jobs" "ambiguous-commit-reconciles-present-durable-wins" caseAmbiguousPresent)
  , testCase "ambiguous insertion reconciles present at the detach layer" (counted "m5-detached-jobs" "ambiguous-insertion-reconciles-present-at-the-detach-layer" caseAmbiguousInsertPresent)
  , testCase "ambiguous commit reconciles absent: kept live" (counted "m5-detached-jobs" "ambiguous-commit-reconciles-absent-kept-live" caseAmbiguousAbsent)
  , testCase "simultaneous two-session joins admit exactly one" (counted "m5-detached-jobs" "simultaneous-two-session-joins-admit-exactly-one" caseJoinRaceTwoSessions)
  , testCase "colliding job zero resolves per table" (counted "m5-detached-jobs" "colliding-job-zero-resolves-per-table" caseJoinRaceTwoTables)
  , testCase "scoped retire closes one table, keeps the other" (counted "m5-detached-jobs" "scoped-retire-closes-one-table-keeps-the-other" caseRetireScopedKeepsOther)
  , testCase "start refusal rolls the claim back" (counted "m5-detached-jobs" "start-refusal-rolls-the-claim-back" caseJoinStartRefusalRollsBack)
  , testCase "interruption after start retires the fresh job" (counted "m5-detached-jobs" "interruption-after-start-retires-the-fresh-job" caseJoinInterruptionRollsBack)
  , testCase "two contexts on one store mint distinct ids" (counted "m5-detached-jobs" "two-contexts-on-one-store-mint-distinct-ids" caseTwoContextsDistinctIds)
  , testCase "two tokens share the store-wide counter" (counted "m5-detached-jobs" "two-tokens-share-the-store-wide-counter" caseTwoTokensStoreWideCounter)
  , testCase "stale pre-reset id never names new work" (counted "m5-detached-jobs" "stale-pre-reset-id-never-names-new-work" caseStaleIdNeverReused)
  , testCase "failed insertion burns its id, never reuses it" (counted "m5-detached-jobs" "failed-insertion-burns-its-id-never-reuses-it" caseFailedInsertBurnsId)
  , testCase "token mismatch refuses before replan" (counted "m5-detached-jobs" "token-mismatch-refuses-before-replan" caseTokenMismatchBeforeReplan)
  , testCase "terminal foreign record is unknown, never healed" (counted "m5-detached-jobs" "terminal-foreign-record-is-unknown-never-healed" caseTokenMismatchTerminalUnknown)
  , testCase "retire rolls a racing claim back; the join cannot commit" (counted "m5-detached-jobs" "retire-rolls-a-racing-claim-back-the-join-cannot-commit" caseRetireRollsBackClaim)
  , testCase "retired table refuses a late claim; siblings keep joining" (counted "m5-detached-jobs" "retired-table-refuses-a-late-claim-siblings-keep-joining" caseRetiredTableRefusesLateClaim)
  , testCase "two contexts: second join of a queued id is refused" (counted "m5-detached-jobs" "two-contexts-second-join-of-a-queued-id-is-refused" caseTwoContextsQueuedRefused)
  , testCase "two contexts: second join of a ready id is refused" (counted "m5-detached-jobs" "two-contexts-second-join-of-a-ready-id-is-refused" caseTwoContextsReadyRefused)
  , testCase "two contexts: a parked transfer refuses the other context" (counted "m5-detached-jobs" "two-contexts-a-parked-transfer-refuses-the-other-context" caseTwoContextsParkedTransfer)
  , testCase "two contexts: simultaneous joins admit exactly one" (counted "m5-detached-jobs" "two-contexts-simultaneous-joins-admit-exactly-one" caseTwoContextsJoinRace)
  , testCase "loser cannot retire or cancel the winner" (counted "m5-detached-jobs" "loser-cannot-retire-or-cancel-the-winner" caseLoserCannotRetireOrCancel)
  , testCase "failed cancel mark holds the claim for the retry" (counted "m5-detached-jobs" "failed-cancel-mark-holds-the-claim-for-the-retry" caseFailedCancelHoldsClaim)
  , testCase "poll after a failed cancel holds the claim" (counted "m5-detached-jobs" "poll-after-a-failed-cancel-holds-the-claim" casePollAfterFailedCancelHoldsClaim)
  , testCase "complete after a failed cancel holds the claim" (counted "m5-detached-jobs" "complete-after-a-failed-cancel-holds-the-claim" caseCompleteAfterFailedCancelHoldsClaim)
  , testCase "a lookup failure holds a canceled claim" (counted "m5-detached-jobs" "a-lookup-failure-holds-a-canceled-claim" caseLookupFailureHoldsCanceledClaim)
  , testCase "a lookup failure releases a delivered claim" (counted "m5-detached-jobs" "a-lookup-failure-releases-a-delivered-claim" caseLookupFailureReleasesDeliveredClaim)
  , testCase "a same-table join holds a canceled claim" (counted "m5-detached-jobs" "a-same-table-join-holds-a-canceled-claim" caseSameTableJoinHoldsCanceledClaim)
  , testCase "retries re-drive a cancel past eviction" (counted "m5-detached-jobs" "retries-re-drive-a-cancel-past-eviction" caseRetryRedrivesCancelPastEviction)
  , testCase "get-id refuses while a cancel is outstanding" (counted "m5-detached-jobs" "get-id-refuses-while-a-cancel-is-outstanding" caseGetIdRefusesWhileCancelOutstanding)
  , testCase "a retry observes a join-settled cancel" (counted "m5-detached-jobs" "a-retry-observes-a-join-settled-cancel" caseRetryObservesJoinSettledCancel)
  , testCase "a wrong selector marks nothing past eviction" (counted "m5-detached-jobs" "a-wrong-selector-marks-nothing-past-eviction" caseWrongSelectorMarksNothingPastEviction)
  , testCase "a wrong selector refuses past reset" (counted "m5-detached-jobs" "a-wrong-selector-refuses-past-reset" caseWrongSelectorRefusesPastReset)
  , testCase "get-id resolves past eviction" (counted "m5-detached-jobs" "get-id-resolves-past-eviction" caseGetIdResolvesPastEviction)
  , testCase "a settled cancel reuses its verdict" (counted "m5-detached-jobs" "a-settled-cancel-reuses-its-verdict" caseSettledCancelReusesVerdict)
  , testCase "a failed retire leaves its row adoptable" (counted "m5-detached-jobs" "a-failed-retire-leaves-its-row-adoptable" caseFailedRetireAdoptable)
  , testCase "settled-cancel detection reads the claim" (counted "m5-detached-jobs" "settled-cancel-detection-reads-the-claim" caseSettledCancelDetection)
  , testCase "retired unserved table refuses a late claim through its context" (counted "m5-detached-jobs" "retired-unserved-table-refuses-a-late-claim-through-its-context" caseRetiredUnservedRefuses)
  , testCase "retire racing a pre-claim join refuses the join" (counted "m5-detached-jobs" "retire-racing-a-pre-claim-join-refuses-the-join" caseRetireRacesPreClaimJoin)
  , testCase "opaque marks are keyed by table and job" (counted "m5-detached-jobs" "opaque-marks-are-keyed-by-table-and-job" caseOpaqueKeyedByTable)
  , testCase "retiring one table leaves another table's opaque marks" (counted "m5-detached-jobs" "retiring-one-table-leaves-another-table-s-opaque-marks" caseOpaqueRetireKeepsOther)
  , testCase "opaque marks are shared across contexts on one store" (counted "m5-detached-jobs" "opaque-marks-are-shared-across-contexts-on-one-store" caseOpaqueSharedAcrossContexts)
  , testCase "a marked terminal job answers DetachAlready" (counted "m5-detached-jobs" "a-marked-terminal-job-answers-detachalready" caseOpaqueTerminalAlready)
  , testCase "a cancelled parked claim frees the id for the other context" (counted "m5-detached-jobs" "a-cancelled-parked-claim-frees-the-id-for-the-other-context" caseCancelledClaimFreesId)
  , testCase "a non-owner scoped retire spares the owner's claim and active" (counted "m5-detached-jobs" "a-non-owner-scoped-retire-spares-the-owner-s-claim-and-active" caseNonOwnerRetireSparesOwner)
  , testCase "another token's context cannot join or retire this token's id" (counted "m5-detached-jobs" "another-token-s-context-cannot-join-or-retire-this-token-s-id" caseCrossTokenIsolated)
  , testCase "retire all, reopen: canceled stay canceled, an idle id joins once" (counted "m5-detached-jobs" "retire-all-reopen-canceled-stay-canceled-an-idle-id-joins-once" caseReopenAfterRetire)
  , testCase "job-id exhaustion refuses detach and keeps the live job" (counted "m5-detached-jobs" "job-id-exhaustion-refuses-detach-and-keeps-the-live-job" caseIdExhaustion)
  , testCase "an opaque mark raced into a detach does not outlive its success" (counted "m5-detached-jobs" "an-opaque-mark-raced-into-a-detach-does-not-outlive-its-success" caseOpaqueClearedAfterDetach)
  , testCase "retiring every owner of a never-joined table leaves no marks" (counted "m5-detached-jobs" "retiring-every-owner-of-a-never-joined-table-leaves-no-marks" caseRetireAllOwnersLeavesNoMarks)
  , testCase "a detach never resets a raced cross-context join to idle" (counted "m5-detached-jobs" "a-detach-never-resets-a-raced-cross-context-join-to-idle" caseDetachKeepsRacedJoin)
  , testCase "two contexts: the claim refuses a join parked past the gate" (counted "m5-detached-jobs" "two-contexts-the-claim-refuses-a-join-parked-past-the-gate" caseTwoContextsClaimAfterGate)
  , testCase "joined poll failure resolves failed durably" (counted "m5-detached-jobs" "joined-poll-failure-resolves-failed-durably" caseJoinedPollFailed)
  , testCase "joined cancel observed via complete resolves canceled" (counted "m5-detached-jobs" "joined-cancel-observed-via-complete-resolves-canceled" caseJoinedCompleteCanceled)
  , testCase "sign detach refuses unsaveable with the job intact" (counted "m5-detached-jobs" "sign-detach-refuses-unsaveable-with-the-job-intact" caseSignDetachUnsaveable)
  , testCase "re-detach retires the superseded id" (counted "m5-detached-jobs" "re-detach-retires-the-superseded-id" caseRedetachRetires)
  , testCase "ambiguous re-detach reconciles present and retires" (counted "m5-detached-jobs" "ambiguous-re-detach-reconciles-present-and-retires" caseRedetachAmbiguousPresent)
  , testCase "refused re-detach commit preserves the live job" (counted "m5-detached-jobs" "refused-re-detach-commit-preserves-the-live-job" caseRedetachCommitRefused)
  , testCase "superseded load failure burns no id" (counted "m5-detached-jobs" "superseded-load-failure-burns-no-id" caseSupersededLoadBurnsNoId)
  , testCase "joined poll of a terminal job marks the observed fate" (counted "m5-detached-jobs" "joined-poll-of-a-terminal-job-marks-the-observed-fate" caseJoinedPollTerminalMarks)
  ]

tokHome :: TokenId
tokHome = TokenId 1

slotHome :: SlotId
slotHome = SlotId 0

sha256Mech :: MechanismId
sha256Mech = MechanismId 0x250

sha512Mech :: MechanismId
sha512Mech = MechanismId 0x270

cannedDigest :: ByteString
cannedDigest = BS.replicate 32 0xD1

countingRunner :: IORef Int -> CryptoEffect -> IO CryptoResult
countingRunner ref _fx = do
  modifyIORef' ref (+ 1)
  pure (GotBytes cannedDigest)

-- | A live provider generation: initialized env, seated token, one open
-- session with digest initialized, one async-enabled table.
data LiveGen = LiveGen
  { lgEnv :: !Env
  , lgTable :: !AsyncTable
  , lgSession :: !SessionState
  }

openLiveGen :: IO LiveGen
openLiveGen = openLiveGenCap 8

openLiveGenCap :: Int -> IO LiveGen
openLiveGenCap cap = do
  env <- newEnv defaultRules
  ini <- initialize env defaultInitArgs
  case ini of
    OutcomeOk () -> pure ()
    OutcomeErr c -> assertFailure ("init failed: " ++ show c)
  seatToken env slotHome >>= assertEqual "seat ok" (Right ())
  m0 <- snapshotModel env
  let sid = SessionId (mNextSession m0)
      openReq = Request Pkcs11_3_2 F_OpenSession Nothing Nothing "slot=0,rw" []
  case planCall defaultRules m0 openReq of
    Immediate pc -> do
      pr <- publish env (pcDelta pc)
      case pr of
        Right () -> pure ()
        Left f -> assertFailure ("open publish failed: " ++ show f)
    other -> assertFailure ("open did not plan immediate: " ++ show other)
  m1 <- snapshotModel env
  st <- case lookupSession m1 sid of
    Just s -> pure s
    Nothing -> assertFailure "seed session missing"
  let initReq = Request Pkcs11_3_2 F_DigestInit (Just sid) Nothing
        (encodeInitInput sha256Mech [] False BS.empty) []
  m2 <- snapshotModel env
  case planCall defaultRules m2 initReq of
    Execute res (EffectCrypto _) -> do
      m3 <- snapshotModel env
      case finishEffect defaultRules m3 res
          (EngineOkResource (EngineResourceId 21)) of
        Left rej -> assertFailure ("digest-init finish rejected: " ++ show rej)
        Right pc -> do
          pr <- publish env (pcDelta pc)
          case pr of
            Right () -> pure ()
            Left f -> assertFailure ("digest-init publish failed: " ++ show f)
    other -> assertFailure ("digest-init did not plan execute: " ++ show other)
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

-- | A memory world with the home token record seated (generation 0).
mkWorld :: IO (MemoryWorld, Store)
mkWorld = do
  world <- newMemoryWorld
  eStore <- openMemoryStore world
  store <- case eStore of
    Right s -> pure s
    Left err -> assertFailure ("world open failed: " ++ show err)
  let tok = TokenRecord
        { trId = tokHome
        , trSlot = slotHome
        , trGeneration = Generation 0
        , trLabel = "detach-test"
        , trAuth = tokenAuthNew
        }
  res <- storeCommit store emptyDelta { sdPutTokens = [tok] }
  case res of
    Committed -> pure (world, store)
    other -> assertFailure ("token seat failed: " ++ show other)

mkDetached :: Store -> IO DetachCtx
mkDetached store = do
  eDc <- openDetached store tokHome
  case eDc of
    Right dc -> pure dc
    Left err -> assertFailure ("openDetached failed: " ++ show err)

loadJobs :: Store -> IO [JobRecord]
loadJobs store = do
  eJobs <- storeLoadJobs store
  case eJobs of
    Right jobs -> pure jobs
    Left err -> assertFailure ("loadJobs failed: " ++ show err)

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
  let sid = ssId st
      initReq = Request Pkcs11_3_2 F_DigestInit (Just sid) Nothing
        (encodeInitInput mech [] False BS.empty) []
  m3 <- snapshotModel (lgEnv gen)
  case planCall defaultRules m3 initReq of
    Execute res (EffectCrypto _) -> do
      m4 <- snapshotModel (lgEnv gen)
      case finishEffect defaultRules m4 res
          (EngineOkResource (EngineResourceId 22)) of
        Left rej -> assertFailure ("second digest-init finish rejected: " ++ show rej)
        Right pc -> do
          pr <- publish (lgEnv gen) (pcDelta pc)
          case pr of
            Right () -> pure ()
            Left f -> assertFailure ("second digest-init publish failed: " ++ show f)
    other -> assertFailure ("second digest-init did not plan execute: " ++ show other)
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

assertBool :: String -> Bool -> IO ()
assertBool _ True = pure ()
assertBool msg False = assertFailure msg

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

-- | Reopen a memory world: close the old handle, open a fresh one
-- over the same durable state (the in-process restart).
reopenWorld :: MemoryWorld -> Store -> IO Store
reopenWorld world old = do
  storeClose old
  eStore <- openMemoryStore world
  case eStore of
    Right s -> pure s
    Left err -> assertFailure ("world reopen failed: " ++ show err)

-- | Captured delivery writes.
newCapture :: IO (Delivery, IORef [ByteString])
newCapture = do
  ref <- newIORef []
  pure (Delivery
    { dCapacity = 32
    , dWrite = \bs -> modifyIORef' ref (++ [bs])
    , dReportNeeded = \_ -> pure ()
    }, ref)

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
        , jqFunction = JobDigest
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
        , jqFunction = JobDigest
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
        , jqFunction = JobDigest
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
        , jqFunction = JobDigest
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
    , jqFunction = JobDigest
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
    , jqFunction = JobDigest
    , jqSession = ssId (lgSession gen)
    , jqCapacity = 32
    }
  assertEqual "terminal foreign record unknown" JoinUnknown out
  av <- inspectAttachment dc 42
  assertEqual "no cross-bucket heal" Nothing av
  jobs <- loadJobs store
  assertEqual "record intact" 1 (length jobs)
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
    (JoinRequest pid JobDigest sidB 32)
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
