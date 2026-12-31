{- | Commit-protocol battery: every backend runs every case here.
-}
{-# LANGUAGE OverloadedStrings #-}
module Commit.Protocol
  ( protocolCases
  ) where

import Control.Concurrent
  ( MVar
  , ThreadId
  , forkFinally
  , killThread
  , newEmptyMVar
  , putMVar
  , readMVar
  , takeMVar
  , throwTo
  )
import Control.Exception
  ( AsyncException (..)
  , MaskingState (..)
  , SomeException
  , finally
  , fromException
  , getMaskingState
  )
import Data.List (sortOn)
import System.IO (hPutStrLn, stderr)
import System.Timeout (timeout)
import Test.Tasty (TestTree)
import Test.Tasty.HUnit (assertBool, assertEqual, assertFailure, testCase)

import Haskoki.Model (Model (..), lookupObject)
import Haskoki.Outcome (StateDelta (..))
import Haskoki.Runtime.Storage
  ( CommitResult (..)
  , CredentialRecord (..)
  , FaultPoint (..)
  , JobRecord (..)
  , ObjectRecord (..)
  , PublicationAdvice (..)
  , Reconcile (..)
  , Store (..)
  , StoreDelta (..)
  , StoreError (..)
  , StoreStats (..)
  , TokenRecord (..)
  , decidePublication
  , defaultLimits
  , emptyDelta
  , encodeHexWord64
  , jobIdCounterKey
  , noFaults
  , objectToRecord
  , reconcileReload
  , scriptedFaults
  , withMaskHook
  , withResultHook
  )
import Haskoki.Session (TokenAuth (..))
import Haskoki.Transition (publishDelta)
import Haskoki.Types
  ( Generation (..)
  , ObjectId (..)
  , TokenId (..)
  )
import StoreSpec (demoJobPending, demoJobResult, expectJust, expectRight, seedStore)
import Commit.Fixtures

-- | The protocol cases every backend runs.
protocolCases :: ((OpenWith -> IO ()) -> IO ()) -> [TestTree]
protocolCases withIdentity =
  [ testCase "pre-commit failure rolls back, unpublished" $
      withIdentity testPreCommitRollback
  , testCase "ambiguous commit verifies via reload, never reissues" $
      withIdentity testAmbiguousVerifies
  , testCase "ambiguous plus verify failure quarantines until reload" $
      withIdentity testAmbiguousUnknown
  , testCase "post-commit failure quarantines a committed token" $
      withIdentity testPostCommitQuarantine
  , testCase "commit regions run masked" $
      withIdentity testCommitMasking
  , testCase "kill after commit result is observed, commit survives" $
      withIdentity testCommitInterruption
  , testCase "ordinary completion fails the cancellation assertion" $
      withIdentity testCompletionControl
  , testCase "injected full disk is a clean error" $
      withIdentity testFullDisk
  , testCase "reset respects quarantine" $
      withIdentity testResetQuarantine
  , testCase "ambiguous token refresh preserves children" $
      withIdentity testAmbiguousTokenRefresh
  , testCase "ambiguous reservation reconciles present" $
      withIdentity testReserveAmbiguousPresent
  , testCase "ambiguous reservation with failed verification quarantines and fails" $
      withIdentity testReserveAmbiguousUnknown
  , testCase "reservation honors pre-commit and capacity faults" $
      withIdentity testReserveFaults
  , testCase "failed job insert leaves a gap, never a reuse" $
      withIdentity testReserveInsertGap
  , testCase "ambiguous delete with stale counter reconciles committed" $
      withIdentity testAmbiguousDeleteStaleCounter
  , testCase "unapplied delete with stale counter stays not committed" $
      withIdentity testUnappliedDeleteStaleCounter
  , testCase "ambiguous duplicate meta reconciles committed" $
      withIdentity testAmbiguousDuplicateMeta
  , testCase "auth-only pre-commit failure keeps live and persisted counters" $
      withIdentity testAuthPreCommit
  , testCase "auth-only ambiguous commit lands once, never replays" $
      withIdentity testAuthAmbiguous
  , testCase "auth-only ambiguous plus verify failure resolves on reload" $
      withIdentity testAuthAmbiguousUnknown
  , testCase "auth-only post-commit failure quarantines until reload, reopen clean" $
      withIdentity testAuthPostCommit
  , testCase "credential pre-commit failure keeps persisted rows" $
      withIdentity testCredentialPreCommit
  , testCase "credential post-commit failure quarantines until reload" $
      withIdentity testCredentialPostCommit
  , testCase "quarantined token refuses credential writes" $
      withIdentity testCredentialQuarantine
  ]

-- ---------------------------------------------------------------------------
-- Protocol cases
-- ---------------------------------------------------------------------------

-- | Pre-commit injection: nothing durable changes, the model does
-- not publish, and no commit is counted.
testPreCommitRollback :: OpenWith -> IO ()
testPreCommitRollback openWith = do
  eClean <- openWith defaultLimits noFaults
  sClean <- either (assertFailure . show) pure eClean
  (tok, recs) <- seedStore sClean
  storeClose sClean
  inj <- scriptedFaults [FaultBeforeCommit]
  eFaulty <- openWith defaultLimits inj
  sFaulty <- either (assertFailure . show) pure eFaulty
  (mBefore, sdelta, mdelta, oid) <- planObject sFaulty (trId tok)
  result <- storeCommit sFaulty sdelta
  case result of
    NotCommitted _ -> pure ()
    other -> assertFailure ("expected NotCommitted, got: " ++ show other)
  mFinal <- publishOn result mBefore mdelta
  assertBool "model unpublished" (lookupObject mFinal oid == Nothing)
  eLoaded <- storeLoadTokens sFaulty
  loaded <- either (assertFailure . show) pure eLoaded
  assertEqual "durable unpublished" 2 (countObjects loaded)
  assertEqual "seed records intact" recs (concatMap snd loaded)
  stats <- storeStats sFaulty
  assertEqual "no commit counted" 0 (ssCommits stats)
  storeClose sFaulty

-- | Ambiguous injection: the commit lands exactly once and a
-- verification reload confirms it; nothing is ever reissued.
testAmbiguousVerifies :: OpenWith -> IO ()
testAmbiguousVerifies openWith = do
  eClean <- openWith defaultLimits noFaults
  sClean <- either (assertFailure . show) pure eClean
  (tok, _) <- seedStore sClean
  storeClose sClean
  inj <- scriptedFaults [FaultAmbiguousCommit]
  eFaulty <- openWith defaultLimits inj
  sFaulty <- either (assertFailure . show) pure eFaulty
  (mBefore, sdelta, mdelta, oid) <- planObject sFaulty (trId tok)
  result <- storeCommit sFaulty sdelta
  assertEqual "ambiguous resolves committed" Committed result
  mFinal <- publishOn result mBefore mdelta
  stats <- storeStats sFaulty
  assertEqual "exactly one durable commit" 1 (ssCommits stats)
  assertEqual "exactly one verification reload" 1 (ssVerifyReloads stats)
  eLoaded <- storeLoadTokens sFaulty
  loaded <- either (assertFailure . show) pure eLoaded
  assertEqual "durable shows the object" 3 (countObjects loaded)
  assertBool "model published" (lookupObject mFinal oid /= Nothing)
  assertBool "model and durable agree" (objectPresent oid loaded)
  storeClose sFaulty

-- | Ambiguous plus verification failure: 'CommitUnknown', the token
-- quarantines (commits touching it refuse), and an authoritative
-- reload clears the quarantine and reconciles publication.
testAmbiguousUnknown :: OpenWith -> IO ()
testAmbiguousUnknown openWith = do
  eClean <- openWith defaultLimits noFaults
  sClean <- either (assertFailure . show) pure eClean
  (tok, _) <- seedStore sClean
  storeClose sClean
  inj <- scriptedFaults [FaultAmbiguousCommit, FaultVerifyReload]
  eFaulty <- openWith defaultLimits inj
  sFaulty <- either (assertFailure . show) pure eFaulty
  (mBefore, sdelta, mdelta, oid) <- planObject sFaulty (trId tok)
  result <- storeCommit sFaulty sdelta
  case result of
    CommitUnknown _ -> pure ()
    other -> assertFailure ("expected CommitUnknown, got: " ++ show other)
  assertEqual "unknown reloads first" ReloadFirst (decidePublication result)
  mHeld <- publishOn result mBefore mdelta
  assertBool "model held back" (lookupObject mHeld oid == Nothing)
  quarantined <- storeQuarantined sFaulty
  assertEqual "token quarantined" [trId tok] (map fst quarantined)
  -- Commits touching the quarantined token refuse without effect.
  (mBefore2, sdelta2, _, _) <- planObject sFaulty (trId tok)
  _ <- pure mBefore2
  refused <- storeCommit sFaulty sdelta2
  case refused of
    NotCommitted (StoreQuarantined tid _) -> assertEqual "quarantined token" (trId tok) tid
    other -> assertFailure ("expected quarantine refusal, got: " ++ show other)
  -- Authoritative reload resolves: the injected commit had landed,
  -- so reconciliation now publishes.
  eReload <- storeReload sFaulty
  _ <- either (assertFailure . show) pure eReload
  quarantinedAfter <- storeQuarantined sFaulty
  assertEqual "quarantine cleared" [] quarantinedAfter
  eLoaded <- storeLoadTokens sFaulty
  loaded <- either (assertFailure . show) pure eLoaded
  assertEqual "reload reconciles present" ReconciledPresent (reconcileReload sdelta loaded)
  mFinal <- expectRight "late publish" (publishDelta mBefore mdelta)
  _ <- pure mFinal
  stats <- storeStats sFaulty
  assertEqual "one verification attempted" 1 (ssVerifyReloads stats)
  assertBool "quarantine counted" (ssQuarantines stats >= 1)
  storeClose sFaulty

-- | Post-commit injection: durable truth is 'Committed' but the
-- token quarantines until an authoritative reload resolves it.
testPostCommitQuarantine :: OpenWith -> IO ()
testPostCommitQuarantine openWith = do
  eClean <- openWith defaultLimits noFaults
  sClean <- either (assertFailure . show) pure eClean
  (tok, _) <- seedStore sClean
  storeClose sClean
  inj <- scriptedFaults [FaultAfterCommit]
  eFaulty <- openWith defaultLimits inj
  sFaulty <- either (assertFailure . show) pure eFaulty
  (mBefore, sdelta, mdelta, oid) <- planObject sFaulty (trId tok)
  result <- storeCommit sFaulty sdelta
  assertEqual "post-commit failure still committed" Committed result
  quarantined <- storeQuarantined sFaulty
  assertEqual "token quarantined" [trId tok] (map fst quarantined)
  -- The runtime publishes on Committed, but must not serve the
  -- quarantined token until reload resolves it.
  mFinal <- publishOn result mBefore mdelta
  assertBool "model published" (lookupObject mFinal oid /= Nothing)
  eLoaded <- storeLoadTokens sFaulty
  loaded <- either (assertFailure . show) pure eLoaded
  assertBool "durable has the object" (objectPresent oid loaded)
  eReload <- storeReload sFaulty
  _ <- either (assertFailure . show) pure eReload
  quarantinedAfter <- storeQuarantined sFaulty
  assertEqual "reload clears quarantine" [] quarantinedAfter
  -- The store serves the token again.
  (mBefore2, sdelta2, _, oid2) <- planObjectOn (trId tok) mFinal
  _ <- pure (mBefore2, oid2)
  again <- storeCommit sFaulty sdelta2
  assertEqual "commit works after reload" Committed again
  storeClose sFaulty

-- | Seed one durable job on the token for the auth fault cases,
-- so every case pins objects AND jobs intact beside the auth
-- write.
seedAuthJob :: Store -> TokenRecord -> IO ()
seedAuthJob s tok = do
  rJobs <- storeCommit s emptyDelta
    { sdPutJobs = [demoJobPending 10 (trId tok) (trGeneration tok)] }
  assertEqual "job seed" Committed rJobs

-- | Read one token's loaded auth (fails unless exactly one row).
loadedAuth :: Store -> TokenId -> IO TokenAuth
loadedAuth s tid = do
  eLoaded <- storeLoadTokens s
  loaded <- either (assertFailure . show) pure eLoaded
  case [trAuth t | (t, _) <- loaded, trId t == tid] of
    [a] -> pure a
    _ -> assertFailure "token row missing after auth commit"

-- | Auth-only pre-commit injection: the counter write rolls
-- back, live and persisted counters agree on the old value, no
-- commit is counted, and objects plus jobs are intact.
testAuthPreCommit :: OpenWith -> IO ()
testAuthPreCommit openWith = do
  eClean <- openWith defaultLimits noFaults
  sClean <- either (assertFailure . show) pure eClean
  (tok, recs) <- seedStore sClean
  seedAuthJob sClean tok
  storeClose sClean
  inj <- scriptedFaults [FaultBeforeCommit]
  eFaulty <- openWith defaultLimits inj
  sFaulty <- either (assertFailure . show) pure eFaulty
  let bumped = tok { trAuth = (trAuth tok) { taUserAttempts = 1 } }
  result <- storeCommit sFaulty emptyDelta { sdPutTokens = [bumped] }
  case result of
    NotCommitted _ -> pure ()
    other -> assertFailure ("expected NotCommitted, got: " ++ show other)
  auth <- loadedAuth sFaulty (trId tok)
  assertEqual "persisted counters unmoved" (trAuth tok) auth
  eLoaded <- storeLoadTokens sFaulty
  loaded <- either (assertFailure . show) pure eLoaded
  assertEqual "seed records intact" recs (concatMap snd loaded)
  eJobs <- storeLoadJobs sFaulty
  jobs <- either (assertFailure . show) pure eJobs
  assertEqual "job intact" 1 (length jobs)
  stats <- storeStats sFaulty
  assertEqual "no commit counted" 0 (ssCommits stats)
  storeClose sFaulty

-- | Auth-only ambiguous injection: the counter write lands
-- exactly once and the verification reload confirms it; nothing
-- is ever reissued. The loaded counters show the single bump
-- beside intact objects and jobs.
testAuthAmbiguous :: OpenWith -> IO ()
testAuthAmbiguous openWith = do
  eClean <- openWith defaultLimits noFaults
  sClean <- either (assertFailure . show) pure eClean
  (tok, recs) <- seedStore sClean
  seedAuthJob sClean tok
  storeClose sClean
  inj <- scriptedFaults [FaultAmbiguousCommit]
  eFaulty <- openWith defaultLimits inj
  sFaulty <- either (assertFailure . show) pure eFaulty
  let bumped = tok { trAuth = (trAuth tok) { taUserAttempts = 2 } }
  result <- storeCommit sFaulty emptyDelta { sdPutTokens = [bumped] }
  assertEqual "ambiguous auth write resolves committed" Committed result
  stats <- storeStats sFaulty
  assertEqual "exactly one durable commit" 1 (ssCommits stats)
  assertEqual "exactly one verification reload" 1 (ssVerifyReloads stats)
  auth <- loadedAuth sFaulty (trId tok)
  assertEqual "single bump durable" 2 (taUserAttempts auth)
  eLoaded <- storeLoadTokens sFaulty
  loaded <- either (assertFailure . show) pure eLoaded
  assertEqual "seed records intact" recs (concatMap snd loaded)
  eJobs <- storeLoadJobs sFaulty
  jobs <- either (assertFailure . show) pure eJobs
  assertEqual "job intact" 1 (length jobs)
  storeClose sFaulty

-- | Auth-only ambiguous plus verification failure:
-- 'CommitUnknown', the token quarantines, and an authoritative
-- reload clears the quarantine and reconciles the auth write
-- present. A fresh handle then reopens clean ('during reopen'):
-- no quarantine, durable counters in place, login never
-- restored.
testAuthAmbiguousUnknown :: OpenWith -> IO ()
testAuthAmbiguousUnknown openWith = do
  eClean <- openWith defaultLimits noFaults
  sClean <- either (assertFailure . show) pure eClean
  (tok, recs) <- seedStore sClean
  seedAuthJob sClean tok
  storeClose sClean
  inj <- scriptedFaults [FaultAmbiguousCommit, FaultVerifyReload]
  eFaulty <- openWith defaultLimits inj
  sFaulty <- either (assertFailure . show) pure eFaulty
  let bumped = tok { trAuth = (trAuth tok) { taUserAttempts = 2 } }
      sdelta = emptyDelta { sdPutTokens = [bumped] }
  result <- storeCommit sFaulty sdelta
  case result of
    CommitUnknown _ -> pure ()
    other -> assertFailure ("expected CommitUnknown, got: " ++ show other)
  assertEqual "unknown reloads first" ReloadFirst (decidePublication result)
  quarantined <- storeQuarantined sFaulty
  assertEqual "token quarantined" [trId tok] (map fst quarantined)
  eReload <- storeReload sFaulty
  _ <- either (assertFailure . show) pure eReload
  quarantinedAfter <- storeQuarantined sFaulty
  assertEqual "quarantine cleared" [] quarantinedAfter
  eLoaded <- storeLoadTokens sFaulty
  loaded <- either (assertFailure . show) pure eLoaded
  assertEqual "reload reconciles auth write present" ReconciledPresent
    (reconcileReload sdelta loaded)
  auth <- loadedAuth sFaulty (trId tok)
  assertEqual "bump durable" 2 (taUserAttempts auth)
  assertEqual "seed records intact" recs (concatMap snd loaded)
  storeClose sFaulty
  eReopen <- openWith defaultLimits noFaults
  sReopen <- either (assertFailure . show) pure eReopen
  quarantinedReopen <- storeQuarantined sReopen
  assertEqual "fresh handle starts clean" [] quarantinedReopen
  authReopen <- loadedAuth sReopen (trId tok)
  assertEqual "counters survive reopen" 2 (taUserAttempts authReopen)
  assertEqual "login never restored" Nothing (taLogin authReopen)
  storeClose sReopen

-- | Auth-only post-commit injection: durable truth is
-- 'Committed' but the token quarantines until an authoritative
-- reload resolves it; the store then serves the token again,
-- and a close/reopen boundary keeps the counters with a clean
-- handle.
testAuthPostCommit :: OpenWith -> IO ()
testAuthPostCommit openWith = do
  eClean <- openWith defaultLimits noFaults
  sClean <- either (assertFailure . show) pure eClean
  (tok, recs) <- seedStore sClean
  seedAuthJob sClean tok
  storeClose sClean
  inj <- scriptedFaults [FaultAfterCommit]
  eFaulty <- openWith defaultLimits inj
  sFaulty <- either (assertFailure . show) pure eFaulty
  let bumped = tok { trAuth = (trAuth tok) { taUserAttempts = 2 } }
  result <- storeCommit sFaulty emptyDelta { sdPutTokens = [bumped] }
  assertEqual "post-commit auth write still committed" Committed result
  quarantined <- storeQuarantined sFaulty
  assertEqual "token quarantined" [trId tok] (map fst quarantined)
  auth <- loadedAuth sFaulty (trId tok)
  assertEqual "bump durable" 2 (taUserAttempts auth)
  eReload <- storeReload sFaulty
  _ <- either (assertFailure . show) pure eReload
  quarantinedAfter <- storeQuarantined sFaulty
  assertEqual "reload clears quarantine" [] quarantinedAfter
  let bumpedAgain = bumped { trAuth = (trAuth bumped) { taUserAttempts = 3 } }
  again <- storeCommit sFaulty emptyDelta { sdPutTokens = [bumpedAgain] }
  assertEqual "auth write works after reload" Committed again
  authAgain <- loadedAuth sFaulty (trId tok)
  assertEqual "second bump durable" 3 (taUserAttempts authAgain)
  eLoaded <- storeLoadTokens sFaulty
  loaded <- either (assertFailure . show) pure eLoaded
  assertEqual "seed records intact" recs (concatMap snd loaded)
  eJobs <- storeLoadJobs sFaulty
  jobs <- either (assertFailure . show) pure eJobs
  assertEqual "job intact" 1 (length jobs)
  storeClose sFaulty
  eReopen <- openWith defaultLimits noFaults
  sReopen <- either (assertFailure . show) pure eReopen
  authReopen <- loadedAuth sReopen (trId tok)
  assertEqual "counters survive reopen" 3 (taUserAttempts authReopen)
  assertEqual "login never restored" Nothing (taLogin authReopen)
  assertEqual "epoch never restored" 0 (taAuthEpoch authReopen)
  storeClose sReopen

-- | Read one token's loaded credential (fails unless exactly one row).
loadedCredential :: Store -> TokenId -> IO CredentialRecord
loadedCredential s tid = do
  eCreds <- storeLoadCredentials s
  creds <- either (assertFailure . show) pure eCreds
  case [c | c <- creds, crToken c == tid] of
    [c] -> pure c
    _ -> assertFailure "credential row missing after credential commit"

-- | Credential pre-commit injection: the PIN write rolls back,
-- the persisted credential keeps the old value, no commit is
-- counted, and objects plus jobs are intact.
testCredentialPreCommit :: OpenWith -> IO ()
testCredentialPreCommit openWith = do
  eClean <- openWith defaultLimits noFaults
  sClean <- either (assertFailure . show) pure eClean
  (tok, recs) <- seedStore sClean
  seedAuthJob sClean tok
  let before = CredentialRecord (trId tok) "so-pin-1" (Just "user-pin-1")
  rSeed <- storeCommit sClean emptyDelta { sdPutCredentials = [before] }
  assertEqual "credential seed" Committed rSeed
  storeClose sClean
  inj <- scriptedFaults [FaultBeforeCommit]
  eFaulty <- openWith defaultLimits inj
  sFaulty <- either (assertFailure . show) pure eFaulty
  let rotated = CredentialRecord (trId tok) "so-pin-1" (Just "user-pin-2")
  result <- storeCommit sFaulty emptyDelta { sdPutCredentials = [rotated] }
  case result of
    NotCommitted _ -> pure ()
    other -> assertFailure ("expected NotCommitted, got: " ++ show other)
  kept <- loadedCredential sFaulty (trId tok)
  assertEqual "persisted credential unmoved" before kept
  eLoaded <- storeLoadTokens sFaulty
  loaded <- either (assertFailure . show) pure eLoaded
  assertEqual "seed records intact" recs (concatMap snd loaded)
  eJobs <- storeLoadJobs sFaulty
  jobs <- either (assertFailure . show) pure eJobs
  assertEqual "job intact" 1 (length jobs)
  storeClose sFaulty

-- | Credential post-commit injection: durable truth is
-- 'Committed' but the token quarantines until an authoritative
-- reload resolves it; the new PIN is durable throughout.
testCredentialPostCommit :: OpenWith -> IO ()
testCredentialPostCommit openWith = do
  eClean <- openWith defaultLimits noFaults
  sClean <- either (assertFailure . show) pure eClean
  (tok, _) <- seedStore sClean
  let before = CredentialRecord (trId tok) "so-pin-1" (Just "user-pin-1")
  rSeed <- storeCommit sClean emptyDelta { sdPutCredentials = [before] }
  assertEqual "credential seed" Committed rSeed
  storeClose sClean
  inj <- scriptedFaults [FaultAfterCommit]
  eFaulty <- openWith defaultLimits inj
  sFaulty <- either (assertFailure . show) pure eFaulty
  let rotated = CredentialRecord (trId tok) "so-pin-2" (Just "user-pin-2")
  result <- storeCommit sFaulty emptyDelta { sdPutCredentials = [rotated] }
  assertEqual "post-commit credential write still committed" Committed result
  quarantined <- storeQuarantined sFaulty
  assertEqual "token quarantined" [trId tok] (map fst quarantined)
  landed <- loadedCredential sFaulty (trId tok)
  assertEqual "rotated PIN durable" rotated landed
  eReload <- storeReload sFaulty
  _ <- either (assertFailure . show) pure eReload
  quarantinedAfter <- storeQuarantined sFaulty
  assertEqual "reload clears quarantine" [] quarantinedAfter
  again <- storeCommit sFaulty emptyDelta { sdPutCredentials = [before] }
  assertEqual "credential write works after reload" Committed again
  storeClose sFaulty

-- | A quarantined token refuses credential writes with the
-- quarantine diagnosis (the credential table joins the
-- affected-token coverage); reload clears the way.
testCredentialQuarantine :: OpenWith -> IO ()
testCredentialQuarantine openWith = do
  eClean <- openWith defaultLimits noFaults
  sClean <- either (assertFailure . show) pure eClean
  (tok, _) <- seedStore sClean
  let before = CredentialRecord (trId tok) "so-pin-1" (Just "user-pin-1")
  rSeed <- storeCommit sClean emptyDelta { sdPutCredentials = [before] }
  assertEqual "credential seed" Committed rSeed
  storeClose sClean
  inj <- scriptedFaults [FaultAfterCommit]
  eFaulty <- openWith defaultLimits inj
  sFaulty <- either (assertFailure . show) pure eFaulty
  let bumped = tok { trAuth = (trAuth tok) { taUserAttempts = 1 } }
  qr <- storeCommit sFaulty emptyDelta { sdPutTokens = [bumped] }
  assertEqual "quarantining write committed" Committed qr
  quarantined <- storeQuarantined sFaulty
  assertEqual "token quarantined" [trId tok] (map fst quarantined)
  let rotated = CredentialRecord (trId tok) "so-pin-2" (Just "user-pin-2")
  refused <- storeCommit sFaulty emptyDelta { sdPutCredentials = [rotated] }
  case refused of
    NotCommitted (StoreQuarantined _ _) -> pure ()
    other -> assertFailure ("expected quarantine refusal, got: " ++ show other)
  kept <- loadedCredential sFaulty (trId tok)
  assertEqual "quarantined write persisted nothing" before kept
  eReload <- storeReload sFaulty
  _ <- either (assertFailure . show) pure eReload
  admitted <- storeCommit sFaulty emptyDelta { sdPutCredentials = [rotated] }
  assertEqual "credential write works after reload" Committed admitted
  storeClose sFaulty

-- | Bounded rendezvous for every cross-thread wait in the
-- interruption cases: 5 seconds, matching the pre-split guards.
rendezvousTimeout :: Int
rendezvousTimeout = 5000000

-- | Whether a worker outcome is an observed async kill -- and not
-- ordinary completion or some other death.
isObservedKill :: Either SomeException () -> Bool
isObservedKill (Left e) = case fromException e of
  Just ThreadKilled -> True
  _ -> False
isObservedKill (Right ()) = False

-- | Run a worker with 'forkFinally' outcome capture. The fork happens
-- BEFORE any masking: forking inside 'bracket' acquisition would run
-- the worker masked (acquisition is masked and 'forkFinally' restores
-- that masked state into the worker), but the post-commit rendezvous
-- must run unmasked, in the caller's state. Every exit path -- pass
-- or failure -- cancels a still-live worker and joins the outcome
-- with bounded waits, so a stuck worker cannot leak past the case.
-- The body observes the outcome with 'readMVar' (leaving it for the
-- bounded join to drain instantly); the join only blocks when the
-- worker never reported. Release is best-effort hygiene with a
-- last-resort stderr breadcrumb: every body wait already fails with
-- its own diagnostic before release can time out, so release never
-- raises (it must not mask the body's report). Join failure is
-- defense-in-depth only: the worker path holds no uninterruptible
-- operations ('mask_'-only commit regions plus interruptible waits;
-- the backend's single 'unsafe' FFI call is a non-blocking open-path
-- flock), so cancellation is always deliverable and the join always
-- succeeds; blocking teardown on confirmed completion instead would
-- turn a bounded failure into a potential suite hang.
withWorker
  :: IO ()
  -> ((ThreadId, MVar (Either SomeException ())) -> IO a)
  -> IO a
withWorker action use = do
  outcomeVar <- newEmptyMVar
  tid <- forkFinally action (putMVar outcomeVar)
  use (tid, outcomeVar) `finally` release tid outcomeVar
  where
    release tid outcomeVar = do
      _ <- timeout rendezvousTimeout (killThread tid)
      mJoined <- timeout rendezvousTimeout (takeMVar outcomeVar)
      case mJoined of
        Just _ -> pure ()
        Nothing -> hPutStrLn stderr
          "withWorker: worker join timed out after kill (5s guard)"

-- | The store still serves after the interruption: either a fresh
-- same-identity handle opens cleanly, or the victim itself commits
-- again (its one-shot hooks were drained and only refill inert
-- cells). Leaves closing to the caller.
assertStoreUsable :: OpenWith -> Store -> TokenRecord -> Model -> IO ()
assertStoreUsable openWith victim tok mBefore = do
  eClean2 <- openWith defaultLimits noFaults
  case eClean2 of
    Right s2 -> storeClose s2
    Left _ -> do
      -- Same-identity open still owned by victim: use victim.
      (mBefore2, sdelta2, _, _) <- planObjectOn (trId tok) mBefore
      _ <- pure mBefore2
      r2 <- timeout rendezvousTimeout (storeCommit victim sdelta2)
      case r2 of
        Just Committed -> pure ()
        other -> assertFailure ("store unusable after kill: " ++ show other)

-- | The expected durable record for a planned creation: re-derive
-- the scratch-model object state from the plan outputs and encode it
-- exactly as the commit under test does.
expectedRecord :: TokenId -> Model -> StateDelta -> ObjectId -> IO ObjectRecord
expectedRecord tok mBefore mdelta oid = do
  mScratch <- expectRight "scratch publish" (publishDelta mBefore mdelta)
  ost <- expectJust "fresh object" (lookupObject mScratch oid)
  pure (objectToRecord tok ost)

-- | The durable delta is whole: the seed token is byte-exact, every
-- seed child is preserved byte-exact, and the committed object lands
-- as the complete expected record. Children compare ordered by id so
-- backend row order cannot matter.
assertWholeDurable
  :: TokenRecord -> [ObjectRecord] -> ObjectRecord
  -> [(TokenRecord, [ObjectRecord])] -> IO ()
assertWholeDurable tok seedRecs expectedRec loaded = case loaded of
  [(tokAfter, objsAfter)] -> do
    assertEqual "seed token whole" tok tokAfter
    assertEqual "children whole"
      (sortOn orId (seedRecs ++ [expectedRec]))
      (sortOn orId objsAfter)
  _ -> assertFailure ("expected one token, got: " ++ show (length loaded))

-- | Both commit probes run inside the masked region: 'fiOnMasked'
-- fires on entry and 'fiOnResult' fires with the determined result
-- while still masked. Each hook records 'getMaskingState' without
-- blocking (a bare state read plus a 'putMVar' into a fresh empty
-- cell); the case then requires the intended 'MaskedInterruptible'
-- state at both probes, the 'Committed' result, and durable whole
-- state. A scratch revision with the production mask removed must
-- fail this case (remote mutant control, never merged).
testCommitMasking :: OpenWith -> IO ()
testCommitMasking openWith = do
  eClean <- openWith defaultLimits noFaults
  sClean <- either (assertFailure . show) pure eClean
  (tok, seedRecs) <- seedStore sClean
  storeClose sClean
  maskedVar <- newEmptyMVar
  resultVar <- newEmptyMVar
  inj0 <- scriptedFaults []
  let inj = withResultHook recordResult (withMaskHook recordMasked inj0)
      recordMasked = getMaskingState >>= putMVar maskedVar
      recordResult r = do
        st <- getMaskingState
        putMVar resultVar (r, st)
  eStore <- openWith defaultLimits inj
  store <- either (assertFailure . show) pure eStore
  let runCase = do
        (mBefore, sdelta, mdelta, oid) <- planObject store (trId tok)
        expectedRec <- expectedRecord (trId tok) mBefore mdelta oid
        result <- storeCommit store sdelta
        assertEqual "commit result" Committed result
        mMasked <- timeout rendezvousTimeout (takeMVar maskedVar)
        maskedState <- maybe
          (assertFailure "masked-entry hook never fired (5s guard)") pure mMasked
        assertEqual "masked-entry state" MaskedInterruptible maskedState
        mHooked <- timeout rendezvousTimeout (takeMVar resultVar)
        (hookedResult, resultState) <- maybe
          (assertFailure "result hook never fired (5s guard)") pure mHooked
        assertEqual "hooked result agrees" Committed hookedResult
        assertEqual "result-hook state" MaskedInterruptible resultState
        eLoaded <- storeLoadTokens store
        loaded <- either (assertFailure . show) pure eLoaded
        assertWholeDurable tok seedRecs expectedRec loaded
        stats <- storeStats store
        assertEqual "one commit counted" 1 (ssCommits stats)
  runCase `finally` storeClose store

-- | Victim store seeded from a clean open, with the result,
-- release, and mask rendezvous vars and a result-hooked injector:
-- the shared schedule prefix of the interruption and completion
-- control cases.
openSeededVictim :: OpenWith -> IO (Store, TokenRecord, [ObjectRecord], MVar CommitResult, MVar (), MVar MaskingState)
openSeededVictim openWith = do
  eClean <- openWith defaultLimits noFaults
  sClean <- either (assertFailure . show) pure eClean
  (tok, seedRecs) <- seedStore sClean
  storeClose sClean
  resultVar <- newEmptyMVar
  releaseVar <- newEmptyMVar
  workerMaskVar <- newEmptyMVar
  inj0 <- scriptedFaults []
  let inj = withResultHook (putMVar resultVar) inj0
  eVictim <- openWith defaultLimits inj
  victim <- either (assertFailure . show) pure eVictim
  pure (victim, tok, seedRecs, resultVar, releaseVar, workerMaskVar)

-- | The interruption worker: commit, report the masking state,
-- then park until released.
commitWorkerBody :: Store -> StoreDelta -> MVar MaskingState -> MVar () -> IO ()
commitWorkerBody victim sdelta workerMaskVar releaseVar = do
  _ <- storeCommit victim sdelta
  st <- getMaskingState
  putMVar workerMaskVar st
  takeMVar releaseVar

-- | The commit result arrives under the caller's label.
awaitCommitResult :: MVar CommitResult -> String -> IO ()
awaitCommitResult resultVar label = do
  mResult <- timeout rendezvousTimeout (takeMVar resultVar)
  result <- maybe (assertFailure "commit result never reported (5s guard)") pure mResult
  assertEqual label Committed result

-- | The worker parks at the rendezvous unmasked.
awaitRendezvous :: MVar MaskingState -> IO ()
awaitRendezvous workerMaskVar = do
  mWorkerMask <- timeout rendezvousTimeout (takeMVar workerMaskVar)
  workerMask <- maybe
    (assertFailure "worker never reached the rendezvous (5s guard)") pure mWorkerMask
  assertEqual "rendezvous runs unmasked" Unmasked workerMask

-- | The committed write is durable and counted once.
assertDurableCommit :: Store -> TokenRecord -> [ObjectRecord] -> ObjectRecord -> IO ()
assertDurableCommit victim tok seedRecs expectedRec = do
  eLoaded <- storeLoadTokens victim
  loaded <- either (assertFailure . show) pure eLoaded
  assertWholeDurable tok seedRecs expectedRec loaded
  stats <- storeStats victim
  assertEqual "one commit counted" 1 (ssCommits stats)

-- | A kill delivered after the commit result is determined is
-- observed as 'ThreadKilled' while the captured 'Committed' result
-- stays durable whole.
--
-- Schedule: the worker commits, then reports its masking state and
-- waits at a post-commit rendezvous OUTSIDE the masked region (a
-- 'takeMVar' inside 'mask_' is still interruptible and would change
-- what is being tested). The controller waits for the result hook --
-- which fires while still masked, so the result is determined before
-- injection -- then takes the worker's rendezvous report, requiring
-- 'Unmasked'. That handshake proves the worker is alive and blocked
-- at the rendezvous when the kill lands; the controller then requires
-- the actual 'forkFinally' outcome to be 'ThreadKilled'. The kill is
-- honestly described as injection after the result: this case does
-- not claim to have forced an exception pending inside every native
-- SQL window.
testCommitInterruption :: OpenWith -> IO ()
testCommitInterruption openWith = do
  (victim, tok, seedRecs, resultVar, releaseVar, workerMaskVar) <- openSeededVictim openWith
  let runCase = do
        (mBefore, sdelta, mdelta, oid) <- planObject victim (trId tok)
        expectedRec <- expectedRecord (trId tok) mBefore mdelta oid
        let workerBody = commitWorkerBody victim sdelta workerMaskVar releaseVar
            runWorker tid outcomeVar = do
              awaitCommitResult resultVar "commit survived to its result"
              awaitRendezvous workerMaskVar
              mThrown <- timeout rendezvousTimeout (throwTo tid ThreadKilled)
              case mThrown of
                Nothing -> assertFailure "kill delivery stuck (5s guard)"
                Just () -> pure ()
              mOutcome <- timeout rendezvousTimeout (readMVar outcomeVar)
              outcome <- maybe (assertFailure "worker outcome never reported (5s guard)") pure mOutcome
              assertBool ("expected observed ThreadKilled, got: " ++ show outcome)
                (isObservedKill outcome)
              assertDurableCommit victim tok seedRecs expectedRec
              assertStoreUsable openWith victim tok mBefore
        withWorker workerBody $ \(tid, outcomeVar) -> runWorker tid outcomeVar
  runCase `finally` storeClose victim

-- | Worker-completed-before-injection control: the same schedule as
-- 'testCommitInterruption', except the controller releases the
-- worker instead of killing it. Ordinary completion MUST fail the
-- cancellation assertion, and a late kill to the already completed
-- worker changes nothing -- the controller cannot throw to an
-- already dead worker and still pass.
testCompletionControl :: OpenWith -> IO ()
testCompletionControl openWith = do
  (victim, tok, seedRecs, resultVar, releaseVar, workerMaskVar) <- openSeededVictim openWith
  let runCase = do
        (mBefore, sdelta, mdelta, oid) <- planObject victim (trId tok)
        expectedRec <- expectedRecord (trId tok) mBefore mdelta oid
        let workerBody = commitWorkerBody victim sdelta workerMaskVar releaseVar
            runWorker tid outcomeVar = do
              awaitCommitResult resultVar "commit result captured"
              awaitRendezvous workerMaskVar
              -- Ordinary completion: release the worker, do not kill it.
              putMVar releaseVar ()
              mOutcome <- timeout rendezvousTimeout (readMVar outcomeVar)
              outcome <- maybe (assertFailure "worker outcome never reported (5s guard)") pure mOutcome
              case outcome of
                Right () -> pure ()
                Left e -> assertFailure ("control worker unexpectedly died: " ++ show e)
              assertBool "ordinary completion must fail the cancellation assertion"
                (not (isObservedKill outcome))
              -- Late injection after completion changes nothing.
              mThrown <- timeout rendezvousTimeout (throwTo tid ThreadKilled)
              case mThrown of
                Nothing -> assertFailure "late kill delivery stuck (5s guard)"
                Just () -> pure ()
              mOutcome2 <- timeout rendezvousTimeout (readMVar outcomeVar)
              outcome2 <- maybe (assertFailure "worker outcome lost (5s guard)") pure mOutcome2
              assertBool "late kill must not fabricate cancellation"
                (not (isObservedKill outcome2))
              assertDurableCommit victim tok seedRecs expectedRec
        withWorker workerBody $ \(tid, outcomeVar) -> runWorker tid outcomeVar
  runCase `finally` storeClose victim

-- | Injected full disk: a clean 'NotCommitted' with no durable
-- or model effect, and the store stays healthy afterwards. The
-- injection refuses BEFORE the transaction starts, so it proves
-- pre-transaction refusal only; a native SQLITE_FULL inside the
-- transaction body is covered by the SQLite-only
-- @body-failure-sqlite@ group (page-capped connection).
testFullDisk :: OpenWith -> IO ()
testFullDisk openWith = do
  eClean <- openWith defaultLimits noFaults
  sClean <- either (assertFailure . show) pure eClean
  (tok, _) <- seedStore sClean
  storeClose sClean
  inj <- scriptedFaults [FaultFullDisk]
  eFaulty <- openWith defaultLimits inj
  sFaulty <- either (assertFailure . show) pure eFaulty
  (mBefore, sdelta, mdelta, oid) <- planObject sFaulty (trId tok)
  result <- storeCommit sFaulty sdelta
  case result of
    NotCommitted (StoreFull _) -> pure ()
    other -> assertFailure ("expected full-disk refusal, got: " ++ show other)
  mFinal <- publishOn result mBefore mdelta
  assertBool "model unpublished" (lookupObject mFinal oid == Nothing)
  eLoaded <- storeLoadTokens sFaulty
  loaded <- either (assertFailure . show) pure eLoaded
  assertEqual "durable unchanged" 2 (countObjects loaded)
  stats <- storeStats sFaulty
  assertEqual "no commit counted" 0 (ssCommits stats)
  -- The fault was one-shot: the store serves clean commits after.
  (_, sdelta2, _, _) <- planObject sFaulty (trId tok)
  again <- storeCommit sFaulty sdelta2
  assertEqual "store healthy after" Committed again
  storeClose sFaulty

-- | Reset runs the same protocol as commit: while its token is
-- quarantined it refuses, and after reload it succeeds.
testResetQuarantine :: OpenWith -> IO ()
testResetQuarantine openWith = do
  eClean <- openWith defaultLimits noFaults
  sClean <- either (assertFailure . show) pure eClean
  (tok, _) <- seedStore sClean
  storeClose sClean
  inj <- scriptedFaults [FaultAfterCommit]
  eFaulty <- openWith defaultLimits inj
  sFaulty <- either (assertFailure . show) pure eFaulty
  (_, sdelta, _, _) <- planObject sFaulty (trId tok)
  planted <- storeCommit sFaulty sdelta
  assertEqual "planted commit" Committed planted
  quarantined <- storeQuarantined sFaulty
  assertEqual "token quarantined" [trId tok] (map fst quarantined)
  let replacement = tok { trGeneration = Generation 2 }
  refused <- storeResetToken sFaulty (trId tok) (trGeneration tok) replacement
  case refused of
    NotCommitted (StoreQuarantined tid _) -> assertEqual "quarantined token" (trId tok) tid
    other -> assertFailure ("expected quarantine refusal, got: " ++ show other)
  eReload <- storeReload sFaulty
  _ <- either (assertFailure . show) pure eReload
  ok <- storeResetToken sFaulty (trId tok) (trGeneration tok) replacement
  assertEqual "reset works after reload" Committed ok
  storeClose sFaulty

-- | C2: a token refresh that commits ambiguously still verifies
-- via reload (exactly one durable commit, exactly one
-- verification reload) and preserves every owned object and job
-- byte-exact.
testAmbiguousTokenRefresh :: OpenWith -> IO ()
testAmbiguousTokenRefresh openWith = do
  eClean <- openWith defaultLimits noFaults
  sClean <- either (assertFailure . show) pure eClean
  (tok, recs) <- seedStore sClean
  let jobs =
        [ demoJobPending 60 (trId tok) (trGeneration tok)
        , demoJobResult 61 (trId tok) (trGeneration tok)
        ]
  rJobs <- storeCommit sClean emptyDelta { sdPutJobs = jobs }
  assertEqual "jobs seed" Committed rJobs
  storeClose sClean
  inj <- scriptedFaults [FaultAmbiguousCommit]
  eFaulty <- openWith defaultLimits inj
  sFaulty <- either (assertFailure . show) pure eFaulty
  let tok' = tok { trLabel = "seed-token-relabeled" }
  result <- storeCommit sFaulty emptyDelta { sdPutTokens = [tok'] }
  assertEqual "ambiguous refresh resolves committed" Committed result
  stats <- storeStats sFaulty
  assertEqual "exactly one durable commit" 1 (ssCommits stats)
  assertEqual "exactly one verification reload" 1 (ssVerifyReloads stats)
  eLoaded <- storeLoadTokens sFaulty
  loaded <- either (assertFailure . show) pure eLoaded
  case loaded of
    [(t2, objs2)] -> do
      assertEqual "token refreshed" tok' t2
      assertEqual "objects preserved" recs objs2
    _ -> assertFailure ("expected one token, got: " ++ show (length loaded))
  eJobs <- storeLoadJobs sFaulty
  jobsAfter <- either (assertFailure . show) pure eJobs
  assertEqual "jobs preserved" jobs jobsAfter
  storeClose sFaulty

-- | Ambiguous delete-plus-stale-counter: dropping legacy job 41
-- while repeating counter 1 durably deletes the job and advances
-- the mark to 42 (deletion coverage), so reconciliation reports
-- 'Committed' - the verdict agrees with the durable effect,
-- never the raw request. The deleted id is never re-minted.
testAmbiguousDeleteStaleCounter :: OpenWith -> IO ()
testAmbiguousDeleteStaleCounter openWith = do
  eClean <- openWith defaultLimits noFaults
  sClean <- either (assertFailure . show) pure eClean
  (tok, _) <- seedStore sClean
  let gen = trGeneration tok
  seeded <- storeCommit sClean emptyDelta
    { sdPutJobs = [demoJobPending 41 (trId tok) gen] }
  assertEqual "legacy job seed" Committed seeded
  marked <- storeCommit sClean emptyDelta
    { sdPutMeta = [(jobIdCounterKey, encodeHexWord64 1)] }
  assertEqual "legacy mark seed" Committed marked
  storeClose sClean
  inj <- scriptedFaults [FaultAmbiguousCommit]
  eFaulty <- openWith defaultLimits inj
  sFaulty <- either (assertFailure . show) pure eFaulty
  result <- storeCommit sFaulty emptyDelta
    { sdDropJobs = [41]
    , sdPutMeta = [(jobIdCounterKey, encodeHexWord64 1)]
    }
  assertEqual "ambiguous delete-plus-counter resolves committed" Committed result
  stats <- storeStats sFaulty
  assertEqual "exactly one durable commit" 1 (ssCommits stats)
  assertEqual "exactly one verification reload" 1 (ssVerifyReloads stats)
  eJobs <- storeLoadJobs sFaulty
  jobs <- either (assertFailure . show) pure eJobs
  assertEqual "job durably deleted" [] jobs
  mark <- loadCounter sFaulty
  assertEqual "coverage advanced the mark" (Just (encodeHexWord64 42)) mark
  eNext <- storeReserveJobId sFaulty
  next <- either (assertFailure . show) pure eNext
  assertEqual "deleted id never re-minted" 42 next
  storeClose sFaulty

-- | Control: the same delete-plus-stale-counter shape that
-- genuinely does not apply (pre-commit fault) still reports
-- 'NotCommitted', with the job row and the mark untouched.
testUnappliedDeleteStaleCounter :: OpenWith -> IO ()
testUnappliedDeleteStaleCounter openWith = do
  eClean <- openWith defaultLimits noFaults
  sClean <- either (assertFailure . show) pure eClean
  (tok, _) <- seedStore sClean
  let gen = trGeneration tok
  seeded <- storeCommit sClean emptyDelta
    { sdPutJobs = [demoJobPending 41 (trId tok) gen] }
  assertEqual "legacy job seed" Committed seeded
  marked <- storeCommit sClean emptyDelta
    { sdPutMeta = [(jobIdCounterKey, encodeHexWord64 1)] }
  assertEqual "legacy mark seed" Committed marked
  storeClose sClean
  inj <- scriptedFaults [FaultBeforeCommit]
  eFaulty <- openWith defaultLimits inj
  sFaulty <- either (assertFailure . show) pure eFaulty
  result <- storeCommit sFaulty emptyDelta
    { sdDropJobs = [41]
    , sdPutMeta = [(jobIdCounterKey, encodeHexWord64 1)]
    }
  case result of
    NotCommitted _ -> pure ()
    other -> assertFailure ("expected NotCommitted, got: " ++ show other)
  stats <- storeStats sFaulty
  assertEqual "no commit counted" 0 (ssCommits stats)
  eJobs <- storeLoadJobs sFaulty
  jobs <- either (assertFailure . show) pure eJobs
  assertEqual "job row untouched" [41] (map jrPersistentId jobs)
  mark <- loadCounter sFaulty
  assertEqual "mark untouched" (Just (encodeHexWord64 1)) mark
  storeClose sFaulty

-- | Ambiguous conflicting duplicate meta puts reconcile
-- committed against the stored effect: exactly one of the two
-- values lands (backend put order decides), the commit is never
-- reissued, and the verdict agrees that it applied.
testAmbiguousDuplicateMeta :: OpenWith -> IO ()
testAmbiguousDuplicateMeta openWith = do
  eClean <- openWith defaultLimits noFaults
  sClean <- either (assertFailure . show) pure eClean
  _ <- seedStore sClean
  storeClose sClean
  inj <- scriptedFaults [FaultAmbiguousCommit]
  eFaulty <- openWith defaultLimits inj
  sFaulty <- either (assertFailure . show) pure eFaulty
  result <- storeCommit sFaulty emptyDelta
    { sdPutMeta = [("probe", "a"), ("probe", "b")] }
  assertEqual "ambiguous duplicate meta resolves committed" Committed result
  stats <- storeStats sFaulty
  assertEqual "exactly one durable commit" 1 (ssCommits stats)
  assertEqual "exactly one verification reload" 1 (ssVerifyReloads stats)
  eMeta <- storeLoadMeta sFaulty
  meta <- either (assertFailure . show) pure eMeta
  assertBool "one duplicate value stored"
    (lookup "probe" meta `elem` [Just "a", Just "b"])
  storeClose sFaulty

-- | Read the durable job-id mark ('Nothing' = the key is absent).
loadCounter :: Store -> IO (Maybe String)
loadCounter s = do
  eMeta <- storeLoadMeta s
  meta <- either (assertFailure . show) pure eMeta
  pure (lookup jobIdCounterKey meta)

-- | An ambiguous reservation reconciles present: the id is
-- durable, exactly one commit and one verification reload are
-- counted, and the next reservation advances (never a reuse).
testReserveAmbiguousPresent :: OpenWith -> IO ()
testReserveAmbiguousPresent openWith = do
  eClean <- openWith defaultLimits noFaults
  sClean <- either (assertFailure . show) pure eClean
  _ <- seedStore sClean
  storeClose sClean
  inj <- scriptedFaults [FaultAmbiguousCommit]
  eFaulty <- openWith defaultLimits inj
  sFaulty <- either (assertFailure . show) pure eFaulty
  ePid <- storeReserveJobId sFaulty
  pid <- either (assertFailure . show) pure ePid
  assertEqual "ambiguous reservation reconciles present" 1 pid
  stats <- storeStats sFaulty
  assertEqual "exactly one durable commit" 1 (ssCommits stats)
  assertEqual "exactly one verification reload" 1 (ssVerifyReloads stats)
  mark <- loadCounter sFaulty
  assertEqual "mark advanced" (Just (encodeHexWord64 2)) mark
  eNext <- storeReserveJobId sFaulty
  next <- either (assertFailure . show) pure eNext
  assertEqual "never a reuse" 2 next
  storeClose sFaulty

-- | An ambiguous reservation with failed verification fails
-- closed: no id is returned, the handle quarantines until an
-- authoritative reload, and later reservations mint fresh ids
-- with no phantom records.
testReserveAmbiguousUnknown :: OpenWith -> IO ()
testReserveAmbiguousUnknown openWith = do
  eClean <- openWith defaultLimits noFaults
  sClean <- either (assertFailure . show) pure eClean
  (tok, _) <- seedStore sClean
  storeClose sClean
  inj <- scriptedFaults [FaultAmbiguousCommit, FaultVerifyReload]
  eFaulty <- openWith defaultLimits inj
  sFaulty <- either (assertFailure . show) pure eFaulty
  ePid <- storeReserveJobId sFaulty
  case ePid of
    Left _ -> pure ()
    Right pid -> assertFailure ("unresolved reservation must fail, got: " ++ show pid)
  q <- storeQuarantined sFaulty
  assertBool "handle quarantined" (not (null q))
  assertBool "seed token quarantined" (trId tok `elem` map fst q)
  stats <- storeStats sFaulty
  assertBool "quarantine counted" (ssQuarantines stats >= 1)
  assertEqual "no commit counted" 0 (ssCommits stats)
  eReload <- storeReload sFaulty
  either (assertFailure . show) pure eReload
  q2 <- storeQuarantined sFaulty
  assertEqual "reload clears" [] q2
  eNext <- storeReserveJobId sFaulty
  next <- either (assertFailure . show) pure eNext
  eAfter <- storeReserveJobId sFaulty
  after <- either (assertFailure . show) pure eAfter
  assertBool "fresh ids distinct" (next /= after)
  eJobs <- storeLoadJobs sFaulty
  jobs <- either (assertFailure . show) pure eJobs
  assertEqual "no phantom records" [] jobs
  storeClose sFaulty

-- | Reservation honors the pre-commit and capacity faults: each
-- fails clean with the mark untouched, and the next call serves.
testReserveFaults :: OpenWith -> IO ()
testReserveFaults openWith = do
  eStore <- openWith defaultLimits noFaults
  store <- either (assertFailure . show) pure eStore
  _ <- seedStore store
  storeClose store
  injPre <- scriptedFaults [FaultBeforeCommit]
  ePre <- openWith defaultLimits injPre
  sPre <- either (assertFailure . show) pure ePre
  eRefused <- storeReserveJobId sPre
  case eRefused of
    Left (StoreIO _) -> pure ()
    other -> assertFailure ("expected StoreIO, got: " ++ show other)
  first <- storeReserveJobId sPre >>= expectRight "reserve after pre-commit fault"
  assertEqual "nothing burned" 1 first
  storeClose sPre
  injFull <- scriptedFaults [FaultFullDisk]
  eFull <- openWith defaultLimits injFull
  sFull <- either (assertFailure . show) pure eFull
  eDisk <- storeReserveJobId sFull
  case eDisk of
    Left (StoreFull _) -> pure ()
    other -> assertFailure ("expected StoreFull, got: " ++ show other)
  second <- storeReserveJobId sFull >>= expectRight "reserve after full-disk fault"
  assertEqual "nothing burned" 2 second
  mark <- loadCounter sFull
  assertEqual "mark advanced once per success" (Just (encodeHexWord64 3)) mark
  storeClose sFull

-- | A failed job insert leaves a gap: the burned reservation is
-- never re-minted, and the burned id names no record.
testReserveInsertGap :: OpenWith -> IO ()
testReserveInsertGap openWith = do
  eClean <- openWith defaultLimits noFaults
  sClean <- either (assertFailure . show) pure eClean
  (tok, _) <- seedStore sClean
  burned <- storeReserveJobId sClean >>= expectRight "reserve"
  storeClose sClean
  inj <- scriptedFaults [FaultBeforeCommit]
  eFaulty <- openWith defaultLimits inj
  sFaulty <- either (assertFailure . show) pure eFaulty
  failed <- storeCommit sFaulty emptyDelta
    { sdPutJobs = [demoJobPending burned (trId tok) (trGeneration tok)] }
  case failed of
    NotCommitted _ -> pure ()
    other -> assertFailure ("expected NotCommitted, got: " ++ show other)
  storeClose sFaulty
  eFinal <- openWith defaultLimits noFaults
  sFinal <- either (assertFailure . show) pure eFinal
  next <- storeReserveJobId sFinal >>= expectRight "reserve after gap"
  assertEqual "gap, never a reuse" (burned + 1) next
  landed <- storeCommit sFinal emptyDelta
    { sdPutJobs = [demoJobPending next (trId tok) (trGeneration tok)] }
  assertEqual "insert lands" Committed landed
  eJobs <- storeLoadJobs sFinal
  jobs <- either (assertFailure . show) pure eJobs
  assertEqual "burned id names no record" [next] (map jrPersistentId jobs)
  storeClose sFinal

-- | The runtime publication rule: publish the model delta if and
-- only if the store committed.
publishOn :: CommitResult -> Model -> StateDelta -> IO Model
publishOn result mBefore mdelta = case decidePublication result of
  PublishDelta -> expectRight "runtime publish" (publishDelta mBefore mdelta)
  _ -> pure mBefore
