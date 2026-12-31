{- | Contract ownership cases.
-}
{-# LANGUAGE OverloadedStrings #-}
module Store.Contract.Ownership
  ( testSecondWriter
  , staleCloseDoesNotReleaseNewOwner
  , testKilledOpener
  , testClaimAuthorityHandleScoped
  ) where

import Control.Concurrent (forkFinally, killThread)
import Control.Concurrent.MVar (MVar, newEmptyMVar, putMVar, takeMVar, tryPutMVar, tryTakeMVar)
import Control.Exception (AsyncException (ThreadKilled), fromException, mask)
import Control.Monad (replicateM_, when)
import System.Timeout (timeout)
import Test.Tasty.HUnit (assertBool, assertEqual, assertFailure)
import Haskoki.Runtime.Storage
  ( CommitResult (..)
  , Store (..)
  , StoreDelta (..)
  , StoreError (..)
  , TokenRecord (..)
  , claimCensus
  , emptyDelta
  , markCensus
  )
import Haskoki.Runtime.Async (newAsyncTable)
import Haskoki.Runtime.Detached (markJobOpaque, openDetached)
import Haskoki.Types
  ( JobId (..)
  )
import Store.Fixtures
import Store.Contract.Fixtures

-- | Acceptance 2 (ownership): a second concurrent open of the same
-- identity fails with an explicit second-writer diagnosis - never
-- a stale-cache shadow. Closing releases ownership.
testSecondWriter :: Opener -> IO ()
testSecondWriter o = do
  e1 <- openCurrent o
  s1 <- either (\e -> assertFailure ("first open: " ++ show e)) pure e1
  e2 <- openCurrent o
  case e2 of
    Right s2 -> do
      storeClose s2
      storeClose s1
      assertFailure "second concurrent open succeeded"
    Left (StoreSecondWriter _) -> pure ()
    Left other -> do
      storeClose s1
      assertFailure ("wrong error for second writer: " ++ show other)
  storeClose s1
  e3 <- openCurrent o
  s3 <- either (\e -> assertFailure ("reopen after close: " ++ show e)) pure e3
  storeClose s3

-- | A stale close never releases the new owner. Open A, close
-- A, open B, then close A again: B must still own the identity
-- (a third open is refused and B stays usable), and only B's own
-- close releases it.
staleCloseDoesNotReleaseNewOwner :: Opener -> IO ()
staleCloseDoesNotReleaseNewOwner o =
  withStore o $ \sA -> do
    _ <- seedStore sA
    storeClose sA
    withStore o $ \sB -> do
      storeClose sA
      eC <- openCurrent o
      case eC of
        Right sC -> do
          storeClose sC
          assertFailure "stale close released the new owner"
        Left (StoreSecondWriter _) -> pure ()
        Left other ->
          assertFailure ("wrong error while new owner holds: " ++ show other)
      docs <- expectInspect sB
      assertBool "new owner still inspects seeded docs" (not (null docs))
      r <- storeCommit sB emptyDelta { sdPutMeta = [("m4-stale-probe", "1")] }
      assertEqual "new owner usable after stale close" Committed r
      eMeta <- storeLoadMeta sB
      meta <- either (assertFailure . show) pure eMeta
      assertEqual "probe durable" (Just "1") (lookup "m4-stale-probe" meta)
      storeClose sB
      withStore o $ \sD -> do
        eMeta2 <- storeLoadMeta sD
        meta2 <- either (assertFailure . show) pure eMeta2
        assertEqual "probe survives owner close" (Just "1") (lookup "m4-stale-probe" meta2)
        storeClose sD

-- | A kill racing a competing open never strands the identity. Each
-- round kills one opener twice - once on the refusal path while an
-- owner holds the identity, once on the claim path with the identity
-- unowned - then the owner still closes under a bounded wait and the
-- identity reopens and closes cleanly. A stranded owner cell would
-- refuse the reopen (or hang the close past the guard) instead.
testKilledOpener :: Opener -> IO ()
testKilledOpener o = replicateM_ openerKillRounds $ do
  eOwner <- openCurrent o
  owner <- expectRight "open owner" eOwner
  raceRefusal o
  closeObserved owner "owner close completes after killed competing open"
  raceClaim o
  eFinal <- openCurrent o
  final <- expectRight "reopen after killed claim" eFinal
  closeObserved final "reopened close completes after killed racing claim"

-- | Opener-kill race rounds per case: repeated kills, so a
-- regression stranding the owner cell is near-certain to refuse
-- (or hang past the guard) at least once.
openerKillRounds :: Int
openerKillRounds = 50

-- | Refusal-race opens the spinner provably runs before the kill
-- lands (the handshake proves each round raced live opens).
refusalSpinIters :: Int
refusalSpinIters = 20

-- | Bounded waits in the opener-kill races (5 seconds, matching
-- the multi-session suite's guards).
killGuard :: Int
killGuard = 5000000

-- | Race a kill against opens on the refusal path: the owner holds
-- the identity throughout, so no open can claim (nothing can leak)
-- while the kill may land inside any of them. The spinner signals
-- once it has run 'refusalSpinIters' opens, proving the round raced
-- live opens; the kill then races the opens past the handshake.
raceRefusal :: Opener -> IO ()
raceRefusal o = do
  spunVar <- newEmptyMVar
  outcomeVar <- newEmptyMVar
  tid <- forkFinally (refusalSpin o spunVar) (putMVar outcomeVar)
  mSpun <- timeout killGuard (takeMVar spunVar)
  case mSpun of
    Nothing -> assertFailure "refusal spinner never ran its opens (5s guard)"
    Just () -> pure ()
  killThread tid
  mOut <- timeout killGuard (takeMVar outcomeVar)
  case mOut of
    Nothing -> assertFailure "killed refusal spinner join timed out (5s guard)"
    Just (Left e) -> case fromException e of
      Just ThreadKilled -> pure ()
      _ -> assertFailure ("refusal spinner died: " ++ show e)
    Just (Right ()) -> pure ()

-- | Spin opens that cannot claim (the caller holds the identity),
-- signaling after 'refusalSpinIters' of them. Each open runs
-- restored (killable no matter the ambient mask); the loop holds
-- no claim across iterations, so a kill can neither leak a handle
-- nor strand the worker past the join.
refusalSpin :: Opener -> MVar () -> IO ()
refusalSpin o spunVar = go (0 :: Int)
  where
    go n = do
      e <- mask (\restore -> restore (openCurrent o))
      case e of
        -- Impossible while the owner holds; closed for totality
        -- (a foreign token releases nothing).
        Right stray -> storeClose stray >> go (n + 1)
        Left _ -> do
          when (n + 1 == refusalSpinIters) $ do
            _ <- tryPutMVar spunVar ()
            pure ()
          go (n + 1)

-- | Race a kill against one opening claim with the identity unowned.
-- The opener signals entry before opening, so the kill provably races
-- a started worker - but not provably a started open: a kill already
-- pending when the worker enters its restored open is delivered
-- before the open begins, so no report can exist on that schedule.
-- The drain therefore distinguishes the pre-begin kill (no report;
-- a probe open asserts nothing leaked, stranded, or wedged the owner
-- cell) from the post-begin kill (the open completed first, so the
-- self-report is required and the completed claim is drained, never
-- leaked). Either way the identity is unowned on return.
raceClaim :: Opener -> IO ()
raceClaim o = do
  enteredVar <- newEmptyMVar
  reportVar <- newEmptyMVar
  outcomeVar <- newEmptyMVar
  tid <- forkFinally (claimOnce o enteredVar reportVar) (putMVar outcomeVar)
  mEntered <- timeout killGuard (takeMVar enteredVar)
  case mEntered of
    Nothing -> assertFailure "racing opener never started (5s guard)"
    Just () -> pure ()
  killThread tid
  mOut <- timeout killGuard (takeMVar outcomeVar)
  killed <- case mOut of
    Nothing -> assertFailure "killed opener join timed out (5s guard)"
    Just (Left e) -> case fromException e of
      Just ThreadKilled -> pure True
      _ -> assertFailure ("opener worker died: " ++ show e)
    Just (Right ()) -> pure False
  -- The worker is dead, so its self-report (if any) is final.
  mRep <- tryTakeMVar reportVar
  case mRep of
    -- Pre-begin kill: the pending kill was delivered at 'restore'
    -- entry, before the open began (or aborted a backend open section
    -- whose cleanup keeps the identity unowned), so no completed open
    -- exists to drain and no report can be required. The probe asserts
    -- the regression postcondition directly: the identity reopens
    -- (nothing leaked, nothing stranded, the owner cell intact) and
    -- closes cleanly.
    Nothing
      | killed -> do
          eProbe <- openCurrent o
          probe <- expectRight "identity opens after pre-begin kill" eProbe
          storeClose probe
      | otherwise ->
          assertFailure "racing opener exited without reporting its open"
    -- Post-begin kill (or a kill that missed entirely): the open
    -- completed before the kill landed, so the self-report is
    -- required - drain the completed claim, and fail on a completed
    -- refusal (impossible on the unowned identity).
    Just (Left err) ->
      assertFailure ("racing opener refused on unowned identity: " ++ show err)
    Just (Right stray) -> storeClose stray

-- | Signal entry, then run one open, restored (killable no matter
-- the ambient mask), and self-report the attempt under the same
-- mask - acquisition through registration is atomic w.r.t. async
-- exceptions, so a completed claim always reaches the drain. The
-- caller drains the report after joining the worker; a kill landing
-- before the restored open begins leaves no report, which the caller
-- ('raceClaim') covers with its pre-begin probe instead.
claimOnce :: Opener -> MVar () -> MVar (Either StoreError Store) -> IO ()
claimOnce o enteredVar reportVar = mask $ \restore -> do
  putMVar enteredVar ()
  e <- restore (openCurrent o)
  putMVar reportVar e

-- | Close a handle in a worker, observing the outcome under a
-- bounded wait. A close hung past the guard fails the case instead
-- of hanging the suite; the stuck worker (if any) is contained -
-- every case runs on a fresh identity.
closeObserved :: Store -> String -> IO ()
closeObserved s ctx = do
  outcomeVar <- newEmptyMVar
  _ <- forkFinally (storeClose s) (putMVar outcomeVar)
  mOut <- timeout killGuard (takeMVar outcomeVar)
  case mOut of
    Just (Right ()) -> pure ()
    Just (Left e) -> assertFailure (ctx ++ ": close threw: " ++ show e)
    Nothing -> assertFailure (ctx ++ " (5s guard)")

-- | The detached-job claim authority is a live-handle property:
-- a record-update wrapper of a handle (the fault-injection idiom)
-- shares the handle's authority, while a close and reopen of the
-- same identity mints a fresh, empty one - the authority is never
-- world- or file-scoped and never durable. The authority is filled
-- (through a detach context over the wrapper) before the close, so
-- the reopened handle's emptiness is observed, not assumed.
testClaimAuthorityHandleScoped :: Opener -> IO ()
testClaimAuthorityHandleScoped o = withStore o $ \s -> do
  (tok, _) <- seedStore s
  let wrapped = s { storeCommit = storeCommit s, storeReload = storeReload s }
      tid = trId tok
  assertBool "record-update wrapper shares the authority"
    (storeClaims wrapped == storeClaims s)
  marks0 <- markCensus (storeClaims s) tid
  assertEqual "a fresh handle's authority holds no marks" 0 marks0
  dc <- openDetached wrapped tid
    >>= either (\e -> assertFailure ("open detached: " ++ show e)) pure
  table <- newAsyncTable 8
  markJobOpaque dc table (JobId 0) "fill before close"
  marks1 <- markCensus (storeClaims s) tid
  assertEqual "a mark through the wrapper lands in the handle's authority" 1 marks1
  storeClose s
  s2 <- openCurrent o >>= either (\e -> assertFailure ("reopen: " ++ show e)) pure
  assertBool "reopen mints a fresh authority"
    (storeClaims s2 /= storeClaims s)
  marks2 <- markCensus (storeClaims s2) tid
  assertEqual "the reopened authority holds no marks" 0 marks2
  census2 <- claimCensus (storeClaims s2) tid
  assertEqual "the reopened authority holds no attachments" (0, 0, 0) census2
  storeClose s2
