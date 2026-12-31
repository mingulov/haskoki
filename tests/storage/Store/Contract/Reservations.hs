{- | Contract reservation cases.
-}
{-# LANGUAGE OverloadedStrings #-}
module Store.Contract.Reservations
  ( testJobsRoundTrip
  , testReserveIncreasing
  , testReserveReconciles
  , testReserveSurvivesReset
  , testReserveExhaustion
  , testReserveCorrupt
  , testLegacyResetCovers
  , testLegacyDropCovers
  , testLegacyJobDropCovers
  , testPhantomDropBurnsNothing
  , testCorruptDeleteStaysClosed
  ) where

import Data.Word (Word64)
import Test.Tasty.HUnit (assertEqual, assertFailure)
import Haskoki.Runtime.Storage
  ( CommitResult (..)
  , Store (..)
  , StoreDelta (..)
  , StoreError (..)
  , StoredDoc (..)
  , TokenRecord (..)
  , docTopKeys
  , emptyDelta
  , encodeHexWord64
  , jobIdCounterKey
  )
import Haskoki.Types
  ( Generation (..)
  )
import Store.Fixtures
import Store.Contract.Fixtures

-- | Acceptance 5 (detached-job records): a pending recipe and a
-- prepared result both round-trip byte-exact across close/reopen.
testJobsRoundTrip :: Opener -> IO ()
testJobsRoundTrip o = do
  eStore <- openCurrent o
  s <- either (\e -> assertFailure ("open: " ++ show e)) pure eStore
  (tok, _) <- seedStore s
  let j1 = demoJobPending 1 (trId tok) (trGeneration tok)
      j2 = demoJobResult 2 (trId tok) (trGeneration tok)
  r <- storeCommit s emptyDelta { sdPutJobs = [j1, j2] }
  assertEqual "jobs commit" Committed r
  docs <- expectInspect s
  let jobDocs = [d | d <- docs, docTable d == "detached_jobs"]
  assertEqual "two job docs" 2 (length jobDocs)
  mapM_ assertJobDocKeys jobDocs
  storeClose s
  eStore2 <- openCurrent o
  s2 <- either (\e -> assertFailure ("reopen: " ++ show e)) pure eStore2
  eJobs <- storeLoadJobs s2
  jobs <- either (\e -> assertFailure ("load jobs: " ++ show e)) pure eJobs
  assertEqual "jobs round-trip" [j1, j2] jobs
  storeClose s2

-- | The exact canonical key set of a job document.
assertJobDocKeys :: StoredDoc -> IO ()
assertJobDocKeys d =
  assertEqual ("job doc keys: " ++ docKey d)
    [ "body"
    , "format_version"
    , "function"
    , "persistent_id"
    , "state"
    , "token_generation"
    , "token_id"
    ]
    (docTopKeys (docJson d))

-- | Read the durable job-id mark ('Nothing' = the key is absent).
loadCounter :: Store -> IO (Maybe String)
loadCounter s = do
  eMeta <- storeLoadMeta s
  meta <- either (\e -> assertFailure ("loadMeta: " ++ show e)) pure eMeta
  pure (lookup jobIdCounterKey meta)

-- | Reservation hands out increasing durable ids: 1, 2, then 3
-- after a close/reopen boundary, with the mark persisted.
testReserveIncreasing :: Opener -> IO ()
testReserveIncreasing o = withStore o $ \s -> do
  r1 <- storeReserveJobId s >>= expectRight "reserve 1"
  r2 <- storeReserveJobId s >>= expectRight "reserve 2"
  assertEqual "increasing" [1, 2] [r1, r2]
  storeClose s
  eStore2 <- openCurrent o
  s2 <- either (\e -> assertFailure ("reopen: " ++ show e)) pure eStore2
  r3 <- storeReserveJobId s2 >>= expectRight "reserve 3"
  assertEqual "durable across reopen" 3 r3
  mark <- loadCounter s2
  assertEqual "mark persisted" (Just (encodeHexWord64 4)) mark
  storeClose s2

-- | A store with hand-seated jobs reconciles the mark with the
-- stored maximum - without ever lowering a higher mark.
testReserveReconciles :: Opener -> IO ()
testReserveReconciles o = withStore o $ \s -> do
  (tok, _) <- seedStore s
  rJobs <- storeCommit s emptyDelta
    { sdPutJobs = [demoJobPending 41 (trId tok) (trGeneration tok)] }
  assertEqual "jobs seed" Committed rJobs
  r1 <- storeReserveJobId s >>= expectRight "reserve past jobs"
  assertEqual "reconciles with max job + 1" 42 r1
  rMeta <- storeCommit s emptyDelta
    { sdPutMeta = [(jobIdCounterKey, encodeHexWord64 100)] }
  assertEqual "mark seed" Committed rMeta
  r2 <- storeReserveJobId s >>= expectRight "reserve past mark"
  assertEqual "never lowers the mark" 100 r2
  mark <- loadCounter s
  assertEqual "mark advanced" (Just (encodeHexWord64 101)) mark

-- | Reset and token drop remove job rows but keep the
-- high-water mark: later reservations never reuse ids.
testReserveSurvivesReset :: Opener -> IO ()
testReserveSurvivesReset o = withStore o $ \s -> do
  (tok, _) <- seedStore s
  let gen1 = trGeneration tok
  r1 <- storeReserveJobId s >>= expectRight "reserve 1"
  assertEqual "first id" 1 r1
  rJobs <- storeCommit s emptyDelta
    { sdPutJobs = [demoJobPending r1 (trId tok) gen1] }
  assertEqual "job insert" Committed rJobs
  let replacement = tok { trGeneration = Generation 2, trLabel = "seed-token-gen2" }
  rr <- storeResetToken s (trId tok) gen1 replacement
  assertEqual "reset commits" Committed rr
  eJobs <- storeLoadJobs s
  jobs <- either (\e -> assertFailure ("load jobs: " ++ show e)) pure eJobs
  assertEqual "reset drops job rows" [] jobs
  r2 <- storeReserveJobId s >>= expectRight "reserve after reset"
  assertEqual "mark kept across reset" 2 r2
  rDrop <- storeCommit s emptyDelta { sdDropTokens = [trId tok] }
  assertEqual "drop commits" Committed rDrop
  r3 <- storeReserveJobId s >>= expectRight "reserve after drop"
  assertEqual "mark kept across drop" 3 r3

-- | The id space refuses before the 'Word64' domain can wrap:
-- the next-to-last id hands out once, then reservation fails
-- with the mark parked (never wrapped to zero).
testReserveExhaustion :: Opener -> IO ()
testReserveExhaustion o = withStore o $ \s -> do
  _ <- seedStore s
  let nearMax = maxBound - 1 :: Word64
  rMeta <- storeCommit s emptyDelta
    { sdPutMeta = [(jobIdCounterKey, encodeHexWord64 nearMax)] }
  assertEqual "mark seed" Committed rMeta
  r1 <- storeReserveJobId s >>= expectRight "reserve next-to-last"
  assertEqual "next-to-last hands out" nearMax r1
  eFull <- storeReserveJobId s
  case eFull of
    Left (StoreFull _) -> pure ()
    other -> assertFailure ("expected StoreFull, got: " ++ show other)
  mark <- loadCounter s
  assertEqual "mark parked, never wrapped" (Just (encodeHexWord64 maxBound)) mark
  eJobs <- storeLoadJobs s
  jobs <- either (\e -> assertFailure ("load jobs: " ++ show e)) pure eJobs
  assertEqual "no phantom records" [] jobs

-- | A corrupt counter fails closed (never a guessed id) and
-- the store serves again once the mark is repaired.
testReserveCorrupt :: Opener -> IO ()
testReserveCorrupt o = withStore o $ \s -> do
  _ <- seedStore s
  rMeta <- storeCommit s emptyDelta
    { sdPutMeta = [(jobIdCounterKey, "not-a-counter")] }
  assertEqual "mark seed" Committed rMeta
  eBad <- storeReserveJobId s
  case eBad of
    Left (StoreCorrupt _) -> pure ()
    other -> assertFailure ("expected StoreCorrupt, got: " ++ show other)
  rFix <- storeCommit s emptyDelta
    { sdPutMeta = [(jobIdCounterKey, encodeHexWord64 5)] }
  assertEqual "mark repair" Committed rFix
  r1 <- storeReserveJobId s >>= expectRight "reserve after repair"
  assertEqual "repaired mark serves" 5 r1

-- | Seed the legacy shape: a token with a hand-minted job id 1
-- while the durable mark still reads 1 (the pre-reservation
-- allocator never advanced it). Return the token record.
seedLegacy :: Store -> IO TokenRecord
seedLegacy s = do
  (tok, _) <- seedStore s
  rJobs <- storeCommit s emptyDelta
    { sdPutJobs = [demoJobPending 1 (trId tok) (trGeneration tok)] }
  assertEqual "legacy job seed" Committed rJobs
  rMeta <- storeCommit s emptyDelta
    { sdPutMeta = [(jobIdCounterKey, encodeHexWord64 1)] }
  assertEqual "legacy mark seed" Committed rMeta
  pure tok

-- | A legacy store reset before its first reservation still
-- cannot re-mint the deleted id: the deleting commit folds the
-- doomed pid into the mark.
testLegacyResetCovers :: Opener -> IO ()
testLegacyResetCovers o = withStore o $ \s -> do
  tok <- seedLegacy s
  let gen1 = trGeneration tok
      replacement = tok { trGeneration = Generation 2, trLabel = "seed-token-gen2" }
  rr <- storeResetToken s (trId tok) gen1 replacement
  assertEqual "reset commits" Committed rr
  eJobs <- storeLoadJobs s
  jobs <- either (\e -> assertFailure ("load jobs: " ++ show e)) pure eJobs
  assertEqual "reset drops job rows" [] jobs
  r1 <- storeReserveJobId s >>= expectRight "first reservation after reset"
  assertEqual "deleted id never re-minted" 2 r1

-- | A legacy store whose token is dropped before its first
-- reservation still cannot re-mint the cascade-deleted id.
testLegacyDropCovers :: Opener -> IO ()
testLegacyDropCovers o = withStore o $ \s -> do
  tok <- seedLegacy s
  rDrop <- storeCommit s emptyDelta { sdDropTokens = [trId tok] }
  assertEqual "drop commits" Committed rDrop
  eJobs <- storeLoadJobs s
  jobs <- either (\e -> assertFailure ("load jobs: " ++ show e)) pure eJobs
  assertEqual "drop cascades to jobs" [] jobs
  r1 <- storeReserveJobId s >>= expectRight "first reservation after drop"
  assertEqual "deleted id never re-minted" 2 r1

-- | A legacy store whose job row is dropped explicitly before
-- its first reservation still cannot re-mint the deleted id.
testLegacyJobDropCovers :: Opener -> IO ()
testLegacyJobDropCovers o = withStore o $ \s -> do
  _ <- seedLegacy s
  rDrop <- storeCommit s emptyDelta { sdDropJobs = [1] }
  assertEqual "job drop commits" Committed rDrop
  r1 <- storeReserveJobId s >>= expectRight "first reservation after job drop"
  assertEqual "deleted id never re-minted" 2 r1

-- | Dropping an unknown job id is a silent no-op that burns
-- nothing: the next reservation still hands out 1.
testPhantomDropBurnsNothing :: Opener -> IO ()
testPhantomDropBurnsNothing o = withStore o $ \s -> do
  _ <- seedStore s
  rDrop <- storeCommit s emptyDelta { sdDropJobs = [9999] }
  assertEqual "phantom drop commits" Committed rDrop
  r1 <- storeReserveJobId s >>= expectRight "reserve after phantom drop"
  assertEqual "nothing burned" 1 r1

-- | A corrupt mark stays failed-closed across deletes and
-- reset: removing rows never derives a reusable small counter
-- from partial history (a previously returned higher id whose
-- row is gone must not become mintable again).
testCorruptDeleteStaysClosed :: Opener -> IO ()
testCorruptDeleteStaysClosed o = withStore o $ \s -> do
  (tok, _) <- seedStore s
  let gen = trGeneration tok
  r1 <- storeReserveJobId s >>= expectRight "reserve 1"
  r2 <- storeReserveJobId s >>= expectRight "reserve 2"
  r3 <- storeReserveJobId s >>= expectRight "reserve 3"
  assertEqual "increasing" [1, 2, 3] [r1, r2, r3]
  rJobs <- storeCommit s emptyDelta
    { sdPutJobs =
        [ demoJobPending r1 (trId tok) gen
        , demoJobPending r2 (trId tok) gen
        , demoJobPending r3 (trId tok) gen
        ]
    }
  assertEqual "jobs seed" Committed rJobs
  rDrop <- storeCommit s emptyDelta { sdDropJobs = [r3] }
  assertEqual "drop commits" Committed rDrop
  markBefore <- loadCounter s
  assertEqual "healthy cover keeps the mark" (Just (encodeHexWord64 4)) markBefore
  rMeta <- storeCommit s emptyDelta
    { sdPutMeta = [(jobIdCounterKey, "not-a-counter")] }
  assertEqual "mark corrupt" Committed rMeta
  eBad <- storeReserveJobId s
  case eBad of
    Left (StoreCorrupt _) -> pure ()
    other -> assertFailure ("expected StoreCorrupt, got: " ++ show other)
  rDrop2 <- storeCommit s emptyDelta { sdDropJobs = [r2] }
  assertEqual "delete under corruption commits" Committed rDrop2
  markMid <- loadCounter s
  assertEqual "delete never heals the mark" (Just "not-a-counter") markMid
  eBad2 <- storeReserveJobId s
  case eBad2 of
    Left (StoreCorrupt _) -> pure ()
    other -> assertFailure ("expected StoreCorrupt after delete, got: " ++ show other)
  let replacement = tok { trGeneration = Generation 2, trLabel = "seed-token-gen2" }
  rr <- storeResetToken s (trId tok) gen replacement
  assertEqual "reset under corruption commits" Committed rr
  eJobs <- storeLoadJobs s
  jobs <- either (\e -> assertFailure ("load jobs: " ++ show e)) pure eJobs
  assertEqual "reset drops job rows" [] jobs
  markAfter <- loadCounter s
  assertEqual "reset never heals the mark" (Just "not-a-counter") markAfter
  eBad3 <- storeReserveJobId s
  case eBad3 of
    Left (StoreCorrupt _) -> pure ()
    other -> assertFailure ("expected StoreCorrupt after reset, got: " ++ show other)
