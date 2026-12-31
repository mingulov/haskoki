{- | Commit-protocol limit cases.
-}
{-# LANGUAGE OverloadedStrings #-}
module Commit.Limits
  ( limitCases
  ) where

import Test.Tasty (TestTree)
import Test.Tasty.HUnit (assertBool, assertEqual, assertFailure, testCase)

import Haskoki.Runtime.Storage
  ( CommitResult (..)
  , ObjectPut (..)
  , Store (..)
  , StoreDelta (..)
  , StoreError (..)
  , StoreLimits (..)
  , StoredDoc (..)
  , TokenRecord (..)
  , defaultLimits
  , emptyDelta
  , encodeObjectRecord
  , noFaults
  )
import StoreSpec (demoJobPending, demoJobResult, expectInspect, seedStore)
import Commit.Fixtures

-- | The pre-commit limit cases every backend runs.
limitCases :: ((OpenWith -> IO ()) -> IO ()) -> [TestTree]
limitCases withIdentity =
  [ testCase "object count limit enforced" $
      withIdentity testLimitObjects
  , testCase "per-record limit enforced" $
      withIdentity testLimitRecord
  , testCase "total bytes limit enforced" $
      withIdentity testLimitTotal
  , testCase "job cap enforced" $
      withIdentity testLimitJobs
  ]

-- | Object-count limit: the third object refuses at a cap of two
-- (with nothing landing) and commits at a cap of three.
testLimitObjects :: OpenWith -> IO ()
testLimitObjects openWith = do
  eClean <- openWith defaultLimits noFaults
  sClean <- either (assertFailure . show) pure eClean
  (tok, _) <- seedStore sClean
  storeClose sClean
  eTight <- openWith defaultLimits { limMaxObjects = 2 } noFaults
  sTight <- either (assertFailure . show) pure eTight
  (_, sdelta, _, oid) <- planObject sTight (trId tok)
  refused <- storeCommit sTight sdelta
  case refused of
    NotCommitted (StoreLimit _) -> pure ()
    other -> assertFailure ("expected limit refusal, got: " ++ show other)
  eLoaded <- storeLoadTokens sTight
  loaded <- either (assertFailure . show) pure eLoaded
  assertEqual "nothing landed" 2 (countObjects loaded)
  assertBool "object absent" (not (objectPresent oid loaded))
  storeClose sTight
  eRoomy <- openWith defaultLimits { limMaxObjects = 3 } noFaults
  sRoomy <- either (assertFailure . show) pure eRoomy
  (_, sdelta2, _, _) <- planObject sRoomy (trId tok)
  ok <- storeCommit sRoomy sdelta2
  assertEqual "cap of three commits" Committed ok
  storeClose sRoomy

-- | Per-record limit: a record one byte over refuses; the exact
-- size commits.
testLimitRecord :: OpenWith -> IO ()
testLimitRecord openWith = do
  eClean <- openWith defaultLimits noFaults
  sClean <- either (assertFailure . show) pure eClean
  (tok, _) <- seedStore sClean
  storeClose sClean
  eProbe <- openWith defaultLimits noFaults
  sProbe <- either (assertFailure . show) pure eProbe
  (_, sdelta, _, oid) <- planObject sProbe (trId tok)
  rec <- case sdPutObjects sdelta of
    [ObjectPut _ r] -> pure r
    _ -> assertFailure "expected one object put"
  let size = length (encodeObjectRecord rec)
  storeClose sProbe
  assertBool "non-trivial record" (size > 16)
  eTight <- openWith defaultLimits { limMaxRecordBytes = size - 1 } noFaults
  sTight <- either (assertFailure . show) pure eTight
  refused <- storeCommit sTight sdelta
  case refused of
    NotCommitted (StoreLimit _) -> pure ()
    other -> assertFailure ("expected limit refusal, got: " ++ show other)
  eLoaded <- storeLoadTokens sTight
  loaded <- either (assertFailure . show) pure eLoaded
  assertBool "object absent" (not (objectPresent oid loaded))
  storeClose sTight
  eRoomy <- openWith defaultLimits { limMaxRecordBytes = size } noFaults
  sRoomy <- either (assertFailure . show) pure eRoomy
  ok <- storeCommit sRoomy sdelta
  assertEqual "exact size commits" Committed ok
  storeClose sRoomy

-- | Total-bytes limit: one byte over the projected total refuses;
-- the exact total commits.
testLimitTotal :: OpenWith -> IO ()
testLimitTotal openWith = do
  eClean <- openWith defaultLimits noFaults
  sClean <- either (assertFailure . show) pure eClean
  (tok, _) <- seedStore sClean
  before <- expectInspect sClean
  storeClose sClean
  let currentBytes = sum (map (length . docJson) before)
  eProbe <- openWith defaultLimits noFaults
  sProbe <- either (assertFailure . show) pure eProbe
  (_, sdelta, _, oid) <- planObject sProbe (trId tok)
  rec <- case sdPutObjects sdelta of
    [ObjectPut _ r] -> pure r
    _ -> assertFailure "expected one object put"
  let projected = currentBytes + length (encodeObjectRecord rec)
  storeClose sProbe
  eTight <- openWith defaultLimits { limMaxTotalBytes = projected - 1 } noFaults
  sTight <- either (assertFailure . show) pure eTight
  refused <- storeCommit sTight sdelta
  case refused of
    NotCommitted (StoreLimit _) -> pure ()
    other -> assertFailure ("expected limit refusal, got: " ++ show other)
  eLoaded <- storeLoadTokens sTight
  loaded <- either (assertFailure . show) pure eLoaded
  assertBool "object absent" (not (objectPresent oid loaded))
  storeClose sTight
  eRoomy <- openWith defaultLimits { limMaxTotalBytes = projected } noFaults
  sRoomy <- either (assertFailure . show) pure eRoomy
  ok <- storeCommit sRoomy sdelta
  assertEqual "exact total commits" Committed ok
  storeClose sRoomy

-- | Job cap: the third job refuses at a cap of two and commits
-- at a cap of three.
testLimitJobs :: OpenWith -> IO ()
testLimitJobs openWith = do
  eClean <- openWith defaultLimits noFaults
  sClean <- either (assertFailure . show) pure eClean
  (tok, _) <- seedStore sClean
  let gen = trGeneration tok
  seeded <- storeCommit sClean emptyDelta
    { sdPutJobs =
        [ demoJobPending 50 (trId tok) gen
        , demoJobResult 51 (trId tok) gen
        ]
    }
  assertEqual "jobs seed" Committed seeded
  storeClose sClean
  eTight <- openWith defaultLimits { limMaxJobs = 2 } noFaults
  sTight <- either (assertFailure . show) pure eTight
  refused <- storeCommit sTight emptyDelta
    { sdPutJobs = [demoJobPending 52 (trId tok) gen] }
  case refused of
    NotCommitted (StoreLimit _) -> pure ()
    other -> assertFailure ("expected limit refusal, got: " ++ show other)
  eJobs <- storeLoadJobs sTight
  jobs <- either (assertFailure . show) pure eJobs
  assertEqual "nothing landed" 2 (length jobs)
  storeClose sTight
  eRoomy <- openWith defaultLimits { limMaxJobs = 3 } noFaults
  sRoomy <- either (assertFailure . show) pure eRoomy
  ok <- storeCommit sRoomy emptyDelta
    { sdPutJobs = [demoJobPending 52 (trId tok) gen] }
  assertEqual "cap of three commits" Committed ok
  storeClose sRoomy
