{- | Runtime lifecycle tests: the mutation gate with explicit
invalidation.

The conflict case proves the architecture rule: a call pinned to
invalidated state gets its source-defined rejection while an
unrelated session's reservation still holds.
-}
{-# LANGUAGE OverloadedStrings #-}
module LifecycleSpec (spec) where

import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (assertBool, assertEqual, testCase)

import Haskoki.Session (SessionLogin (..))
import Haskoki.Model (addToken, emptyModel)
import Haskoki.Outcome
  ( DeltaOp (..)
  , ModelFault (..)
  , Rejection (..)
  , Reservation (..)
  , RevisionDep (..)
  , StateDelta (..)
  )
import Haskoki.Operation.Effect (CryptoResult (..))
import Haskoki.Rules (defaultRules)
import Haskoki.Runtime.Lifecycle
  ( checkReservation
  , invalidateSession
  , newEnv
  , publish
  , seatToken
  )
import Haskoki.Transition (finishEffect, publishDelta)
import Haskoki.Types
  ( Generation (..)
  , ReturnCode (..)
  , Revision (..)
  , SessionId (..)
  , SlotId (..)
  )

spec :: TestTree
spec = testGroup "runtime lifecycle"
  [ testCase "conflict rejects; unrelated session proceeds" caseConflict
  , testCase "publish faults leave the model unchanged" casePublishFault
  ]

slot0 :: SlotId
slot0 = SlotId 0

caseConflict :: IO ()
caseConflict = do
  env <- newEnv defaultRules
  seatToken env slot0 >>= assertEqual "seat ok" (Right ())
  -- Open A and B through the runtime; opens allocate rev 1, 2.
  _ <- publish env (StateDelta [DeltaOpenSession (SessionId 1) slot0 False])
  _ <- publish env (StateDelta [DeltaOpenSession (SessionId 2) slot0 False])
  let resA = Reservation "digest"
        [DepSession (SessionId 1) (Revision 1) (Generation 1)]
        Nothing
      resB = Reservation "digest"
        [DepSession (SessionId 2) (Revision 2) (Generation 1)]
        Nothing
  -- Both hold before invalidation.
  staleA0 <- checkReservation env resA
  staleB0 <- checkReservation env resB
  assertEqual "A holds" Nothing staleA0
  assertEqual "B holds" Nothing staleB0
  -- Invalidate A: its reservation goes stale, B's still holds.
  invalidateSession env (SessionId 1)
  staleA1 <- checkReservation env resA
  staleB1 <- checkReservation env resB
  assertBool "A stale" (staleA1 /= Nothing)
  assertEqual "B still holds" Nothing staleB1
  -- The conflicting call gets the source-defined rejection while the
  -- unrelated session's reservation still commits.
  model <- case publishDelta (addToken emptyModel slot0)
    (StateDelta [ DeltaOpenSession (SessionId 1) slot0 False
                , DeltaOpenSession (SessionId 2) slot0 False
                , DeltaSetSessionLogin (SessionId 1) LoginUser
                ]) of
    Left fault -> fail ("setup fault: " ++ show fault)
    Right m -> pure m
  case finishEffect model resA (GotBytes "x") of
    Left rej -> assertEqual "stale code" CKR_GENERAL_ERROR (rejCode rej)
    Right _ -> fail "stale reservation must not commit"
  case finishEffect model resB (GotBytes "y") of
    Left rej -> fail ("unrelated session must proceed: " ++ show (rejCode rej))
    Right _ -> pure ()

casePublishFault :: IO ()
casePublishFault = do
  env <- newEnv defaultRules
  seatToken env slot0 >>= assertEqual "seat ok" (Right ())
  r <- publish env (StateDelta [DeltaCloseSession (SessionId 99)])
  case r of
    Left (FaultUnknownSession (SessionId 99)) -> pure ()
    other -> fail ("expected unknown-session fault, got: " ++ show other)
  -- Model unchanged: a real open still lands on session 1.
  r2 <- publish env (StateDelta [DeltaOpenSession (SessionId 1) slot0 False])
  assertEqual "open after fault" (Right ()) r2
