{- | Runtime lifecycle tests: init/finalize validation, the mutation
gate with explicit invalidation.

The conflict case proves the architecture rule: a call pinned to
invalidated state gets its source-defined rejection while an
unrelated session's reservation still holds.
-}
{-# LANGUAGE OverloadedStrings #-}
module LifecycleSpec (spec) where

import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (assertBool, assertEqual, testCase)

import Haskoki.Model (Model (..), addToken, emptyModel)
import Haskoki.Outcome
  ( DeltaOp (..)
  , ModelFault (..)
  , PlanResult (..)
  , PreparedCommit (..)
  , Rejection (..)
  , Reservation (..)
  , RevisionDep (..)
  , StateDelta (..)
  )
import Haskoki.Operation.Effect (CryptoResult (..))
import Haskoki.Request (FunctionId (..), Request (..))
import Haskoki.Rules (defaultRules)
import Haskoki.Runtime.Lifecycle
  ( CallbackSet (..)
  , InitArgs (..)
  , checkReservation
  , defaultInitArgs
  , finalize
  , initialize
  , invalidateSession
  , newEnv
  , publish
  , seatToken
  )
import Haskoki.Transition (finishEffect, planCall, publishDelta)
import Haskoki.Types
  ( Generation (..)
  , Outcome (..)
  , Pkcs11Version (..)
  , ReturnCode (..)
  , Revision (..)
  , SessionId (..)
  , SlotId (..)
  )

spec :: TestTree
spec = testGroup "runtime lifecycle"
  [ testCase "init validation table" caseInitTable
  , testCase "finalize needs init and zero sessions" caseFinalize
  , testCase "conflict rejects; unrelated session proceeds" caseConflict
  , testCase "publish faults leave the model unchanged" casePublishFault
  ]

slot0 :: SlotId
slot0 = SlotId 0

openReq :: Request
openReq = Request
  { reqVersion = Pkcs11_3_2
  , reqFunction = F_OpenSession
  , reqSession = Nothing
  , reqHandle = Nothing
  , reqInput = "slot=0,rw"
  , reqRegions = []
  }

-- | Open a session through plan+publish and return its id and model.
openOne :: Model -> IO (SessionId, Model)
openOne model = case planCall defaultRules model openReq of
  Immediate pc -> case publishDelta model (pcDelta pc) of
    Left fault -> fail ("open fault: " ++ show fault)
    Right m' -> pure (SessionId (mNextSession model), m')
  other -> fail ("open did not commit: " ++ show other)

caseInitTable :: IO ()
caseInitTable = do
  env <- newEnv defaultRules
  -- Fresh + default args initializes.
  r1 <- initialize env defaultInitArgs
  assertEqual "init ok" (OutcomeOk ()) r1
  -- Double init is denied.
  r2 <- initialize env defaultInitArgs
  assertEqual "double init" (OutcomeErr CKR_CRYPTOKI_ALREADY_INITIALIZED) r2
  -- Bad args are denied even when the table row changes: finalize
  -- first, then retry with reserved flags and partial callbacks.
  r3 <- finalize env
  assertEqual "finalize ok" (OutcomeOk ()) r3
  r4 <- initialize env (defaultInitArgs { iaReservedFlags = True })
  assertEqual "reserved flags" (OutcomeErr CKR_ARGUMENTS_BAD) r4
  r5 <- initialize env (defaultInitArgs { iaCallbacks = PartialCallbacks })
  assertEqual "partial callbacks" (OutcomeErr CKR_ARGUMENTS_BAD) r5
  r6 <- initialize env (defaultInitArgs { iaCallbacks = FullCallbacks })
  assertEqual "full callbacks" (OutcomeOk ()) r6

caseFinalize :: IO ()
caseFinalize = do
  env <- newEnv defaultRules
  r0 <- finalize env
  assertEqual "finalize while fresh" (OutcomeErr CKR_CRYPTOKI_NOT_INITIALIZED) r0
  _ <- initialize env defaultInitArgs
  seatToken env slot0 >>= assertEqual "seat ok" (Right ())
  -- Publish an open through the runtime gate.
  (sid, _) <- openOne (addToken emptyModel slot0)
  _ <- publish env (StateDelta [DeltaOpenSession sid slot0 False])
  r1 <- finalize env
  assertEqual "finalize with open session denied"
    (OutcomeErr CKR_GENERAL_ERROR) r1
  _ <- publish env (StateDelta [DeltaCloseSession sid])
  r2 <- finalize env
  assertEqual "finalize after close" (OutcomeOk ()) r2
  -- And the provider can be initialized again.
  r3 <- initialize env defaultInitArgs
  assertEqual "re-init ok" (OutcomeOk ()) r3

caseConflict :: IO ()
caseConflict = do
  env <- newEnv defaultRules
  _ <- initialize env defaultInitArgs
  seatToken env slot0 >>= assertEqual "seat ok" (Right ())
  -- Open A and B through the runtime; opens allocate rev 1, 2.
  _ <- publish env (StateDelta [DeltaOpenSession (SessionId 1) slot0 False])
  _ <- publish env (StateDelta [DeltaOpenSession (SessionId 2) slot0 False])
  let resA = Reservation "digest"
        [DepSession (SessionId 1) (Revision 1) (Generation 1)]
        Nothing Nothing
      resB = Reservation "digest"
        [DepSession (SessionId 2) (Revision 2) (Generation 1)]
        Nothing Nothing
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
                , DeltaBumpGeneration (SessionId 1) (Generation 2)
                ]) of
    Left fault -> fail ("setup fault: " ++ show fault)
    Right m -> pure m
  case finishEffect defaultRules model resA (GotBytes "x") of
    Left rej -> assertEqual "stale code" CKR_GENERAL_ERROR (rejCode rej)
    Right _ -> fail "stale reservation must not commit"
  case finishEffect defaultRules model resB (GotBytes "y") of
    Left rej -> fail ("unrelated session must proceed: " ++ show (rejCode rej))
    Right _ -> pure ()

casePublishFault :: IO ()
casePublishFault = do
  env <- newEnv defaultRules
  _ <- initialize env defaultInitArgs
  seatToken env slot0 >>= assertEqual "seat ok" (Right ())
  r <- publish env (StateDelta [DeltaCloseSession (SessionId 99)])
  case r of
    Left (FaultUnknownSession (SessionId 99)) -> pure ()
    other -> fail ("expected unknown-session fault, got: " ++ show other)
  -- Model unchanged: a real open still lands on session 1.
  r2 <- publish env (StateDelta [DeltaOpenSession (SessionId 1) slot0 False])
  assertEqual "open after fault" (Right ()) r2
