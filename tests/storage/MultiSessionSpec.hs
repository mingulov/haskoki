{- | Multi-session store proofs.

Two sessions share one store handle with interleaved commits (no lost
updates); revision conflicts surface as the typed
'StoreRevisionConflict' error, never silent overwrites. Close
serializes with use: a close issued against an in-flight
commit or a queued load waits instead of tearing the handle, and
a failed close retains ownership, refuses new operations, and
reports, until a retry closes for real. Both backends run the
same cases.
-}
{-# LANGUAGE OverloadedStrings #-}

module MultiSessionSpec (spec) where

import Control.Exception (bracket)
import System.Directory (removeDirectoryRecursive)
import System.FilePath ((</>))
import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (testCase)
import Haskoki.Runtime.Storage.Memory (newMemoryWorld, openMemoryStoreWith)
import Haskoki.Runtime.Storage.SQLite (openSQLiteStoreWith)
import StoreSpec (EnvScope, makeTempDir)
import MultiSession.Auth
import MultiSession.Concurrency
import MultiSession.Fixtures
import MultiSession.Journey
import MultiSession.Seams

spec :: IO EnvScope -> TestTree
spec mkScope = testGroup "Multi-session store"
  [ testGroup "memory"
      [ testCase "interleaved commits lose no updates" $
          withMemoryIdentity testInterleaved
      , testCase "revision conflict is typed, never a silent overwrite" $
          withMemoryIdentity testConflict
      , testCase "commit in flight serializes with close" $
          withMemoryIdentity testCommitCloseBarrier
      , testCase "queued load serializes with close" $
          withMemoryIdentity testLoadCloseBarrier
      , testCase "failed close retains ownership and retry succeeds" $
          withMemoryIdentity testFailedCloseRetains
      , testCase "throwing close probe never strands the handle" $
          withMemoryIdentity testCloseProbeThrows
      , testCase "killed close never strands the handle" $
          withMemoryIdentity testCloseKillDuringProbe
      , testCase "concurrent reservations never share an id" $
          withMemoryIdentity testConcurrentReserve
      , testCase "concurrent moves to one slot serialize" $
          withMemoryIdentity testConcurrentMove
      ]
  , testGroup "sqlite"
      [ testCase "interleaved commits lose no updates" $
          withSQLiteIdentity testInterleaved
      , testCase "revision conflict is typed, never a silent overwrite" $
          withSQLiteIdentity testConflict
      , testCase "commit in flight serializes with close" $
          withSQLiteIdentity testCommitCloseBarrier
      , testCase "queued load serializes with close" $
          withSQLiteIdentity testLoadCloseBarrier
      , testCase "failed close retains ownership and retry succeeds" $
          withSQLiteIdentity testFailedCloseRetains
      , testCase "throwing close probe never strands the handle" $
          withSQLiteIdentity testCloseProbeThrows
      , testCase "killed close never strands the handle" $
          withSQLiteIdentity testCloseKillDuringProbe
      , testCase "concurrent reservations never share an id" $
          withSQLiteIdentity testConcurrentReserve
      , testCase "concurrent moves to one slot serialize" $
          withSQLiteIdentity testConcurrentMove
      ]
  , testCase "commit tests observe death deterministically (no busy-spin)" caseNoBusySpin
  , testCase "login lockout persists across close, reopen, and a second process" (caseLoginLockoutDurable mkScope)
  , testCase "edited config PINs never replace seeded durable credentials" caseConfigPinEditIgnored
  , testCase "a stored token without a credential row refuses the open" caseRowlessTokenFailsClosed
  , testCase "a rowless token admitted past the open serves no login" caseUnbackedSlotFailsClosed
  , testCase "a credential row deleted while serving fails closed on re-sync" caseRowDeletedLaterFailsClosed
  , testCase "failed durable auth write fails the login closed" caseLoginFailClosed
  , testCase "a full disk answers CKR_DEVICE_MEMORY" caseLoginDiskFull
  , testCase "unknown-but-landed login reconciles and serves on" caseLoginUnknownLanded
  , testCase "landed login publishes despite reload failure" caseLoginReloadFailsLanded
  , testCase "per-token lockout is independent and durable" caseLoginTokenIndependent
  , testCase "token serial is the durable identity, not the slot" caseSerialFromIdentity
  , testCase "serials and credentials follow a non-home move" caseSerialFollowsMove
  , testCase "the same label under a different id has a different serial" caseSameLabelDifferentId
  , testCase "InitToken keeps the serial and replaces the credential row" caseInitTokenKeepsSerial
  , testCase "a restart keeps the serial, objects and jobs, never a login" caseRestartPreservesIdentity
  , testCase "changed PIN persists across close and reopen" caseSetPinDurable
  , testCase "SO InitPIN recovers a locked-out user" caseInitPinRecovery
  , testCase "offline unlock recovers a locked-out user without rotating PINs" caseUnlockRecoveryTwin
  , testCase "InitToken resets the token and unsets the user PIN" caseInitTokenResets
  , testCase "refused PIN change preserves the credential" caseSetPinRefusedPreserves
  , testCase "public read/write session changes the user PIN" caseSetPinPublic
  , testCase "read-only sessions refuse provisioning" caseProvisionReadOnly
  , testCase "failed provisioning write dirties the view, login fails closed" caseProvisionDirty
  , testGroup "non-home InitToken store failure (sqlite seams)"
      [ testCase "injected body failure keeps the old credential, label and generation" caseInitTokenBodyFailure
      , testCase "injected cleanup failure quarantines the connection until reopen" caseInitTokenCleanupFailure
      , testCase "injected unknown COMMIT keeps the token quarantined, never replays" caseInitTokenCommitUnknown
      ]
  , testGroup "provision journey"
      [ testCase "fresh processes run provision, change, lockout, recovery and reset" (caseProvisionJourneyFresh mkScope)
      , testCase "sibling rows survive the journey byte-equal" (caseProvisionSiblingIsolation mkScope)
      , testCase "a completed change refuses the stale PIN in a fresh process" (caseProvisionStaleRefused mkScope)
      ]
  ]

-- | Fresh memory identity per case.
withMemoryIdentity :: (OpenWith -> IO ()) -> IO ()
withMemoryIdentity use = do
  world <- newMemoryWorld
  use (\lim inj -> openMemoryStoreWith world lim inj)

-- | Fresh SQLite file identity per case, cleaned up afterwards.
withSQLiteIdentity :: (OpenWith -> IO ()) -> IO ()
withSQLiteIdentity use =
  bracket (makeTempDir "haskoki-multisession-test") removeDirectoryRecursive $ \dir ->
    use (\lim inj -> openSQLiteStoreWith (dir </> "store.db") lim inj)
