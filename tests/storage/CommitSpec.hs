{- | Commit-protocol suite.

Each case simulates the runtime rule: the in-memory model delta
publishes if and only if the store reports 'Committed'
('decidePublication'). Durable and model state must agree whenever
a token is servable; any uncertainty quarantines the token until
an authoritative reload resolves it.

* Pre-commit failure: rollback, durable and model success
  unpublished, no commit counted.
* Ambiguous commit: the observed outcome is discarded and a
  reload/reconcile decides; the PKCS#11 operation is NEVER
  reissued (exactly one durable commit, exactly one verification
  reload).
* Ambiguous + verification failure: 'CommitUnknown', the token
  quarantines, commits touching it refuse, and an authoritative
  reload clears the quarantine and reconciles publication.
* Post-commit failure: durable truth is 'Committed' but the token
  quarantines until reload resolves it.
* The commit region runs masked: both commit probes observe
  'MaskedInterruptible'.
* SQLite body failure (SQLite only): the first failed statement
  of the transaction body stops every later delta group - after
  an injected @RAISE(ROLLBACK)@ (sequencing only), a
  still-active statement ABORT, and a genuine page-cap
  @SQLITE_FULL@ that SQLite answers by rolling the whole
  transaction back - and every logical table is unchanged on
  reopen.
* SQLite COMMIT and cleanup failure (SQLite only): a genuine
  @SQLITE_BUSY@ COMMIT with the transaction still active rolls
  back to an exact 'NotCommitted'; an injected COMMIT failure
  after the transaction ended is 'CommitUnknown' with the token
  quarantined and the COMMIT never reissued; an injected ROLLBACK
  denial that leaves the transaction open quarantines the whole
  connection until a rolling-back reload or a close; and a
  partial ambiguous-verification reload is unknown, never
  "absent".
* Interruption is honestly scoped: a kill delivered after the
  commit result is determined is observed as 'ThreadKilled' via
  outcome capture while the captured 'Committed' result stays
  durable whole, and ordinary completion fails the cancellation
  assertion. Forcing an exception pending inside every native SQL
  window is explicitly out of scope.
-}
{-# LANGUAGE OverloadedStrings #-}
module CommitSpec (spec) where

import Control.Exception (bracket)
import System.Directory (removeDirectoryRecursive)
import System.FilePath ((</>))
import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (testCase)
import Haskoki.Runtime.Storage.Memory (newMemoryWorld, openMemoryStoreWith)
import Haskoki.Runtime.Storage.SQLite (openSQLiteStoreWith)
import StoreSpec (makeTempDir)
import Commit.Decisions
import Commit.Failures
import Commit.Fixtures
import Commit.Identity
import Commit.Limits
import Commit.Protocol

spec :: TestTree
spec = testGroup "commit protocol"
  [ testGroup "decisions"
      [ testCase "publication advice follows classification" testAdvice
      , testCase "reload reconciliation compares full records" testReconcile
      , testCase "object size from part lengths is the document size" testObjectRecordBytes
      , testCase "reservation step reconciles without lowering" testNextJobReservation
      , testCase "durable delta classification names every list" testDeltaClasses
      , testCase "auth codec persists counters, never the session" testAuthCodec
      , testCase "scrubbed puts reconcile present" testScrubbedReconcile
      , testCase "auth projection commits durable moves only" testAuthProjection
      , testCase "unchanged auth skips the projection load" testAuthPutsSkipLoad
      ]
  , testGroup "memory" (protocolCases withMemoryIdentity)
  , testGroup "sqlite" (protocolCases withSQLiteIdentity)
  , testGroup "limits-memory" (limitCases withMemoryIdentity)
  , testGroup "limits-sqlite" (limitCases withSQLiteIdentity)
  , testGroup "identity-memory" (identityCases withMemoryIdentity)
  , testGroup "identity-sqlite" (identityCases withSQLiteIdentity)
  , testGroup "body-failure-sqlite" bodyFailureCases
  , testGroup "commit-failure-sqlite" commitFailureCases
  ]

-- | Fresh memory identity per case.
withMemoryIdentity :: (OpenWith -> IO ()) -> IO ()
withMemoryIdentity use = do
  world <- newMemoryWorld
  use (\lim inj -> openMemoryStoreWith world lim inj)

-- | Fresh SQLite file identity per case, cleaned up afterwards.
withSQLiteIdentity :: (OpenWith -> IO ()) -> IO ()
withSQLiteIdentity use =
  bracket (makeTempDir "haskoki-commit-test") removeDirectoryRecursive $ \dir ->
    use (\lim inj -> openSQLiteStoreWith (dir </> "store.db") lim inj)
