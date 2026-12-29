{- | Store contract suite.

Persist token objects, close, reload from the
same store identity, and obtain the SAME logical data with FRESH
handles. Handles are minted by the live model, never resurrected
from disk: the stored encoding carries no handle field at all (the
object-document key set pins that), and the reloaded objects bind
whatever handles the new generation's counters hand out.

The suite is parameterized over the backend opener so Memory and
SQLite satisfy the SAME contract ('contractSpec'). Backend-specific
fixtures (a 'MemoryWorld' vs a SQLite file path) supply the shared
store identity across the close/reopen boundary.
-}
module StoreSpec
  ( spec
  , contractSpec
  , Opener (..)
  , EnvScope
  , newEnvScope
  , holderMain
  , spawnHolderEnv
  , releaseHolder
  , awaitHolderExit
  , makeTempDir
  , expectRight
  , expectJust
  , expectInspect
  , expectCreated
  , seedStore
  , demoJobPending
  , demoJobResult
  , freshObject
  ) where

import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (testCase)

import StoreFixtures
  ( EnvScope, awaitHolderExit
  , makeTempDir, newEnvScope
  , releaseHolder
  )
import Store.Contract
import Store.Files
import Store.UriTwins
import Store.Ownership
import Store.TokenParsing
import Store.OpenRecon
import Store.AttrCodec
import Store.JobDocs
import Store.Fixtures

-- | Both backends run the shared contract, plus sqlite-only cases.
spec :: IO EnvScope -> TestTree
spec mkScope = testGroup "store contract"
  [ contractSpec "memory" memoryOpener
  , contractSpec "sqlite" sqliteOpener
  , testGroup "sqlite-only"
      [ testCase "held lock and guard fds are close-on-exec" testHeldFdsCloexec
      , testCase "lock fds are opened close-on-exec, never set afterwards" testOpenFdSourceGate
      , testCase "garbage file is rejected without rewrite" testGarbageRejected
      , testCase "future schema version rejected without rewrite" testFutureVersionRejected
      , testCase "version-1 database refuses without writing" testV1RefusesWithoutWriting
      , testCase "version-2 database refuses without writing" testV2RefusesWithoutWriting
      , testCase "URI twin sees the same sidecars" caseUriTwinSidecar
      , testCase "URI twin sees the same lock" caseUriTwinLock
      , testCase "alias plus URI twin sees the same lock" caseUriTwinAlias
      , testCase "undecodable URI refuses cleanly" caseUriUndecodable
      , testCase "URI with query refuses" caseUriQuery
      , testCase "URI with fragment refuses" caseUriFragment
      , testCase "nested file: URI refuses" caseUriNested
      , testCase "a spelling resolving to a URI refuses" caseUriAfterResolve
      , testCase ":memory: refuses at resolve and at open" caseMemoryRefuses
      , testCase "a localhost-authority twin sees the same sidecars" caseUriAuthorityTwin
      , testCase "a non-local authority refuses" caseUriAuthorityRefuses
      , testCase "async store open refuses a version-1 store without writing" testV1AsyncRefusalWritesNothing
      , testCase "async store open seeds the home credential and reopens" testAsyncOpenSeedsHomeCredential
      , testCase "corrupt records diagnosed" testCorruptDiagnosed
      , testCase "raw columns contain no pointers or handles" testRawColumnsClean
      , testCase "a destroyed object leaves no bytes in the file" testDestroyedBytesGone
      , testCase "live schema matches spec/storage-schema.sql" testSchemaShape
      , testCase "processes share a store; offline commands wait for the last" (testSharedUse mkScope)
      , testCase "second open in the same process refuses" testSecondOpenRefuses
      , testCase "a lock file left by an old version is ignored" testLeftoverLockIgnored
      , testCase "commits of others are news once, own commits never" testNews
      , testCase "the write lock spans a call and ends with it" testWriteLock
      , testCase "own marks are not marks of another process" testMarks
      , testCase "cancelled open retries a faulted close" testCancelledOpenRetriesClose
      , testCase "death after reservation leaves a gap, never reuse" (testReserveDeathGap mkScope)
      ]
  , testGroup "token identity parsing"
      [ testCase "pinned token_ids parse and project" casePinnedIdsParse
      , testCase "duplicate token_ids refused" caseDuplicateIdsRefused
      , testCase "ragged token_ids refused" caseRaggedIdsRefused
      , testCase "malformed token_ids refused" caseMalformedIdsRefused
      , testCase "non-home slot zero id refused" caseNonHomeIdRefused
      , testCase "absent token_ids read positionally" caseAbsentIdsPositional
      , testCase "token_ids without labels refused" caseIdsWithoutLabelsRefused
      , testCase "hand-built id mismatch falls back to positional" caseMismatchFallsBack
      , testCase "duplicate desired identity refuses" caseDuplicateDesiredRefuses
      , testCase "reconciler enforces the home anchor" caseReconcilerHomeAnchor
      , testCase "token serial is the canonical 16-hex identity" caseTokenSerialCanonical
      , testCase "desired tokens project the pinned catalog" caseDesiredTokensProject
      , testCase "catalog credential follows identity, not position" caseCatalogCredentialByIdentity
      , testCase "tokens without credentials are listed ascending" caseTokensWithoutCredentials
      ]
  , testGroup "standard open reconciliation"
      [ testCase "standard open seeds a fresh file positionally" caseOpenSeedsFresh
      , testCase "a failed seed commit leaves neither tokens nor credentials" caseOpenSeedFailsAtomically
      , testCase "a credential insert failing inside the seed rolls the tokens back" caseOpenSeedCredentialFailureLeavesNoToken
      , testCase "an appended catalog token seeds one token and one credential" caseOpenAppendSeedsOne
      , testCase "standard open refuses a reorder with the actionable message" caseOpenReorderRefuses
      , testCase "standard open refuses a removal, preserving the file" caseOpenRemovalRefuses
      , testCase "standard open accepts after an explicit move" caseOpenAcceptsMoved
      , testCase "standard open refuses an interrupted move until completed" caseOpenInterruptedRefuses
      , testCase "standard open refuses a positional downgrade over a moved store" caseOpenDowngradeRefuses
      , testCase "a config PIN edit leaves the seeded credentials in force" caseOpenPinEditIgnoredAfterSeed
      , testCase "legacy tokens without credentials refuse as migration-required" caseOpenLegacyRefusesMigrationRequired
      , testCase "a mixed store names only its legacy tokens" caseOpenMixedLegacyNamesOnlyLegacy
      , testCase "identity drift refuses before missing credentials" caseOpenIdentityRefusalPrecedesMigration
      , testCase "a schema-1 legacy store refuses before any write" caseOpenSchema1LegacyRefusesWithoutWrite
      , testCase "a schema-1 identity refusal writes nothing" caseOpenSchema1IdentityRefusalWithoutWrite
      , testCase "publication resolves moved slots through the reconciled layout" caseProjectionUsesReconciledLayout
      ]
  , testGroup "attribute codec"
      [ testCase "history attributes round-trip" testHistoryAttrsRoundTrip
      , testCase "legacy map encodes to the v0.4 golden bytes" testLegacyGoldenBytes
      ]
  , testGroup "job-document codec"
      [ testCase "0.9 job documents decode and re-encode golden" testJobDocGolden
      ]
  ]
