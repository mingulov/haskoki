{-# LANGUAGE ForeignFunctionInterface #-}
{-# LANGUAGE OverloadedStrings #-}
{- | Store preflight, explicit migration and recovery (AC-05):
released-binary fixtures, refused opens that write nothing, the
read-only snapshot and plan, the owned migration, and recovery.
-}
module PreflightSpec (spec, migrateChildMain, migrateChildSmallMain, reservedHolderMain) where

import Test.Tasty (DependencyType (AllFinish), TestTree, after, testGroup)
import Test.Tasty.HUnit (testCase)
import StoreSpec (EnvScope)
import Preflight.Migrate
import Preflight.Open
import Preflight.Owned
import Preflight.Plan
import Preflight.Recovery

spec :: IO EnvScope -> TestTree
spec mkScope = testGroup "Store preflight"
  [ testGroup "released fixtures"
      [ testCase "query URI refuses before the check" caseSpellingRefused
      , testCase "sha-256 is the standard digest" caseSha256Vector
      , testCase "sha-256 of the empty string" caseSha256Empty
      , testCase "sha-256 of the 448-bit FIPS message" caseSha256Long
      , testCase "v0.3.1.0 fixture matches its manifest" (caseFixtureManifest "v0.3.1.0")
      , testCase "v0.4.0.0 fixture matches its manifest" (caseFixtureManifest "v0.4.0.0")
      , testCase "v0.3.1.0 manifest names the committed generator and template" (caseManifestGenerator "v0.3.1.0")
      , testCase "v0.4.0.0 manifest names the committed generator and template" (caseManifestGenerator "v0.4.0.0")
      ]
  , testGroup "refused open"
      [ testCase "v0.3.1.0 store refuses unchanged under its own config" (caseOldStoreRefuses "v0.3.1.0" 1 False)
      , testCase "v0.3.1.0 store refuses unchanged under a drifted config" (caseOldStoreRefuses "v0.3.1.0" 1 True)
      , testCase "v0.4.0.0 store refuses unchanged under its own config" (caseOldStoreRefuses "v0.4.0.0" 2 False)
      , testCase "v0.4.0.0 store refuses unchanged under a drifted config" (caseOldStoreRefuses "v0.4.0.0" 2 True)
      , testCase "an empty schema-1 store refuses unchanged" caseEmptyV1Refuses
      , testCase "a fully provisioned schema-2 store refuses unchanged" caseProvisionedV2Refuses
      , testCase "schema 1 with a credentials table is corrupt, unchanged" caseV1WithCredentialsCorrupt
      , testCase "unknown schema versions refuse unchanged" caseUnknownVersionsRefuse
      , testCase "schema-3 rowless tokens still name their ids" caseV3RowlessNamesIds
      , testCase "a foreign WAL refuses the serving open, merging nothing" (caseServingRefusesForeignWal mkScope)
      , testCase "a FIFO store refuses the serving open without hanging" (caseServingRefusesFifoStore mkScope)
      ]
  , testGroup "snapshot"
      [ testCase "snapshot reads a released store without writing" caseSnapshotReadsFixture
      , testCase "snapshot never creates a missing store" caseSnapshotNeverCreates
      , testCase "snapshot reads a store in a read-only directory" caseSnapshotReadOnlyDir
      , testCase "snapshot refuses a hot journal, touching nothing" caseSnapshotRefusesJournal
      , testCase "snapshot refuses a symlinked, FIFO or device journal without hanging" (caseSnapshotRefusesNonRegularJournal mkScope)
      , testCase "snapshot diagnoses garbage and corrupt records" caseSnapshotDiagnoses
      , testCase "owner probe: absent and in-process live" caseProbeAbsentAndLive
      ]
  , testGroup "plan"
      [ testCase "v0.4.0.0 plan: freeze the rowless token, move to 3" casePlanV04
      , testCase "v0.3.1.0 plan: create the table, freeze both, move to 3" casePlanV031
      , testCase "a current provisioned store is openable" casePlanCurrentOpenable
      , testCase "a drifted catalog is an identity refusal" casePlanDrift
      , testCase "configured but unstored tokens are seeds, not migration" casePlanSeeds
      , testCase "plan rendering carries ids, never PINs" casePlanRedacted
      , testCase "config must select the same sqlite file" caseConfigSelects
      , testCase "config select compares decoded spellings" caseConfigSelectsUri
      , testCase "schema-3 rowless tokens plan a freeze with no version move" casePlanV3Rowless
      , testCase "a v0.4 async-created store plans a freeze and a move under the async home catalog" casePlanAsyncV04
      , testCase "a schema-3 async-created store is openable under the async home catalog" casePlanAsyncSeededV3
      , testCase "the async home entry is the async label with the home PINs" caseAsyncHomeEntry
      , testCase "check on a missing path says there is no store" casePlanMissingPath
      , testCase "check on a store held by another fd is refused as live" casePlanLiveOwner
      , testCase "check rides out a kernel lock released a moment later" casePlanTransientLockFree
      , testCase "store-full has its own refusal tag" caseStoreFullTag
      , testCase "the redaction check matches PINs at digit boundaries" caseNoPinsDigitBoundary
      , testCase "refusal prose names no relabel command and no phase" caseRefusalProse
      ]
  , testGroup "owned migration"
      [ testCase "schema 1 migrates: table, rows, marker; nothing else moves" caseOwnedMigratesV1
      , testCase "schema 2 migrates; an existing row is kept byte-exact" caseOwnedMigratesV2KeepsRow
      , testCase "a v0.4 async-created store migrates under the async plan" caseOwnedMigratesAsync
      , testCase "schema 3 freezes rows with the marker unchanged" caseOwnedFreezesAtV3
      , testCase "a freeze over an existing row aborts the whole migration" caseOwnedRefusesReplacingRow
      , testCase "a moved schema marker aborts unchanged" caseOwnedSchemaMoved
      , testCase "a crash before commit rolls back and releases ownership" caseOwnedCrashRollsBack
      , testCase "a full disk rolls back unchanged" caseOwnedFullDisk
      , testCase "the migration connection runs with synchronous EXTRA" caseOwnedPinsSynchronousExtra
      , testCase "ownership is refused while an owner is live" caseOwnedRefusesLive
      , testCase "ownership never creates a store file" caseOwnedNeverCreates
      ]
  , testGroup "migrate"
      [ testCase "v0.4.0.0: freeze the rowless token, keep the in-band row" caseMigrateV04
      , testCase "v0.3.1.0: freeze both tokens" caseMigrateV031
      , testCase "schema 3: freeze the rowless token, marker stays 3" caseMigrateSchema3Rowless
      , testCase "a v0.4 async-created store migrates under the async home catalog" caseMigrateAsyncV04
      , testCase "a current store needs nothing and gets no backup" caseMigrateNotNeeded
      , testCase "a drifted catalog refuses before any write" caseMigrateRefusesIdentityDrift
      , testCase "another store's config refuses before any write" caseMigrateRefusesConfigMismatch
      , testCase "unsafe backup directories refuse before any write" caseMigrateUnsafeBackupDirs
      , testCase "a live owner refuses before any write" caseMigrateLiveOwner
      , testCase "a hot journal refuses before ownership, both files untouched" caseMigrateHotJournal
      , testCase "a zero-byte journal is ignored" caseMigrateZeroByteJournal
      , testCase "a cold journal is cleared under exclusive locks, then the migration runs" caseMigrateClearsColdJournal
      , testCase "a cold journal plus a foreign -wal refuses with everything untouched" caseMigrateColdJournalWithWalRefuses
      , testCase "a migration through a symlink locks the target file" caseMigrateSymlinkLocksTarget
      , testCase "a store changed after the plan keeps its cold journal" caseMigrateStoreChangedKeepsColdJournal
      , testCase "a cold journal that vanished counts as already cleared" caseMigrateVanishedColdJournalCleared
      , testCase "a failure after the clear still reports the clearing" caseMigrateReportsClearOnFailure
      , testCase "a schema-3 store plus a cold journal needs nothing, journal untouched" caseMigrateSchema3ColdNotNeeded
      , testCase "a migration with no cold journal records cold-journal-removed: no" caseMigrateReceiptColdJournalNo
      , testCase "a cold journal while another process holds RESERVED refuses" (caseColdJournalReservedRefuses mkScope)
      , testCase "a store changed after the plan refuses" caseMigrateStoreChanged
      , testCase "an existing backup name is never overwritten" caseMigrateNeverOverwrites
      , testCase "all 100 backup names taken refuses" caseMigrateBackupNamesExhausted
      , testCase "a hashing failure refuses before any write" caseMigrateHashFailure
      , testCase "the clock: one reading names the backup, completion is read after the commit" caseMigrateClockReadings
      , testCase "the verified backup is recorded before BEGIN" caseBackupVerifiedBeforeBegin
      , testCase "a backup write failing after create refuses; only an existing name advances" caseMigrateBackupWriteFails
      , testCase "an interrupted backup write leaves no file" caseMigrateInterruptedWriteLeavesNoFile
      , testCase "a failed read-back after commit is reported with the backup" caseMigrateVerifyFails
      , testCase "a receipt name taken after the backup is never overwritten" caseMigrateReceiptFails
      , testCase "a stale receipt temporary from a crash is ignored, not fatal" caseMigrateStaleReceiptTmpIgnored
      , testCase "a stale receipt temporary from a dead pid is cleaned on the next migrate" (caseMigrateStaleReceiptTmpCleaned mkScope)
      , testCase "repeated interrupted backup writes leave no file" caseMigrateInterruptedWriteRepeated
      , testCase "a link failure for want of hard links falls back to a direct receipt write" caseMigrateReceiptLinkFallback
      , testCase "the link fallback never overwrites a taken receipt name" caseMigrateReceiptLinkFallbackNeverOverwrites
      , testCase "any other link failure stays a receipt failure" caseMigrateReceiptLinkOtherFails
      , testCase "a failed transaction keeps the store and the backup" caseMigrateTxnFailureKeepsStore
      , testCase "a COMMIT blocked by a reader rolls back unchanged" caseMigrateCommitBusyRollsBack
      , testCase "appended catalog tokens are left to the next open" caseMigrateLeavesSeedsToOpen
      , testCase "naming: candidate backup names" caseBackupCandidates
      , testCase "migrate errors render tags and paths, never PINs" caseMigrateErrorRender
      , testCase "a foreign sidecar refusal names moving both files aside" caseForeignSidecarRemedy
      , testCase "a COMMIT failure never claims the store was unchanged" caseMigrateCommitFailureHonest
      ]
  , testGroup "recovery"
      [ after AllFinish "/death after reservation leaves a gap, never reuse/" $
          testCase "a killed migration: refused, rolled back by the open, retried" (caseKilledMigrationRecovers mkScope)
      , after AllFinish "/death after reservation leaves a gap, never reuse/" $
          testCase "a killed migration: restore with the journal moved aside" (caseKilledRestoreMovesJournal mkScope)
      , after AllFinish "/death after reservation leaves a gap, never reuse/" $
          testCase "a killed small migration leaves a cold journal that migrate clears" (caseKilledSmallMigrationClears mkScope)
      , testCase "restore brings back the older credentials and schema" caseRestoreBringsBackOldCredentials
      , testCase "a newer schema is refused by open, check and migrate" caseNewerSchemaRefusedEverywhere
      , testCase "check reports from a read-only directory; migrate cannot own it" caseCheckNeverOwns
      ]
  ]
