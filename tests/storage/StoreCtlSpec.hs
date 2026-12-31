{-# LANGUAGE OverloadedStrings #-}
{- | CLI store subcommands (hermetic temp dirs).

@store check@ diagnoses a store without writing; @store unlock@ refuses a
live store and clears an offline one's PIN locks and counters without
wiping anything.
-}
module StoreCtlSpec (spec, relChildMain) where

import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (testCase)
import StoreSpec (EnvScope)
import StoreCtl.Check
import StoreCtl.Migrate
import StoreCtl.Relative
import StoreCtl.Seed
import StoreCtl.Token
import StoreCtl.Unlock

spec :: IO EnvScope -> TestTree
spec mkScope = testGroup "Store commands"
  [ testCase "token show lists a token in use, without key values" caseTokenShow
  , testCase "token reset puts the new token back" caseTokenReset
  , testCase "live max-objects override admits over-base stores on open and config check" caseLiveOverrideReopens
  , testCase "config check refuses pending seeds on a read-only store" caseReadOnlySeeds
  , testCase "token reset refuses a store in use" caseTokenResetLive
  , testCase "token reset refuses a damaged saved copy" caseTokenResetBadPristine
  , testCase "token reset carries the IV counters across" caseTokenResetCarriesIvCounters
  , testCase "token reset clears stale staging" caseTokenResetCleansStaleStaging
  , testCase "token reset recovers a hot live journal" (caseTokenResetRecoversHotLiveJournal mkScope)
  , testCase "unlock refuses a live store" caseUnlockLive
  , testCase "unlock: usage errors exit 2" caseUnlockUsage
  , testCase "unlock: a missing store is refused, nothing created" caseUnlockMissing
  , testCase "unlock clears locks and counters on an offline store" caseUnlockOffline
  , testCase "unlock: no output carries a PIN" caseUnlockNoPins
  , testCase "seed: example PINs warn on stderr" caseSeedDemoPinsWarns
  , testCase "migrate: frozen example PINs warn" caseMigrateDemoPinsWarns
  , testCase "migrate: PIN digits in the scratch path and clock are not PIN bytes" caseMigratePinDigitsInRunTokens
  , testCase "PIN byte check: strict outside the cut run tokens" casePinBytesCheckStrict
  , testCase "restricted: seed refuses" caseRestrictedSeedRefuses
  , testCase "restricted: freeze refuses" caseRestrictedFreezeRefuses
  , testCase "check: a current store is ok (exit 0)" caseCheckOk
  , testCase "check: a v0.4 store needs migration (exit 1), unchanged" caseCheckMigrationRequired
  , testCase "check: the migration hint replays through the select" caseCheckHintReplays
  , testCase "sh argv capture ignores quoted command words" caseShArgvQuotedWord
  , testCase "check: a drifted catalog is refused (exit 1), unchanged" caseCheckIdentityRefused
  , testCase "check: a live owner is refused and keeps serving" caseCheckLive
  , testCase "check: a missing store is refused, nothing created" caseCheckMissing
  , testCase "check: another store's config is refused" caseCheckConfigMismatch
  , testCase "check: an undecodable --path reports the spelling, not a mismatch" caseCheckSpellingFirst
  , testCase "migrate: an undecodable --path reports the spelling, not a mismatch" caseMigrateSpellingFirst
  , testCase "migrate: an undecodable --backup-dir reports the spelling" caseMigrateBackupDirSpelling
  , testCase "migrate: a URI --backup-dir decodes and is used" caseMigrateBackupDirUri
  , testCase "migrate: a symlinked --backup-dir with a trailing slash refuses" caseMigrateBackupDirSymlinkSlash
  , testCase "migrate: a URI --backup-dir with a decoded trailing slash refuses" caseMigrateBackupDirUriSlash
  , testCase "migrate: a bad --backup-dir spelling beats a config mismatch" caseMigrateBackupSpellingFirst
  , testCase "check: a URI spelling with dot-dot through missing selects the store" caseCheckUriDotDot
  , testCase "migrate: a URI spelling with dot-dot through missing selects the store" caseMigrateUriDotDot
  , testCase "migrate: a symlinked --backup-dir with a terminal dot refuses" caseMigrateBackupDirSymlinkDot
  , testCase "migrate: a URI --backup-dir with a decoded terminal dot refuses" caseMigrateBackupDirUriDot
  , testCase "check: a hot journal is refused" caseCheckJournal
  , testCase "check: a cold journal names store migrate" caseCheckJournalCold
  , testCase "check: a newer schema is refused" caseCheckUnsupported
  , testCase "check: usage errors exit 2" caseCheckUsage
  , testCase "check: no output carries a PIN" caseCheckNoPins
  , testCase "check: broken config output carries no PIN" (caseCheckConfigNoPins "broken.toml" "[tokens]\nso_pins = [\"58213946\"\nlabels = 7\n")
  , testCase "check: mistyped value output carries no PIN" (caseCheckConfigNoPins "badval.toml" "[tokens]\nso_pins = 58213946\nuser_pins = [\"12873465\"]\n")
  , testCase "check: a -wal or -shm file is refused" caseCheckWalShm
  , testCase "check: a foreign WAL through a symlink refuses and writes no shm" (caseCheckSymlinkWal mkScope)
  , testCase "check: a hot journal through a symlink names the journal" caseCheckSymlinkHotJournal
  , testCase "migrate: a foreign WAL through a symlink refuses, keeping the credential" (caseMigrateSymlinkWal mkScope)
  , testCase "migrate: a bare symlink migrates the target" caseMigrateSymlinkBare
  , testCase "migrate: a failure after the clear still reports the clearing" caseMigrateCliReportsClearOnFailure
  , testCase "migrate: a backup that fails verification is removed" caseMigrateBadBackupRemoved
  , testCase "check: a FIFO store is refused without hanging" (caseCheckFifoStore mkScope)
  , testCase "migrate: a FIFO store is refused without hanging" (caseMigrateFifoStore mkScope)
  , testCase "migrate: a v0.4 store migrates (exit 0) and then checks ok" caseMigrateCliV04
  , testCase "migrate: a current store needs nothing (exit 0)" caseMigrateCliNotNeeded
  , testCase "migrate: a drifted catalog refuses (exit 1), nothing written" caseMigrateCliRefusesDrift
  , testCase "migrate: a live owner refuses (exit 1)" caseMigrateCliLive
  , testCase "migrate: a hot journal refuses (exit 1), both files untouched" caseMigrateCliJournal
  , testCase "migrate: a hot journal header refuses (exit 1), both files untouched" caseMigrateCliJournalHot
  , testCase "migrate: a -wal file refuses (exit 1), everything untouched" caseMigrateCliWal
  , testCase "migrate: a -shm file refuses (exit 1), everything untouched" caseMigrateCliShm
  , testCase "migrate: a cold journal plus a -wal refuses (exit 1), everything untouched" caseMigrateCliColdWal
  , testCase "migrate: a current store with a cold journal needs nothing, journal untouched" caseMigrateCliSchema3Cold
  , testCase "check: a symlinked, FIFO or device journal is refused without hanging" (caseCheckNonRegularJournal mkScope)
  , testCase "migrate: a missing backup dir refuses (exit 1), nothing written" caseMigrateCliMissingBackupDir
  , testCase "migrate: an unwritable backup dir refuses (exit 1), nothing written" caseMigrateCliUnwritableBackupDir
  , testCase "migrate: a wrong config refuses (exit 1), nothing written" caseMigrateCliWrongConfig
  , testCase "migrate: usage errors exit 2" caseMigrateCliUsage
  , testCase "migrate: no output or receipt carries a PIN" caseMigrateCliNoPins
  , testCase "migrate: an unexpected failure is a fixed redacted line" caseMigrateUnexpectedRedacted
  , testCase "check: an unexpected failure is a fixed tagged line with the type only" caseCheckUnexpectedTagged
  , testCase "migrate: an interrupt after planning is exit 130, never migrate-failed" caseMigrateInterrupt130
  , testCase "migrate: a sync failure after planning keeps a tag distinct from migrate-failed" caseMigrateSyncFailureDistinctTag
  , testCase "migrate: an unknown COMMIT outcome uses the migrate-commit-unknown tag" caseMigrateCommitUnknownTag
  , testCase "migrate: a non-interrupt async exception is rethrown, not reported" caseMigrateAsyncRethrown
  , testCase "config check looks at the store" caseConfigCheckStore
  , testCase "an attribute of a newer version is named" caseNewerAttribute
  , testCase "check: an interrupt is exit 130, never store-unreadable" caseCheckInterrupt130
  , testCase "check: a relative path through an absolute symlink reaches the target" (caseCheckRelativeThroughAbsoluteLink mkScope)
  , testCase "check: a relative path with dotdot through an absolute symlink reaches the target" (caseCheckRelativeDotDotThroughAbsoluteLink mkScope)
  , testCase "migrate: a relative path through an absolute symlink migrates the target" (caseMigrateRelativeThroughAbsoluteLink mkScope)
  , testCase "open: a relative storage.path through an absolute symlink serves the target" (caseOpenRelativeThroughAbsoluteLink mkScope)
  , testCase "open: a relative storage.path never serves a mirrored directory" (caseOpenRelativeThroughAbsoluteLinkMirror mkScope)
  , testCase "check: a dangling symlink refuses, creating nothing at the target" caseCheckDanglingLink
  , testCase "migrate: a dangling symlink refuses, creating nothing at the target" caseMigrateDanglingLink
  , testCase "open: a dangling symlink refuses, creating nothing at the target" caseOpenDanglingLink
  , testCase "check: a missing store under a symlinked parent reports the resolved path" caseCheckMissingUnderSymlinkedDir
  , testCase "migrate: a missing store under a symlinked parent refuses, writing nothing" caseMigrateMissingUnderSymlinkedDir
  , testCase "open: a missing store under a symlinked parent is created and served" caseOpenMissingUnderSymlinkedDir
  , testCase "migrate: the backup-dir guard follows a symlink to the real store dir" caseMigrateSymlinkBackupDir
  , testCase "migrate: after a clear, backup-exists stays honest about the store" caseMigrateClearBackupExistsHonest
  , testCase "migrate: after a clear, backup-failed stays honest about the store" caseMigrateClearBackupFailedHonest
  , testCase "migrate: after a clear, a failed transaction stays honest about the store" caseMigrateClearTxnFailedHonest
  , testCase "migrate: the clearing is on stdout before the backup verifies" caseMigrateClearRecordedAtClearTime
  , testCase "migrate: a backup that fails its read-back is removed" caseMigrateBackupReadbackFailureRemoved
  , testCase "check: with a cold journal, an identity refusal takes precedence" caseCheckColdJournalIdentityRefused
  ]
