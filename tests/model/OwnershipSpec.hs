{-# LANGUAGE ForeignFunctionInterface #-}
{-# LANGUAGE OverloadedStrings #-}
module OwnershipSpec (spec) where

import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (testCase)

import OwnershipCounters (counted)
import OwnershipTests.Leases
import OwnershipTests.NativeLifetime
import OwnershipTests.Publication
import OwnershipTests.Fixtures

spec :: TestTree
spec = testGroup "Ownership"
  [ testGroup "probes"
    [ testCase "throwing runner terminalizes the job"
        (guarded "throwing-runner" caseThrowingRunner)
    , testCase "killed runner terminalizes the job; cancellation preserved"
        (guarded "killed-runner" caseKilledRunner)
    , testCase "sequential update/release contract (synthetic)"
        (guarded "seq-update-release" caseSeqUpdateRelease)
    , testCase "interrupted delivery: terminal implies written"
        (guarded "interrupted-delivery" caseInterruptedDelivery)
    , testCase "commit drains before the delivery write"
        (guarded "drain-before-write" caseDrainBeforeWrite)
    , testCase "failing sink stays recoverable"
        (guarded "failing-sink" caseFailingSink)
    ]
  , testGroup "lease protocol"
    [ testCase "borrow holds the lock across use"
        (guarded "borrow-holds-lock" caseBorrowHoldsLock)
    , testCase "take waits for in-flight borrow"
        (guarded "take-waits" caseTakeWaitsForBorrow)
    , testCase "kill inside borrow restores the lock"
        (guarded "kill-in-borrow" caseKillInBorrowRestores)
    , testCase "snapshot lookup sees immutable values"
        (guarded "snapshot-lookup" caseSnapshotLookup)
    , testCase "kill during blocked sink stays recoverable"
        (guarded "kill-blocked-sink" caseKillDuringBlockedSink)
    , testCase "cancel while waiting for the lease dies killed; lease intact"
        (guarded "cancel-waiting-lease" caseCancelWhileWaitingForLease)
    ]
  , testGroup "lifetime gate"
    [ testCase "one-shot vs close stays typed"
        (guarded "gate-race-oneshot" caseGateRaceOneShot)
    , testCase "init vs close stays typed"
        (guarded "gate-race-init" caseGateRaceInit)
    , testCase "update vs close stays typed"
        (counted "m2-lifetime-gate" "gate-race-update" (guarded "gate-race-update" caseGateRaceUpdate))
    , testCase "final vs close stays typed"
        (counted "m2-lifetime-gate" "gate-race-final" (guarded "gate-race-final" caseGateRaceFinal))
    , testCase "release vs close frees once"
        (counted "m2-lifetime-gate" "gate-race-release" (guarded "gate-race-release" caseGateRaceRelease))
    , testCase "import vs close stays typed"
        (guarded "gate-race-import" caseGateRaceImportClose)
    , testCase "export vs close stays typed"
        (guarded "gate-race-export" caseGateRaceExportClose)
    , testCase "simultaneous close stays total"
        (counted "m2-lifetime-gate" "gate-simultaneous-close" (guarded "gate-simultaneous-close" caseGateSimultaneousClose))
    , testCase "close waits for an admitted borrower"
        (counted "m2-lifetime-gate" "gate-close-waits-borrow" (guarded "gate-close-waits-borrow" caseGateCloseWaitsForBorrow))
    , testCase "close waits through the take-to-consume window"
        (counted "m2-lifetime-gate" "gate-close-waits-final" (guarded "gate-close-waits-final" caseGateCloseWaitsForFinal))
    , testCase "interruption cleanup releases the gate for close"
        (counted "m2-lifetime-gate" "gate-close-after-interrupt" (guarded "gate-close-after-interrupt" caseGateCloseAfterInterrupt))
    , testCase "cancel while closing preserves the gate"
        (counted "m2-lifetime-gate" "gate-cancel-closing" (guarded "gate-cancel-closing" caseGateCancelWhileClosing))
    ]
  , testGroup "native ownership transfers"
    [ testCase "gated copy fault frees the output (sync)"
        (counted "m1-native-transfers" "gated-copy-fault" (guarded "gated-copy-fault" caseGatedCopyFaultSync))
    , testCase "parked copy dies ThreadKilled with zero outstanding"
        (counted "m1-native-transfers" "gated-copy-park" (guarded "gated-copy-park" caseGatedCopyParkKill))
    , testCase "pair fault between copies frees both"
        (counted "m1-native-transfers" "gated-pair-between" (guarded "gated-pair-between" caseGatedPairBetweenFault))
    , testCase "consuming final plus copy fault frees once (sync)"
        (counted "m1-native-transfers" "gated-final-fault" (guarded "gated-final-fault" caseGatedFinalFaultSync))
    , testCase "consuming final plus kill at copy frees once"
        (counted "m1-native-transfers" "gated-final-park" (guarded "gated-final-park" caseGatedFinalParkKill))
    , testCase "alloc fault before adoption fails clean"
        (counted "m1-native-transfers" "gated-adoption-alloc" (guarded "gated-adoption-alloc" caseGatedAdoptionAllocFail))
    , testCase "load fault before adoption frees the live env"
        (counted "m1-native-transfers" "gated-adoption-load" (guarded "gated-adoption-load" caseGatedAdoptionLoadFault))
    , testCase "parked pre-adoption load dies ThreadKilled, env freed"
        (counted "m1-native-transfers" "gated-adoption-park" (guarded "gated-adoption-park" caseGatedAdoptionParkKill))
    , testCase "alloc fault in digest init fails typed"
        (counted "m1-native-transfers" "gated-init-alloc" (guarded "gated-init-alloc" caseGatedInitAllocFail))
    , testCase "alloc fault in one-shot digest answers NOMEM"
        (counted "m1-native-transfers" "gated-digest-alloc" (guarded "gated-digest-alloc" caseGatedDigestAllocFail))
    , testCase "gated normal paths match production, zero outstanding"
        (counted "m1-native-transfers" "gated-normal-zero" (guarded "gated-normal-zero" caseGatedNormalZero))
    , testCase "more than 256 live digests free exactly once"
        (counted "m1-native-transfers" "gated-live-300" (guarded "gated-live-300" caseGatedLive300))
    ]
  , testGroup "publication contract"
    [ testCase "faulted publish drains releases, fails terminal, sink untouched"
        (guarded "faulted-publish-drains" caseFaultedPublishDrains)
    , testCase "keygen delivery failure retries with fresh handles"
        (guarded "keygen-delivery-retry" caseKeygenDeliveryRetry)
    ]
  , testGroup "typed driver"
    [ testCase "feed answer keeps unit shape"
        (guarded "feed-unit-shape" caseFeedUnitShape)
    , testCase "verify answer stays verdict-typed"
        (guarded "verify-verdict" caseVerifyVerdict)
    , testCase "driver error categories preserved"
        (guarded "driver-error-cats" caseDriverErrorCats)
    ]
  , testGroup "aux-output scope"
    [ testCase "call completion admits engine bytes and single bytes"
        (guarded "call-completion-in" caseCallCompletionIn)
    , testCase "call completion rejects multi and handle shapes"
        (guarded "call-completion-out" caseCallCompletionOut)
    ]
  , testGroup "retention scope"
    [ testCase "reap eligibility admits terminal only"
        (guarded "reap-eligibility" caseReapEligibilityMatrix)
    , testCase "tombstones accumulate until reaped; live cap unaffected"
        (guarded "tombstone-census" caseTombstoneCensus)
    , testCase "cancel after detach is unknown"
        (guarded "cancel-after-detach" caseCancelAfterDetach)
    ]
  , testGroup "handle registry"
    [ testCase "key codec roundtrips; salts distinguish"
        (counted "m3-handle-registry" "handle-key-codec" (guarded "handle-key-codec" caseHandleKeyCodec))
    , testCase "deterministic retire-then-use stays typed"
        (counted "m3-handle-registry" "handle-retire-then-use" (guarded "handle-retire-then-use" caseHandleRetireThenUse))
    , testCase "deterministic resolve-then-close stays typed"
        (counted "m3-handle-registry" "handle-resolve-then-close" (guarded "handle-resolve-then-close" caseHandleResolveThenClose))
    , testCase "resolve-vs-retire race stays typed"
        (counted "m3-handle-registry" "handle-resolve-retire" (guarded "handle-resolve-retire" caseHandleResolveRetire))
    , testCase "admission storm stays consistent"
        (counted "m3-handle-registry" "handle-admission-storm" (guarded "handle-admission-storm" caseHandleAdmissionStorm))
    , testCase "kill storm over admission retires clean"
        (counted "m3-handle-registry" "handle-kill-storm" (guarded "handle-kill-storm" caseHandleKillStorm))
    , testCase "close-drain vs in-flight stays typed"
        (counted "m3-handle-registry" "handle-close-race" (guarded "handle-close-race" caseHandleCloseRace))
    , testCase "foreign and bogus handles stay stale"
        (counted "m3-handle-registry" "handle-foreign-stale" (guarded "handle-foreign-stale" caseHandleForeignStale))
    , testCase "table salts are stable and distinguish contexts"
        (counted "m3-handle-registry" "handle-salt-stable" (guarded "handle-salt-stable" caseHandleSaltStable))
    , testCase "table salts are exact, nonzero, and stable"
        (counted "m3-handle-registry" "table-salt-exact" (guarded "table-salt-exact" caseTableSaltExact))
    , testCase "table salt mint refuses past the 32-bit bound"
        (counted "m3-handle-registry" "table-salt-bound" (guarded "table-salt-bound" caseTableSaltBound))
    ]
  , testGroup "attachment claims"
    [ testCase "table identities are unique and stable"
        (counted "m5-attachment-claims" "claim-table-id-unique" (guarded "claim-table-id-unique" caseTableIdUnique))
    , testCase "scoped retire is exact and idempotent"
        (counted "m5-attachment-claims" "claim-scoped-retire" (guarded "claim-scoped-retire" caseScopedRetireExactlyOnce))
    , testCase "rival refusal preserves the owner's cancel"
        (counted "m5-attachment-claims" "claim-rival-refusal" (guarded "claim-rival-refusal" caseRivalRefusalPreservesOwner))
    , testCase "session churn and removal retire async enablement"
        (counted "m5-attachment-claims" "retire-churn-removal" (guarded "retire-churn-removal" caseSessionRetirementAccounting))
    , testCase "failed close and removal leave enablement intact"
        (counted "m5-attachment-claims" "retire-rollback" (guarded "retire-rollback" caseRetirementRollback))
    ]
  ]
