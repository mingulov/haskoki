{-# LANGUAGE OverloadedStrings #-}
module AsyncSpec (spec) where

import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (testCase)

import OwnershipCounters (counted)
import AsyncTests.Admission
import AsyncTests.Delivery

spec :: TestTree
spec = testGroup "Attached async"
  [ testCase "async sign: pending polls keep canaries; complete delivers once" (counted "m7-attached-async" "async-sign-pending-polls-keep-canaries-complete-delivers-once" caseFirstTest)
  , testCase "cancel wins: engine never runs; complete-after-cancel rejected" (counted "m7-attached-async" "cancel-wins-engine-never-runs-complete-after-cancel-rejected" caseCancelWins)
  , testCase "complete wins: late cancel loses and writes nothing" (counted "m7-attached-async" "complete-wins-late-cancel-loses-and-writes-nothing" caseCompleteWins)
  , testCase "start on sync-only session refused without allocating" (counted "m7-attached-async" "start-on-sync-only-session-refused-without-allocating" caseSessionGate)
  , testCase "drive error fails the job; nothing delivered" (counted "m7-attached-async" "drive-error-fails-the-job-nothing-delivered" caseDriveError)
  , testCase "completion codecs round-trip all three shapes" (counted "m7-attached-async" "completion-codecs-round-trip-all-three-shapes" caseCodecRoundTrip)
  , testCase "completion decode rejects adversarial frames" (counted "m7-attached-async" "completion-decode-rejects-adversarial-frames" caseCodecAdversarial)
  , testCase "wrong-function polling rejected; job intact" (counted "m7-attached-async" "wrong-function-polling-rejected-job-intact" caseWrongFunction)
  , testCase "one-handle job delivers a generated key" (counted "m7-attached-async" "one-handle-job-delivers-a-generated-key" caseGenKey)
  , testCase "two-handle job delivers a generated pair" (counted "m7-attached-async" "two-handle-job-delivers-a-generated-pair" caseGenKeyPair)
  , testCase "over-capacity refuses before pending" (counted "m7-attached-async" "over-capacity-refuses-before-pending" caseCapacity)
  , testCase "attached capacity bounds enforced at submit" (counted "m7-attached-async" "attached-capacity-bounds-enforced-at-submit" caseBadCapacity)
  , testCase "reap drops tombstones; live jobs survive" (counted "m7-attached-async" "reap-drops-tombstones-live-jobs-survive" caseReap)
  , testCase "sync sessions stay synchronous under async storm" (counted "m7-attached-async" "sync-sessions-stay-synchronous-under-async-storm" caseSyncStaysSync)
  , testCase "short buffers size without delivering or re-running" (counted "m7-attached-async" "short-buffers-size-without-delivering-or-re-running" caseShortBuffer)
  , testCase "handle completions need no byte buffer" (counted "m7-attached-async" "handle-completions-need-no-byte-buffer" caseHandleNoBuffer)
  , testCase "stale drive fails before running the effect" (counted "m7-attached-async" "stale-drive-fails-before-running-the-effect" caseDriveStale)
  , testCase "stale complete fails without publishing" (counted "m7-attached-async" "stale-complete-fails-without-publishing" caseCompleteStale)
  , testCase "complete of a closed session fails cleanly" (counted "m7-attached-async" "complete-of-a-closed-session-fails-cleanly" caseClosedSession)
  , testCase "cancel during drive waits, then wins" (counted "m7-attached-async" "cancel-during-drive-waits-then-wins" caseCancelDuringDrive)
  , testCase "concurrent complete vs cancel: exactly one winner" (counted "m7-attached-async" "concurrent-complete-vs-cancel-exactly-one-winner" caseConcurrentWinner)
  , testCase "drain after publish: short drains nothing, deliver drains once" (counted "m7-attached-async" "drain-after-publish-short-drains-nothing-deliver-drains-once" caseDrainAfterPublish)
  , testCase "retention bound: N delivered digests keep at most cap tombstones" (counted "m7-attached-async" "retention-bound-n-delivered-digests-keep-at-most-cap-tombstones" caseRetentionBound)
  , testCase "capped store: delivery + retry + cancel semantics unchanged" (counted "m7-attached-async" "capped-store-delivery-retry-cancel-semantics-unchanged" caseCappedSemantics)
  , testCase "byte retention bound: N max-size digests keep bytes within budget" (counted "m7-attached-async" "byte-retention-bound-n-max-size-digests-keep-bytes-within-budget" caseByteRetentionBound)
  , testCase "byte budget clears suite-shaped fills with headroom" (counted "m7-attached-async" "byte-budget-clears-suite-shaped-fills-with-headroom" caseByteBudgetHeadroom)
  , testCase "byte accounting prices every retained field" (counted "m7-attached-async" "byte-accounting-prices-every-retained-field" caseByteAccountingFields)
  , testCase "byte-evicted store: delivery + retry + cancel semantics unchanged" (counted "m7-attached-async" "byte-evicted-store-delivery-retry-cancel-semantics-unchanged" caseByteEvictionSemantics)
  , testCase "retained cipher slices are independent copies" (counted "m7-attached-async" "retained-cipher-slices-are-independent-copies" caseCipherSlicesIndependent)
  , testCase "committed eviction reclaims without a later table read" (counted "m7-attached-async" "committed-eviction-reclaims-without-a-later-table-read" caseCommitReclaimsWithoutRead)
  , testCase "eviction race under count trigger observes winner-or-unknown" (counted "m7-attached-async" "eviction-race-under-count-trigger-observes-winner-or-unknown" caseEvictionRaceCount)
  , testCase "eviction race under byte trigger observes winner-or-unknown" (counted "m7-attached-async" "eviction-race-under-byte-trigger-observes-winner-or-unknown" caseEvictionRaceBytes)
  , testCase "an update leaves no old value behind" caseUpdatesEvaluated
  , testCase "disable is idempotent; count tracks the enabled set" (counted "m7-attached-async" "disable-is-idempotent-count-tracks-the-enabled-set" caseDisableIdempotent)
  , testCase "lease snapshots: queued arbitration keeps epochs and writes exact" (counted "m7-attached-async" "lease-snapshots-queued-arbitration-keeps-epochs-and-writes-exact" caseLeaseSnapshotQueue)
  , testCase "incoherent call submit refused without consuming an id" (counted "m7-attached-async" "incoherent-call-submit-refused-without-consuming-an-id" caseCallMismatchRefused)
  , testCase "call submit with a mismatched session refused" (counted "m7-attached-async" "call-submit-with-a-mismatched-session-refused" caseCallSessionRefused)
  , testCase "legacy unstepped submits admitted via startFixtureJob" (counted "m7-attached-async" "legacy-unstepped-submits-still-admitted" caseLegacyUnsteppedAdmitted)
  , testCase "completion keeps an unrelated slot installed while it pended" (counted "m7-attached-async" "completion-keeps-an-unrelated-slot-installed-while-it-pended" caseCompletionKeepsUnrelatedSlot)
  , testGroup "checked submission"
    [ testCase "unstepped work refused without runner sink or id use" (counted "m7-checked-submission" "unstepped-work-refused-without-runner-sink-or-id-use" caseSubmitUnsteppedRefused)
    , testCase "fixture admission submits the same unstepped work" (counted "m7-checked-submission" "fixture-admission-submits-the-same-unstepped-work" caseFixtureAdmitsUnstepped)
    , testCase "sign work submitted under digest refuses" (counted "m7-checked-submission" "sign-work-submitted-under-digest-refuses" caseOuterSignUnderDigestRefused)
    , testCase "digest work submitted under sign refuses" (counted "m7-checked-submission" "digest-work-submitted-under-sign-refuses" caseOuterDigestUnderSignRefused)
    , testCase "call work submitted under key functions refuses" (counted "m7-checked-submission" "call-work-submitted-under-key-functions-refuses" caseOuterCallUnderKeyRefused)
    , testCase "key work submitted under call functions refuses" (counted "m7-checked-submission" "key-work-submitted-under-call-functions-refuses" caseOuterKeyUnderCallRefused)
    , testCase "real planner pairs still submit first try" (counted "m7-checked-submission" "real-planner-pairs-still-submit-first-try" caseRealPlansSubmitFirstTry)
    ]
  ]
