{- | C_Initialize diagnostic contract (R-09c): a standard-surface
open refused with a typed store error best-effort emits one JSONL
cause row through the acquisition tracer before returning NULL, so
the C caller - who only sees CKR_GENERAL_ERROR - can read the typed
refusal from the drained trace when tracing is enabled and the row
survives the queue and the sink. Only the store step reports: the
initialization and backend failure arms return NULL with no row.

Row shape: function @C_Initialize@, disposition @rejected@, ckr 5,
mode @sync@, reason @\<tag\>: \<remedy\>@ with trace-safe fixed
remedy text (no store payload bytes; @store check@ reports the
detail it can see - never the serving open's counter validation or
seed write). Tags reuse the CLI vocabulary where it applies, so one
doc table covers both surfaces.

* behavioral probes: injected @saOpenStore@ refusals (seating,
  SQLite, identity, migration, lock-branch) each emit exactly one
  row with the pinned fields; a tracer-less refused open still
  returns NULL without throwing; a successful open emits no
  @C_Initialize@ row; a real instance over a directory-as-store
  proves the rollback close drains the exact row to the trace file;
* renderer pins: 'renderInitRefusal' maps every 'StdStoreError'
  constructor (and every 'StoreError' constructor through the
  SQLite arm, both 'StoreIO' branches included) to its exact
  @(tag, remedy)@ pair;
* tag agreement: the SQLite arm reuses 'renderStoreRefusal' tags
  verbatim, pinned equal per constructor;
* doc pin: every cell of the init-refusal table in
  @docs/operations-notes.md@ is compared against its tag's expected
  content (tag set, surfaces, reachability, renderer-sourced remedy
  wordings).
- best-effort delivery: tracing disabled, queue overflow, or sink
  failure loses the row (the NULL is returned either way).
-}
module InitDiagnosticSpec (spec) where

import Test.Tasty (TestTree, inOrderTestGroup, testGroup)
import Test.Tasty.HUnit (testCase)
import InitDiagnostic.Paths
import InitDiagnostic.Processes

spec :: TestTree
spec = testGroup "C_Initialize diagnostics"
  [ testCase "seating refusal emits one cause row" caseSeatingRow
  , testCase "SQLite refusal emits one cause row" caseSQLiteRow
  , testCase "identity refusal emits one cause row" caseIdentityRow
  , testCase "migration refusal emits one cause row" caseMigrationRow
  , testCase "tracer-less refusal is NULL without throwing" caseNoTracerNull
  , testCase "successful open emits no C_Initialize row" caseSuccessSilent
  , testCase "rollback close drains the cause row" caseRollbackCloseDrainsRow
  , testCase "renderer pins every constructor" caseRendererPins
  , testCase "SQLite arm reuses CLI tags" caseTagAgreement
  , testCase "reasons are single-line tag-safe text" caseReasonShape
  , testCase "the documentation has every tag" caseDocTags
  , testCase "trace file aliasing the store is skipped" caseAliasSkipped
  , testCase "distinct trace file keeps the row" caseDistinctWrites
  , testCase "trace file symlinked to the store is skipped" caseSymlinkSkipped
  , testCase "trace file hardlinked to the store is skipped" caseHardlinkSkipped
  , testCase "store path with missing interior resolves like the opener" caseDotDotSkipped
  , testCase "unproven store side fails closed" caseUnprovenSkipped
  , testCase "missing store parent keeps the row" caseMissingParentEmits
  , testCase "bind-mounted journal alias is skipped" caseBindMountSkipped
  , testCase "dangling trace link to a shadow is skipped" caseDanglingSkipped
  , testCase "case-variant trace spelling fails closed" caseVariantSkipped
  , testCase "URI store guards the decoded spelling" caseUriDecodedSkipped
  , testCase "short writes retry to completion" caseShortWriteRetries
  , testCase "percent-escapes decode as UTF-8" caseUriPercentDecoded
  , testCase "decoded dot-dot normalizes like the opener" caseUriDotDotSkipped
  , testCase "undecodable file: URI fails closed" caseUriUndecodableSkipped
  , testCase "dot-slash file: URI tests the resolved spelling" caseUriDotSlashSkipped
  , testCase "NUL escape in a URI fails closed" caseUriNulSkipped
  , testCase "procfs magic link identity matches" caseMagicLinkSkipped
  , testCase "casefold twins match" caseCasefoldSkipped
  , testCase "dangling sidecar link target is skipped" caseShadowDanglingSkipped
  , testCase "bind-mounted dangling target is skipped" caseBindMountDanglingSkipped
  , testCase "surrogate-escape spelling is skipped" caseSurrogatePathSkipped
  , testCase "encoding names classify UTF-8" caseEncodingNames
  , testCase "non-ASCII drops without UTF-8" caseEncodingDropQuadrants
  , testCase "guard drops non-ASCII under simulated latin1" caseLatin1Drop
  , testCase "pre-resolve spelling drops" caseSpellingDrops
  , testCase "unresolved surrogate spelling is skipped" caseRawSurrogateLinkSkipped
  , testCase "forty-link chain resolves" caseFortyLinksResolve
  , testCase "forty-one-link chain drops" caseFortyOneLinksDrop
  , testCase "spawn-flake retry spans five attempts" caseRetryDepth
  -- FIFO/fd-count assertions race fork+exec children: tasty runs
  -- tests in parallel by default, and a child forked mid-test
  -- inherits every open descriptor - a pre-exec child still holds
  -- each with cloexec pending, so it counts as a live reader and
  -- breaks ENXIO/EOF expectations in a concurrently running case.
  -- These nine never overlap each other; every descriptor they open
  -- is close-on-exec, so nothing unintended survives past exec -
  -- the sync-pin test asserts the single deliberate survivor (the
  -- exec'd child's stdout dup).
  , inOrderTestGroup "FIFO and fork-sensitive"
    [ testCase "drain to a readerless FIFO returns" caseFifoDrainReturns
    , testCase "drain to a connected full FIFO returns" caseFifoFullReturns
    , testCase "disconnected FIFO fails, never terminates" caseFifoEpipeMasked
    , testCase "holder is close-on-exec" caseFifoHolderCloexec
    , testCase "exec'd children keep no sync fds" caseSyncPipeCloexec
    , testCase "stopped child cannot hang the sync read" caseSyncReadTimeouts
    , testCase "EOF with live child reaps without hanging" caseSyncEofReapsLive
    , testCase "timed-out read reaps and closes before failing" caseSyncTimeoutCleansUp
    , testCase "write-only FIFO fails the row" caseFifoWriteOnlyFails
    ]
  ]
