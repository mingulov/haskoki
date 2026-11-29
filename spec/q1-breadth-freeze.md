# Q1 breadth-exit freeze form

Owner decision record for the v0.7.0 breadth exit (Q1). Decided
2026-11-29. This form freezes the reference totals every later
conversion delta is measured against; it changes only through a
reviewed re-freeze.

## Exit rule

Q1 exits on fix-or-reviewed-deferral per row: every in-scope ledger
row carries either a completed fix or a reviewed deferral with a
dated or event trigger. Rows outside the R-08 mechanism scope keep
their own verdicts and do not block the exit.

## Frozen reference totals

Baseline artifact (fast lane):
`spec/pkcs11-check/baseline-fast-3d75c264569f195e2b90417dd8b792ffdac012a3-openssl-memory.json`

Checker pin `3d75c264569f195e2b90417dd8b792ffdac012a3` (short
`3d75c26`), lane `fast`, backend `openssl-memory`, mode `direct`,
data setup: no vector data (`PKCS11_CHECK_DATA_DIR` unset; the fast
markers exclude the vector suites). The pin is also the
results-envelope SHA: the baseline gate's rule 0 requires
`provenance.framework.commit` in the results envelope to equal the
baseline's `checker_pin`.

Quoted totals (equal to the baseline `summary` section, checked by gate):

- total=11467: `summary.total` from `spec/pkcs11-check/baseline-fast-3d75c264569f195e2b90417dd8b792ffdac012a3-openssl-memory.json` at envelope SHA `3d75c264569f195e2b90417dd8b792ffdac012a3`
- passed=5757: `summary.passed` from `spec/pkcs11-check/baseline-fast-3d75c264569f195e2b90417dd8b792ffdac012a3-openssl-memory.json` at envelope SHA `3d75c264569f195e2b90417dd8b792ffdac012a3`
- failed=24: `summary.failed` from `spec/pkcs11-check/baseline-fast-3d75c264569f195e2b90417dd8b792ffdac012a3-openssl-memory.json` at envelope SHA `3d75c264569f195e2b90417dd8b792ffdac012a3`
- crashed=0: `summary.crashed` from `spec/pkcs11-check/baseline-fast-3d75c264569f195e2b90417dd8b792ffdac012a3-openssl-memory.json` at envelope SHA `3d75c264569f195e2b90417dd8b792ffdac012a3`
- timeout=0: `summary.timeout` from `spec/pkcs11-check/baseline-fast-3d75c264569f195e2b90417dd8b792ffdac012a3-openssl-memory.json` at envelope SHA `3d75c264569f195e2b90417dd8b792ffdac012a3`
- xfailed=643: `summary.xfailed` from `spec/pkcs11-check/baseline-fast-3d75c264569f195e2b90417dd8b792ffdac012a3-openssl-memory.json` at envelope SHA `3d75c264569f195e2b90417dd8b792ffdac012a3`
- skipped=5043: `summary.skipped` from `spec/pkcs11-check/baseline-fast-3d75c264569f195e2b90417dd8b792ffdac012a3-openssl-memory.json` at envelope SHA `3d75c264569f195e2b90417dd8b792ffdac012a3`

## Conversion accounting

Conversions at `3d75c26` are credited as the measured skip/xfail
delta against this freeze: 5043 skipped / 643 xfailed today. A
conversion banks when a later run at the same checker pin shows the
delta and the frozen baseline is re-frozen after review. Same-pin
before/after evidence is required; a pin move re-baselines the
freeze instead of crediting conversions. The 5043 skipped / 643
xfailed tallies are the Quoted totals `summary.skipped` and
`summary.xfailed` from the same baseline artifact at the same
envelope SHA.

Re-baseline record (2026-11-29): pin moved `f19a7e1` -> `3d75c26`
(pkcs11-check v0.3.2); totals moved 11466/5756/24/643/5043 ->
11467/5757/24/643/5043 (+1 collected for the new CTR overflow test,
which the accompanying CTR refusal fix turns into a pass). Pin move:
zero conversions credited.

## Conversions-banked log

No entries yet: this log stays empty until the first conversion
re-freeze lands. Each conversion appends one dated entry in the
schema below.

Entry schema (one block per conversion):

- date: `YYYY-MM-DD`, the re-freeze landing date.
- task: short name of the converting change (for example,
  `authwrap-c-framing`).
- before -> after: the frozen figures before and after the
  re-freeze, each bound exactly like the Quoted totals above
  (value plus `summary.<key>`, baseline artifact path, envelope
  SHA).
- converted: for skip conversions, the converted skip targets with
  reasons and counts (per-id skip records do not exist in any
  artifact, so reasons key the rows); for xfail conversions, the
  converted xfail ids.
- evidence-before: IMMUTABLE ref to the pre-conversion baseline:
  the baseline artifact path at its producing git revision (path
  plus commit SHA).
- evidence-after: IMMUTABLE ref to the post-conversion baseline in
  the same form (path plus commit SHA); or retained lane results
  with content digests when the baseline file alone cannot show
  the run.

The envelope SHA stays as checker provenance: it names the checker
pin the numbers were read at. It cannot version same-pin
re-freezes: two baselines frozen at one pin share one envelope SHA,
so the git revision (or the results content digest) is what tells
them apart.

## First conversion target

The first conversion target is the 6 authenticated-wrap skips in
the reason-mapped census: `C_WrapKeyAuthenticated` not implemented,
5 plain plus 1 colon-variant reason
(`testcases/test_authenticated_wrap.py` and
`testcases/ckr/test_ckr_v32_raw.py`).

## Q5 first-profile choice

The Q5 first restricted profile is the no-DES direct-memory
scenario, defined in [no-des-scenario](no-des-scenario.md). The
no-historical alternative was recorded and not chosen. Runnable
profile enforcement is Phase 4 scope.

## Sign-off

Owner: Denis Mingulov — Date: 2026-11-29 — The Q1 exit rule, the
reference totals, and the Q5 first-profile choice above stand as
the Phase 1 freeze.
