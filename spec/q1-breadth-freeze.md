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

Baseline:
`spec/pkcs11-check/baseline-fast-3d75c264569f195e2b90417dd8b792ffdac012a3-openssl-memory.json`

Checker pin `3d75c264569f195e2b90417dd8b792ffdac012a3` (short
`3d75c26`), lane `fast`, backend `openssl-memory`, mode `direct`.

Quoted totals (equal to the baseline summary, checked by gate):

total=11467 passed=5757 failed=24 crashed=0 timeout=0 xfailed=643 skipped=5043

## Conversion accounting

Conversions at `3d75c26` are credited as the measured skip/xfail
delta against this freeze: 5043 skipped / 643 xfailed today. A
conversion banks when a later run at the same checker pin shows the
delta and the frozen baseline is re-frozen after review. Same-pin
before/after evidence is required; a pin move re-baselines the
freeze instead of crediting conversions.

Re-baseline record (2026-11-29): pin moved `f19a7e1` -> `3d75c26`
(pkcs11-check v0.3.2); totals moved 11466/5756/24/643/5043 ->
11467/5757/24/643/5043 (+1 collected for the new CTR overflow test,
which the accompanying CTR refusal fix turns into a pass). Pin move:
zero conversions credited.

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
