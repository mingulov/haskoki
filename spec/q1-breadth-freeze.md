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

- total=12253: `summary.total` from `spec/pkcs11-check/baseline-fast-3d75c264569f195e2b90417dd8b792ffdac012a3-openssl-memory.json` at envelope SHA `3d75c264569f195e2b90417dd8b792ffdac012a3`
- passed=6125: `summary.passed` from `spec/pkcs11-check/baseline-fast-3d75c264569f195e2b90417dd8b792ffdac012a3-openssl-memory.json` at envelope SHA `3d75c264569f195e2b90417dd8b792ffdac012a3`
- failed=25: `summary.failed` from `spec/pkcs11-check/baseline-fast-3d75c264569f195e2b90417dd8b792ffdac012a3-openssl-memory.json` at envelope SHA `3d75c264569f195e2b90417dd8b792ffdac012a3`
- crashed=0: `summary.crashed` from `spec/pkcs11-check/baseline-fast-3d75c264569f195e2b90417dd8b792ffdac012a3-openssl-memory.json` at envelope SHA `3d75c264569f195e2b90417dd8b792ffdac012a3`
- timeout=0: `summary.timeout` from `spec/pkcs11-check/baseline-fast-3d75c264569f195e2b90417dd8b792ffdac012a3-openssl-memory.json` at envelope SHA `3d75c264569f195e2b90417dd8b792ffdac012a3`
- xfailed=631: `summary.xfailed` from `spec/pkcs11-check/baseline-fast-3d75c264569f195e2b90417dd8b792ffdac012a3-openssl-memory.json` at envelope SHA `3d75c264569f195e2b90417dd8b792ffdac012a3`
- skipped=5472: `summary.skipped` from `spec/pkcs11-check/baseline-fast-3d75c264569f195e2b90417dd8b792ffdac012a3-openssl-memory.json` at envelope SHA `3d75c264569f195e2b90417dd8b792ffdac012a3`

## Conversion accounting

Conversions at `3d75c26` are credited as the measured skip/xfail
delta against this freeze: 5472 skipped / 631 xfailed today. A
conversion banks when a later run at the same checker pin shows the
delta and the frozen baseline is re-frozen after review. Same-pin
before/after evidence is required; a pin move re-baselines the
freeze instead of crediting conversions. The 5472 skipped / 631
xfailed tallies are the Quoted totals `summary.skipped` and
`summary.xfailed` from the same baseline artifact at the same
envelope SHA.

Re-baseline record (2026-11-29): pin moved `f19a7e1` -> `3d75c26`
(pkcs11-check v0.3.2); totals moved 11466/5756/24/643/5043 ->
11467/5757/24/643/5043 (+1 collected for the new CTR overflow test,
which the accompanying CTR refusal fix turns into a pass). Pin move:
zero conversions credited.

## Conversions-banked log

Each conversion appends one dated entry in the schema below
(newest last).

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

### 2026-11-30 authwrap-c-framing

- before: total=11467, passed=5757, failed=24, xfailed=643,
  skipped=5043 (`summary.*` from
  `spec/pkcs11-check/baseline-fast-3d75c264569f195e2b90417dd8b792ffdac012a3-openssl-memory.json`
  at envelope SHA `3d75c264569f195e2b90417dd8b792ffdac012a3`)
- after: total=11467, passed=5758, failed=24, xfailed=648,
  skipped=5037 (same binding)
- converted skips, 6 (per-id skip records do not exist in any
  artifact, so targets with reasons and counts key the rows):
  - `testcases/test_authenticated_wrap.py`:
    `C_WrapKeyAuthenticated not implemented:
    CKR_FUNCTION_NOT_SUPPORTED`, count 5
  - `testcases/ckr/test_ckr_v32_raw.py`:
    `C_WrapKeyAuthenticated: C_WrapKeyAuthenticated not implemented
    (CKR_FUNCTION_NOT_SUPPORTED`, count 1
- landing: 1 as a pass (the `test_ckr_v32_raw` colon-variant
  probe), 5 as xfails (AES-GCM legs refuse
  `CKR_MECHANISM_INVALID` on the AES-CBC-only chain; the checker
  records them as expected failures, not findings):
  - `testcases/test_authenticated_wrap.py::TestAuthenticatedWrap::test_aes_gcm_authenticated_wrap_generated_iv_and_tag`
  - `testcases/test_authenticated_wrap.py::TestAuthenticatedWrap::test_aes_gcm_wrap_unwrap`
  - `testcases/test_authenticated_wrap.py::TestAuthenticatedWrap::test_tampered_tag_rejected`
  - `testcases/test_authenticated_wrap.py::TestAuthenticatedWrapAAD::test_aes_gcm_unwrap_with_different_aad_rejected`
  - `testcases/test_authenticated_wrap.py::TestWrapIntegrity::test_aes_gcm_wrap_bit_flip_detected`
- evidence-before: `spec/pkcs11-check/baseline-fast-3d75c264569f195e2b90417dd8b792ffdac012a3-openssl-memory.json`
  at `b5c48170` (the v0.3.2 re-freeze commit); the hermetic
  before-lane at the same pin reproduces it exactly (gate exit 0)
- evidence-after: `spec/pkcs11-check/baseline-fast-3d75c264569f195e2b90417dd8b792ffdac012a3-openssl-memory.json`
  at the re-freeze commit carrying this entry (`feat(authwrap): C
  framing for authenticated wrap` on `feat/070-phase2`); producing
  lane results sha256:`f77fc5a42b63f433aa56489dd982cdefa002e6bc47acd0c45526ff7b4516c565`
  (11467 tests; checker exit 1, the findings-expected code)

### 2026-11-30 objectsize-planner

- before: total=11467, passed=5758, failed=24, xfailed=648,
  skipped=5037 (`summary.*` from
  `spec/pkcs11-check/baseline-fast-3d75c264569f195e2b90417dd8b792ffdac012a3-openssl-memory.json`
  at envelope SHA `3d75c264569f195e2b90417dd8b792ffdac012a3`)
- after: total=11467, passed=5761, failed=24, xfailed=645,
  skipped=5037 (same binding)
- converted xfails, 3 (xfails carry per-id records, so the ids
  key the rows; each xfailed before with
  `C_GetObjectSize rejected a valid object handle:
  CKR_FUNCTION_NOT_SUPPORTED`):
  - `testcases/test_object_size.py::TestObjectSize::test_aes_key_has_size`
  - `testcases/test_object_size.py::TestObjectSize::test_data_object_size_scales`
  - `testcases/test_object_size.py::TestObjectSize::test_rsa_key_larger_than_aes`
- landing: all 3 as passes (zero new fails; failed=24 and
  skipped=5037 unchanged; the per-test non-pass record sets
  differ by exactly these 3 removals)
- evidence-before: `spec/pkcs11-check/baseline-fast-3d75c264569f195e2b90417dd8b792ffdac012a3-openssl-memory.json`
  at `ef78d452` (the authwrap re-freeze commit); the hermetic
  before-lane at the same pin reproduces it exactly (gate exit 0;
  producing lane results
  sha256:`d648fa71bbcf67fa8d72bcbdc3089a3629058374389ee4478e71ab95a478e7dd`)
- evidence-after: `spec/pkcs11-check/baseline-fast-3d75c264569f195e2b90417dd8b792ffdac012a3-openssl-memory.json`
  at the re-freeze commit carrying this entry (`feat(objects):
  GetObjectSize planner` on `feat/070-phase2`); producing lane
  results sha256:`21d042892fd3cac73da89badb26ffde5c030cc74f6bdf8f92301a1a48a9af8a3`
  (11467 tests; checker exit 1, the findings-expected code)

### 2026-12-03 pqc-prehash-ml

- before: total=11467, passed=5761, failed=24, xfailed=645,
  skipped=5037 (`summary.*` from
  `spec/pkcs11-check/baseline-fast-3d75c264569f195e2b90417dd8b792ffdac012a3-openssl-memory.json`
  at envelope SHA `3d75c264569f195e2b90417dd8b792ffdac012a3`)
- after: total=11850, passed=5933, failed=24, xfailed=645,
  skipped=5248 (same binding)
- converted skips, 56 (per-id skip records do not exist in any
  artifact, so targets with reasons and counts key the rows;
  collection grows by 383 with the newly advertised mechanisms,
  so converted reasons key the credit, not the skipped total):
  - `testcases/test_hash_ml_dsa.py`:
    `CKM_HASH_ML_DSA not supported by module`, count 5
  - `testcases/test_hash_pqc_generic_contract.py`:
    `CKM_HASH_ML_DSA not supported by module`, count 11
  - `testcases/test_hash_ml_dsa.py`:
    `CKM_HASH_ML_DSA_SHA224 not supported by module`, count 4
  - `testcases/test_hash_ml_dsa.py`:
    `CKM_HASH_ML_DSA_SHA256 not supported by module`, count 4
  - `testcases/test_hash_ml_dsa.py`:
    `CKM_HASH_ML_DSA_SHA384 not supported by module`, count 4
  - `testcases/test_hash_ml_dsa.py`:
    `CKM_HASH_ML_DSA_SHA512 not supported by module`, count 4
  - `testcases/test_hash_ml_dsa.py`:
    `CKM_HASH_ML_DSA_SHA3_224 not supported by module`, count 4
  - `testcases/test_hash_ml_dsa.py`:
    `CKM_HASH_ML_DSA_SHA3_256 not supported by module`, count 4
  - `testcases/test_hash_ml_dsa.py`:
    `CKM_HASH_ML_DSA_SHA3_384 not supported by module`, count 4
  - `testcases/test_hash_ml_dsa.py`:
    `CKM_HASH_ML_DSA_SHA3_512 not supported by module`, count 4
  - `testcases/test_hash_ml_dsa.py`:
    `CKM_HASH_ML_DSA_SHAKE128 not supported by module`, count 4
  - `testcases/test_hash_ml_dsa.py`:
    `CKM_HASH_ML_DSA_SHAKE256 not supported by module`, count 4
- landing: all 56 as passes (zero new fails: failed=24 and
  xfailed=645 are the identical id sets; the 267 newly collected
  honest skips mirror the served-mechanism matrix footprint).
  The generic contract file passes 11/11 with 8 SLH
  still-pending skips.
- evidence-before: `spec/pkcs11-check/baseline-fast-3d75c264569f195e2b90417dd8b792ffdac012a3-openssl-memory.json`
  at `a36793a5` (the objectsize re-freeze commit)
- evidence-after: `spec/pkcs11-check/baseline-fast-3d75c264569f195e2b90417dd8b792ffdac012a3-openssl-memory.json`
  at the re-freeze commit carrying this entry (`feat(pqc):
  HashML-DSA pre-hash mechanisms` on `feat/070-phase3`);
  producing lane results
  sha256:`a690b76441e4015ae280d499f3462f6a5955ee6734b173c5ba73124b6ebd84a3`
  (11850 tests; checker exit 1, the findings-expected code)

### 2026-12-03 pqc-prehash-slh

- before: total=11850, passed=5933, failed=24, xfailed=645,
  skipped=5248 (`summary.*` from
  `spec/pkcs11-check/baseline-fast-3d75c264569f195e2b90417dd8b792ffdac012a3-openssl-memory.json`
  at envelope SHA `3d75c264569f195e2b90417dd8b792ffdac012a3`)
- after: total=12233, passed=6102, failed=24, xfailed=645,
  skipped=5462 (same binding)
- converted skips, 53 (per-id skip records do not exist in any
  artifact, so targets with reasons and counts key the rows;
  collection grows by 383 with the newly advertised mechanisms,
  so converted reasons key the credit, not the skipped total):
  - `testcases/test_hash_slh_dsa.py`:
    `CKM_HASH_SLH_DSA not supported by module`, count 5
  - `testcases/test_hash_pqc_generic_contract.py`:
    `CKM_HASH_SLH_DSA not supported by module`, count 8
  - `testcases/test_hash_slh_dsa.py`:
    `CKM_HASH_SLH_DSA_SHA224 not supported by module`, count 4
  - `testcases/test_hash_slh_dsa.py`:
    `CKM_HASH_SLH_DSA_SHA256 not supported by module`, count 4
  - `testcases/test_hash_slh_dsa.py`:
    `CKM_HASH_SLH_DSA_SHA384 not supported by module`, count 4
  - `testcases/test_hash_slh_dsa.py`:
    `CKM_HASH_SLH_DSA_SHA512 not supported by module`, count 4
  - `testcases/test_hash_slh_dsa.py`:
    `CKM_HASH_SLH_DSA_SHA3_224 not supported by module`, count 4
  - `testcases/test_hash_slh_dsa.py`:
    `CKM_HASH_SLH_DSA_SHA3_256 not supported by module`, count 4
  - `testcases/test_hash_slh_dsa.py`:
    `CKM_HASH_SLH_DSA_SHA3_384 not supported by module`, count 4
  - `testcases/test_hash_slh_dsa.py`:
    `CKM_HASH_SLH_DSA_SHA3_512 not supported by module`, count 4
  - `testcases/test_hash_slh_dsa.py`:
    `CKM_HASH_SLH_DSA_SHAKE128 not supported by module`, count 4
  - `testcases/test_hash_slh_dsa.py`:
    `CKM_HASH_SLH_DSA_SHAKE256 not supported by module`, count 4
- landing: all 53 as passes (zero new fails: failed=24 and
  xfailed=645 are the identical id sets; the 267 newly collected
  honest skips mirror the served-mechanism matrix footprint).
  The generic contract file passes with 0 SLH still-pending
  skips (both families served).
- evidence-before: `spec/pkcs11-check/baseline-fast-3d75c264569f195e2b90417dd8b792ffdac012a3-openssl-memory.json`
  at `7b53c5d1` (the HashML-DSA re-freeze commit)
- evidence-after: `spec/pkcs11-check/baseline-fast-3d75c264569f195e2b90417dd8b792ffdac012a3-openssl-memory.json`
  at the re-freeze commit carrying this entry (`feat(pqc):
  HashSLH-DSA pre-hash mechanisms` on `feat/070-phase3`);
  producing lane results
  sha256:`65a3defedb242c0369b42143fd61d1d702b6283412b358db558ef6c2b59ff115`
  (12233 tests; checker exit 1, the findings-expected code)

### 2026-12-04 rsa-pkcs-cipher

- before: total=12233, passed=6102, failed=24, xfailed=645,
  skipped=5462 (`summary.*` from
  `spec/pkcs11-check/baseline-fast-3d75c264569f195e2b90417dd8b792ffdac012a3-openssl-memory.json`
  at envelope SHA `3d75c264569f195e2b90417dd8b792ffdac012a3`)
- after: total=12253, passed=6125, failed=25, xfailed=631,
  skipped=5472 (same binding)
- converted skips, 7 (per-id skip records do not exist in any
  artifact, so targets with reasons and counts key the rows;
  collection grows by 20 with the newly advertised
  CKF_ENCRYPT|DECRYPT flags, so converted reasons key the credit,
  not the skipped total, which rises by 10 on 17 newly collected
  honest skips):
  - `testcases/security/test_cve_regression.py`:
    `Mechanism RSA_PKCS lacks required capability CKF_ENCRYPT`,
    count 1
  - `testcases/security/test_padding_oracle.py`:
    `Mechanism RSA_PKCS lacks required capability CKF_ENCRYPT`,
    count 1
  - `testcases/test_encrypt.py`:
    `Mechanism RSA_PKCS lacks required capability CKF_ENCRYPT`,
    count 1
  - `testcases/test_mech_flags.py`:
    `RSA_PKCS: CKF_ENCRYPT not advertised`, count 1
  - `testcases/test_mech_flags.py`:
    `RSA_PKCS: CKF_DECRYPT not advertised`, count 1
  - `testcases/ckr/test_ckr_encrypt.py`:
    `C_EncryptInit failed: CKR_MECHANISM_INVALID`, count 1
  - `testcases/ckr/test_ckr_decrypt.py`:
    `C_DecryptInit failed: CKR_MECHANISM_INVALID`, count 1
- converted xfails, 13 (all land as passes):
  - `testcases/ckr/test_ckr_decrypt.py::TestDecryptInitErrors::test_key_type_inconsistent`
  - `testcases/security/test_error_path_rsa.py::TestRsaPkcsDecryptErrorPaths::test_rsa_pkcs_decrypt_all_ff`
  - `testcases/security/test_error_path_rsa.py::TestRsaPkcsDecryptErrorPaths::test_rsa_pkcs_decrypt_all_zeros`
  - `testcases/security/test_error_path_rsa.py::TestRsaPkcsDecryptErrorPaths::test_rsa_pkcs_decrypt_extended`
  - `testcases/security/test_error_path_rsa.py::TestRsaPkcsDecryptErrorPaths::test_rsa_pkcs_decrypt_random_ciphertext`
  - `testcases/security/test_error_path_rsa.py::TestRsaPkcsDecryptErrorPaths::test_rsa_pkcs_decrypt_truncated`
  - `testcases/security/test_operation_state_uaf.py::TestDecryptRsaOperationStateUAF::test_rsa_decrypt_after_destroy_does_not_crash`
  - `testcases/security/test_padding_oracle.py::TestRSAPaddingOracle::test_pkcs1v15_bleichenbacher_structured_oracle`
  - `testcases/test_always_authenticate.py::TestContextAuthTransitions::test_context_decrypt_bts_preserves_grant`
  - `testcases/test_always_authenticate.py::TestContextAuthTransitions::test_context_decrypt_failure_terminates_grant`
  - `testcases/test_always_authenticate.py::TestContextAuthTransitions::test_context_terminal_decrypt_consumes_grant`
  - `testcases/test_key_usage_policy.py::TestRSAKeyUsagePolicy::test_sign_only_rsa_cannot_encrypt`
  - `testcases/test_mech_flags.py::TestMechFlags::test_expected_flags_present[RSA_PKCS]`
- landing: all 7 skips and all 13 xfails as passes (passed
  6102 -> 6125; the remaining 3 passes are newly collected
  tests). The prior 24 failed ids are retained identically.
- new known failure, 1 (no zero-fail landing available: serving
  encrypt exposes it, and the frozen P-04 row mandates serving
  encrypt; Tier-1 review routes it):
  - `testcases/test_errors.py::TestInvalidOperations::test_encrypt_with_sign_key`
    (xfail -> failed): root-caused to the reviewed keygen
    default-true usage semantics
    (`core/Haskoki/Operation/KeyManagement/Template.hs`
    `defaultUsage`: absent operation flags default TRUE on the
    generation path), which the checker test's absent-means-false
    expectation contradicts. Mechanism-independent (CKM_RSA_X_509
    accepts identically on the long-served path) and pre-existing
    (previously masked as an xfail by the missing encrypt route);
    the usage gate itself is sound (explicit CKA_ENCRYPT=FALSE
    refuses CKR_KEY_FUNCTION_NOT_PERMITTED, and the sibling
    `test_sign_only_rsa_cannot_encrypt` flips xfail -> pass).
- evidence-before: `spec/pkcs11-check/baseline-fast-3d75c264569f195e2b90417dd8b792ffdac012a3-openssl-memory.json`
  at `b1689c0a` (the HashSLH-DSA re-freeze commit)
- evidence-after: `spec/pkcs11-check/baseline-fast-3d75c264569f195e2b90417dd8b792ffdac012a3-openssl-memory.json`
  at the re-freeze commit carrying this entry (`feat(phase3):
  P-04 RSA_PKCS single-part cipher` on `feat/070-phase3`);
  producing lane results
  sha256:`83cc3289ee4c6375717d7124d43b815908df3777c5311e8c8794ac1fb165355a`
  (12253 tests; checker exit 1, the findings-expected code)

## First conversion target

The first conversion target is the 6 authenticated-wrap skips in
the reason-mapped census: `C_WrapKeyAuthenticated` not implemented,
5 plain plus 1 colon-variant reason
(`testcases/test_authenticated_wrap.py` and
`testcases/ckr/test_ckr_v32_raw.py`).

Converted 2026-11-30 by the `authwrap-c-framing` entry in the
Conversions-banked log above (6 skips banked: 1 pass, 5 xfails).

## Q5 first-profile choice

The Q5 first restricted profile is the no-DES direct-memory
scenario, defined in [no-des-scenario](no-des-scenario.md). The
no-historical alternative was recorded and not chosen. Runnable
profile enforcement is Phase 4 scope.

## Sign-off

Owner: Denis Mingulov — Date: 2026-11-29 — The Q1 exit rule, the
reference totals, and the Q5 first-profile choice above stand as
the Phase 1 freeze.
