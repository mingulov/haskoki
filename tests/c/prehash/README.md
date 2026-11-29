# R-11 pre-hash probe

Committed probe program behind `spec/pqc-prehash-probe-receipt.json`
(gate: `scripts/check-prehash-receipt.py`). It answers R-11: do the
OpenSSL 4.1.0 ML-DSA / SLH-DSA providers ACCEPT caller-formed
FIPS 204 HashML-DSA / FIPS 205 HashSLH-DSA encodings under
`OSSL_SIGNATURE_PARAM_MESSAGE_ENCODING=0` (no internal encoding)?

Recorded answer: both families ACCEPT encoding 0. All 22 pre-hash
ledger rows (`mech:CKM_HASH_ML_DSA*`, `mech:CKM_HASH_SLH_DSA*`) are
`fix` / owner `provider`.

## Files

- `probe.c` — one-shot EVP sign/verify with an explicit
  message-encoding param. Built inside the container, statically
  linked against `/opt/openssl-4.1.0/lib/libcrypto.a`.
- `harness.py` — drives `probe` over the ACVP pre-hash KATs:
  per-set calibration against sigVer ground truth, deterministic
  sigGen byte-match over the 10 PKCS#11 digests, hedged round-trip,
  tamper / wrong-OID / pure-encoding negatives, pure-mode control.
- `gen_receipt.py` — writes
  `spec/pqc-prehash-probe-receipt.json` from the ledger + the
  recorded probe tallies. Regenerates byte-identically:
  `python3 tests/c/prehash/gen_receipt.py /tmp/out.json` then
  `diff spec/pqc-prehash-probe-receipt.json /tmp/out.json`.

## Exact build used

- Container image `ossl410-dev:4.1.0`, image ID
  `sha256:a0a317d9f1aaa0a2e8276ddbb5c07a1de17f69d7058f7950149ca5427693a055`.
- OpenSSL prefix `/opt/openssl-4.1.0`; `libcrypto.a` sha256
  `5c91f14aceddfd273b7b90a6fa22fb551bd895a1dcdf93696d9ee2e11034a11a`.
- `/opt/openssl-4.1.0/bin/openssl version` prints
  `OpenSSL 4.1.0 23 Oct 2026 (Library: OpenSSL 4.1.0 23 Oct 2026)`
  (pinned to the receipt's `openssl_version_string` by the gate).

## Reproduction

Needs: docker + the `ossl410-dev:4.1.0` image + network for the
ACVP vectors (usnistgov/ACVP-Server `gen-val/json-files`).

```sh
# 1. Work dir + ACVP vectors (8 files; verify against these sha256s).
mkdir -p /tmp/prehash-probe
# mldsa-siggen-prompt.json   447749d72817b211160d243311ce32302f3023e59c355b0f70be2bd3e9e7830d
# mldsa-siggen-expected.json 228d011bbe274aeb93e22eea1e0d57b78f43795cf6a64fb5ef1e626485a0bedb
# mldsa-sigver-prompt.json   e2cba4589389756fa0bea1a7e6837138bf0a81f9d14234c9ee8f6d33caa1654e
# mldsa-sigver-expected.json e1d84ef1b2f35196278ab0b0ed6a46ec62cc03d2dfa92c564199e1999bfb8ea6
# slhdsa-siggen-prompt.json   afa673eacdf0aec53512a159159b7632684adfcd0d88f8640a7f6f5796aacdc8
# slhdsa-siggen-expected.json 71e8e0f7e4b0cfd1747314299204d9d4d50968d200a4ae873921eaa7aabeaad1
# slhdsa-sigver-prompt.json   4e7beb1233e47baa0acdd36417c66c45811aa40a4e32ffdb1a35d93b13b289fb
# slhdsa-sigver-expected.json 259f5e2a0665de0adc0fefa45b5db3a2a6ed13c3c44d14bdaf64a80aee12c687

# 2. Build the probe inside the container.
docker run --rm -v "$PWD/tests/c/prehash:/src:ro" -v /tmp/prehash-probe:/work \
  ossl410-dev:4.1.0 sh -c 'cc -std=c11 -O2 -Wall -Wextra -o /work/probe \
  /src/probe.c -I/opt/openssl-4.1.0/include /opt/openssl-4.1.0/lib/libcrypto.a'

# 3. Run the matrix (expect ALL PROBE CHECKS PASSED, twice).
python3 tests/c/prehash/harness.py ML-DSA
python3 tests/c/prehash/harness.py SLH-DSA

# 4. Regenerate the receipt and re-run the gate.
python3 tests/c/prehash/gen_receipt.py
python3 scripts/check-prehash-receipt.py
python3 scripts/check-prehash-receipt.py --self-test
```

Env overrides: `PREHASH_WORK` (default `/tmp/prehash-probe`, mounted
at `/work`, holds `probe` + `cases/`) and `PREHASH_ACVP` (default
`/tmp`, holds the 8 vector JSONs).

## Scope notes

- SLH-DSA covers 2 of 12 parameter sets (`SHA2-128s`, `SHAKE-128f` —
  one SHA2 `s`, one SHAKE `f`); the rest share the provider path.
  Extend by adding `(set, tg, tg, tg)` tuples in `harness.py`.
- The probe never hashes-ourselves-then-calls-pure-sign: the
  provider only ever sees the full pre-hash encoding under
  message-encoding 0, and the neg-pure control proves pure-sign is
  a different, non-interchangeable path.
