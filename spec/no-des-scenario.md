# No-DES direct-memory scenario (Q5 first profile)

The Q5 first restricted profile, decided 2026-11-29: a no-DES
scenario over the direct-memory backend. This document is the
scenario definition only. No runnable backend exists yet:
`profile` is a Reserved label (report-only), and enforcement is
Phase 4 scope (P-05 maximal-plus-1, 3-site enforcement) because it
needs a behavior change. `profiles.conf` is sourced by the shipped
demo entrypoint and stays untouched.

The no-historical alternative was recorded and not chosen.

## Profile definition

- Name: no-DES.
- Backend: `openssl-memory`, mode `direct`.
- Excluded: the DES family (`DES_ECB` and its aliases,
  `DES_KEY_GEN`). Everything else stays maximal: the default
  profile is maximal, and restricted profiles are opt-in and
  subtract-only.
- Checker pin: `3d75c264569f195e2b90417dd8b792ffdac012a3` (short
  `3d75c26`), lane `fast` — the same pin the Q1 freeze quotes, so
  scenario deltas stay comparable with the frozen baseline.

## Checker selection

The scenario selects checker cases by mechanism:

- Discovery + Init cases exercising `DES_ECB` (mechanism flags,
  Init entry points, single- and multi-part crypt).
- Admission cases exercising `DES_KEY_GEN` (key generation and
  keygen admission paths).
- Control cases exercising `AES_GCM` and `ML_DSA` (symmetric and
  signature controls known to pass on the maximal profile).

## Per-row expected outcomes

| Row | Selection | Expected outcome |
|---|---|---|
| Row 1 | `DES_ECB` discovery | `C_GetMechanismList` omits the DES family; direct `C_GetMechanismInfo` on an excluded mechanism returns `CKR_MECHANISM_INVALID`. |
| Row 2 | `DES_ECB` Init | `C_EncryptInit` / `C_DecryptInit` with `DES_ECB` is refused. |
| Row 3 | `DES_KEY_GEN` admission | `C_GenerateKey` with `DES_KEY_GEN` is refused at admission. |
| Row 4 | `AES_GCM` controls | Discovery, Init, and round-trip pass unchanged. |
| Row 5 | `ML_DSA` controls | Discovery, sign, and verify pass unchanged. |

Rows 1–3 define the profile boundary (refusal surface); rows 4–5
are controls proving the restriction did not leak into served
mechanisms. Per-profile baselines freeze in Phase 4 once the
enforcing backend exists; until then these rows are expectations,
not asserted results.
