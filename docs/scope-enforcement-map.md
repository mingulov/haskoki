# Scope enforcement map

Each frozen-plan non-goal below carries at least one enforcement
record, and `scripts/check-scope-gate.py` verifies every record is
present (not merely named):

- `gate:<name>` — `scripts/<name>.py` exists and is wired in the
  static region of `scripts/run-gates.sh`.
- `ruling:<ledger-ref>` — `<ledger-ref>` is a row id in
  `spec/findings-ledger.json` whose verdict records the ruling.
- `checklist:<doc>#<section>` — `<doc>` exists and carries the
  `#<section>` heading; that section is the review record.

The five pinned environment reads live in
`spec/env-inventory.txt`; the gate refuses any `lookupEnv` outside
it in product paths (`src/`, `core/`, `ffi/`, `cbits/`, `app/`,
`client/`).

## Non-goal table

| ID | Non-goal | Enforcement |
|----|----------|-------------|
| NG-01 | Tier-4 checker-as-exit | `checklist:docs/release-results.md#what-the-findings-mean` `checklist:docs/scope-enforcement-map.md#checker-as-exit` |
| NG-02 | At-rest encryption, PIN verifiers, MACs, secure-delete | `checklist:docs/adr/ADR-15.md#adr-15-storage-encryption-stance-demo-forever` `gate:check-docs` |
| NG-03 | Quirk profiles (vendor impersonation); sim-gated CKR overrides stay Phase 2 scope | `checklist:docs/scope-enforcement-map.md#quirk-profiles` |
| NG-04 | LYNKS promotion refused; PBA keeps its own row | `ruling:mech:CKM_KEY_WRAP_LYNKS` `ruling:mech:CKM_PBA_SHA1_WITH_SHA1_HMAC` |
| NG-05 | Hackage publish NO-GO | `ruling:todo:hackage-sbom-signing` `checklist:docs/scope-enforcement-map.md#hackage-publish` |
| NG-06 | PQC pre-hash shortcut (hash-ourselves-call-pure-sign) | `gate:check-prehash-receipt` |
| NG-07 | FIPS, cert, hostile-host, timing-side-channel claims | `gate:check-docs` `gate:check-release-pivots` `checklist:docs/trust-ladder.md#evidence-levels` |
| NG-08 | Per-token profiles, globs, new env vars, vendor impersonation, runtime switching | `gate:check-scope-gate` `checklist:docs/scope-enforcement-map.md#profiles-and-switching` |
| NG-09 | KMIP-full, KMS, TPM2, TLS-stack, EST, age, HSS/XMSS stateful sigs | `ruling:mech:CKM_HSS` `ruling:mech:CKM_XMSS` |
| NG-10 | Retrospective ticking | `gate:check-findings-ledger` |

## Review notes

### Checker as exit

Tier-4 checker-as-exit stays out: the demo results page pins what
the checker verdicts mean (`docs/release-results.md`), and only an
owner exit ruling may promote a checker lane to an exit.

### Quirk profiles

Quirk profiles stay refused (vendor impersonation). Revisit
trigger: a named client recovery journey needs an isolated fault
fixture.

### Hackage publish

Hackage publish is a recorded NO-GO: the C-ABI module is pinned to
an OpenSSL builders cannot reproduce, so testers consume
binaries/images. Trigger: a named Haskell consumer needs the
dependency.

### Profiles and switching

Per-token/user profiles, glob selection, and runtime switching stay
refused without a plan amendment; new environment variables are
refused by the inventory gate.

## Disposition rules

- D-01: Refuse any `lookupEnv` outside `spec/env-inventory.txt`. — `gate:check-scope-gate`
- D-02: Refuse quirk-profile and vendor-impersonation fixtures. — `checklist:docs/scope-enforcement-map.md#quirk-profiles`
- D-03: Refuse per-token profiles, globs, and runtime switching without a plan amendment. — `checklist:docs/scope-enforcement-map.md#profiles-and-switching`
- D-04: Refuse FIPS, cert, hostile-host, and timing-side-channel claims without pinned justification. — `gate:check-docs`
- D-05: Refuse retrospective ledger ticks; retire rows with dated evidence only. — `gate:check-findings-ledger`
- D-06: Refuse LYNKS promotion and KMIP-family revival. — `ruling:mech:CKM_KEY_WRAP_LYNKS`
- D-07: Refuse Hackage publish without a named consumer. — `ruling:todo:hackage-sbom-signing` `checklist:docs/scope-enforcement-map.md#hackage-publish`
- D-08: Refuse the pre-hash shortcut; externally-encoded sign only. — `gate:check-prehash-receipt`
