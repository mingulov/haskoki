# Sim-gated declarative CKR overrides

Per-function CKR overrides for the owned-instance scenario runner,
for fault-injection scenarios only. An override rewrites the
reported `StepReturn` code of a step whose traced C function carries
an entry; the served trace line keeps the served code, so the
scenario file stays the record of what was injected. Quirk profiles
are out of scope and untouched: this mechanism carries no
per-profile behavior, only the explicit entries below.

## Mechanism

Two activation paths arm two maps, both held as explicit data on
the runner state (`rnCkrSeed`, `rnCkrLive` in `src/Haskoki/Ctl.hs`),
both defaulting to empty:

* Config activation: `sim.ckr_overrides` entries (`FUNCTION:CODE`
  strings over the 8 traced C functions in `simCkrVerbs`,
  `src/Haskoki/Runtime/Config.hs`) seed `rnCkrSeed` at scenario
  start and at every fresh `initialize`. The last file entry wins
  per function.
* Verb activation: `ckr.override` steps (`function` + `code`
  arguments, validated against the same table by
  `src/Haskoki/Runtime/Control.hs`) insert into `rnCkrLive`.
  A fresh `initialize` clears the live map and re-seeds from the
  config.

Result boundary: `execStep` in `src/Haskoki/Ctl.hs` rewrites the
served `StepReturn` after the served trace line is emitted. Event
results (`StepEvent`) and verbs tracing no C function (the sim
test controls) are never rewritten.

Enablement predicate (`lookupCkrOverride` in
`src/Haskoki/Runtime/SimCkr.hs`): a live entry applies only while
`control.test_enabled` holds; otherwise a seeded entry applies only
while `sim.enabled` holds. Empty maps and closed gates behave
exactly like the un-overridden runner (`SimCkrSpec`
present-but-disabled case pins byte-identical output).

## Trigger matrix

Every input that can arm the overrides. Anything not listed here
cannot arm them: the maps ride explicit runner fields (never
ambient state), and the only configuration selector outside the CLI
flags is `HASKOKI_CONFIG` (the pinned product reads in
`spec/env-inventory.txt` name no other config selector).

| Input | Kind | Arms when | Default | Evidence |
|---|---|---|---|---|
| `sim.enabled = true` in the active TOML | config gate | seeded map consulted | `false` | `SimCkrSpec` seed applies; disabled-identical |
| `sim.ckr_overrides` entries in the active TOML | config payload | seed map contents (inert unless `sim.enabled`) | `[]` | `SimCkrSpec` seed applies; unknown-refuses |
| `control.test_enabled = true` in the active TOML | config gate | `ckr.override` accepted; live map consulted | `false` | `SimCkrSpec` verb applies/refused |
| `ckr.override` steps in the active scenario | scenario payload | live map contents (refused with `test_instance_required` unless `control.test_enabled`) | n/a | `SimCkrSpec` verb applies/refused; gate-guards-verbs |
| `--config FILE` | CLI flag (`scenario run`) | selects the active TOML | required flag, no default | `runCtl` dispatch in `src/Haskoki/Ctl.hs` |
| `--scenario FILE` | CLI flag (`scenario run`) | selects the steps, including any `ckr.override` | required flag, no default | `runCtl` dispatch in `src/Haskoki/Ctl.hs` |
| `HASKOKI_CONFIG` | env input to `scripts/ci-pkcs11-lane.sh` | selects the lane backend config | `scripts/ci-backend.toml` | lane script default; `SimCkrSpec` lane case |
| `scripts/ci-backend.toml` | checker-lane config | arms nothing: both gates off, no entries | n/a (fixed file) | `SimCkrSpec` lane case asserts both gates off |

## Isolation

* IRON snapshot: the 79-cell snapshot (`ErrorPinSpec`) and the
  taxonomy stay untouched — the change adds no core code (no file
  under `core/` is modified) and no `ReturnCode` mapping, so the
  snapshot pins hold by construction; `SimCkrSpec`
  present-but-disabled pins identical runner output with overrides
  present but gated off.
* Checker lanes: lanes run `scripts/ci-backend.toml` (both gates
  off, shown in the matrix), and `SimCkrSpec` runs a `ckr.override`
  scenario under that exact file, asserting the
  `test_instance_required` refusal.
* Release nm gate: `scripts/test-release-nm-gate.py` inspects
  binary symbols, which cannot see config-gated verbs; the
  `SimCkrSpec` gate case asserts all four sim-gated runner verbs
  (`token.insert`, `async.delay`, `fault.window`, `ckr.override`)
  refuse on a non-test instance.
