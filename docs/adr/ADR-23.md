# ADR-23 — Baseline semantics: documentary catalogs, enforced snapshots

Status: Accepted

**Problem:** four version-carrying sites disagree about what a
baseline *does*: `descBaseline` lists versions per descriptor,
`reqVersion` travels on every request, snapshot bytes tag a profile,
and config `interfaces` names served layouts — with no recorded rule
for which sites steer behavior and which merely annotate.

**Context (verified de-facto state):**

- `descBaseline` (`core/Haskoki/Registry/Types.hs`) is documentary:
  only its declaration plus `descBaseline = ...` assignments exist
  (notably `allBaselines` in `TableBuilders.hs`); no read site acts
  on it.
- `reqVersion` (`core/Haskoki/Request.hs`) is carried, never
  dispatched: every FFI constructor passes `Pkcs11_3_2`
  (`ffi/Haskoki/FFI/Exports.hs`, `Standard.hs`, `Async.hs`), and no
  case or predicate branches on it.
- `baseline_versions` is gone from the JSON catalogs per SRC-08
  (write-only metadata, consumed by nothing, unverifiable from one
  header); `source_refs` carry the single canonical citation instead.
- Snapshot profile tags are enforced: `encodeProfile`/`getProfile`
  map tags 0-3 (`core/Haskoki/Snapshot.hs`), out-of-range tags fail
  loudly, and `restoreOperation` refuses a profile mismatch with
  `RestoreProfileMismatch`, served as `CKR_SAVED_STATE_INVALID`.
- `interfaces` is Reserved/report-only per ADR-22: it parses,
  validates against `supportedInterfaces`, and reports, but selects
  no behavior.

**Decision:** record the split as policy. Catalog annotations
(`descBaseline`, catalog identity) stay documentary: they describe
provenance and never steer dispatch. `reqVersion` stays
carried-not-dispatched until a version-gated behavior lands. Snapshot
tags stay enforced: tag N always decodes to constructor N, unknown
tags fail loudly, restore always checks profile equality.
`interfaces` stays Reserved until a behavior read site exists (per
the ADR-22 re-enforcement rule). A future 3.3 extends each site in
place — one `LAYOUTS` row, one `Pkcs11Version` constructor, one
snapshot tag, one exports table instance, one config allowlist entry,
one layout probe — without reinterpreting the old rows, as rehearsed
by `scripts/rehearse-33-rotation.sh`.

**Alternatives:** dispatching on `descBaseline` or `reqVersion` now
would invent version-gated behavior with no pinned consumer and no
stated selection rule. Enforcing `interfaces` natively was refused
under ADR-22 for the same reason. Unifying all four sites into one
version object would couple the byte-stable snapshot encoding to
catalog prose; the split keeps the enforced wire format narrow.

**Consequences:** any new dispatch read on a documentary site needs
its own ADR plus a behavior pin, mirroring the ADR-22 rule. The
rotation drill pins every 3.3 landing site and asserts the four
layouts (68/92/92/104; 3.1 reuses the 3.0 struct) plus the snapshot
encodings survive a header rotation unchanged.
