# Haskoki 0.6.5.0 release notes

Shipped 2026-11-28.

## Maintainability — audit follow-ups, finished

- Registry split (the last 0.6.4 owner-call skip with workable
  seams): Registry 1766 -> 348, descriptor types to Registry.Types,
  recipe-derived groups to Registry.Tables, hand-written rows to
  Registry.ExplicitTables, 7 shared combinators to
  Registry.TableBuilders. Move-only behind the shell export list;
  the Registry size pin is removed (2 owner-call skips remain:
  OpenSSL4, Transition).
- R1 take consolidation: takeU32be/takeU64be join takeU16be in
  Haskoki.Bytes; 19 per-module decodeWord64 copies, 17
  encodeWord64 copies, and the Derive/KM/Snapshot/Synthetic/
  Attribute/Statements/Pbe take sites migrate to aliases and
  thin wrappers. Little-endian pairs, masked/varlen/zero-padding
  folds, and the Word-typed Codec takes stay (documented in the
  Bytes header). CodecProps pins the new takes (roundtrip,
  trailing, truncation, overlong-rest) plus Int fold oracles.
- Safe HLint classes: 614 single-line suggestions applied by
  span replacement (redundant brackets/syntax, const/section,
  maybe/case, import-verified void/when/unless/for_/join,
  record patterns, 30+ more); eta/lambda/camelCase/newtype and
  5 more classes stay excluded. Ratchet lowers 1644 -> 1036.

## Verification

- Suites: model 1811, engine 468, storage 550, core 381,
  prop 85, all passing with identical test counts; tasty
  listings identical (new take vectors fold into the existing
  framing-edges case).
- Zero-warning builds; every Registry line verified moved
  verbatim (0 missing); compat matrix version-cells-only.
  Two-tier review (claude-opus + codex, Tier-2 per phase with
  applier mechanism audit and selection-equivalence proof).
