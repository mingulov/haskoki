# Doctor decoy experiment (Task 2f, Step 6)

Question: does ambient vector data influence `pkcs11-check doctor`
when the hermetic wrapper pins an explicit empty DATA_DIR for doctor
too (Step 6 ambient rule)?

Method: real checker @ 3d75c264569f195e2b90417dd8b792ffdac012a3
(synced with pinned uv 0.12.23), real module
`dist-release/haskoki-0.6.5.0/lib/libhaskoki.so`
(sha256 207d901af4f2e44a7e58e50793044ca2d96b9e8661d80510f4c5425580edb7ea),
black-box `doctor --module <so>` (rc + stdout recorded per cell).
Default data dir (discovered via `fetch-data --status`, CLI surface):
`$HOME/.local/share/pkcs11-check/data` (ambient: wycheproof, cctv,
acvp, x509-limbo all present). The ambient store was never modified;
absence was simulated with fresh HOME dirs (exactly the wrapper's
fresh-HOME control). The decoy corpus = `wycheproof/DECOY_MARKER.txt`
+ `acvp/DECOY_MARKER.txt` at the fresh default location.

Cells (vector-data verdict line + rc):

- CELL1 ambient-HOME, DATA_DIR unset:
  `vector data  fetched (Wycheproof + ACVP present)`, rc 0.
  Ambient data DOES influence doctor when DATA_DIR is unset.
- CELL2 fresh-HOME, DATA_DIR unset:
  `vector data  not fetched -- ...`, rc 0.
  Fresh HOME hides ambient data (the wrapper's HOME control works).
- CELL3 hermetic (fresh HOME + explicit empty DATA_DIR):
  `vector data  not fetched -- ...`, rc 0.
- CELL4 hermetic + DECOY corpus at the fresh default location:
  `vector data  not fetched -- ...`, rc 0.
- CELL5 ambient-HOME + explicit empty DATA_DIR:
  `vector data  not fetched -- ...`, rc 0.
  Explicit DATA_DIR pins the verdict even with ambient present.

Outcome: cells 2, 3, 4, 5 are byte-identical (modulo the experiment
label line); CELL3 == CELL4 proves the decoy has zero effect under an
explicit DATA_DIR, and CELL3 == CELL5 proves ambient data cannot leak
past it. Verdict: identical -- recorded observed outcome, no
root-cause needed. The wrapper's claim stays
"uniform controlled inputs" (explicit DATA_DIR + fresh HOME for doctor too).

UNVERIFIABLE (stated): doctor behavior beyond these controls (e.g. a
populated explicit dir crossed with ambient decoys, other module
builds) was not exercised; full proof would need a loadable module
matrix that does not exist here.
