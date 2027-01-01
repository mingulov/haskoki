# Private Haskell APIs

The product interface is the C ABI (the versioned PKCS#11 tables
in `cbits/` plus `ffi/`). There is intentionally no public
Haskell API: the package has no main library, and both
implementation libraries are `visibility: private`, so no
downstream package can depend on them.

## Library layout

- `haskoki-core` (private): pure core — types, requests, outcomes,
  the model, transitions, operations, recipes, the registry.
  Same-package components (suites, tools) import it directly.
- `haskoki-internal` (private): engines, runtimes, storage, the
  FFI layers, the operator tool surface. Same-package components
  import it directly.
- No `library` stanza: `import Haskoki` fails out of tree by
  construction. The 0.5.0.0 stub facade (`Haskoki.PKCS11`: four
  functions answering `CKR_GENERAL_ERROR`) and its top-level
  re-export were deleted with this policy; the C tables never
  routed through them.

## Test seams

Engine suites exercise rejection tracing and close-time flushing
through the real implementation, which needs three
otherwise-internal names: `publishRejectionE` (Standard),
`publishRejection` (Exports) and `publishRejection` (Async),
plus `CryptoCtx` selectors. They stay exported inside the
private library (component visibility keeps them out of any
downstream API); re-adding a public library must re-audit them.

## Why it holds

Cabal itself refuses an out-of-tree dependency:

- **No main library.** A package without a main `library`
  stanza fails every bare out-of-tree package goal with
  "requires library from haskoki, but the component does not
  exist".
- **Per-library privacy.** An out-of-tree dependency on a
  `visibility: private` sublibrary fails with "requires
  library '…' from haskoki, but the component is private".
  (A public library may still build against a private
  sublibrary from source inside its own closure; privacy
  blocks downstream *dependencies*, not the build.)

## Re-introducing a public API

Restore an unnamed `library` stanza exposing exactly the
blessed surface and re-audit the test seams above. PVP applies
from that version on.
