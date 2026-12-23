# Native host requirements and limits

The demo image supplies its Linux userland. These requirements apply when
loading a downloaded native bundle on your own host. For a first run, use
[Docker](README.md#try-it-with-docker).

## Tested systems

Every change runs the release bundle, for x86-64 and for aarch64 (ARM), on the
plain container image of each of these systems, with no package installed and
no network (`scripts/test-release-install.sh`): the libraries resolve, `haskoki-ctl`
starts, and the smoke program digests, encrypts and finalizes through the
module.

| System | glibc |
|---|---|
| AlmaLinux 9 (the same as RHEL 9, Rocky 9) | 2.34 |
| Ubuntu 22.04 | 2.35 |
| Debian 12 | 2.36 |
| Ubuntu 24.04, AlmaLinux 10 (the same as RHEL 10) | 2.39 |
| Debian 13 | 2.41 |
| Ubuntu 26.04 | 2.43 |

Other x86-64 and aarch64 distributions with glibc 2.34 or newer should work.
To check one, run `smoke/release_smoke lib/libhaskoki.so` in the unpacked bundle; it
ends with `SMOKE-OK`.

## Host requirements (all hosts)

- Linux with glibc >= 2.34. x86-64: a processor of the x86-64-v2 level
  (SSE4.2; every server processor since 2009). aarch64: any 64-bit ARM
  processor. The full pkcs11-check run is on x86-64 only.
- Nothing to install. The bundle brings the GHC runtime, libgmp and libffi.
  The last two have private names (`hskgmp.so.10`, `hskffi.so.8`), so they do
  not mix with the ones that an application loads for itself, and the module
  exports only its own functions, not those of the OpenSSL inside it.
- No `LD_LIBRARY_PATH` (or any env setup) in consumer processes:
  the module resolves the bundled `libHS*` GHC runtime libs from
  its own directory (`$ORIGIN` RUNPATH; the module's NEEDED set
  covers the whole flat closure, so no transitive lookup escapes
  the bundle). `bin/haskoki-ctl` statically links its Haskell libraries
  and finds libgmp in `../lib`. Keep `bin/` and `lib/` as unpacked.
  There is no `ldconfig` or setuid component.
- libcrypto is STATICALLY linked from the pinned OpenSSL 4.1.0
  build (`/opt/openssl-4.1.0`, `libcrypto.a`); no system libcrypto
  is used, required, or interposable. `ldd` shows no
  `libcrypto`/`libssl` (gated in `make-release.sh`). The bundle
  also carries OpenSSL's legacy provider
  (`lib/ossl-modules/legacy.so`), loaded at open: the open fails
  without it, so keep `lib/` intact.

## Release capability table

Reading this table: every count ships with its denominator. The
mechanism denominator is 464 catalog rows in `spec/mechanisms.json`,
of which 338 are behavior-tested (`docs/coverage.md`); the C surface
serves exactly those 338 (`HASKOKI_MECH_COUNT` in
`cbits/mech_catalog.inc`). The function denominator is separate: 104
entries in the 3.2 table layout (68/92/92/104 across 2.40/3.0/3.1/3.2
per `scripts/generate-abi.py --check`) — 104 is never a mechanism
count. Mechanism-list presence is discovery, not per-parameter proof:
a mechanism row in `C_GetMechanismList` output never implies every
parameter shape and operation for that mechanism was exercised
through C; the Demonstrated-by column says what was. Likewise
`pkcs11-tool -I` renders the 2.40 view only; 3.x interfaces show
through the 3.x discovery entries, not through `-I`. Evidence
classes: `Demonstrated by` names C-consumer pins; rows marked
`real engine-tested in-process` carry real OpenSSL4 engine KATs
(e.g. `tests/engine/OpenSSLSpec.hs`) with C-consumer coverage
unverified — a missing C pin alone never makes a row model-only.

| Capability | Interfaces / mechanisms | Backend | Demonstrated by | Limitation |
|---|---|---|---|---|
| Discovery (2.40 + 3.x) | 2.40 table + `C_GetInterfaceList` / `C_GetInterface` serving 3.2, 3.1, 3.0; all `CK_INTERFACE.flags` 0 | in-process | `tests/c/consumer_discovery.c` (`scripts/test-consumers.sh`); `tests/c/layout_*.c` | no fork-safe flag; `-I` shows 2.40 only |
| Session, login, object lifecycle, provisioning | all four tables; slot 0 `haskoki-demo` default, N slots via `[tokens]` catalog (max 16); `C_InitToken`/`C_InitPIN`/`C_SetPIN` routed; `C_GetObjectSize` routed; `C_LoginUser` on 3.x: user names `so` and `user`, or none, another name fails like a wrong PIN; `C_GetSessionValidationFlags` on 3.2: no validation claimed, always 0 | OpenSSL4 native | `consumer_roundtrip` (sessions, objects, login/logout + lockout), `consumer_objectsize` (size legs), `consumer_provisioning` (init/change/lockout/recovery/persistence legs), `consumer_multitoken`, `consumer_certificates` (X.509 legs), `consumer_v3_additions` (`C_LoginUser`, `C_GetSessionValidationFlags`), `control_events` | in-band provisioning persists per-token credentials on SQLite stores ([Token identity contract](docs/operations-notes.md#token-identity-contract)); in memory mode the change holds for the interval only; finalize closes every open session, cancels the PKCS#11 surface's attached jobs, retires still-live joined attachments as canceled (best effort; already-terminal ones keep their fate), keeps detached idle records, and never stops the RTS; caller-owned native async contexts are unaffected |
| Digest | SHA-1/256/512 one-shot + multipart; further digest rows per catalog | OpenSSL4 (+ synthetic in suites) | `consumer_roundtrip` (FIPS `abc` bytes), `consumer_streaming` (8/20 MiB multipart KATs), `release_smoke` | multipart streams; further rows real engine-tested in-process (OpenSSL KATs incl. SHA-224/384); C-consumer coverage unverified |
| Sign, verify | ECDSA, HMAC, ML-DSA, SLH-DSA; sign-recover (raw RSA); dual ops; `C_VerifySignature*` on 3.2 for every verify mechanism | OpenSSL4 | `consumer_roundtrip` (incl. 2420-byte ML-DSA, 7856-byte SLH-DSA), `dual_routed`, `recover_routed`, `consumer_v3_additions` (`C_VerifySignature*`), `message_routed` (HMAC bytes) | partial: fully buffered under the 16 MiB per-input bound; RSA key generation is 1024 to 4096 bits (even sizes); further rows real engine-tested in-process; C-consumer coverage unverified |
| Encrypt, decrypt | AES-CBC/CBC-PAD/ECB, ARIA-CBC; dual ops | OpenSSL4 | `consumer_roundtrip`, `dual_routed`, `message_routed` (AES-CBC bytes) | partial: framed block modes stream multistage updates (16 MiB per-buffer bound on retained + current update); AEAD/asymmetric/CTS/OFB/key-wrap/XTS/RC4 buffer whole (bound effectively cumulative); one-shots buffer; further rows real engine-tested in-process; C-consumer coverage unverified |
| Keygen (secret + pair) | AES, generic secret; RSA 1024 to 4096, EC P-256, ML-KEM, ML-DSA, SLH-DSA pairs | OpenSSL4 | `consumer_roundtrip`, `consumer_kem` (512/768/1024 sets) | partial: RSA under 1024 + unknown PQC sets refused; further rows real engine-tested in-process; C-consumer coverage unverified |
| Wrap, unwrap, derive | AES-CBC / AES key wrap (incl. KWP); AES-CBC authenticated wrap/unwrap (3.2); HKDF-subset, ECDH1, DH, encrypt-data derives | OpenSSL4 | `consumer_roundtrip` wrap + derive legs; `consumer_authwrap` (3.2 tag-bound round-trip) | partial: demonstrated subset only; further rows real engine-tested in-process; C-consumer coverage unverified |
| Random | `C_GenerateRandom` / `C_SeedRandom` on all tables | OpenSSL4 (`RAND_bytes_ex`, `RAND_add` mix) | `consumer_roundtrip` seed contract, `consumer_discovery` per-table calls | seeds capped at 1 MiB; caller bytes credited no entropy; replay asserted on synthetic only |
| PQC | ML-KEM (+ keypair gen), ML-DSA (+ keypair gen), SLH-DSA (+ keypair gen), HashML-DSA + HashSLH-DSA (generic + 10 hash variants each): 28 tested rows | OpenSSL4 | `consumer_kem` (encap/decap, implicit rejection), `consumer_roundtrip` (PQC keypair + sign + verify) | rest of PQC catalog planned except explicitly unsupported HSS/XMSS rows (`docs/coverage.md`); no PQC conformance claim |
| Message-family (v3 ops) | 20 message entries on 3.0, 3.1, 3.2 | OpenSSL4 via message planner | `tests/c/message_routed.c` (AES-CBC + HMAC-SHA256 bytes) | partial: fixed-mechanism reachability; direct-only at proxy (issue 23); no v3.0 conformance claim |
| Async (3.2) | `C_AsyncComplete`, `C_AsyncGetID`, `C_AsyncJoin` on 3.2 only | OpenSSL4 (digest jobs) | `tests/c/async_routed.c` (pending + complete bytes) | partial: digest-only, explicit async session; direct-only at proxy (issue 24) |
| Notifications, callbacks | `C_WaitForSlotEvent` on all tables; surrender callback on one-shot digest | in-process slot service | `notifications_routed` (72 direct legs), `consumer_notifications_poll`, `control_events` | partial: rich legs direct-only at proxy (issue 25); callbacks dropped at proxy; no broadcast promise |
| Stubs (refused by design) | parallel pair | n/a | `consumer_roundtrip` stub pins (legacy); `cbits/function_tables.c` | unsupported: `CKR_FUNCTION_NOT_PARALLEL` |
| Proxy example | loopback gRPC/h2c (`auth = "none"`), daemon + shim v0.3.1 (`ed803d46`) | same module, other process | `scripts/test-proxy-parity.sh` (same CKR + outputs; seeded-mismatch control) | moves the process boundary only: loopback plaintext with no authentication in this example |

## Not supported

- Architectures other than x86-64 and aarch64, non-Linux OSes, glibc < 2.34,
  musl.
- Unloading safety beyond the documented pinning: the module is
  built `-z nodelete` (process-pinned embedding); `dlclose` does not
  unload Haskell code. Fork children must not call into the module
  (see the loader proof).
- `CKF_LIBRARY_CANT_CREATE_OS_THREADS`: refused with
  `CKR_NEED_TO_CREATE_THREADS` (the threaded RTS needs OS threads).
  GnuTLS 3.8.9, the version of Debian 13, sets this flag, so `p11tool` and
  other GnuTLS programs report "Thread locking error" there. OpenSC works, and
  [p11-kit can run the module for GnuTLS](#gnutls-389-debian-13).

## GnuTLS 3.8.9 (Debian 13)

Let p11-kit run Haskoki in a process of its own, which GnuTLS reaches over a
pipe. Install `p11-kit` and `p11-kit-modules`, and register the module with a
`remote:` line instead of `module:`, in `~/.config/pkcs11/modules/haskoki.module`
(for root: `/etc/pkcs11/modules/haskoki.module`):

```
remote: |p11-kit remote /opt/haskoki/lib/libhaskoki.so
```

The `haskoki.module` file that `haskoki-ctl token new` writes has a `module:`
line: replace it with this one.

```sh
export HASKOKI_CONFIG=/path/to/haskoki.toml   # the remote process inherits it
p11tool --list-tokens
p11tool --login --list-all "pkcs11:token=haskoki-demo"
```

Programs then use `pkcs11:` URIs. Do not pass the module to `p11tool
--provider`: that loads it directly again. Each client starts its own
Haskoki process, so use a SQLite store (`haskoki-ctl token new` makes one) to
keep keys between commands, and one client at a time.

## Fork safety

For a server that forks workers, see [pre-fork servers](docs/pre-fork.md).

Fork children must not call into the module for crypto or stateful
work; post-`C_Initialize` fork-without-exec is unsupported (the
child inherits the GHC RTS image mid-flight, and re-entering
inherited Haskell state from a second PID is never safe). The
module enforces this, not the caller: every entry gates on the
boot PID recorded at RTS start (`cbits/rts_bootstrap.c`), so a
fork child fails safe without entering Haskell and without
dereferencing arguments. Fork-then-exec is unaffected (a fresh
process image re-records its own boot PID).

Per-call-class child behavior (audited, pinned by the `A06a`
probe in `tests/c/loader.c`, run by `scripts/test-loader.sh`):

| Call class | Child result |
|---|---|
| Stateful calls (`C_GetSlotList`, inits, crypto, `C_Finalize`, …) | `CKR_CRYPTOKI_NOT_INITIALIZED` |
| `C_Initialize` (never re-bootstraps an inherited image) | `CKR_GENERAL_ERROR` |
| Pure discovery (`C_GetInfo`, `C_GetFunctionList`) | served (no Haskell entry) |

Enforcement: probe `A06a` (fork + assert the table above, child
exits via `_exit`, parent unaffected) runs in every
`scripts/test-loader.sh` run.

## Limitations (release scope — read before deploying)

- Demo and test purpose only. No certification, FIPS, Common
  Criteria, or production-security claim is made anywhere in this
  release (`docs/coverage.md` limitations). Known-answer vectors
  check output bytes; they are not a validation program. See [FIPS status](docs/fips-compatibility.md).
- Token serving: the default config seats exactly one token —
  slot 0, `haskoki-demo` at `C_Initialize` (user PIN `1234`, SO
  PIN `5678`); a `[tokens]` catalog serves N tokens on N slots
  (slot = index). In-band provisioning
  (`C_InitToken`/`C_InitPIN`/`C_SetPIN`) persists per-token
  credentials on SQLite stores, as described in the
  [Token identity contract](docs/operations-notes.md#token-identity-contract);
  in memory mode the change holds for the interval only.
  See [token provisioning and state](docs/demo-walkthrough.md#token-provisioning-and-state).
- Real C-surface crypto: sessions, objects/find, keygen/keypair,
  sign/verify (incl. multistage, dual, recover), encrypt/decrypt
  (incl. multistage, dual), digest (one-shot + streamed
  multipart), login/logout (user/SO/context), random,
  wrap/unwrap/derive, KEM encap/decap, message/async/
  notification legs — over the 338-row
  `support.real == "tested"` mechanism catalog (legacy 2.40
  and versioned 3.x tables route identically). The capability
  table above names the demonstrated subset per row; genuinely
  unrouted calls keep their documented refusals (stubs in
  `cbits/function_tables.c`); see `docs/coverage.md`.
- `haskoki-ctl scenario run` interprets scenarios against an owned
  in-memory model; it never controls another live process.
- Trace files: tracing is off by default; `[trace] enabled = true`
  turns it on, writing one JSON record per successful control-plane
  command to
  `./haskoki-<pid>.jsonl` in the host process's working directory,
  or the configured path (`HASKOKI_TRACE` overrides the path only;
  it does not enable tracing). Events append without rotation
  (best-effort; failures counted, never thrown). PINs, key material
  and message bodies render redacted (kind + length only).
- Key storage has no encryption-at-rest: the SQLite store keeps
  token rows and object rows (attributes plus `material_blob` key
  bytes) as plain JSON/blobs (schema in
  `src/Haskoki/Runtime/Storage/SQLite/Init.hs`), and memory mode keeps
  the same records in process memory only. Session objects are
  never stored; handles are minted by the live model on reload.
  The store path is explicit in config (SQLite without a path
  refuses the open). Several processes can use one store at the same
  time, on a local file system; NFS is not supported (see
  docs/operations-notes.md, Several processes on one token). The store
  database is created mode 0600; a trace file takes the umask default.
  Stores from v0.4 and earlier need one `haskoki-ctl store migrate`
  (schema 3); see docs/operations-notes.md, Upgrade, backup and
  recovery.
- PINs start at their configured values (`haskoki-demo` user `1234`,
  SO `5678`; catalog PINs come from the TOML file in plaintext) and
  move in-band after that (`C_InitToken` / `C_InitPIN` / `C_SetPIN`,
  persisted per token on SQLite stores; in memory mode the change
  holds for the interval only). On SQLite the configured PINs are
  written as the token's credential row when the token is created;
  a later edit of the configured PINs does not change an existing
  token. Comparison is a
  position-constant xor fold with length short-circuit
  (`pinsMatch` in `ffi/Haskoki/FFI/Standard.hs`); no machine
  constant-time claim is made,
  and wrong guesses count down per-role retries to
  `CKR_PIN_LOCKED`. Catalog PINs are example-grade fixtures,
  never production secrets. Tag comparison inside the engines
  uses the same full-fold shape (`ctEq`); no broader
  constant-time promise is made for Haskell code paths.
- No general memory-zeroization promise: Haskell-side key maps
  are dropped for collection on close, and native code cleanses
  scoped native buffers, including HMAC scratch (`OPENSSL_cleanse`
  / `OPENSSL_clear_free` in `cbits/ossl4_ctx.c`). SQLite blobs
  persist until deleted.
- GHC RTS lifecycle: the runtime starts once per process image on
  first need and is never stopped (`C_Finalize` closes every open
  session, cancels the PKCS#11 surface's attached jobs, retires
  still-live joined attachments as canceled (best effort;
  already-terminal ones keep their fate), keeps detached idle
  records, and ends the provider interval only); the module is
  pinned with `-z nodelete`, so
  `dlclose` never unloads it. Fork children of a booted process fail
  without entering Haskell (see Fork safety above).
- Synthetic engine is a separate mode: native serving binds
  OpenSSL4 unconditionally (`src/Haskoki/Ctl.hs` native-engine
  line; `BackendEnv OpenSSL4` in `ffi/`), while synthetic bytes
  appear only in `haskoki-ctl` scenario runs and engine suites.
  `allow_synthetic_fallback = true` is refused at config parse
  (`src/Haskoki/Runtime/Config.hs`; pinned by
  `tests/model/ConfigHonestySpec.hs`), so no served call can
  silently swap engines; OpenSSL serves real KAT-backed bytes
  and synthetic serves labeled fakes, and the two are never
  byte-compared (structural agreement only).
- Proxy example moves the backend across a process boundary and
  nothing else: the pinned daemon listens on loopback over
  plaintext gRPC/h2c with `auth = "none"`
  (`scripts/test-proxy-parity.sh` daemon config), so no
  transport-security claim applies. It does not fix Haskoki
  defects, grant multi-tenant isolation, or certify anything;
  the pinned proxy supports the backend-published 3.1 table.
  Message/async/rich-notification and certificate visibility/restart
  exclusions are listed in [the parity driver](scripts/test-proxy-parity.sh).
  Blocking waits fail fast with `CKR_FUNCTION_NOT_SUPPORTED` at this pin. No claims are made about daemon
  sandboxing, worker isolation, or mTLS: the example config carries
  only concurrency bounds on a loopback plaintext listener with
  `auth = "none"`.
