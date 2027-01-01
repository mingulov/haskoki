# Differences behind the proxy

The [parity driver](../../scripts/test-proxy-parity.sh) runs each C test program twice:
with `libhaskoki.so` directly, and through pkcs11-proxy-ng (a daemon that loads the
module, and a client library). The output has to be the same. This page lists what is
different on purpose.

The version is v0.4.0, commit `3b102929`. The head of the driver has the full commit,
the checksums and the way to build it. To move to another version change them there and
in `docker/Dockerfile.demo`, run the driver with the re-probe below, and update this page.

The daemon takes one client at a time (`max_contexts = 1`). Only the `check` runs of the
demo image set 8, because there a parent and a child process are clients together.

## Programs that run only directly

These are in the table `DIRECT_ONLY` of the driver.

| Program | Issue | Why |
| --- | --- | --- |
| `message_routed` | [#23](https://github.com/mingulov/pkcs11-proxy-ng/issues/23) (closed), [#89](https://github.com/mingulov/pkcs11-proxy-ng/issues/89) | Messages with AES-GCM, AES-CCM, ChaCha20-Poly1305 and AES-CBC work. The parameters of AES-CTR and RSA-OAEP are refused, and wrong calls get other codes. |
| `async_routed` | [#24](https://github.com/mingulov/pkcs11-proxy-ng/issues/24) (closed), [#92](https://github.com/mingulov/pkcs11-proxy-ng/issues/92) | The proxy refuses `C_AsyncGetID` and `C_AsyncJoin` on purpose, and does not forward `C_AsyncComplete`. |
| `notifications_routed` | [#25](https://github.com/mingulov/pkcs11-proxy-ng/issues/25) (closed) | No callbacks and no blocking `C_WaitForSlotEvent` through the proxy, on purpose. `consumer_notifications_poll` runs both ways. |

`HASKOKI_PARITY_REPROBE=1 scripts/test-proxy-parity.sh` runs them through the proxy
anyway, each with its own daemon, and writes the results to
`$HASKOKI_PARITY_ARTIFACTS/reprobe.tsv`. Such a run ends with `REPROBE-RUN`, never with
`PASS`. An entry leaves the table when its output is the same in every version and store.

Programs about the process itself (memory, threads, libraries, the record of calls, false
addresses) run only directly too: the client is not the process with the module.

## Differences inside programs that run both ways

The program checks the answer of each side, so a change on either side fails the run.
The lines start with `topology:` and are not compared.

| Where | Issue | Through the proxy | Directly |
| --- | --- | --- | --- |
| HOTP, `consumer_roundtrip` and `consumer_errors` | [#87](https://github.com/mingulov/pkcs11-proxy-ng/issues/87) | `C_SignInit` answers `CKR_MECHANISM_INVALID`; `C_Verify` works | both work |
| Extended master secret, `consumer_client_rules` | [#88](https://github.com/mingulov/pkcs11-proxy-ng/issues/88) | `pVersion` is not written | the version in the premaster secret |
| HKDF with an unknown salt key, `consumer_roundtrip` | [#93](https://github.com/mingulov/pkcs11-proxy-ng/issues/93) | `CKR_OBJECT_HANDLE_INVALID` | `CKR_KEY_HANDLE_INVALID` |
| `phKey` with TLS key material, `consumer_roundtrip` | none, the standard leaves it open | not written | set to 0 |
| Restart, `consumer_certificates`, `restart-memory-volatile` | [#27](https://github.com/mingulov/pkcs11-proxy-ng/issues/27) (by design) | the daemon keeps running, so objects in memory outlive the client's `C_Finalize` | they are gone |
| Restart, `consumer_certificates`, `restart-stale-fault` and `restart-memory-stale-fault` | [#32](https://github.com/mingulov/pkcs11-proxy-ng/issues/32) (closed) | a handle from before the restart names an object found after it | `CKR_OBJECT_HANDLE_INVALID` |
| Application mutexes, `consumer_policy_metadata` `limit2-app` | none | `C_Initialize` answers `CKR_CANT_LOCK`; the program goes on with OS locking | they are used |

The standard gives a handle no meaning after `C_Finalize`, so the handle after the restart
is not a fault of either side.

The driver tells the proxy the parameter of three mechanisms that it does not know:
`CKM_BLOWFISH_CBC` and `CKM_BLOWFISH_CBC_PAD`
([#90](https://github.com/mingulov/pkcs11-proxy-ng/issues/90)), and
`CKM_ML_DSA_EXTERNAL_MU`, which is not in a published standard yet.

## Differences in pkcs11-check

The `compare` run of the demo image runs the whole checker on both sides. Its known
differences and their reasons are in
[`compare-classify`](../../examples/release/compare-classify/frozen-subset.tsv). One is not
visible in our programs: the client library reads 96 bytes of a 12-byte ChaCha20-Poly1305
nonce ([#91](https://github.com/mingulov/pkcs11-proxy-ng/issues/91)).

## Token settings

`consumer_policy_metadata` starts one daemon for each setting, with the file that the
program prints with `--print-config`.

- A PIN that the settings do not allow (`pin-short`, `pin-empty`, `pin-long`) has no
  session to compare. The daemon must then end with an error and never listen.
- Four negative controls run a program against a daemon with other settings. Each must fail
  with the named cause. So a pass shows that the daemon uses the settings of the program.

`HASKOKI_PARITY_GROUPS` runs a part. It ends with `PARTIAL` and exit 1.
