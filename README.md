# Haskoki

Try the interface used by smart cards and hardware security modules, using
software on your computer. Haskoki lets you create a disposable key, sign a
message, check its signature, and experiment with encryption. No hardware
or Haskell knowledge required.

**PKCS#11** is the common interface that applications use to ask a *token*
to hold keys and perform cryptographic operations. Haskoki is a software
token written in **Haskell**, a functional programming language. OpenSSL
performs the cryptography; ordinary tools talk to Haskoki through
`libhaskoki.so`, just as they would load another PKCS#11 module.

Use disposable keys. This is a demonstrator for learning and client testing,
not a production HSM; its stored keys are not encrypted at rest.

## Use it with your PKCS#11 client

On Linux with glibc 2.34 or newer (Ubuntu 22.04, Debian 12, RHEL 9 and later),
x86-64 or ARM: download the bundle, make a token, point the client at the
module.

```sh
V=0.10.0.0
curl -fsSLO "https://github.com/mingulov/haskoki/releases/download/v$V/haskoki-$V-linux-$(uname -m).tar.gz"
tar xzf "haskoki-$V-linux-$(uname -m).tar.gz"
"haskoki-$V/bin/haskoki-ctl" token new --dir token --seed-keys
. token/env.sh       # sets HASKOKI_MODULE, HASKOKI_CONFIG and the PINs

# any client works like this; pkcs11-tool is in the package "opensc"
pkcs11-tool --module "$HASKOKI_MODULE" --login --pin "$HASKOKI_USER_PIN" --list-objects
echo hello > message.txt
pkcs11-tool --module "$HASKOKI_MODULE" --login --pin "$HASKOKI_USER_PIN" \
  --sign --mechanism ECDSA-SHA256 --id 02 --input-file message.txt --output-file message.sig
```

The user PIN is `1234`, the SO PIN `5678`. Other options, and how to look into
the token or reset it: [a test token](docs/use-in-ci.md). Whether your client is
known to work: [clients](docs/clients.md).

## Try it with Docker

With Docker running, paste this into a terminal:

```sh
mkdir -p out
docker run --rm --network none --user "$(id -u):$(id -g)" \
  -v "$PWD/out:/out" ghcr.io/mingulov/haskoki-demo:latest demo
```

The `latest` tag always points at the newest published demo (`docker pull`
refreshes a cached copy). For the exact qualified bytes behind this page's
claims, substitute the versioned tag from the
[releases page](https://github.com/mingulov/haskoki/releases).

Docker downloads the image on the first run. The demo itself works offline:
it generates keys, signs and verifies a message, checks a SHA-256 fingerprint,
and encrypts then decrypts another message. Look for:

```text
demo-ok: 8/8 verifications hold
```

That's the complete run. No clone, compiler, account, PIN setup, or
physical token is needed. Reports and disposable keys remain in `out/demo-*/`.

What changed in each version is in the [changelog](CHANGELOG.md). The
[hands-on guide](docs/try-it.md) shows how to pin the published image,
generate a key with `pkcs11-tool`, and sign your own message.

The demo image includes Haskoki, its runtime and crypto libraries, OpenSC
`pkcs11-tool`, `pkcs11-check`, and `pkcs11-proxy-ng`, plus
p11-kit server/client examples. Extra
test-vector collections are an optional download. The image is for **Linux
x86-64 (amd64) and ARM (arm64)**; Docker picks the right one, also on a Mac.
Image measurements and contents are in [Try it](docs/try-it.md#image-contents-and-size).

Try the [Firefox client-certificate experiment](docs/firefox-example.md) for a
disposable browser desktop and explicit real-browser acceptance checks.

## Where it came from

Haskoki explores a development idea: describe a token's rules in Haskell,
test that model separately, then let real applications challenge the
compiled module. The aim was easier development with broad, explicit
coverage of PKCS#11 behavior: keys, sessions, errors, and interrupted work.

[pkcs11-check](https://github.com/mingulov/pkcs11-check) supplies the external
checks. [pkcs11-proxy-ng](https://github.com/mingulov/pkcs11-proxy-ng) keeps
Haskell's runtime and shared libraries in a separate process, so a client
can use Haskoki through a PKCS#11 shim. Reusing that transport avoided
building a custom client/daemon protocol alongside the token.

Coding agents helped implement and review the project; tests and consumer
runs supply the behavioral evidence. The [development story](docs/haskoki-creation-story.md)
explains the design, its milestones, and the recorded AI-token usage.

A side note: [p11scope](https://github.com/mingulov/p11scope) can observe
PKCS#11 calls on Linux. It is optional and runs separately; an
[observer note](docs/p11scope-trace.md) explains that route.

## Choose your next step

| I want to... | Start here |
| --- | --- |
| Generate a key and sign something myself | [Hands-on guide](docs/try-it.md#try-pkcs11-tool-yourself) |
| See how my client copes with errors, lost sessions or a pulled token | [Live control](docs/live-control.md) |
| Try the checker or another process | [Checker and remoting](docs/try-it.md) |
| Understand the project and its creation | [Development story](docs/haskoki-creation-story.md) |
| Know whether my client works with it | [Clients](docs/clients.md) |
| Point a CI job at a ready token | [A test token in CI](docs/use-in-ci.md) |
| Rely on names and formats | [What stays stable](docs/stable-names.md) |
| Use it from a server that forks workers | [Pre-fork servers](docs/pre-fork.md) |
| See which calls my client makes | [The record of calls](docs/call-record.md), or [p11scope](docs/p11scope-trace.md) from outside |
| Load it in my own application | [Native reference](docs/demo-walkthrough.md) and [host requirements](SUPPORTED-HOSTS.md) |
| See a hybrid key exchange (X25519 and ML-KEM) | [examples/hybrid-kex](examples/hybrid-kex/hybrid-kex.c) |
| Investigate support or build the project | [Coverage](docs/coverage.md), [results](docs/release-results.md), [developer toolchain](docs/dev/toolchain.md) |

Haskoki exposes PKCS #11 interfaces for 2.40, 3.0, 3.1 and 3.2.
The [coverage report](docs/coverage.md) records behavior tests for 328
entries from the 3.2 header and one stable-number extension.

The [offline runs](docs/release-results.md)
with [pkcs11-check](https://github.com/mingulov/pkcs11-check) 0.3.5 reported
no findings. About half the cases were skipped and several hundred were
expected failures. These runs do not establish conformance or certification.

## Standards

The token advertises [profiles](docs/clients.md#profiles) through
`CKO_PROFILE` objects. These declarations tell a client what the token
claims to support. Individual test results cover specific operations.

OASIS Open approved
[PKCS #11 Specification Version 3.2](https://docs.oasis-open.org/pkcs11/pkcs11-spec/v3.2/os/pkcs11-spec-v3.2-os.html) and
[PKCS #11 Profiles Version 3.2](https://docs.oasis-open.org/pkcs11/pkcs11-profiles/v3.2/os/pkcs11-profiles-v3.2-os.html)
on 3 June 2026.

## Beyond the published 3.2 interface

`CKM_ML_DSA_EXTERNAL_MU` (`0x403C`) is a stable-number extension: Haskoki
signs and verifies a caller-supplied 64-byte μ in a single part with it,
outside the 3.2 header. The [TC working text](https://github.com/oasis-tcs/pkcs11/blob/b5ecd251d63ec4bb6a73d9677c4099bcd03c18e6/working/doc/spec/ml_dsa.md#L364-L406)
also describes `CKM_ML_DSA_EXTERNAL_MU_GEN`, one of the experimental mechanisms.

[Experimental mechanisms](docs/clients.md#experimental-mechanisms-proposed-for-pkcs-11-v33),
proposed for PKCS #11 v3.3, are on; `experimental_mechanisms = false` switches them off.
Both use existing entry points. Haskoki exposes no v3.3 function table.

[Apache-2.0](LICENSE) | [Report a problem](https://github.com/mingulov/haskoki/issues/new?template=bug_report.md)
