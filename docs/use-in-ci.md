# A test token in CI

`haskoki-ctl token new` makes a token with known PINs and keys, ready for a
PKCS#11 client. **It is a test token: do not put real keys or secrets in it.**
The PINs are public defaults and the store is not encrypted.

A GitHub Actions job (other systems: [host requirements](../SUPPORTED-HOSTS.md)):

```yaml
jobs:
  pkcs11:
    runs-on: ubuntu-latest
    env:
      HASKOKI: 0.10.0.0
    steps:
      - name: Get Haskoki and make a token
        run: |
          sudo apt-get update
          sudo apt-get install -y opensc
          curl -fsSLO "https://github.com/mingulov/haskoki/releases/download/v$HASKOKI/haskoki-$HASKOKI-linux-x86_64.tar.gz"
          tar xzf "haskoki-$HASKOKI-linux-x86_64.tar.gz"
          haskoki-$HASKOKI/bin/haskoki-ctl token new --dir /tmp/token --label ci --seed-keys
          # HASKOKI_CONFIG, HASKOKI_MODULE and the PINs, for the later steps
          cat /tmp/token/token.env >> "$GITHUB_ENV"
      - name: Use it
        run: |
          pkcs11-tool --module "$HASKOKI_MODULE" --token-label ci --login \
            --pin "$HASKOKI_USER_PIN" --list-objects
```

On an ARM runner (`ubuntu-24.04-arm`) take the `linux-aarch64` archive.

From 0.9 the download, its check against `SHA256SUMS`, `token new --seed-keys`
and the variables are one step, on x86-64 and ARM Linux:

```yaml
    steps:
      - uses: mingulov/haskoki@v0.10.0.0
      - run: |
          sudo apt-get update && sudo apt-get install -y opensc
          pkcs11-tool --module "$HASKOKI_MODULE" --login \
            --pin "$HASKOKI_USER_PIN" --list-objects
```

The inputs are `version` (default: the version of the action that you name),
`labels`, a token name on each line (default: one token, `haskoki-demo`), and
`seed-labels`, the tokens to seed, one per line (default: only the first
token). Each seeded token gets its own keys and certificates with the usual
labels and IDs; the other tokens start empty. `haskoki-ctl` is on `PATH`
afterwards.

In a shell, `. /tmp/token/env.sh` sets the same variables, `docker run
--env-file /tmp/token/token.env` in a container that has the same paths, and
`EnvironmentFile=/tmp/token/token.env` in a systemd unit (there a PIN must not
have quotes or backslashes). A client needs
`HASKOKI_CONFIG` in its environment besides the module path. For one that does
not get your environment, such as `ssh-agent` or a service, link the directory:
`ln -s /tmp/token ~/.config/haskoki` ([all places](configuration.md)).

## With the image

The image `ghcr.io/mingulov/haskoki-demo` has the bundle and `pkcs11-tool`, so
a job or a build needs no download. The tag `v0.9` gets the fixes of the 0.9
releases; a full tag such as `v0.9.0.0` or a digest never moves. The image runs
a program that you give it, for example `docker run --rm IMAGE sh`.

A GitLab job:

```yaml
pkcs11:
  image: ghcr.io/mingulov/haskoki-demo:v0.9
  script:
    - haskoki-ctl token new --dir /tmp/token --label ci --seed-keys
    - . /tmp/token/env.sh
    - pkcs11-tool --module "$HASKOKI_MODULE" --token-label ci --login
      --pin "$HASKOKI_USER_PIN" --list-objects
```

The module and the tool in your own image (glibc 2.34 or newer):

```dockerfile
FROM debian:13
COPY --from=ghcr.io/mingulov/haskoki-demo:v0.9 /opt/haskoki/current /opt/haskoki
RUN /opt/haskoki/bin/haskoki-ctl token new --dir /opt/token --seed-keys
ENV HASKOKI_MODULE=/opt/haskoki/lib/libhaskoki.so \
    HASKOKI_CONFIG=/opt/token/haskoki.toml
```

`token new` writes the token for the user that runs it: after a `USER` line,
run it as that user.

## What you get

`--dir` must be absent or empty. It receives the config, the SQLite store,
`env.sh`, `token.env` (the same as plain `KEY=VALUE` lines), `haskoki.module` (for p11-kit: copy it to
`~/.config/pkcs11/modules/`, or `/etc/pkcs11/modules/` when running as root) and `openssl.cnf` (for pkcs11-provider: set
`OPENSSL_CONF`, then use `pkcs11:` URIs). The directory can be moved or mounted elsewhere: set
`HASKOKI_CONFIG` to `haskoki.toml` in the new place. The other files hold
absolute paths.

| Option | Effect |
| --- | --- |
| `--label NAME` | Name of the token (default `haskoki-demo`). Given again, a further token with that name (from 0.9; not with `--slots`). |
| `--user-pin`, `--so-pin` | PINs, 4 to 32 characters (default `1234`, `5678`). |
| `--seed-keys` | New keys: `seed-rsa` (ID `01`, RSA 2048), `seed-ec` (`02`, P-256), `seed-ed25519` (`03`), `seed-aes` (`04`, AES-256); certificates for the first two, valid for ten years. |
| `--seed-token NAME` | The same set on this token (again for another; not with `--seed-keys`). Each selected token mints its own keys. |
| `--import FILE.pem ...` | Unencrypted RSA, EC, EdDSA or XDH private keys and X.509 certificates, one of each per file at most. |
| `--slots N` | N tokens: `NAME`, `NAME-2`, and so on; the objects are on the first. |
| `--blank N` | N more slots, each with a [blank token](configuration.md#a-blank-token) for a client that calls `C_InitToken` itself. |

With repeated `--label` options or `--slots`, `--seed-keys` and `--import`
put objects on the first token only. `--seed-token` seeds each named token
instead; imports still go to the first token. A failover test seeds two
tokens with the same IDs and tells them apart by their public keys:

```sh
haskoki-ctl token new --dir /tmp/token --label primary --label standby \
  --label spare --seed-token primary --seed-token standby
```

An imported object is labelled with its file name without the extension, and
its `CKA_ID` is that label. A certificate gets the label and ID of the key it
belongs to. `pkcs11-tool` selects a signing key by `--id`, not by `--label`.

A test of the setup itself, on a blank token in the second slot:

```sh
haskoki-ctl token new --dir /tmp/token --label ci --blank 1
. /tmp/token/env.sh
pkcs11-tool --module "$HASKOKI_MODULE" --slot-index 1 --init-token --label mine --so-pin 87654321
pkcs11-tool --module "$HASKOKI_MODULE" --token-label mine --login --login-type so --so-pin 87654321 \
  --init-pin --pin 4321
```

`haskoki-ctl token reset --dir /tmp/token` makes it blank again.

## Look into the token

```sh
haskoki-ctl token show --dir /tmp/token      # or --config FILE, or HASKOKI_CONFIG
```

```
store: /tmp/token/token.sqlite
slot 0: token "ci"
  user PIN ok, 3 tries left; SO PIN ok, 3 tries left
  private key  RSA 2048        label "seed-rsa"  id 01  private  decrypt,sign,sign-recover,unwrap
  public key   RSA 2048        label "seed-rsa"  id 01  public   encrypt,verify,verify-recover,wrap
  certificate  X.509           label "seed-rsa"  id 01  public
```

It lists every stored object of every token, the private ones too, without a
PIN: the store is not encrypted. It prints no key values. `--json` gives the
same as JSON. It reads the store file, so it works while your client runs.
Session objects live only in the client's process and are not listed. After too
many wrong PINs it says `locked`: `haskoki-ctl store unlock --dir /tmp/token`
unlocks both PINs and keeps the objects.

## Pick the certificate by ID

A client can pass the seeded signing example while picking the wrong
certificate from a larger catalog. `examples/release/cert-select` builds a
reproducible three-certificate token from disposable local material: a valid
certificate with its key, an expired one with its own key, and a certificate
whose private key is absent. The valid and expired certificates share one
subject with distinct serials and IDs, so subject alone is ambiguous.

```sh
mkdir -p out
docker run --rm -v "$PWD/out:/out" --entrypoint /bin/sh \
  ghcr.io/mingulov/haskoki-demo:v0.10.0.0 /opt/haskoki/examples/release/cert-select
```

The script mints RSA keys and self-signed certificates with openssl (validity
computed relative to the run, fixed serials 1001–1003), imports them through
`--import`, lists the 7 objects through `pkcs11-tool -O`, reads subjects,
serials, windows and key associations back from exported DER with openssl,
signs by an explicit key ID, verifies with the certificate, and shows the
unpaired certificate has no signing key. A truncated PEM import is refused
and a deliberately incomplete token fails the inventory, so a failed import
cannot silently satisfy it. Private material never enters the inventory.
Exit 0 ends with `cert-select-ok` and the run directory.

The provider stores the objects; the client evaluates validity and key
association ([policy](certificate-objects.md#supplied-values-metadata-position)).
To watch the sign leg under the observer, discover the module once and run
that `pkcs11-tool --sign` through `p11scope run` ([form](p11scope-trace.md));
the example itself needs no observer and no elevated privileges.

## Make calls fail

The new token has a [control file](live-control.md), so a job can test how the
client copes with errors:

```sh
rm -f /tmp/trace.jsonl
export HASKOKI_TRACE=/tmp/trace.jsonl
haskoki-ctl live set report 'C_Sign*:3-5:CKR_DEVICE_ERROR'   # calls 3 to 5
my-client-test
# The intended hit, not just any rule: exits nonzero when it never fired.
jq -se '[.[] | select(.disposition == "rule" and .rule_kind == "report")] | length == 3' /tmp/trace.jsonl
haskoki-ctl live drop-sessions          # closes the sessions of a running client
haskoki-ctl live clear
```

## Make fewer keys

A job can also test the client against a token that generates only
some sizes and curves:

```sh
haskoki-ctl live set gen_ec_curves P-256,P-384   # P-521 now answers CKR_CURVE_NOT_SUPPORTED
haskoki-ctl live set gen_rsa_sizes 2048,3072    # other sizes answer CKR_KEY_SIZE_RANGE
my-client-test                                  # it should fall back to P-256
haskoki-ctl live clear
```

`C_GetMechanismInfo` reports the narrowed bounds; keys that are already
there, imports and other mechanisms are unchanged. See the
[control file](live-control.md#generation-allowlists).

## Start again from the new token

```sh
haskoki-ctl token reset --dir /tmp/token
```

Puts the store back as `token new` left it: same keys, certificates, label and
PINs, and no locked PIN. Stop every program that uses the token first; reset
refuses while one does. `token new` keeps the copy it needs as
`token.sqlite.pristine`.
