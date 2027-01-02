# Try Haskoki

About half an hour: run the demo, sign something yourself, check the token and
reach it from another process. You need Docker on an amd64 or arm64 machine,
and nothing else. All keys and PINs here are disposable test values.

## Choose the image

```sh
HASKOKI_IMAGE=ghcr.io/mingulov/haskoki-demo:latest
```

Keep that variable in your terminal for the commands below. `docker pull
"$HASKOKI_IMAGE"` refreshes a cached copy. The tag `v0.9` stays on the 0.9
releases and moves with their fixes. For one particular release, use its
versioned tag; each [release](https://github.com/mingulov/haskoki/releases)
names the tag and digest.

## Run the demo

```sh
mkdir -p out
docker run --rm --network none --user "$(id -u):$(id -g)" \
  -v "$PWD/out:/out" "$HASKOKI_IMAGE" demo
```

Expect `demo-ok: 8/8 verifications hold`. `out/demo-*/` has `report.json`, the
messages, signatures and logs.

## Try pkcs11-tool yourself

Open a shell with a fresh token store and the tools on `PATH`:

```sh
mkdir -p out
docker run --rm -it --network none --user "$(id -u):$(id -g)" \
  -v "$PWD/out:/out" "$HASKOKI_IMAGE" shell
```

Paste these **inside that shell**. The user PIN is `1234`, the security
officer PIN `5678`. The example uses key ID `01`. If you resume an old
session, list its objects first and use an unused ID in all three commands.

```sh
# See the token, then create one EC key pair for signing.
pkcs11-tool --module "$HASKOKI_MODULE" --list-slots
pkcs11-tool --module "$HASKOKI_MODULE" --login --pin 1234 \
  --keypairgen --key-type EC:prime256v1 --label my-key --id 01 --usage-sign

# Sign a message with the private key.
printf 'hello from Haskoki' > message.txt
pkcs11-tool --module "$HASKOKI_MODULE" --login --pin 1234 \
  --sign --mechanism ECDSA-SHA256 --id 01 --type privkey \
  --input-file message.txt --output-file signature.bin

# Check the signature with the public key.
pkcs11-tool --module "$HASKOKI_MODULE" --login --pin 1234 \
  --verify --mechanism ECDSA-SHA256 --id 01 --type pubkey \
  --input-file message.txt --signature-file signature.bin
```

Expect `Signature is valid`. Change `message.txt` and verify again: it must
fail. `pkcs11-tool --module "$HASKOKI_MODULE" --login --pin 1234
--list-objects` shows your keys. Type `exit` when finished.

Each shell starts a fresh token in `out/session-*/`, made with
`haskoki-ctl token new` ([what is in it](use-in-ci.md#what-you-get)). To go back to one, add
`-e HASKOKI_CONFIG=/out/session-XXXXXXXX/haskoki.toml` (with the real
directory name) to the `docker run` line. The store holds private keys in
plaintext. A store made by v0.4 or
older needs [one migration](demo-walkthrough.md#upgrading-a-v04-token-store).

## Check the token

In your **host terminal**, run the bundled external checker:

```sh
docker run --rm --network none "$HASKOKI_IMAGE" check --mode direct --profile smoke
```

Expect `check-ok: zero findings` after several minutes. It is a smoke test with
`pkcs11-check`, not a certification. The long `--profile full` run
lists [one known finding](release-results.md#current-result) and exits 1. The separate `compare` command exits 1 for
[known proxy differences](release-results.md#run-and-interpret-the-checks).

## Try another process

Two independent ways to the same token, both inside one container with no
published port:

```sh
docker run --rm --network none "$HASKOKI_IMAGE" proxy-demo
docker run --rm --network none "$HASKOKI_IMAGE" p11-kit-demo
```

| Route | What happens | Success marker |
| --- | --- | --- |
| pkcs11-proxy-ng | A client shim talks to a daemon over loopback (no authentication, test only). | `proxy-example-ok: 5/5 steps hold` |
| p11-kit | `p11-kit-client.so` talks over a local socket to a process that loads Haskoki. | `p11-kit-demo-ok: 7/7 checks hold` |

The [p11-kit script](../examples/release/p11-kit-example) shows the commands.
For a server that forks workers, see [pre-fork servers](pre-fork.md).

## Image contents and size

The image has the Haskoki module and `haskoki-ctl`, its runtime and OpenSSL,
OpenSC `pkcs11-tool`, `pkcs11-check`, `pkcs11-proxy-ng` and p11-kit. It is
about 130 MB to download and 550 MB on disk. To see the one you have:

```sh
docker image inspect "$HASKOKI_IMAGE" --format '{{.Size}} bytes; {{json .RepoDigests}}'
```

## Next

- [A test token in CI](use-in-ci.md), without Docker.
- [Live control](live-control.md): make calls fail or pull the token while
  your client runs.
- [Observe the calls with p11scope](p11scope-trace.md).
- [Firefox with a Haskoki client certificate](firefox-example.md).

## When something fails

- **Docker or the image is unavailable:** check `docker version`, and that the
  tag exists on the releases page.
- **Another architecture:** the image is for Linux amd64 and arm64 (from
  0.8.0.0 on; older tags are amd64 only).
- **Output permission denied:** create `out` yourself and keep the `--user`
  option.
- **Exit status:** 1 means a check failed, 2 means a bad argument or setup.
  Share the logs when you report it, not token databases.
- **`CKR_DEVICE_MEMORY`:** the token store or the disk is full, or the object is
  too large. A SQLite store holds up to 4096 objects and about 6 MB of values,
  one value up to about 98 kB. Destroy objects or free disk space.

To try a branch that has no published image, download the
`demo-image-amd64` or `demo-image-arm64` artifact of a green [CI run](https://github.com/mingulov/haskoki/actions/workflows/ci.yml),
`docker load -i demo-image.tar.gz` and set
`HASKOKI_IMAGE=haskoki-demo:candidate`.
