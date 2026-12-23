# Building and testing Haskoki

The easiest development route is GitHub: open a pull request and CI builds
and tests the native bundle, source archive, and demo image. You can also
run **CI and Release** manually with **mode=build** on your branch. The
[publishing guide](publishing.md) explains the tested-image download and
separate release action. No local compiler build is needed for either route.

For using the demo, start with the [README](../README.md). The runtime demo
image and the larger developer image below have different purposes.

## Pinned environment

[toolchain.lock](../toolchain.lock) and
[cabal.project.freeze](../cabal.project.freeze) record GHC 9.10.3, OpenSSL
4.1.0, package versions, and the Hackage index state. The Cabal file uses
GHC 9.10 warning classes; older compilers are not supported.

The OpenSSL prefix must be `/opt/openssl-4.1.0`, with headers under `include`
and the static archive under `lib/libcrypto.a`, selected by exact filename
(`extra-libraries: :libcrypto.a`), so a neighboring shared library cannot
change the link result; the release builder checks the module closure.
Bundled provider modules must resolve inside the artifact.

The image is AlmaLinux 9 with the official GHC and cabal binaries. The old
base is deliberate: a program needs at least the glibc it was linked with, so
the bundle runs on everything from glibc 2.34 on. The compiler of a newer
distribution would tie the bundle to that distribution. Development, tests and
the bundle use this one image. The same Dockerfile builds natively on x86-64
and aarch64.

## Optional local Docker build

From a repository checkout, run as a non-root host user. This needs several
GB of disk space and network access. The image holds tools and dependencies
only: rebuild it when those change, not when the source does.

```sh
docker build --build-arg UID="$(id -u)" --build-arg GID="$(id -g)" \
  -t haskoki-dev:ghc-9.10.3 .
docker run --rm -v "$PWD:/work" -w /work \
  haskoki-dev:ghc-9.10.3 \
  sh -c 'cabal build all --enable-tests && cabal test all'
```

Scripts that launch the builder honor `HASKOKI_IMAGE`, defaulting to
`haskoki-dev:ghc-9.10.3`. After a change of the image start
with empty build directories (`dist-newstyle`, `dist-bundle`).
The release nm gate compiles its header-dependent fixtures inside that
image when the host lacks the pinned headers, so no host OpenSSL
install is required.
Build before testing so Cabal registers the implementation libraries before running the
separate core test package.

## Optional native build

Install GHC 9.10.3 and Cabal (with [ghcup](https://www.haskell.org/ghcup/), or
from the distribution where it has this version), a C compiler and the libgmp
headers, then prepare OpenSSL. On Ubuntu 26.04:

```sh
sudo apt-get install ghc cabal-install build-essential libgmp-dev
curl -fsSLO https://github.com/openssl/openssl/releases/download/openssl-4.1.0/openssl-4.1.0.tar.gz
echo '50c17baf54cb008f6ce42d50deb4b28050a1aad711636cabd4b241c7e90cc2fd  openssl-4.1.0.tar.gz' | sha256sum -c -
tar -xzf openssl-4.1.0.tar.gz
(
  cd openssl-4.1.0
  perl ./Configure --prefix=/opt/openssl-4.1.0 \
    --openssldir=/opt/openssl-4.1.0/ssl --libdir=lib \
    no-docs no-tests threads no-shared no-pinshared "linux-$(uname -m)"
  make -j"$(nproc)"
  sudo make install_sw
  /opt/openssl-4.1.0/bin/openssl version
)
```

The version must be `OpenSSL 4.1.0 23 Oct 2026`. The upstream OpenSSL test
suite is not run by this recipe (`no-tests`); Haskoki's engine and native
smoke checks exercise the resulting crypto build.

From the repository root:

```sh
cabal update
cabal build all --enable-tests
cabal test all
```

Use a clean prefix with the layout above. If an existing installation has
`lib64` or shared libraries, rebuild it with the pinned layout or supply an
isolated static prefix through a git-ignored `cabal.project.local`.

## Building a released source archive

Download `haskoki-<version>.tar.gz` from
[GitHub Releases](https://github.com/mingulov/haskoki/releases), with its
checksums. The archive contains the main package and seven test
suites; the separate test client ships its own source archive (below).
With the native prerequisites above, or a prepared developer image:

```sh
HASKOKI_VERSION=0.5.0.0  # example; substitute any published release
tar -xzf "haskoki-$HASKOKI_VERSION.tar.gz"
cd "haskoki-$HASKOKI_VERSION"
printf 'packages: .\nallow-newer: all\n' > cabal.project
cabal update
cabal build all --enable-tests
cabal test all
```

For the Docker route, replace the last three commands with:

```sh
docker run --rm -v "$PWD:/src" -w /src haskoki-dev:ghc-9.10.3 \
  sh -c 'cabal update && cabal build all --enable-tests && cabal test all'
```

The archive's freeze pins dependency resolution. GitHub's bundle job checks
source archives outside the checkout before release.

## Building the client source archive

The test client is not in the main archive. From the repository root, build
its own source archive (plain `cabal sdist` packages only the main package):

```sh
cabal sdist haskoki-client
```

Unpack `dist-newstyle/sdist/haskoki-client-<version>.tar.gz` outside the
checkout. The client archive carries no freeze file, so update the package
index before building:

```sh
HASKOKI_CLIENT_VERSION=$(grep -m1 '^version:' client/haskoki-client.cabal | awk '{print $2}')
mkdir -p /tmp/sdist-client
tar -xzf "dist-newstyle/sdist/haskoki-client-$HASKOKI_CLIENT_VERSION.tar.gz" -C /tmp/sdist-client
cd "/tmp/sdist-client/haskoki-client-$HASKOKI_CLIENT_VERSION"
printf 'packages: .\nallow-newer: all\n' > cabal.project
cabal update
cabal build all --enable-tests
cabal test all
```

For the Docker route, replace the last three commands with:

```sh
docker run --rm -v "$PWD:/src" -w /src haskoki-dev:ghc-9.10.3 \
  sh -c 'cabal update && cabal build all --enable-tests && cabal test all'
```

## Checks

Everything runs in the developer image, locally and in CI, from the same
scripts:

| Command | What it does |
| --- | --- |
| `bash scripts/run-gates.sh static` | generated files and sources agree; no build, under a minute |
| `bash scripts/run-gates.sh quick` | static, build, all Haskell suites |
| `bash scripts/run-gates.sh` | quick, C drivers, release bundle, install test on every supported system, pkcs11-check fast lane |

CI adds the pkcs11-check run with test vectors, the source package, the USDT
build and the demo image. On arm64 it runs the Haskell suites, the C drivers,
the bundle with its install test, and the demo image with every documented
command; the rest runs on amd64 only. [weekly.yml](../.github/workflows/weekly.yml) adds
[stress runs](../scripts/test-stress.sh), the
[client portfolio](client-portfolio.md) and [coverage](../scripts/coverage.sh).

pkcs11-check is pinned in `spec/pkcs11-check/PIN`; the findings it is
expected to report are listed per lane next to it. A new finding, a crash or
fewer passing tests fail the check. After a deliberate change, update the
list with `scripts/check-pkcs11-baseline.py LIST RESULTS --update` and review
the diff. The demo image takes the same version from
`docker/checker-requirements.txt`; change both together.

`test-proxy-parity` needs the pkcs11-proxy-ng pair (hashes in
`scripts/test-proxy-parity.sh`) in `/opt/pkcs11-proxy-ng` or
`HASKOKI_PROXY_DIR`, and is left out with a message otherwise. The demo
image's `compare` test covers the proxy route in CI.

A check belongs here when its failure means that a user of the module, the
bundle or the image would see something wrong. Checks of documents, of other
checks, or of the release process itself do not.

Changing OpenSSL, compiler, or frozen dependencies requires rebuilding and
qualifying the artifacts under a new release identity. Release files include
toolchain records and component notices; see the [dependency inventory](dependency-inventory.md).

If Cabal reports a missing C library `crypto`, check the OpenSSL prefix. If
the release builder finds multiple `libhaskoki*.so` files, use a clean tree
with one compiler. Update the freeze and run the required checks before
committing a toolchain change.
