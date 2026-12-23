# haskoki toolchain image (default: GHC 9.10.3 from OS packages).
#
# Reproducible build/test environment, transferable to any Docker host:
# Ubuntu 26.04, GHC 9.10.3 + cabal-install from apt, pinned OpenSSL
# 4.1.0 libcrypto, project deps prebuilt.
#
#   Build (from this directory):  docker build -t haskoki-dev:ghc-9.10.3 .
#   Shell with repo mounted:      docker run --rm -it -v "$PWD:/work" -w /work haskoki-dev:ghc-9.10.3
#   Transfer to another machine:  docker save haskoki-dev:ghc-9.10.3 | zstd > haskoki-dev.tar.zst
#                                 (elsewhere) docker load < haskoki-dev.tar.zst
#
# Pinned versions live in toolchain.lock and in `tested-with`
# (haskoki.cabal); see docs/toolchain.md.
# 26.04 base already ships user ubuntu (1000:1000); defaults reuse it so
# bind-mounted files keep host ownership. For other ids pass e.g.
# --build-arg USERNAME=dev --build-arg UID=2000 --build-arg GID=2000.
ARG USERNAME=ubuntu
ARG UID=1000
ARG GID=1000
# Pinned libcrypto for the OpenSSL4 backend (see toolchain.lock
# [openssl]; haskoki.cabal hardcodes OPENSSL_PREFIX below because the
# .cabal format has no env substitution).
ARG OPENSSL_VERSION=4.1.0
ARG OPENSSL_SHA256=50c17baf54cb008f6ce42d50deb4b28050a1aad711636cabd4b241c7e90cc2fd
ARG OPENSSL_PREFIX=/opt/openssl-4.1.0

# Pinned OpenSSL 4.1.0 (libcrypto for the OpenSSL4 backend).
FROM ubuntu:26.04 AS openssl-build
ARG OPENSSL_VERSION OPENSSL_SHA256 OPENSSL_PREFIX
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
      build-essential perl ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /tmp/ossl-build
RUN curl -fsSLO "https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL_VERSION}/openssl-${OPENSSL_VERSION}.tar.gz" \
 && echo "${OPENSSL_SHA256}  openssl-${OPENSSL_VERSION}.tar.gz" | sha256sum -c - \
 && tar xzf "openssl-${OPENSSL_VERSION}.tar.gz" \
 && cd "openssl-${OPENSSL_VERSION}" \
 && perl ./Configure --prefix="${OPENSSL_PREFIX}" --openssldir="${OPENSSL_PREFIX}/ssl" \
      --libdir=lib no-docs no-tests threads no-shared no-pinshared linux-x86_64 \
 && make -j"$(nproc)" \
 && make install_sw \
 && rm -rf /tmp/ossl-build/openssl-${OPENSSL_VERSION} \
 && "${OPENSSL_PREFIX}/bin/openssl" version

FROM ubuntu:26.04

ARG USERNAME
ARG UID
ARG GID

ENV DEBIAN_FRONTEND=noninteractive \
    LANG=C.UTF-8 \
    LC_ALL=C.UTF-8

# System deps: OS Haskell toolchain + C toolchain for cbits/direct-sqlite.
# The frozen build plan (cabal.project.freeze) pins base-4.20.x, so the
# image refuses an archive drift past GHC 9.10 with a loud error.
RUN apt-get update && apt-get install -y --no-install-recommends \
      build-essential ghc cabal-install libgmp-dev git systemtap-sdt-dev \
      python3 gdb \
    && rm -rf /var/lib/apt/lists/* \
    && ghc --numeric-version && cabal --numeric-version \
    && if ! ghc --numeric-version | grep -q '^9\.10\.'; then \
         echo "GHC drift: image wants 9.10.x (see docs/toolchain.md)" >&2; \
         exit 1; \
       fi

# Non-root dev user (create only when the base image lacks it).
RUN if ! getent passwd "$USERNAME" >/dev/null; then \
      getent group "$GID" || groupadd -g "$GID" "$USERNAME"; \
      useradd -m -u "$UID" -g "$GID" -s /bin/bash "$USERNAME"; \
    fi
USER $USERNAME
ENV HOME=/home/$USERNAME
WORKDIR /home/$USERNAME

# Pinned libcrypto prefix for the OpenSSL4 backend build.
COPY --from=openssl-build /opt/openssl-4.1.0 /opt/openssl-4.1.0
ENV OPENSSL4_PREFIX=/opt/openssl-4.1.0

# Project layer: copy the package, fetch Hackage index, build + test so the
# image carries compiled deps and works offline on the next machine.
# Dependencies only: the source is mounted at run time, so a source edit
# never invalidates this image.
WORKDIR /tmp/deps
COPY --chown=$UID:$GID haskoki.cabal cabal.project cabal.project.freeze ./
COPY --chown=$UID:$GID client/haskoki-client.cabal client/
RUN cabal update \
 && cabal build all --only-dependencies --enable-tests --enable-benchmarks

WORKDIR /work
CMD ["/bin/bash"]
