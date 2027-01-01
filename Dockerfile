# haskoki toolchain image: GHC, OpenSSL and SQLite on AlmaLinux 9.
#
# One image for development, tests and the release bundle. The base is old on
# purpose: what is linked here needs glibc 2.34, so the bundle runs on every
# distribution from RHEL 9, Ubuntu 22.04 and Debian 12 on. It builds natively
# on x86_64 and aarch64.
#
#   Build (from this directory):  docker build -t haskoki-dev .
#   Shell with repo mounted:      docker run --rm -it -v "$PWD:/work" -w /work haskoki-dev
#   Transfer to another machine:  docker save haskoki-dev | zstd > haskoki-dev.tar.zst
#                                 (elsewhere) docker load < haskoki-dev.tar.zst
#
# The versions and checksums of the tools stand in the ARG lines here and
# nowhere else; see docs/dev/toolchain.md for an update. The user has the usual
# first uid, so bind-mounted files keep host ownership; for other ids pass
# --build-arg UID=2000 --build-arg GID=2000.
ARG BASE=almalinux:9

# Static libcrypto; haskoki.cabal names the prefix. enable-ec_nistp_64_gcc_128
# makes P-384 and P-521 several times faster (off by default in OpenSSL).
FROM ${BASE} AS openssl-build
ARG OPENSSL_VERSION=4.1.1
ARG OPENSSL_SHA256=cb6a1080edd2f71fd0cf785d57df479fe67998aa166151f407cb50e50db8fc62
ARG JOBS=
RUN dnf -y -q install gcc make perl-core && dnf clean all
WORKDIR /tmp/ossl-build
RUN url="https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL_VERSION}/openssl-${OPENSSL_VERSION}.tar.gz" \
 && curl -fsSLO "$url" \
 && echo "${OPENSSL_SHA256}  openssl-${OPENSSL_VERSION}.tar.gz" | sha256sum -c - \
 && tar xzf "openssl-${OPENSSL_VERSION}.tar.gz" \
 && cd "openssl-${OPENSSL_VERSION}" \
 && perl ./Configure --prefix=/opt/openssl --openssldir=/opt/openssl/ssl \
      --libdir=lib no-docs no-tests enable-ec_nistp_64_gcc_128 \
      threads no-shared no-pinshared "linux-$(uname -m)" \
 && make -j"${JOBS:-$(nproc)}" \
 && make install_sw \
 && printf 'url %s\nsha256 %s\n' "$url" "$OPENSSL_SHA256" > /opt/openssl/source \
 && rm -rf /tmp/ossl-build/* \
 && /opt/openssl/bin/openssl version

# Static SQLite; cabal.project points direct-sqlite at it. Its names are hidden:
# a program that links SQLite itself cannot take the module's calls, and the
# module cannot take the program's.
FROM ${BASE} AS sqlite-build
ARG SQLITE_VERSION=3.55.0
ARG SQLITE_YEAR=2026
# The SHA3-256 that https://sqlite.org/download.html gives.
ARG SQLITE_SHA3_256=d1ae05ff834bde94ce8d795034d3727ea12fae09711b96703539ba580b824214
RUN dnf -y -q install gcc unzip openssl && dnf clean all
WORKDIR /tmp/sqlite-build
RUN n=$(echo "$SQLITE_VERSION" | awk -F. '{printf "%d%02d%02d00", $1, $2, $3}') \
 && url="https://sqlite.org/${SQLITE_YEAR}/sqlite-amalgamation-$n.zip" \
 && curl -fsSLO "$url" \
 && sum=$(openssl dgst -sha3-256 -r "sqlite-amalgamation-$n.zip" | cut -d' ' -f1) \
 && { [ "$sum" = "$SQLITE_SHA3_256" ] || { echo "SQLite sha3-256 is $sum"; exit 1; }; } \
 && unzip -q "sqlite-amalgamation-$n.zip" && cd "sqlite-amalgamation-$n" \
 && gcc -O2 -fPIC -pthread -fvisibility=hidden -DSQLITE_USE_URI=1 -DHAVE_USLEEP=1 -c sqlite3.c \
 && mkdir -p /opt/sqlite/include /opt/sqlite/lib \
 && ar rcs /opt/sqlite/lib/libsqlite3.a sqlite3.o \
 && cp sqlite3.h sqlite3ext.h /opt/sqlite/include/ \
 && printf 'url %s\nsha3-256 %s\n' "$url" "$SQLITE_SHA3_256" > /opt/sqlite/source \
 && rm -rf /tmp/sqlite-build/*

# The official compiler and cabal binaries; sums from the SHA256SUMS files
# next to the downloads. GHC has no rocky8 build for aarch64; the deb10 one
# needs an older glibc and so runs here too.
FROM ${BASE} AS ghc
ARG GHC_VERSION=9.14.2
ARG GHC_SHA256_X86_64=87ec329e5d9fcd5c35f986d62f911d5a9b8b36f331c2c7294c2eb981ac6a59ea
ARG GHC_SHA256_AARCH64=9901be702a83a47a1306a4a4d21d203ce98a95cd0dcbf11b3a1a982d347d0a03
ARG CABAL_VERSION=3.18.2.0
ARG CABAL_SHA256_X86_64=b4f4c83135da77cfc18ccd6056398ca714a2dad86d5f635621ffdda8f9afe587
ARG CABAL_SHA256_AARCH64=e4d940131ab0b78943a4b5ce64a9ef5acc452ea849df197787eaeecb1c3bf276
RUN dnf -y -q install gcc gcc-c++ make xz diffutils findutils && dnf clean all
WORKDIR /tmp/ghc
# Profiling libraries, documentation and the compiler as a static library are
# most of the size, and nothing here uses them.
RUN case $(uname -m) in \
      x86_64)  f=ghc-${GHC_VERSION}-x86_64-rocky8-linux.tar.xz sum=${GHC_SHA256_X86_64} ;; \
      aarch64) f=ghc-${GHC_VERSION}-aarch64-deb10-linux.tar.xz sum=${GHC_SHA256_AARCH64} ;; \
      *) echo "no GHC archive chosen for $(uname -m)"; exit 1 ;; \
    esac \
 && curl -fsSLO "https://downloads.haskell.org/~ghc/${GHC_VERSION}/$f" \
 && echo "$sum  $f" | sha256sum -c - \
 && tar xf ghc-*.tar.xz && rm ghc-*.tar.xz && cd ghc-* \
 && ./configure --prefix=/opt/ghc && make install \
 && cd /opt/ghc && rm -rf share/doc share/man /tmp/ghc/* \
 && find . \( -name '*_p.a' -o -name '*.p_hi' -o -name '*_p-ghc*.so' -o -name '*.p_dyn_hi' \
      -o -name "libHSghc-${GHC_VERSION}-*.a" \) -delete
RUN case $(uname -m) in \
      x86_64)  f=cabal-install-${CABAL_VERSION}-x86_64-linux-unknown.tar.xz sum=${CABAL_SHA256_X86_64} ;; \
      aarch64) f=cabal-install-${CABAL_VERSION}-aarch64-linux-unknown.tar.xz sum=${CABAL_SHA256_AARCH64} ;; \
      *) echo "no cabal archive chosen for $(uname -m)"; exit 1 ;; \
    esac \
 && curl -fsSLO "https://downloads.haskell.org/~cabal/cabal-install-${CABAL_VERSION}/$f" \
 && echo "$sum  $f" | sha256sum -c - \
 && tar xf cabal-*.tar.xz -C /opt/ghc/bin cabal && rm cabal-*.tar.xz

FROM ${BASE}
ARG USERNAME=haskoki
ARG UID=1000
ARG GID=1000
ARG JOBS=
ENV LANG=C.UTF-8 LC_ALL=C.UTF-8
# gmp-devel for GHC, sdt.h for the probes, the rest for scripts/test-*.sh.
RUN dnf -y -q install gcc make gmp-devel systemtap-sdt-devel git python3 gdb \
      libasan libubsan libtsan diffutils findutils which \
      openssl openssh-clients opensc p11-kit pkcs11-provider \
 && dnf clean all
RUN groupadd -o -g "$GID" "$USERNAME" && useradd -m -o -u "$UID" -g "$GID" "$USERNAME"
COPY --from=openssl-build /opt/openssl /opt/openssl
COPY --from=sqlite-build /opt/sqlite /opt/sqlite
COPY --from=ghc /opt/ghc /opt/ghc
ENV PATH=/opt/ghc/bin:$PATH OPENSSL4_PREFIX=/opt/openssl
USER $USERNAME

# Compiled dependencies, so builds are quick and work offline. The source is
# mounted at run time, so a source edit never invalidates this image.
WORKDIR /tmp/deps
COPY --chown=$UID:$GID haskoki.cabal cabal.project cabal.project.freeze ./
COPY --chown=$UID:$GID client/haskoki-client.cabal client/
RUN cabal update \
 && cabal build all --only-dependencies --enable-tests ${JOBS:+--jobs=$JOBS} \
 && rm ~/.cache/cabal/packages/hackage.haskell.org/01-index.tar.gz

WORKDIR /work
CMD ["/bin/bash"]
