# Copyright (c) 2024-2026 Zuplu
# SPDX-License-Identifier: MIT

ARG ALPINE_IMAGE=alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf

# Verification runs on the builder, independently of the target architecture.
FROM --platform=$BUILDPLATFORM ${ALPINE_IMAGE} AS source-tools
RUN apk add --no-cache python3 gnupg
COPY .github/scripts/dependencies.py /inputs/.github/scripts/dependencies.py

# A: official precompiled Go, without a dependency on the golang Docker image.
FROM source-tools AS go-toolchain
COPY deployments/dependencies/go.json deployments/dependencies/google.asc /inputs/deployments/dependencies/
ARG BUILDARCH
RUN python3 /inputs/.github/scripts/dependencies.py fetch go --arch "$BUILDARCH" --output /tmp/go.tar.gz \
  && tar -xzf /tmp/go.tar.gz -C /usr/local && rm /tmp/go.tar.gz
ENV PATH=/usr/local/go/bin:$PATH GOTOOLCHAIN=local CGO_ENABLED=0 GOMAXPROCS=3 GOFLAGS=-p=3

FROM go-toolchain AS go-build
WORKDIR /src
COPY go.mod go.sum ./
COPY vendor/ vendor/
COPY scripts/build.sh scripts/platform.sh scripts/
COPY configs/config.default.yaml configs/config.default.yaml
COPY main.go upki_go128.go LICENSE ./
COPY internal/ internal/
ARG TARGETPLATFORM
ARG VERSION=0.0.0-dev
RUN PREFIX=/out NOTEST=1 scripts/build.sh build-only \
  && mkdir -p /out/usr/bin /out/usr/share/postfix-tlspol \
  && mv /out/bin/postfix-tlspol /out/usr/bin/ \
  && cp /inputs/deployments/dependencies/go.json /out/usr/share/postfix-tlspol/ \
  && rm -rf /out/bin /out/etc /out/var /root/.cache/go-build /src/build

# Keep the toolchain and vendored module notices with the static executable.
RUN set -eu; { \
    printf 'Go runtime\n'; cat /usr/local/go/LICENSE; \
    find vendor -type f \( -name LICENSE -o -name NOTICE -o -name COPYING \) | sort | \
    while read -r file; do printf '\n%s\n' "$file"; cat "$file"; done; \
  } > /out/usr/share/postfix-tlspol/go-dependencies.txt

FROM scratch AS go-artifact
COPY --from=go-build /out/usr/bin/postfix-tlspol /postfix-tlspol
COPY --from=go-build /out/usr/share/ /usr/share/

# B: native sources do not depend on application files or Go inputs.
FROM source-tools AS native-sources
COPY deployments/dependencies/unbound.json deployments/dependencies/openssl.json deployments/dependencies/nlnetlabs.asc deployments/dependencies/openssl.asc /inputs/deployments/dependencies/
RUN python3 /inputs/.github/scripts/dependencies.py fetch unbound --output /sources/unbound.tar.gz \
  && python3 /inputs/.github/scripts/dependencies.py fetch openssl --output /sources/openssl.tar.gz

# QEMU compiles non-native targets. Compiler programs use the base CPU level;
# optimized AMD64 outputs are linked but never executed in this stage.
FROM ${ALPINE_IMAGE} AS openssl-build
RUN apk add --no-cache gcc binutils make \
  musl-dev fortify-headers perl \
  expat-dev linux-headers
COPY --from=native-sources /sources/openssl.tar.gz /sources/openssl.tar.gz
COPY scripts/build-unbound.sh scripts/platform.sh /inputs/scripts/
ARG TARGETPLATFORM
RUN sh /inputs/scripts/build-unbound.sh openssl

FROM openssl-build AS unbound-build
COPY --from=native-sources /sources/unbound.tar.gz /sources/unbound.tar.gz
COPY --from=native-sources /inputs/deployments/dependencies/ /inputs/deployments/dependencies/
RUN sh /inputs/scripts/build-unbound.sh unbound

FROM scratch AS unbound-artifact
COPY --from=unbound-build /out/usr/sbin/ /usr/sbin/
COPY --from=unbound-build /out/usr/share/ /usr/share/

# Use the CLI's published Cargo.lock and the same verified OpenSSL as Unbound.
FROM source-tools AS upki-source
COPY deployments/dependencies/upki.json /inputs/deployments/dependencies/
RUN python3 /inputs/.github/scripts/dependencies.py fetch upki --output /sources/upki.crate

FROM openssl-build AS upki-build
RUN apk add --no-cache cargo rust
COPY --from=upki-source /sources/upki.crate /sources/
WORKDIR /work/upki
ARG CARGO_BUILD_JOBS
# The Alpine target supplies the ABI. Keep build scripts and proc macros
# runnable on the builder by passing the CPU flags only to Cargo's target.
RUN . /inputs/scripts/platform.sh \
  && target="$(rustc --print host-tuple)" \
  && echo "Building UPKI for $TARGETPLATFORM ($target, $RUST_CPU)" \
  && rustc --print target-cpus | awk -v cpu="$RUST_CPU" '$1 == cpu {found=1} END {exit !found}' \
  && tar -xzf /sources/upki.crate --strip-components=1 \
  && OPENSSL_STATIC=1 OPENSSL_DIR=/native TARGET_CFLAGS="$CPU_FLAGS" \
     RUSTFLAGS="-C target-cpu=$RUST_CPU -C target-feature=+crt-static" \
     cargo build --target "$target" --locked --release --no-default-features --features fetch-native-tls --bin upki \
  && install -Ds -m 0755 "target/$target/release/upki" /out/usr/bin/upki \
  && ! readelf -d /out/usr/bin/upki | grep -q NEEDED
# Retain the notices shipped with the statically linked crates.
RUN set -eu; notices=/out/usr/share/postfix-tlspol/upki-dependencies.txt; \
  for crate in "${CARGO_HOME:-$HOME/.cargo}"/registry/src/*/*; do \
    for file in "$crate"/LICENSE* "$crate"/COPYING* "$crate"/NOTICE*; do \
      [ -f "$file" ] || continue; \
      printf '\n%s/%s\n\n' "${crate##*/}" "${file##*/}"; cat "$file"; \
    done; \
  done > "$notices"; test -s "$notices"

FROM scratch AS upki-artifact
COPY --from=upki-build /out/usr/bin/upki /usr/bin/
COPY --from=upki-build /out/usr/share/postfix-tlspol/upki-dependencies.txt /usr/share/postfix-tlspol/
COPY --chmod=0644 deployments/dependencies/upki.json /usr/share/postfix-tlspol/

# Supplement the image scanner with explicit static-library/toolchain provenance.
FROM source-tools AS dependency-sbom
COPY deployments/dependencies/*.json /inputs/deployments/dependencies/
RUN python3 /inputs/.github/scripts/dependencies.py sbom all --output /dependencies.cdx.json

# C: an explicit runtime closure from the pinned base, not its entire rootfs.
FROM ${ALPINE_IMAGE} AS runtime-files
RUN mkdir -p /rootfs/bin /rootfs/lib /rootfs/etc/ssl/certs \
    /rootfs/etc/postfix-tlspol /rootfs/etc/unbound /rootfs/data /rootfs/tmp \
  && cp /bin/busybox /rootfs/bin/ \
  && for app in sh nslookup wget mkdir chmod cp mv seq sleep; do ln -s busybox "/rootfs/bin/$app"; done \
  && cp -L /lib/ld-musl-*.so.1 /rootfs/lib/ \
  && for lib in /rootfs/lib/ld-musl-*.so.1; do name="${lib##*/ld-musl-}"; ln -s "${lib##*/}" "/rootfs/lib/libc.musl-$name"; done \
  && cp /etc/ssl/cert.pem /rootfs/etc/ssl/certs/ca-certificates.crt \
  && printf 'default:x:1000:1000:default:/data:/bin/sh\n' > /rootfs/etc/passwd \
  && printf 'default:x:1000:\n' > /rootfs/etc/group \
  && chmod 1777 /rootfs/tmp \
  && chown 1000:1000 /rootfs/data
COPY configs/config.default.yaml /rootfs/etc/postfix-tlspol/config.yaml
COPY --chmod=0644 deployments/unbound.conf deployments/trusted-key.initial /rootfs/etc/unbound/
COPY --chmod=0755 deployments/entrypoint.sh /rootfs/entrypoint.sh
RUN sed -i -e 's/127\.0\.0\.1:8642/0.0.0.0:8642/' \
  -e 's/#address:/address:/' -e 's/127\.0\.0\.53:53/127.0.0.1:8053/' \
  -e 's!: /var/lib/postfix-tlspol/!: !' /rootfs/etc/postfix-tlspol/config.yaml \
  && chmod 0444 /rootfs/etc/unbound/trusted-key.initial \
  && chmod 0644 /rootfs/etc/postfix-tlspol/config.yaml

FROM scratch
LABEL org.opencontainers.image.licenses="MIT"
COPY --from=runtime-files /rootfs/ /
# CI supplies the three artifact stages as named contexts. Local builds produce them above.
COPY --from=go-artifact /postfix-tlspol /tlspol-bin/postfix-tlspol
COPY --from=unbound-artifact /usr/sbin/ /tlspol-bin/
COPY --from=upki-artifact /usr/bin/ /tlspol-bin/
COPY --from=go-artifact /usr/share/ /usr/share/
COPY --from=unbound-artifact /usr/share/ /usr/share/
COPY --from=upki-artifact /usr/share/ /usr/share/
COPY --from=dependency-sbom /dependencies.cdx.json /usr/share/postfix-tlspol/dependencies.cdx.json
COPY --chmod=0644 LICENSE THIRD_PARTY_LICENSES /usr/share/postfix-tlspol/
ENV PATH=/tlspol-bin:/bin XDG_CACHE_HOME=/data
USER default
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD nslookup -type=SOA . 127.0.0.1:8053 >/dev/null 2>&1 \
  && wget -q -T 3 -O /dev/null http://127.0.0.1:8642/metrics || exit 1
ENTRYPOINT ["/entrypoint.sh"]
EXPOSE 8642
