# Stage 1: Rebuild gosu 1.20 from verified upstream source with patched Go (1.26.12+)
# Resolves HIGH CVEs (CVE-2026-97044, CVE-2026-97047, CVE-2026-97048, CVE-2026-97049,
# CVE-2026-97053) present in the prebuilt go1.24.6 gosu binary in postgres:15.20-alpine3.24.
FROM postgres:15.20-alpine3.24 AS gosu-builder

ARG GOSU_VERSION=1.20
ARG GOSU_SHA256=207a2045e890d3ca3326027c5f585733085960b401a49dbc00e3bb628c054cf8

WORKDIR /usr/src/gosu
RUN apk add --no-cache go \
    && wget -O /tmp/gosu.tar.gz "https://github.com/tianon/gosu/archive/refs/tags/${GOSU_VERSION}.tar.gz" \
    && echo "${GOSU_SHA256}  /tmp/gosu.tar.gz" | sha256sum -c - \
    && tar -xzf /tmp/gosu.tar.gz --strip-components=1 -C /usr/src/gosu \
    && rm -f /tmp/gosu.tar.gz \
    && CGO_ENABLED=0 GOTOOLCHAIN=local go build -v -trimpath -ldflags '-d -w' -o /usr/local/bin/gosu . \
    && /usr/local/bin/gosu --version \
    && /usr/local/bin/gosu nobody id \
    && go version -m /usr/local/bin/gosu

# Stage 2: Final PostgreSQL runtime image with patched gosu and Alpine security updates
FROM postgres:15.20-alpine3.24

# Refresh Alpine package index and remediate HIGH CVEs in libxml2 (>= 2.13.9-r5),
# OpenSSL (libcrypto3/libssl3 >= 3.5.9-r2), BusyBox (busybox/busybox-binsh/
# ssl_client >= 1.37.0-r32), and krb5-libs (>= 1.22.4-r0) without upgrading unrelated packages.
RUN apk update \
    && apk upgrade --no-cache libxml2 libcrypto3 libssl3 busybox busybox-binsh ssl_client krb5-libs \
    && rm -rf /var/cache/apk/* \
    && for spec in \
        "libxml2:2.13.9-r5" \
        "libcrypto3:3.5.9-r2" \
        "libssl3:3.5.9-r2" \
        "busybox:1.37.0-r32" \
        "busybox-binsh:1.37.0-r32" \
        "ssl_client:1.37.0-r32" \
        "krb5-libs:1.22.4-r0"; do \
        PKG="${spec%%:*}"; \
        MIN_VER="${spec#*:}"; \
        VER=$(apk info -e -v "${PKG}" | sed "s/^${PKG}-//"); \
        echo "Installed ${PKG} version: ${VER}"; \
        CMP=$(apk version -t "${VER}" "${MIN_VER}"); \
        test "${CMP}" = "=" -o "${CMP}" = ">"; \
    done

COPY --from=gosu-builder --chmod=0755 /usr/local/bin/gosu /usr/local/bin/gosu
RUN /usr/local/bin/gosu --version | grep -vq "go1\.24\."
