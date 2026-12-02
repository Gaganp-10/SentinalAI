FROM postgres:15.20-alpine3.24

# Refresh Alpine package index and remediate HIGH CVEs in libxml2 (>= 2.13.9-r5),
# OpenSSL (libcrypto3/libssl3 >= 3.5.9-r2), and BusyBox (busybox/busybox-binsh/
# ssl_client >= 1.37.0-r32) without upgrading unrelated packages.
RUN apk update \
    && apk upgrade --no-cache libxml2 libcrypto3 libssl3 busybox busybox-binsh ssl_client \
    && rm -rf /var/cache/apk/* \
    && for spec in \
        "libxml2:2.13.9-r5" \
        "libcrypto3:3.5.9-r2" \
        "libssl3:3.5.9-r2" \
        "busybox:1.37.0-r32" \
        "busybox-binsh:1.37.0-r32" \
        "ssl_client:1.37.0-r32"; do \
        PKG="${spec%%:*}"; \
        MIN_VER="${spec#*:}"; \
        VER=$(apk info -e -v "${PKG}" | sed "s/^${PKG}-//"); \
        echo "Installed ${PKG} version: ${VER}"; \
        CMP=$(apk version -t "${VER}" "${MIN_VER}"); \
        test "${CMP}" = "=" -o "${CMP}" = ">"; \
    done
