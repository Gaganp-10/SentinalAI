FROM postgres:15.20-alpine3.24

# Remediate Alpine libxml2 (2.13.9-r2 -> >= 2.13.9-r5) and OpenSSL
# (libcrypto3/libssl3 3.5.9-r0 -> >= 3.5.9-r2) HIGH CVEs without upgrading unrelated packages.
RUN apk upgrade --no-cache libxml2 libcrypto3 libssl3 \
    && for spec in "libxml2:2.13.9-r5" "libcrypto3:3.5.9-r2" "libssl3:3.5.9-r2"; do \
        PKG="${spec%%:*}"; \
        MIN_VER="${spec#*:}"; \
        VER=$(apk info -e -v "${PKG}" | sed "s/^${PKG}-//"); \
        echo "Installed ${PKG} version: ${VER}"; \
        CMP=$(apk version -t "${VER}" "${MIN_VER}"); \
        test "${CMP}" = "=" -o "${CMP}" = ">"; \
    done
