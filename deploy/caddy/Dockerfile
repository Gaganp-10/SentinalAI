# Stage 1: Build Frontend Assets
FROM node:22-bookworm-slim AS frontend-builder

WORKDIR /app
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/ ./
ARG VITE_API_BASE_URL=""
ENV VITE_API_BASE_URL=$VITE_API_BASE_URL
ARG VITE_GOOGLE_CLIENT_ID=""
ENV VITE_GOOGLE_CLIENT_ID=$VITE_GOOGLE_CLIENT_ID
RUN npm run build

# Stage 2: Custom Caddy with patched golang.org/x/net, github.com/klauspost/compress,
# and smallstep/certificates + go.step.sm/crypto (drops vulnerable go-jose/v3 -> go-jose/v4 v4.1.9)
FROM caddy:2.11.9-builder-alpine AS caddy-builder

RUN apk update \
    && apk upgrade --no-cache \
    && rm -rf /var/cache/apk/* \
    && xcaddy build v2.11.9 \
        --replace golang.org/x/net=golang.org/x/net@v0.64.0 \
        --replace github.com/klauspost/compress=github.com/klauspost/compress@v1.20.2 \
        --replace github.com/smallstep/certificates=github.com/smallstep/certificates@v0.31.0 \
        --replace go.step.sm/crypto=go.step.sm/crypto@v0.95.0 \
        --output /usr/bin/caddy

# Stage 3: Hardened Caddy Image with Static Files (pinned runner tag)
FROM caddy:2.11.9-alpine AS runner

# Refresh Alpine package index and verify BusyBox packages are >= 1.37.0-r33 (CVE-2026-38754)
RUN apk update \
    && apk upgrade --no-cache \
    && rm -rf /var/cache/apk/* \
    && for spec in \
        "busybox:1.37.0-r33" \
        "busybox-binsh:1.37.0-r33" \
        "ssl_client:1.37.0-r33"; do \
        PKG="${spec%%:*}"; \
        MIN_VER="${spec#*:}"; \
        VER=$(apk info -e -v "${PKG}" | sed "s/^${PKG}-//"); \
        echo "Installed ${PKG} version: ${VER}"; \
        CMP=$(apk version -t "${VER}" "${MIN_VER}"); \
        test "${CMP}" = "=" -o "${CMP}" = ">"; \
    done

COPY --from=caddy-builder /usr/bin/caddy /usr/bin/caddy
COPY --from=frontend-builder /app/dist /srv
