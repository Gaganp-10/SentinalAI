FROM python:3.13-slim

# Install system dependencies required by psycopg2 compilation and general tooling.
# Upgrade base-image packages first so pre-installed Debian runtime/tooling libraries
# (including OpenSSL) receive security updates from trixie-security rather than remaining pinned.
# curl is included so Semgrep can fetch remote rule sets if needed.
# libzstd1 is explicitly installed to resolve CVE-2026-124851 (>= 1.5.7+dfsg-1+deb13u1).
# apt & libapt-pkg7.0 are explicitly installed to resolve CVE-2026-109518 (>= 3.0.4).
# libssl3t64, openssl, and openssl-provider-legacy are upgraded to resolve CVE-2026-107494 & CVE-2026-124709 (>= 3.5.10-1~deb13u1).
# Note: Pango/Cairo libraries are removed since WeasyPrint was replaced by xhtml2pdf.
RUN apt-get update && apt-get upgrade -y --no-install-recommends \
    && apt-get install -y --no-install-recommends \
    build-essential \
    python3-dev \
    libffi-dev \
    git \
    curl \
    libzstd1 \
    apt \
    libapt-pkg7.0 \
    libssl3t64 \
    openssl \
    openssl-provider-legacy \
    && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' libzstd1)" ge "1.5.7+dfsg-1+deb13u1" \
    && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' libapt-pkg7.0)" ge "3.0.4" \
    && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' libssl3t64)" ge "3.5.10-1~deb13u1" \
    && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' openssl)" ge "3.5.10-1~deb13u1" \
    && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' openssl-provider-legacy)" ge "3.5.10-1~deb13u1" \
    && rm -rf /var/lib/apt/lists/*

# Create a non-root group and user for security
RUN groupadd -g 10001 appuser && \
    useradd -u 10001 -g appuser -d /app -s /sbin/nologin appuser

# Set working directory inside the container
WORKDIR /app

# Create isolated virtualenv for Semgrep to decouple its transitive dependencies (mcp, opentelemetry-api) from the application environment
# Pinned semgrep==1.183.0 (engine performance, 14/14 rule fixture precision; avoids 1.185.0+ breaking changes)
# Left root-owned (no chown to appuser) so non-root appuser cannot tamper with or mutate site-packages
# mcp upgraded to 1.30.0 (fix for CVE-2026-115563; 1.x API compatible with semgrep 1.183.0 FastMCP)
# wcmatch upgraded to >=11.2 (fix for CVE-2026-132276; ReDoS polynomial backtracking in glob)
RUN python3 -m venv /opt/semgrep && \
    /opt/semgrep/bin/pip install --no-cache-dir --upgrade pip "setuptools>=78.1.1" && \
    /opt/semgrep/bin/pip install --no-cache-dir semgrep==1.183.0 && \
    /opt/semgrep/bin/pip install --no-cache-dir "mcp==1.30.0" "wcmatch>=11.2"

# Copy requirements file first to leverage Docker layer caching —
# this layer is only rebuilt when requirements.txt changes.
COPY requirements.txt .

# Upgrade pip and setuptools (CVE-2025-47273 fix) and install Python dependencies
RUN pip install --no-cache-dir --upgrade pip "setuptools>=78.1.1" && \
    pip install --no-cache-dir --default-timeout=100 -r requirements.txt

# Copy application source code into /app/backend so that the module path
# backend.main:app resolves correctly with PYTHONPATH=/app
COPY . /app/backend

# Create uploads directory and set non-root ownership
RUN mkdir -p /app/uploads && chown -R appuser:appuser /app

# Expose application port
EXPOSE 8000

# PYTHONPATH allows "import backend.*" to resolve from /app
ENV PYTHONPATH=/app

# Run container process as non-root user
USER appuser

# Production entrypoint — direct socket peer preserved for application-level trusted proxy verification
CMD ["uvicorn", "backend.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1", "--no-proxy-headers"]
