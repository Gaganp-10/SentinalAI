from fastapi import FastAPI, Request, HTTPException, status
from fastapi.responses import RedirectResponse
from fastapi.middleware.cors import CORSMiddleware
import os
import sys
import logging
import json
import time
import threading
from urllib.parse import parse_qsl, quote, urlencode

from backend.utils.config import settings
from backend.database.session import engine, Base, SessionLocal

# Import all routers to mount them
from backend.api import auth, projects, files, scans, vulnerabilities, reports, ai, owasp

from contextlib import asynccontextmanager

# Setup logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

_SENSITIVE_QUERY_PARAMS = frozenset({
    "password",
    "google_token",
    "access_token",
    "id_token",
    "token",
})


def redact_sensitive_query_params(full_path: str) -> str:
    """
    Redact known credential query parameter values in access-log paths while
    preserving the request path and non-sensitive query parameters.
    """
    if not isinstance(full_path, str) or "?" not in full_path:
        return full_path
    path_part, query_and_frag = full_path.split("?", 1)
    query_part, frag_sep, fragment = query_and_frag.partition("#")
    if not query_part:
        return full_path
    try:
        pairs = parse_qsl(query_part, keep_blank_values=True)
        if not pairs:
            return f"{path_part}?[REDACTED]{frag_sep}{fragment}"
        redacted_parts = []
        for key, value in pairs:
            if key.lower() in _SENSITIVE_QUERY_PARAMS:
                redacted_parts.append(f"{quote(key, safe='-_.~')}=[REDACTED]")
            else:
                redacted_parts.append(urlencode([(key, value)]))
        return f"{path_part}?{'&'.join(redacted_parts)}{frag_sep}{fragment}"
    except Exception:
        return f"{path_part}?[REDACTED]{frag_sep}{fragment}"


class _UvicornQueryRedactionFilter(logging.Filter):
    """Logging filter that strips sensitive query parameters from Uvicorn access logs."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.args, tuple) and len(record.args) >= 3 and isinstance(record.args[2], str):
            args_list = list(record.args)
            args_list[2] = redact_sensitive_query_params(args_list[2])
            record.args = tuple(args_list)
        elif isinstance(record.msg, str) and "?" in record.msg:
            record.msg = redact_sensitive_query_params(record.msg)
        return True


def install_uvicorn_access_log_filter() -> None:
    """Idempotently attach sensitive query-param redaction to uvicorn.access."""
    access_logger = logging.getLogger("uvicorn.access")
    if not any(isinstance(f, _UvicornQueryRedactionFilter) for f in access_logger.filters):
        access_logger.addFilter(_UvicornQueryRedactionFilter())


install_uvicorn_access_log_filter()

def sweep_orphaned_scans(db_session=None):
    """
    Startup sweep: marks any scans left in 'pending' or 'running' state as failed
    due to server restart, preventing them from hanging permanently and restoring
    concurrency capacity.

    Single-worker assumption:
    - Under the supported single-worker deployment model, scans executing in the
      current process are tracked in ``backend.api.scans._ACTIVE_SCAN_WORKERS``.
      Any 'pending'/'running' scan not present in that set belongs to a prior
      application lifecycle and is safely reconciled to 'failed' while preserving
      existing findings and audit warnings.
    - Multi-worker deployments would require distributed lease/heartbeat state
      (out of scope here).
    """
    from backend.models.models import ScanHistory
    from backend.api.scans import is_scan_worker_active
    session = db_session if db_session is not None else SessionLocal()
    try:
        stale_scans = session.query(ScanHistory).filter(ScanHistory.status.in_(["pending", "running"])).all()
        reconciled = 0
        for scan in stale_scans:
            if getattr(scan, "id", None) is not None and is_scan_worker_active(str(scan.id)):
                # Do not touch an active scan belonging to this process
                continue
            scan.status = "failed"
            try:
                warnings = json.loads(scan.warnings) if scan.warnings else []
                if not isinstance(warnings, list):
                    warnings = [str(warnings)]
            except (ValueError, TypeError):
                warnings = [str(scan.warnings)] if scan.warnings else []
            restart_msg = "Scan interrupted by server restart."
            if restart_msg not in warnings:
                warnings.append(restart_msg)
            scan.warnings = json.dumps(warnings)
            reconciled += 1
        if reconciled:
            logger.info("Startup sweep: marked %d orphaned scans as failed", reconciled)
            session.commit()
    except Exception as e:
        logger.error("Failed to execute startup scan sweep: %s", e)
        session.rollback()
    finally:
        if db_session is None:
            session.close()

def enforce_single_worker_guard(argv=None, environ=None) -> None:
    """
    Fail-fast startup guard (AUD7-02): prevent unsupported multi-worker startup
    when configured worker count can be reliably determined.

    Scan worker tracking (_ACTIVE_SCAN_WORKERS), cancellation registries
    (_ACTIVE_SCAN_PROCESSES, _CANCELLED_SCANS), and startup orphaned-scan sweeps
    are process-local; running > 1 ASGI worker is unsupported.
    """
    env = environ if environ is not None else os.environ
    args = list(argv) if argv is not None else list(sys.argv)

    # 1. Official ASGI/Uvicorn/Gunicorn environment variable
    raw_wc = env.get("WEB_CONCURRENCY")
    if raw_wc is not None and str(raw_wc).strip() != "":
        try:
            if int(str(raw_wc).strip()) > 1:
                raise RuntimeError(
                    f"Unsupported multi-worker configuration (WEB_CONCURRENCY={raw_wc!r}). "
                    "SentinelAI requires single-worker mode (--workers 1 / WEB_CONCURRENCY=1) "
                    "because scan cancellation and worker registries are process-local."
                )
        except ValueError:
            pass

    # 2. Explicit CLI flags (--workers N, --workers=N, -w N) when visible in argv
    i = 0
    while i < len(args):
        token = str(args[i])
        worker_val = None
        if token.startswith("--workers="):
            worker_val = token.split("=", 1)[1]
        elif token in ("--workers", "-w") and i + 1 < len(args):
            worker_val = str(args[i + 1])
            i += 1
        if worker_val is not None:
            try:
                if int(worker_val.strip()) > 1:
                    raise RuntimeError(
                        f"Unsupported multi-worker CLI configuration ({token} {worker_val}). "
                        "SentinelAI requires single-worker mode (--workers 1)."
                    )
            except ValueError:
                pass
        i += 1


@asynccontextmanager
async def lifespan(app: FastAPI):
    """
    Application lifespan context manager: enforces single-worker deployment guard,
    executes database schema initialization, required migrations under PostgreSQL
    advisory lock, and orphaned scan sweeps on startup.
    Preserves fail-fast behavior by raising RuntimeError if initialization or migrations fail.
    """
    try:
        install_uvicorn_access_log_filter()
        enforce_single_worker_guard()
        from backend.database.migration import init_db_schema_and_migrations
        init_db_schema_and_migrations(engine, base=Base)
        sweep_orphaned_scans()
    except Exception as e:
        logger.critical("FATAL: Failed to initialize database schema or migrations: %s", e)
        raise RuntimeError(f"Backend startup aborted due to schema/migration initialization failure: {e}") from e
    yield

# Initialize FastAPI application
is_production = (settings.ENV or "").strip().lower() == "production"

app = FastAPI(
    title=settings.PROJECT_NAME,
    docs_url=None if is_production else "/docs",
    redoc_url=None if is_production else "/redoc",
    openapi_url=None if is_production else "/openapi.json",
    lifespan=lifespan,
    redirect_slashes=False,
)

# Configure CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Register routers under /api namespace for proxy isolation and prevention of SPA route collisions
all_routers = [auth.router, projects.router, files.router, scans.router, vulnerabilities.router, reports.router, ai.router, owasp.router]

for r in all_routers:
    app.include_router(r, prefix="/api")
    # Maintain root mounts for backward compatibility with direct backend callers/tests
    app.include_router(r)

@app.get("/")
def root():
    return {
        "status": "online",
        "service": settings.PROJECT_NAME,
        "docs": "/docs"
    }

@app.get("/api")
def api_root():
    return {
        "status": "online",
        "service": settings.PROJECT_NAME,
        "version": "v1"
    }

@app.get("/api/health")
def health_check():
    """
    Lightweight liveness/readiness probe used by Docker Compose healthcheck
    and nginx upstream checks. Returns 200 when the process is up.
    """
    return {"status": "ok"}

@app.get("/api/proxy-test")
def proxy_test(request: Request):
    """
    Diagnostic endpoint to verify client IP and HTTPS scheme propagation through reverse proxy.
    Available only in development environments; disabled in production and other environments.
    """
    env = (settings.ENV or "").strip().lower()
    if env != "development":
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Endpoint not found."
        )
    client_ip = request.client.host if request.client else "unknown"
    return {
        "client_ip": client_ip,
        "scheme": request.url.scheme,
        "is_secure": request.url.is_secure,
        "headers": {
            "x-forwarded-for": request.headers.get("x-forwarded-for"),
            "x-forwarded-proto": request.headers.get("x-forwarded-proto"),
            "host": request.headers.get("host"),
        }
    }

_csp_rate_limit_lock = threading.Lock()
_csp_rate_limit_records: dict[str, list[float]] = {}
_last_csp_cleanup: float = 0.0
MAX_CSP_RECORDS: int = 10000

def reset_csp_rate_limits():
    """Helper for unit tests to reset CSP rate limit records."""
    global _last_csp_cleanup
    with _csp_rate_limit_lock:
        _csp_rate_limit_records.clear()
        _last_csp_cleanup = 0.0

@app.post("/api/csp-report", status_code=204)
async def csp_report(request: Request):
    """
    Receives and logs CSP violation reports submitted by user-agents.
    Enforces:
      - 16 KB payload size limit (HTTP 413)
      - Content-Type check (application/csp-report, application/json, or application/reports+json) (HTTP 415)
      - Per-IP rate limiting (60/min) (HTTP 429)
      - Bounded memory storage (automatic expiration pruning & capacity ceiling rejection)
      - Sanitized, JSON-escaped single-line log output
    """
    # 1. Content-Type check
    content_type = request.headers.get("content-type", "").lower()
    allowed_types = ("application/csp-report", "application/json", "application/reports+json")
    if not any(content_type.startswith(t) for t in allowed_types):
        raise HTTPException(
            status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            detail="Unsupported Content-Type for CSP report. Expected application/csp-report or application/json."
        )

    # 2. Rate limiting (60 requests per minute per IP)
    from backend.api.auth import _get_client_ip
    client_ip = _get_client_ip(request)

    now = time.time()
    cutoff = now - 60.0
    global _last_csp_cleanup
    with _csp_rate_limit_lock:
        # Periodic pruning of expired entries (every 60s or when table reaches MAX_CSP_RECORDS)
        if now - _last_csp_cleanup > 60.0 or len(_csp_rate_limit_records) >= MAX_CSP_RECORDS:
            stale_ips = [
                ip for ip, timestamps in _csp_rate_limit_records.items()
                if not timestamps or timestamps[-1] <= cutoff
            ]
            for ip in stale_ips:
                del _csp_rate_limit_records[ip]
            _last_csp_cleanup = now

        # Reject untracked IPs when table is at capacity after cleanup (do not evict unexpired records)
        if client_ip not in _csp_rate_limit_records and len(_csp_rate_limit_records) >= MAX_CSP_RECORDS:
            logger.warning(
                "CSP report rate limiter capacity reached with unexpired records; rejecting untracked IP %s",
                client_ip
            )
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many CSP violation reports. Service busy or rate limit reached."
            )

        hits = [ts for ts in _csp_rate_limit_records.get(client_ip, []) if ts > cutoff]
        if len(hits) >= 60:
            _csp_rate_limit_records[client_ip] = hits
            logger.warning("CSP report rate limit exceeded for IP %s", client_ip)
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many CSP violation reports from this IP. Please try again later."
            )
        hits.append(now)
        _csp_rate_limit_records[client_ip] = hits

    # 3. 16 KB size limit
    content_length = request.headers.get("content-length")
    if content_length:
        try:
            if int(content_length) > 16384:
                raise HTTPException(
                    status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                    detail="CSP report payload exceeds 16KB limit."
                )
        except ValueError:
            pass

    raw_chunks = []
    total_bytes = 0
    async for chunk in request.stream():
        total_bytes += len(chunk)
        if total_bytes > 16384:
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail="CSP report payload exceeds 16KB limit."
            )
        raw_chunks.append(chunk)

    raw_body = b"".join(raw_chunks)
    if not raw_body:
        return

    # 4. JSON-escaped logging
    try:
        parsed = json.loads(raw_body.decode("utf-8", errors="replace"))
        log_line = json.dumps(parsed, separators=(",", ":"))
    except Exception:
        log_line = json.dumps({"raw_report": raw_body.decode("utf-8", errors="replace")[:2048]})

    logger.warning("CSP Violation: %s", log_line)
    return

@app.get("/api/redirect-test")
def redirect_test(request: Request):
    """
    Diagnostic endpoint to demonstrate FastAPI redirects preserving HTTPS scheme.
    """
    target = request.url_for("api_root")
    return RedirectResponse(url=str(target), status_code=307)
