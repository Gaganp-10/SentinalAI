from datetime import datetime, timedelta
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, status, Request, BackgroundTasks
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from sqlalchemy import update
from sqlalchemy.orm import Session
from sqlalchemy.exc import IntegrityError
import jwt as pyjwt
from jwt.exceptions import InvalidTokenError as JWTError
from pydantic import ValidationError
import httpx
import re
import secrets
import hashlib
import logging
import time
import threading
import os
import sys
import ipaddress
import math

from backend.database.session import get_db, SessionLocal
from backend.models.models import User, PasswordResetToken
from backend.models.schemas import (
    UserCreate,
    UserOut,
    Token,
    LoginRequest,
    GoogleAuthRequest,
    DeletionConfirmationRequest,
    ForgotPasswordRequest,
    ResetPasswordRequest,
)
from backend.utils.config import settings
from backend.utils.security import verify_password, get_password_hash, create_access_token
from backend.utils.email import send_password_reset_email

logger = logging.getLogger(__name__)

# In-memory rate limiter for password reset requests.
# NOTE: This in-memory state resets on server restart and does not span multiple
# worker processes or server instances. For distributed multi-instance deployments,
# a centralized store (e.g., Redis) should be used.
_reset_rate_limit_lock = threading.Lock()
_reset_rate_limit_records: dict[str, list[float]] = {}
_login_failures: dict[tuple[str, str], list[float]] = {}
_last_auth_cleanup: float = 0.0
MAX_AUTH_RATE_LIMIT_RECORDS: int = 10000
MAX_LOGIN_FAILURES: int = 10000

def _cleanup_expired_auth_records_under_lock(now: float):
    """
    Cleans expired rate-limit records and login failure entries.
    Must be called while holding _reset_rate_limit_lock.
    """
    global _last_auth_cleanup
    # Prune expired rate limit records (max window is 3600s, login window is 300s)
    stale_keys = [
        k for k, timestamps in _reset_rate_limit_records.items()
        if not timestamps or timestamps[-1] <= now - (300.0 if k.startswith("login:") else 3600.0)
    ]
    for k in stale_keys:
        del _reset_rate_limit_records[k]

    # Prune expired login failures (window is 900s)
    stale_failures = [
        k for k, timestamps in _login_failures.items()
        if not timestamps or timestamps[-1] <= now - 900.0
    ]
    for k in stale_failures:
        del _login_failures[k]

    _last_auth_cleanup = now

def _check_and_record_rate_limit(key: str, limit: int, window_seconds: int = 3600) -> bool:
    """
    Checks if `key` has exceeded `limit` attempts within `window_seconds`.
    Maintains bounded in-memory state:
      - Periodically prunes expired records and login failures.
      - Enforces a hard capacity ceiling to prevent memory exhaustion from untracked keys.
      - Bounding timestamp lists so rejected attempts do not cause unbounded memory growth.
    Returns True if allowed, False if exceeded.
    """
    now = time.time()
    cutoff = now - window_seconds
    global _last_auth_cleanup
    with _reset_rate_limit_lock:
        # Periodic pruning every 60s or when either table reaches capacity
        if (
            now - _last_auth_cleanup > 60.0
            or len(_reset_rate_limit_records) >= MAX_AUTH_RATE_LIMIT_RECORDS
            or len(_login_failures) >= MAX_LOGIN_FAILURES
        ):
            _cleanup_expired_auth_records_under_lock(now)

        # Reject untracked keys when table is at capacity after cleanup (do not evict unexpired records)
        if key not in _reset_rate_limit_records and len(_reset_rate_limit_records) >= MAX_AUTH_RATE_LIMIT_RECORDS:
            key_type = key.split(":", 1)[0] if ":" in key else "unknown"
            logger.warning(
                "Auth rate limiter capacity reached with unexpired records; rejecting untracked %s key",
                key_type
            )
            return False

        existing = [ts for ts in _reset_rate_limit_records.get(key, []) if ts > cutoff]

        # If key has already reached or exceeded the limit, reject without growing list
        if len(existing) >= limit:
            _reset_rate_limit_records[key] = existing
            return False

        existing.append(now)
        _reset_rate_limit_records[key] = existing
        return True

def reset_auth_rate_limits():
    """Helper for unit tests to reset in-memory auth rate limit state."""
    global _last_auth_cleanup
    with _reset_rate_limit_lock:
        _reset_rate_limit_records.clear()
        _login_failures.clear()
        _last_auth_cleanup = 0.0

def get_trusted_proxy_networks() -> list:
    """
    Parses and returns the configured trusted proxy CIDR networks.
    """
    raw = settings.TRUSTED_PROXIES
    items = raw if isinstance(raw, list) else [p.strip() for p in str(raw).split(",") if p.strip()]
    networks = []
    for item in items:
        item = item.strip()
        if not item:
            continue
        try:
            if "/" in item:
                networks.append(ipaddress.ip_network(item, strict=False))
            else:
                networks.append(ipaddress.ip_network(f"{item}/32" if ":" not in item else f"{item}/128", strict=False))
        except ValueError as e:
            logger.warning("Invalid trusted proxy CIDR configured: %r: %s", item, e)
    return networks

def _get_client_ip(request: Request) -> str:
    """
    Extracts and validates the client IP address.
    Strictly verifies that the direct socket peer belongs to TRUSTED_PROXIES
    before inspecting X-Forwarded-For. If the connecting peer is untrusted,
    X-Forwarded-For is ignored completely and the verified peer IP is returned.
    Validates all forwarded addresses with Python's ipaddress module.
    """
    is_test_env = (
        settings.ENV != "production"
        and (
            settings.ENV == "development"
            or os.getenv("TESTING") == "1"
            or "pytest" in sys.modules
            or bool(os.getenv("PYTEST_CURRENT_TEST"))
        )
    )

    peer_host = request.client.host if request.client else None

    # Handle Starlette TestClient explicitly for test-only compatibility
    # Never treat testclient as a trusted production proxy
    if peer_host == "testclient":
        if is_test_env:
            forwarded = request.headers.get("x-forwarded-for")
            if forwarded:
                raw_forwarded = forwarded.strip()
                if not raw_forwarded or "," in raw_forwarded:
                    logger.warning("Unexpected multi-value or comma-formatted X-Forwarded-For in testclient: %r. Falling back to loopback.", forwarded)
                    return "127.0.0.1"
                try:
                    ipaddress.ip_address(raw_forwarded)
                    return raw_forwarded
                except ValueError:
                    return "127.0.0.1"
            return "127.0.0.1"
        else:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid client socket peer address."
            )

    if not peer_host:
        if is_test_env:
            return "127.0.0.1"
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot establish client connection address."
        )

    try:
        peer_addr = ipaddress.ip_address(peer_host)
        if isinstance(peer_addr, ipaddress.IPv6Address) and peer_addr.ipv4_mapped:
            peer_addr = peer_addr.ipv4_mapped
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid socket peer address."
        )

    trusted_nets = get_trusted_proxy_networks()
    is_trusted = any(peer_addr in net for net in trusted_nets)

    # 1. If peer is UNTRUSTED: ignore forwarded headers entirely and return peer_addr
    if not is_trusted:
        return str(peer_addr)

    # 2. If peer is TRUSTED: parse X-Forwarded-For
    forwarded = request.headers.get("x-forwarded-for")
    if not forwarded:
        # Trusted proxy connected without X-Forwarded-For: fall back to the proxy's IP itself
        return str(peer_addr)

    raw_forwarded = forwarded.strip()
    if not raw_forwarded:
        return str(peer_addr)

    # Caddy strictly overwrites X-Forwarded-For with {remote_host} (a single client IP).
    # Commas indicate multi-value or empty-segment malformed formatting (e.g. "ip,", ",ip", "ip, ip").
    # Empty segments, multiple values, and unexpected formatting must not be silently normalized.
    if "," in raw_forwarded:
        logger.warning(
            "Unexpected multi-value or comma-formatted X-Forwarded-For from trusted proxy %s: %r. Falling back to proxy IP.",
            peer_addr,
            forwarded,
        )
        return str(peer_addr)

    try:
        client_addr = ipaddress.ip_address(raw_forwarded)
        if isinstance(client_addr, ipaddress.IPv6Address) and client_addr.ipv4_mapped:
            client_addr = client_addr.ipv4_mapped
        return str(client_addr)
    except ValueError:
        # Malformed/unparseable forwarded IP:
        # Do NOT fall back to shared loopback rate-limit identity for real requests!
        # Use the verified peer IP.
        logger.warning(
            "Trusted proxy %s sent invalid X-Forwarded-For IP %r. Using verified peer IP.",
            peer_addr,
            raw_forwarded,
        )
        return str(peer_addr)

def _process_forgot_password(email: str) -> None:
    """
    Background worker for password reset request.
    Does the user lookup, token generation, and email dispatch asynchronously
    so response timing does not leak account existence.
    """
    db: Session = SessionLocal()
    try:
        norm_email = email.strip().lower()
        user = db.query(User).filter(User.email == norm_email).first()
        if not user or not user.is_active:
            return

        now = datetime.utcnow()
        # Invalidate any earlier unused tokens for this user
        db.query(PasswordResetToken).filter(
            PasswordResetToken.user_id == user.id,
            PasswordResetToken.used_at.is_(None)
        ).update({"used_at": now})

        # Generate cryptographic random token and store its SHA-256 hash
        raw_token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        expires_at = now + timedelta(minutes=settings.PASSWORD_RESET_EXPIRE_MINUTES)

        token_record = PasswordResetToken(
            user_id=user.id,
            token_hash=token_hash,
            created_at=now,
            expires_at=expires_at,
            used_at=None,
        )
        db.add(token_record)
        db.commit()

        reset_link = f"{settings.FRONTEND_URL.rstrip('/')}/reset-password?token={raw_token}"
        send_password_reset_email(user.email, reset_link)
    except Exception as e:
        logger.error("Failed to process background forgot-password task: %s", e)
        db.rollback()
    finally:
        db.close()

router = APIRouter(prefix="/auth", tags=["Authentication"])

security_scheme = HTTPBearer(auto_error=True)

def get_current_user(db: Session = Depends(get_db), credentials: HTTPAuthorizationCredentials = Depends(security_scheme)) -> User:
    """
    Dependency to validate JWT access token and return the current active User.
    """
    token = credentials.credentials
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = pyjwt.decode(
            token,
            settings.SECRET_KEY,
            algorithms=["HS256"],
            options={"require": ["exp", "sub"]},
        )
        user_id_str: str = payload.get("sub")
        if user_id_str is None:
            raise credentials_exception
        import uuid
        try:
            user_id = uuid.UUID(user_id_str)
        except ValueError:
            raise credentials_exception

        raw_token_version = payload.get("token_version")
        if raw_token_version is None or type(raw_token_version) is not int or raw_token_version < 1:
            raise credentials_exception
    except (JWTError, ValidationError):
        raise credentials_exception
        
    user = db.query(User).filter(User.id == user_id).first()
    if user is None:
        raise credentials_exception
    if not user.is_active:
        raise credentials_exception

    user_token_version = getattr(user, "token_version", 1) or 1
    if raw_token_version != user_token_version:
        raise credentials_exception
    return user


@router.post("/signup", response_model=UserOut, status_code=status.HTTP_201_CREATED)
def signup(user_in: UserCreate, request: Request, db: Session = Depends(get_db)):
    """
    Registers a new user account.
    """
    if not settings.ALLOW_SIGNUP:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Public registration is currently disabled."
        )

    client_ip = _get_client_ip(request)
    if not _check_and_record_rate_limit(f"signup:ip:{client_ip}", limit=settings.AUTH_RATE_LIMIT_SIGNUP_PER_IP, window_seconds=3600):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many signup attempts from this IP address. Please try again later."
        )

    norm_username = user_in.username.strip().lower()
    norm_email = user_in.email.strip().lower()
    if not _check_and_record_rate_limit(f"signup:account:{norm_username}", limit=settings.AUTH_RATE_LIMIT_SIGNUP_PER_ACCOUNT, window_seconds=3600) or \
       not _check_and_record_rate_limit(f"signup:account:{norm_email}", limit=settings.AUTH_RATE_LIMIT_SIGNUP_PER_ACCOUNT, window_seconds=3600):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many signup attempts for this account. Please try again later."
        )

    # Check if username or email exists (unified check to prevent account enumeration)
    existing_user = db.query(User).filter(
        (User.username == user_in.username) | (User.email == user_in.email)
    ).first()
    if existing_user:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="An account with this username or email already exists."
        )

    try:
        db_user = User(
            username=user_in.username,
            email=user_in.email,
            hashed_password=get_password_hash(user_in.password),
            is_active=True,
            token_version=1
        )
        db.add(db_user)
        db.commit()
        db.refresh(db_user)
        return db_user
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="An account with this username or email already exists."
        )


def _ensure_active_login_user(user: User) -> None:
    """Reject deactivated accounts with HTTP 401 before issuing any JWT."""
    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Account is inactive.",
            headers={"WWW-Authenticate": "Bearer"},
        )


@router.post("/login", response_model=Token)
def login(login_data: LoginRequest, request: Request, db: Session = Depends(get_db)):
    """
    Authenticates a user via JSON request body and returns a JWT access token.
    Enforces IP-based and Account-based rate limits alongside progressive exponential delay
    keyed on (account, IP) for repeated failures.
    """
    client_ip = _get_client_ip(request)
    norm_account = login_data.username.strip().lower()

    # 1. IP-level rate limiting
    if not _check_and_record_rate_limit(f"login:ip:{client_ip}", limit=settings.AUTH_RATE_LIMIT_LOGIN_PER_IP, window_seconds=300):
        logger.warning("Rate limit exceeded for IP %s: too many login attempts", client_ip)
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many login attempts from this IP address. Please try again later."
        )

    # 2. Account-level rate limiting across multiple IPs
    if not _check_and_record_rate_limit(f"login:account:{norm_account}", limit=settings.AUTH_RATE_LIMIT_LOGIN_PER_ACCOUNT, window_seconds=300):
        logger.warning("Rate limit exceeded from IP %s: too many login attempts for account", client_ip)
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many login attempts for this account. Please try again later."
        )

    # 3. Progressive delay keyed on (account, IP)
    now = time.time()
    with _reset_rate_limit_lock:
        fail_history = [ts for ts in _login_failures.get((norm_account, client_ip), []) if ts > now - 900]
        if fail_history:
            fail_count = len(fail_history)
            if fail_count >= 3:
                delay = min(60.0, 2.0 ** (fail_count - 3))
                elapsed = now - fail_history[-1]
                if elapsed < delay:
                    remaining = delay - elapsed
                    logger.warning(
                        "Progressive delay active from IP '%s' (failure count %d). Remaining wait: %.1fs",
                        client_ip, fail_count, remaining
                    )
                    raise HTTPException(
                        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                        detail=f"Too many failed login attempts. Progressive delay active. Please wait {int(remaining) + 1} seconds before trying again."
                    )

    # Find user by username or email
    user = db.query(User).filter(
        (User.username == login_data.username) | (User.email == login_data.username)
    ).first()
    
    if not user or not user.hashed_password or not verify_password(login_data.password, user.hashed_password):
        with _reset_rate_limit_lock:
            # Trigger periodic cleanup if needed or when table reaches capacity
            if (
                now - _last_auth_cleanup > 60.0
                or len(_login_failures) >= MAX_LOGIN_FAILURES
                or len(_reset_rate_limit_records) >= MAX_AUTH_RATE_LIMIT_RECORDS
            ):
                _cleanup_expired_auth_records_under_lock(now)

            tuple_key = (norm_account, client_ip)
            if tuple_key in _login_failures or len(_login_failures) < MAX_LOGIN_FAILURES:
                cur = [ts for ts in _login_failures.get(tuple_key, []) if ts > now - 900]
                # Bound timestamp list length to prevent memory creep (10 is sufficient for progressive delay max cap)
                cur = (cur[-9:] if len(cur) >= 10 else cur) + [now]
                _login_failures[tuple_key] = cur
                fail_count = len(cur)
            else:
                logger.warning(
                    "Login failures tracking capacity reached (%d records); skipping progressive delay tracking for untracked account",
                    MAX_LOGIN_FAILURES
                )
                fail_count = 1
        logger.warning(
            "Login failed from IP '%s' (consecutive failures: %d)",
            client_ip, fail_count
        )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Incorrect username/email or password"
        )

    # Reset failure tracking on successful credential verification
    with _reset_rate_limit_lock:
        _login_failures.pop((norm_account, client_ip), None)

    _ensure_active_login_user(user)
        
    access_token_expires = timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    if user.token_version is None:
        logger.error("User %s has null token_version", user.id)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Internal server error",
        )
    return {
        "access_token": create_access_token(
            user.id,
            expires_delta=access_token_expires,
            token_version=user.token_version
        ),
        "token_type": "bearer",
    }


class _GoogleTokenValidationError(Exception):
    """Internal fixed-reason validation failure for verify_google_token."""


def _sanitize_google_verify_error(exc: Exception) -> str:
    """Fail-closed diagnostic summary: never exposes untrusted text, URLs, tokens, or payloads."""
    if isinstance(exc, _GoogleTokenValidationError):
        return str(exc)
    if isinstance(exc, httpx.TimeoutException):
        return f"{type(exc).__name__}: upstream tokeninfo request timed out"
    if isinstance(exc, httpx.HTTPError):
        return f"{type(exc).__name__}: upstream tokeninfo transport error"
    return f"{type(exc).__name__}: token verification failed"


async def verify_google_token(token: str) -> dict:
    """
    Verifies a Google OAuth access token or ID token via Google's tokeninfo endpoint.
    Submits credentials via POST application/x-www-form-urlencoded body so raw tokens
    are never placed in URLs logged by HTTPX.
    Strictly enforces:
      - aud or azp == settings.GOOGLE_CLIENT_ID
      - email_verified is true
      - token is not expired (exp > now or expires_in > 0)
      - valid email is present
    Raises a generic 401 on any failure to prevent token probing.
    """
    try:
        async with httpx.AsyncClient() as client:
            resp = await client.post(
                "https://oauth2.googleapis.com/tokeninfo",
                data={"access_token": token},
                timeout=10.0,
            )
            if resp.status_code != 200:
                resp = await client.post(
                    "https://oauth2.googleapis.com/tokeninfo",
                    data={"id_token": token},
                    timeout=10.0,
                )
        if resp.status_code != 200:
            raise _GoogleTokenValidationError(f"tokeninfo returned HTTP {int(resp.status_code)}")

        data = resp.json()
        if not isinstance(data, dict):
            raise _GoogleTokenValidationError("invalid tokeninfo payload")

        email = data.get("email")
        if not email or not isinstance(email, str) or "@" not in email:
            raise _GoogleTokenValidationError("missing or invalid email")

        aud = data.get("aud")
        azp = data.get("azp")
        expected_client_id = settings.GOOGLE_CLIENT_ID
        if not (aud == expected_client_id or azp == expected_client_id):
            raise _GoogleTokenValidationError("audience mismatch")

        email_verified = data.get("email_verified")
        if email_verified not in (True, "true", "True"):
            raise _GoogleTokenValidationError("unverified email")

        now = time.time()
        if "exp" in data:
            try:
                exp_val = float(data["exp"])
            except (TypeError, ValueError):
                raise _GoogleTokenValidationError("invalid expiration claim")
            if not math.isfinite(exp_val) or exp_val <= now:
                raise _GoogleTokenValidationError("token expired")
        elif "expires_in" in data:
            try:
                exp_in = float(data["expires_in"])
            except (TypeError, ValueError):
                raise _GoogleTokenValidationError("invalid expiration claim")
            if not math.isfinite(exp_in) or exp_in <= 0:
                raise _GoogleTokenValidationError("token expired")

        return data
    except Exception as e:
        logger.warning("Google token verification failed: %s", _sanitize_google_verify_error(e))
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired Google access token.",
            headers={"WWW-Authenticate": "Bearer"},
        )


@router.post("/google", response_model=Token)
async def google_auth(body: GoogleAuthRequest, request: Request, db: Session = Depends(get_db)):
    """
    Authenticates a user via Google OAuth2 token and returns a JWT access token.
    Enforces IP-based rate limiting before outbound Google token verification.
    Strictly verifies audience (aud/azp == GOOGLE_CLIENT_ID), verified email, and expiration.
    """
    client_ip = _get_client_ip(request)
    if not _check_and_record_rate_limit(f"login:ip:{client_ip}", limit=settings.AUTH_RATE_LIMIT_LOGIN_PER_IP, window_seconds=300):
        logger.warning("Rate limit exceeded for IP %s: too many Google auth attempts", client_ip)
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many login attempts from this IP address. Please try again later."
        )

    id_info = await verify_google_token(body.access_token)

    email = id_info["email"]
    name = id_info.get("name") or id_info.get("given_name") or email.split("@")[0]

    user = db.query(User).filter(User.email == email).first()

    if not user:
        if not settings.ALLOW_SIGNUP:
            allowlist = [e.strip().lower() for e in settings.GOOGLE_AUTH_ALLOWLIST.split(",") if e.strip()]
            user_email_lower = email.strip().lower()
            is_allowed = (user_email_lower in allowlist) or any(
                user_email_lower.endswith(f"@{domain.lstrip('@')}") for domain in allowlist if domain.startswith("@")
            )
            if not is_allowed:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Public registration is disabled and this Google account is not on the authorized allowlist."
                )

        # Derive a unique username from the Google display name or email local-part
        base_username = re.sub(r"[^\w]", "", name.lower().replace(" ", "_"))
        if not base_username:
            base_username = email.split("@")[0]

        username = base_username
        counter = 1
        while db.query(User).filter(User.username == username).first():
            username = f"{base_username}_{counter}"
            counter += 1

        user = User(
            username=username,
            email=email,
            hashed_password=None,
            is_active=True
        )
        db.add(user)
        db.commit()
        db.refresh(user)

    db.refresh(user)
    _ensure_active_login_user(user)
    if user.token_version is None:
        logger.error("User %s has null token_version", user.id)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="User token version is uninitialized."
        )

    access_token_expires = timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    return {
        "access_token": create_access_token(
            user.id,
            expires_delta=access_token_expires,
            token_version=user.token_version
        ),
        "token_type": "bearer",
    }


@router.get("/me", response_model=UserOut)
def read_users_me(current_user: User = Depends(get_current_user)):
    """
    Returns profile information for the currently logged-in user.
    """
    return current_user


@router.delete("/me", status_code=status.HTTP_200_OK)
async def delete_account(
    confirmation: Optional[DeletionConfirmationRequest] = None,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """
    Permanently deletes the current user's account, all associated projects,
    scans, findings, and disk upload directories.
    Requires password confirmation for password accounts, or a fresh Google token for OAuth accounts.
    Builds disk paths only from validated UUIDs inside the upload root without following symlinks.
    """
    import shutil
    import os
    import uuid

    # Accept reauthentication credentials only through the JSON request body.
    confirm_pw = confirmation.password if confirmation else None
    confirm_google = confirmation.google_token if confirmation else None

    if current_user.hashed_password:
        if not confirm_pw or not verify_password(confirm_pw, current_user.hashed_password):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Incorrect password confirmation."
            )
    else:
        if not confirm_google:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Fresh Google token required for account deletion."
            )
        token_data = await verify_google_token(confirm_google)
        if token_data.get("email", "").lower() != current_user.email.lower():
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Google token does not match the account email."
            )

    upload_root = os.path.realpath(os.path.abspath(settings.UPLOAD_DIR))
    for project in current_user.projects:
        proj_uuid = uuid.UUID(str(project.id))
        project_dir = os.path.realpath(os.path.join(upload_root, str(proj_uuid)))
        if os.path.dirname(project_dir) == upload_root and os.path.exists(project_dir):
            if os.path.islink(project_dir):
                os.unlink(project_dir)
            elif os.path.isdir(project_dir):
                shutil.rmtree(project_dir, ignore_errors=True)

    db.delete(current_user)
    db.commit()
    return {"detail": "Account and all associated projects and files permanently deleted."}


@router.post("/forgot-password")
def forgot_password(
    body: ForgotPasswordRequest,
    request: Request,
    background_tasks: BackgroundTasks,
):
    """
    Initiates a password reset flow.
    Enforces IP and email rate limiting (10/hr per IP, 3/hr per email).
    Always returns the exact same 200 response to prevent email enumeration.
    User lookup and email delivery are handled asynchronously via background task.
    """
    client_ip = _get_client_ip(request)
    normalized_email = body.email.strip().lower()

    # Rate limiting: 10 per IP per hour, 3 per email per hour.
    # Enforce IP rate limit first to avoid allocating or evaluating email-key state for blocked clients
    if not _check_and_record_rate_limit(f"ip:{client_ip}", limit=10, window_seconds=3600):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many password reset requests. Please try again later.",
        )

    if not _check_and_record_rate_limit(f"email:{normalized_email}", limit=3, window_seconds=3600):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many password reset requests. Please try again later.",
        )

    # Queue background task to look up user and dispatch reset link
    background_tasks.add_task(_process_forgot_password, normalized_email)

    return {"message": "If an account exists for that email, a reset link has been sent."}


@router.post("/reset-password")
def reset_password(
    body: ResetPasswordRequest,
    db: Session = Depends(get_db),
):
    """
    Serializes password resets per user via a User row lock, atomically claims a
    single-use reset token, updates the user's password and token_version in SQL,
    and invalidates other unused tokens within one transaction.
    """
    token_hash = hashlib.sha256(body.token.encode("utf-8")).hexdigest()
    invalid_detail = "This reset link is invalid or has expired."

    try:
        # 1. Unlocked lookup of token owner so all concurrent resets for the same user
        #    acquire locks in a strict parent-then-child order (User -> PasswordResetToken),
        #    preventing lock-order deadlocks when different tokens for one user race.
        token_user_id = (
            db.query(PasswordResetToken.user_id)
            .filter(PasswordResetToken.token_hash == token_hash)
            .scalar()
        )
        if token_user_id is None:
            db.rollback()
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=invalid_detail,
            )

        # 2. Acquire exclusive row lock on the User row before locking or updating any token rows.
        user = (
            db.query(User)
            .filter(User.id == token_user_id)
            .with_for_update()
            .first()
        )
        if not user or not user.is_active:
            db.rollback()
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=invalid_detail,
            )

        if user.token_version is None:
            logger.error("User %s has null token_version", user.id)
            db.rollback()
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Internal server error",
            )

        # 3. Atomically claim the token inside the User-locked transaction.
        now = datetime.utcnow()
        claim_stmt = (
            update(PasswordResetToken)
            .where(
                PasswordResetToken.token_hash == token_hash,
                PasswordResetToken.user_id == user.id,
                PasswordResetToken.used_at.is_(None),
                PasswordResetToken.expires_at >= now,
            )
            .values(used_at=now)
            .returning(PasswordResetToken.id, PasswordResetToken.user_id)
            .execution_options(synchronize_session=False)
        )
        claimed = db.execute(claim_stmt).first()
        if not claimed:
            db.rollback()
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=invalid_detail,
            )

        claimed_token_id, claimed_user_id = claimed

        # 4. Update password and increment token_version atomically in SQL.
        new_hashed_password = get_password_hash(body.new_password)
        user_update = db.execute(
            update(User)
            .where(User.id == claimed_user_id, User.is_active.is_(True))
            .values(
                hashed_password=new_hashed_password,
                token_version=User.token_version + 1,
            )
            .execution_options(synchronize_session=False)
        )
        if user_update.rowcount != 1:
            db.rollback()
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=invalid_detail,
            )

        # 5. Invalidate all other unused tokens for this user in the same transaction.
        db.execute(
            update(PasswordResetToken)
            .where(
                PasswordResetToken.user_id == claimed_user_id,
                PasswordResetToken.id != claimed_token_id,
                PasswordResetToken.used_at.is_(None),
            )
            .values(used_at=now)
            .execution_options(synchronize_session=False)
        )

        db.commit()
    except HTTPException:
        db.rollback()
        raise
    except Exception:
        db.rollback()
        raise

    # NOTE: Existing JWT access tokens are immediately invalidated because user.token_version
    # has been incremented. Any subsequent request with an old JWT fails with HTTP 401.

    return {"message": "Password updated. You can now log in."}

