import pytest
import time
import hashlib
from datetime import datetime, timedelta
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from backend.utils.security import validate_password_strength, get_password_hash
from backend.models.models import User, PasswordResetToken
from backend.api import auth as auth_module


# ============================================================================
# 1. Unit Tests for validate_password_strength()
# ============================================================================

def test_password_strength_length_boundaries():
    # 7 characters rejected
    with pytest.raises(ValueError, match="at least 8 characters"):
        validate_password_strength("1234567")

    # 8 characters accepted
    assert validate_password_strength("12345678") == "12345678"

    # 72 bytes accepted
    p72 = "a" * 72
    assert len(p72.encode("utf-8")) == 72
    assert validate_password_strength(p72) == p72

    # 73 bytes rejected
    p73 = "a" * 73
    assert len(p73.encode("utf-8")) == 73
    with pytest.raises(ValueError, match="too long"):
        validate_password_strength(p73)


def test_password_strength_multibyte_utf8():
    # 20 emoji characters (each 4 bytes = 80 bytes in UTF-8, but only 20 chars)
    # Must be rejected because UTF-8 byte count exceeds 72 bcrypt limit
    multibyte_pw = "🛡️" * 20  # each is ~6 bytes due to variation selector
    assert len(multibyte_pw.encode("utf-8")) > 72
    with pytest.raises(ValueError, match="too long"):
        validate_password_strength(multibyte_pw)


def test_password_strength_whitespace():
    # Whitespace only
    with pytest.raises(ValueError, match="blank or whitespace only"):
        validate_password_strength("        ")

    with pytest.raises(ValueError, match="blank or whitespace only"):
        validate_password_strength("")


# ============================================================================
# 2. Integration Tests for Signup & Login Validation
# ============================================================================

def test_signup_password_validation_rejection(client: TestClient):
    # Short password rejected with 422
    resp = client.post("/auth/signup", json={
        "username": "shortuser",
        "email": "short@example.com",
        "password": "short"
    })
    assert resp.status_code == 422

    # Password > 72 bytes rejected with 422
    resp = client.post("/auth/signup", json={
        "username": "longuser",
        "email": "long@example.com",
        "password": "x" * 75
    })
    assert resp.status_code == 422


def test_existing_user_with_short_password_can_still_login(client: TestClient, db: Session):
    # Direct DB insertion simulating a legacy account with a 4-char password
    legacy_user = User(
        username="legacyuser",
        email="legacy@example.com",
        hashed_password=get_password_hash("pass"),
        is_active=True
    )
    db.add(legacy_user)
    db.commit()

    # Login MUST succeed (we do not lock out existing users)
    resp = client.post("/auth/login", json={
        "username": "legacyuser",
        "password": "pass"
    })
    assert resp.status_code == 200
    assert "access_token" in resp.json()


# ============================================================================
# 3. Password Reset Flow: Token Creation, Hashing & Email
# ============================================================================

def test_forgot_password_identical_response(client: TestClient):
    auth_module._reset_rate_limit_records.clear()

    # Unknown email
    resp1 = client.post("/auth/forgot-password", json={"email": "nonexistent@example.com"})
    assert resp1.status_code == 200
    data1 = resp1.json()
    assert data1 == {"message": "If an account exists for that email, a reset link has been sent."}

    # Known email
    client.post("/auth/signup", json={
        "username": "existinguser",
        "email": "existing@example.com",
        "password": "validpassword123"
    })
    resp2 = client.post("/auth/forgot-password", json={"email": "existing@example.com"})
    assert resp2.status_code == 200
    data2 = resp2.json()
    assert data2 == data1


def test_token_creation_and_hashing(client: TestClient, db: Session, monkeypatch):
    captured_links = []
    monkeypatch.setattr(
        auth_module,
        "send_password_reset_email",
        lambda email, link: captured_links.append((email, link))
    )
    auth_module._reset_rate_limit_records.clear()

    # Create user
    client.post("/auth/signup", json={
        "username": "tokentest",
        "email": "token@example.com",
        "password": "validpassword123"
    })

    resp = client.post("/auth/forgot-password", json={"email": "token@example.com"})
    assert resp.status_code == 200
    assert len(captured_links) == 1

    to_email, link = captured_links[0]
    assert to_email == "token@example.com"
    assert "/reset-password?token=" in link

    raw_token = link.split("token=")[1]
    expected_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()

    # Check DB record
    token_row = db.query(PasswordResetToken).filter(PasswordResetToken.token_hash == expected_hash).first()
    assert token_row is not None
    assert token_row.token_hash == expected_hash
    assert token_row.used_at is None
    assert token_row.expires_at > datetime.utcnow()

    # Confirm raw token is nowhere in the DB
    all_tokens = db.query(PasswordResetToken).all()
    for t in all_tokens:
        assert t.token_hash != raw_token


def test_reset_password_single_use(client: TestClient, db: Session, monkeypatch):
    captured_links = []
    monkeypatch.setattr(
        auth_module,
        "send_password_reset_email",
        lambda email, link: captured_links.append((email, link))
    )
    auth_module._reset_rate_limit_records.clear()

    client.post("/auth/signup", json={
        "username": "singleuse",
        "email": "singleuse@example.com",
        "password": "oldpassword123"
    })
    client.post("/auth/forgot-password", json={"email": "singleuse@example.com"})
    raw_token = captured_links[0][1].split("token=")[1]

    # First reset with valid new password
    resp = client.post("/auth/reset-password", json={
        "token": raw_token,
        "new_password": "newpassword123"
    })
    assert resp.status_code == 200
    assert resp.json()["message"] == "Password updated. You can now log in."

    # Old password no longer works
    login_old = client.post("/auth/login", json={"username": "singleuse", "password": "oldpassword123"})
    assert login_old.status_code == 400

    # New password works
    login_new = client.post("/auth/login", json={"username": "singleuse", "password": "newpassword123"})
    assert login_new.status_code == 200

    # Second attempt with same token fails
    resp2 = client.post("/auth/reset-password", json={
        "token": raw_token,
        "new_password": "anotherpassword123"
    })
    assert resp2.status_code == 400
    assert resp2.json()["detail"] == "This reset link is invalid or has expired."


def test_invalidation_of_older_tokens(client: TestClient, db: Session, monkeypatch):
    captured_links = []
    monkeypatch.setattr(
        auth_module,
        "send_password_reset_email",
        lambda email, link: captured_links.append((email, link))
    )
    auth_module._reset_rate_limit_records.clear()

    client.post("/auth/signup", json={
        "username": "twotokens",
        "email": "twotokens@example.com",
        "password": "oldpassword123"
    })

    # Request 1
    client.post("/auth/forgot-password", json={"email": "twotokens@example.com"})
    token1 = captured_links[0][1].split("token=")[1]

    # Request 2
    client.post("/auth/forgot-password", json={"email": "twotokens@example.com"})
    token2 = captured_links[1][1].split("token=")[1]

    # Token 1 should be invalidated
    resp1 = client.post("/auth/reset-password", json={
        "token": token1,
        "new_password": "newpassword123"
    })
    assert resp1.status_code == 400
    assert resp1.json()["detail"] == "This reset link is invalid or has expired."

    # Token 2 should work
    resp2 = client.post("/auth/reset-password", json={
        "token": token2,
        "new_password": "newpassword123"
    })
    assert resp2.status_code == 200


def test_token_expiry(client: TestClient, db: Session, monkeypatch):
    captured_links = []
    monkeypatch.setattr(
        auth_module,
        "send_password_reset_email",
        lambda email, link: captured_links.append((email, link))
    )
    auth_module._reset_rate_limit_records.clear()

    client.post("/auth/signup", json={
        "username": "expiryuser",
        "email": "expiry@example.com",
        "password": "oldpassword123"
    })
    client.post("/auth/forgot-password", json={"email": "expiry@example.com"})
    raw_token = captured_links[0][1].split("token=")[1]
    token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()

    # Manually backdate expiry in DB
    token_row = db.query(PasswordResetToken).filter(PasswordResetToken.token_hash == token_hash).first()
    token_row.expires_at = datetime.utcnow() - timedelta(minutes=5)
    db.commit()

    resp = client.post("/auth/reset-password", json={
        "token": raw_token,
        "new_password": "newpassword123"
    })
    assert resp.status_code == 400
    assert resp.json()["detail"] == "This reset link is invalid or has expired."


def test_rate_limiting(client: TestClient):
    auth_module._reset_rate_limit_records.clear()
    email = "ratelimit@example.com"

    # First 3 attempts succeed (200)
    for _ in range(3):
        resp = client.post("/auth/forgot-password", json={"email": email})
        assert resp.status_code == 200

    # 4th attempt exceeds 3/hr per email
    resp4 = client.post("/auth/forgot-password", json={"email": email})
    assert resp4.status_code == 429
    assert resp4.json()["detail"] == "Too many password reset requests. Please try again later."


def test_google_only_account_password_reset(client: TestClient, db: Session, monkeypatch):
    captured_links = []
    monkeypatch.setattr(
        auth_module,
        "send_password_reset_email",
        lambda email, link: captured_links.append((email, link))
    )
    auth_module._reset_rate_limit_records.clear()

    # Create a user with hashed_password=None (simulating Google sign-in)
    google_user = User(
        username="googleuser",
        email="google@example.com",
        hashed_password=None,
        is_active=True
    )
    db.add(google_user)
    db.commit()

    # Request password reset
    resp = client.post("/auth/forgot-password", json={"email": "google@example.com"})
    assert resp.status_code == 200
    assert len(captured_links) == 1

    raw_token = captured_links[0][1].split("token=")[1]

    # Reset password
    resp = client.post("/auth/reset-password", json={
        "token": raw_token,
        "new_password": "googlenewpass123"
    })
    assert resp.status_code == 200

    # User can now login with password
    login_resp = client.post("/auth/login", json={
        "username": "googleuser",
        "password": "googlenewpass123"
    })
    assert login_resp.status_code == 200
    assert "access_token" in login_resp.json()


def test_jwt_session_revoked_after_password_reset(client: TestClient, db: Session, monkeypatch):
    """
    Verifies Requirement 3:
    - Existing JWTs issued before password reset are revoked (return 401).
    - Unrelated users' sessions are NOT affected (return 200).
    - New JWT issued after logging in with the updated password is valid (returns 200).
    """
    captured_links = []
    monkeypatch.setattr(
        auth_module,
        "send_password_reset_email",
        lambda email, link: captured_links.append((email, link))
    )
    auth_module._reset_rate_limit_records.clear()

    # 1. Create User A and User B
    client.post("/auth/signup", json={
        "username": "revocation_user_a",
        "email": "revoc_a@example.com",
        "password": "oldpassword123!"
    })
    client.post("/auth/signup", json={
        "username": "revocation_user_b",
        "email": "revoc_b@example.com",
        "password": "userbpassword123!"
    })

    # 2. Login both users to acquire valid JWTs
    resp_login_a = client.post("/auth/login", json={"username": "revocation_user_a", "password": "oldpassword123!"})
    assert resp_login_a.status_code == 200
    token_a_before = resp_login_a.json()["access_token"]

    resp_login_b = client.post("/auth/login", json={"username": "revocation_user_b", "password": "userbpassword123!"})
    assert resp_login_b.status_code == 200
    token_b = resp_login_b.json()["access_token"]

    # Both tokens work before reset
    assert client.get("/auth/me", headers={"Authorization": f"Bearer {token_a_before}"}).status_code == 200
    assert client.get("/auth/me", headers={"Authorization": f"Bearer {token_b}"}).status_code == 200

    # 3. User A resets password
    client.post("/auth/forgot-password", json={"email": "revoc_a@example.com"})
    assert len(captured_links) == 1
    raw_token = captured_links[0][1].split("token=")[1]

    reset_resp = client.post("/auth/reset-password", json={
        "token": raw_token,
        "new_password": "newpassword123!"
    })
    assert reset_resp.status_code == 200

    # 4. Old token for User A MUST now be revoked and rejected with 401
    resp_revoked_a = client.get("/auth/me", headers={"Authorization": f"Bearer {token_a_before}"})
    assert resp_revoked_a.status_code == 401
    assert resp_revoked_a.json()["detail"] == "Could not validate credentials"

    # 5. Unrelated User B's token MUST still be valid (no cross-user invalidation)
    resp_unrelated_b = client.get("/auth/me", headers={"Authorization": f"Bearer {token_b}"})
    assert resp_unrelated_b.status_code == 200
    assert resp_unrelated_b.json()["username"] == "revocation_user_b"

    # 6. User A logs in with new password -> new token works
    resp_new_login_a = client.post("/auth/login", json={"username": "revocation_user_a", "password": "newpassword123!"})
    assert resp_new_login_a.status_code == 200
    token_a_after = resp_new_login_a.json()["access_token"]

    resp_new_me_a = client.get("/auth/me", headers={"Authorization": f"Bearer {token_a_after}"})
    assert resp_new_me_a.status_code == 200
    assert resp_new_me_a.json()["username"] == "revocation_user_a"


def test_reset_password_fails_loudly_if_token_version_is_none(client: TestClient, db, caplog, monkeypatch):
    """Verifies that reset_password fails with HTTP 500 and logs an error if user.token_version is None."""
    import logging
    from unittest.mock import patch
    from sqlalchemy.orm import Query
    from backend.models.models import User

    captured_links = []
    def mock_send_email(email, link):
        captured_links.append((email, link))

    monkeypatch.setattr(auth_module, "send_password_reset_email", mock_send_email)

    client.post("/auth/signup", json={
        "username": "null_tv_reset",
        "email": "null_tv_reset@example.com",
        "password": "oldpassword123!"
    })

    client.post("/auth/forgot-password", json={"email": "null_tv_reset@example.com"})
    assert len(captured_links) == 1
    raw_token = captured_links[0][1].split("token=")[1]

    orig_first = Query.first
    def mock_first(self):
        res = orig_first(self)
        if isinstance(res, User) and res.username == "null_tv_reset":
            res.token_version = None
        return res

    with patch.object(Query, "first", mock_first):
        with caplog.at_level(logging.ERROR):
            reset_resp = client.post("/auth/reset-password", json={
                "token": raw_token,
                "new_password": "newpassword123!"
            })
            assert reset_resp.status_code == 500
            assert "has null token_version" in caplog.text


# =============================================================================
# 4. Finding C (SEN-AUTH-03) Regression Tests: Bounded Auth Rate Limiting
# =============================================================================

def test_forgot_password_ip_limit_short_circuits_email_state(client: TestClient):
    """
    Verifies that when the IP rate limit (10/hr) is exceeded on /forgot-password:
    1. Subsequent requests are rejected with HTTP 429 immediately.
    2. The email rate-limiter is NOT invoked.
    3. No new email-keyed records are created in _reset_rate_limit_records.
    """
    auth_module.reset_auth_rate_limits()
    test_ip = "198.51.100.77"
    headers = {"X-Forwarded-For": test_ip}

    # First 10 requests from this IP with unique emails succeed (200)
    for i in range(10):
        resp = client.post("/auth/forgot-password", json={"email": f"allowed_{i}@example.com"}, headers=headers)
        assert resp.status_code == 200

    # Verify 10 distinct email keys and 1 IP key exist
    assert f"ip:{test_ip}" in auth_module._reset_rate_limit_records
    assert len(auth_module._reset_rate_limit_records[f"ip:{test_ip}"]) == 10
    for i in range(10):
        assert f"email:allowed_{i}@example.com" in auth_module._reset_rate_limit_records

    # 11th request from same IP with a new email must fail fast with 429
    resp11 = client.post("/auth/forgot-password", json={"email": "blocked_victim@example.com"}, headers=headers)
    assert resp11.status_code == 429
    assert "Too many password reset requests" in resp11.json()["detail"]

    # CRITICAL: The new email key must NOT have been created in _reset_rate_limit_records
    assert "email:blocked_victim@example.com" not in auth_module._reset_rate_limit_records

    # Send 5 more requests with distinct emails; none should create keys
    for i in range(5):
        resp = client.post("/auth/forgot-password", json={"email": f"never_stored_{i}@example.com"}, headers=headers)
        assert resp.status_code == 429
        assert f"email:never_stored_{i}@example.com" not in auth_module._reset_rate_limit_records

    # Total entries in _reset_rate_limit_records must remain exactly 11 (1 IP + 10 initial emails)
    assert len(auth_module._reset_rate_limit_records) == 11
    auth_module.reset_auth_rate_limits()


def test_auth_rate_limit_timestamp_list_bounded(client: TestClient):
    """
    Verifies that repeatedly hitting a rate-limited endpoint does NOT grow the
    underlying timestamp list beyond the configured limit.
    """
    auth_module.reset_auth_rate_limits()
    test_ip = "198.51.100.88"
    headers = {"X-Forwarded-For": test_ip}
    test_email = "bounded_test@example.com"

    # Send 25 requests from the same IP with the same email
    for _ in range(25):
        client.post("/auth/forgot-password", json={"email": test_email}, headers=headers)

    # IP limit is 10; timestamp list must NOT exceed 10
    ip_records = auth_module._reset_rate_limit_records.get(f"ip:{test_ip}", [])
    assert len(ip_records) == 10

    # Email limit is 3; timestamp list must NOT exceed 3
    email_records = auth_module._reset_rate_limit_records.get(f"email:{test_email}", [])
    assert len(email_records) == 3

    auth_module.reset_auth_rate_limits()


def test_auth_rate_limit_expired_records_cleanup(client: TestClient):
    """
    Verifies that periodic cleanup purges expired keys from both
    _reset_rate_limit_records and _login_failures under lock.
    """
    import time
    auth_module.reset_auth_rate_limits()

    now = time.time()
    # Pre-populate expired rate limit records (> 3600s ago)
    for i in range(10):
        auth_module._reset_rate_limit_records[f"email:stale_{i}@example.com"] = [now - 4000.0]
    auth_module._reset_rate_limit_records["login:ip:10.0.0.1"] = [now - 400.0]  # login window is 300s

    # Pre-populate expired login failures (> 900s ago)
    for i in range(5):
        auth_module._login_failures[(f"stale_user_{i}", "10.0.0.2")] = [now - 1200.0]

    assert len(auth_module._reset_rate_limit_records) == 11
    assert len(auth_module._login_failures) == 5

    # Force cleanup trigger by resetting _last_auth_cleanup to 0
    auth_module._last_auth_cleanup = 0.0

    # Make a request that triggers _check_and_record_rate_limit
    test_ip = "198.51.100.99"
    resp = client.post(
        "/auth/forgot-password",
        json={"email": "fresh_active@example.com"},
        headers={"X-Forwarded-For": test_ip}
    )
    assert resp.status_code == 200

    # All 11 expired rate limit keys must have been purged; only the fresh IP and email remain
    assert len(auth_module._reset_rate_limit_records) == 2
    assert f"ip:{test_ip}" in auth_module._reset_rate_limit_records
    assert "email:fresh_active@example.com" in auth_module._reset_rate_limit_records
    for i in range(10):
        assert f"email:stale_{i}@example.com" not in auth_module._reset_rate_limit_records
    assert "login:ip:10.0.0.1" not in auth_module._reset_rate_limit_records

    # All 5 expired login failure tuples must have been purged
    assert len(auth_module._login_failures) == 0

    auth_module.reset_auth_rate_limits()


def test_auth_rate_limit_capacity_ceiling_rejection(client: TestClient, monkeypatch):
    """
    Verifies that when _reset_rate_limit_records reaches MAX_AUTH_RATE_LIMIT_RECORDS:
    1. Untracked keys are safely rejected with HTTP 429 (fail-closed) without allocating memory.
    2. Unexpired tracked records are NEVER evicted to accommodate untracked keys.
    3. Existing tracked keys continue to be processed normally up to their limits.
    """
    import time
    auth_module.reset_auth_rate_limits()

    # Set a small test capacity limit
    monkeypatch.setattr(auth_module, "MAX_AUTH_RATE_LIMIT_RECORDS", 5)

    now = time.time()
    # Populate exactly 5 active, unexpired keys
    for i in range(5):
        auth_module._reset_rate_limit_records[f"ip:10.0.0.{i}"] = [now - 10.0]

    assert len(auth_module._reset_rate_limit_records) == 5

    # Request from an untracked IP at capacity must fail closed with 429
    resp = client.post(
        "/auth/forgot-password",
        json={"email": "untracked@example.com"},
        headers={"X-Forwarded-For": "198.51.100.200"}
    )
    assert resp.status_code == 429
    assert "Too many password reset requests" in resp.json()["detail"]

    # Table size must NOT have expanded beyond capacity
    assert len(auth_module._reset_rate_limit_records) == 5
    assert "ip:198.51.100.200" not in auth_module._reset_rate_limit_records
    assert "email:untracked@example.com" not in auth_module._reset_rate_limit_records

    # Existing tracked record must still be intact (never evicted)
    assert "ip:10.0.0.0" in auth_module._reset_rate_limit_records

    auth_module.reset_auth_rate_limits()


def test_login_failures_capacity_ceiling_and_tracked_entry_preservation(client: TestClient, monkeypatch):
    """
    Verifies that when _login_failures reaches MAX_LOGIN_FAILURES:
    1. Untracked (account, IP) combinations do not expand the dictionary beyond capacity.
    2. Active failure records are NEVER evicted, preserving brute-force / progressive-delay state.
    3. Tracked entries continue to enforce progressive delay without weakening security.
    """
    import time
    auth_module.reset_auth_rate_limits()

    # Set test capacity ceiling for login failures
    monkeypatch.setattr(auth_module, "MAX_LOGIN_FAILURES", 5)

    now = time.time()
    tracked_ip = "198.51.100.10"
    # Pre-populate exactly 5 tracked accounts, each with 5 failures and latest at now (delay is 4s)
    for i in range(5):
        auth_module._login_failures[(f"tracked_user_{i}", tracked_ip)] = [now - 10.0, now - 5.0, now - 2.0, now - 1.0, now]

    assert len(auth_module._login_failures) == 5

    # A failed login from an untracked account/IP at capacity must return 400 without expanding table
    res_untracked = client.post(
        "/api/auth/login",
        json={"username": "untracked_attacker", "password": "wrongpassword"},
        headers={"X-Forwarded-For": "198.51.100.22"}
    )
    assert res_untracked.status_code == 400
    assert len(auth_module._login_failures) == 5
    assert ("untracked_attacker", "198.51.100.22") not in auth_module._login_failures

    # Tracked records must NOT have been evicted to make room
    for i in range(5):
        assert (f"tracked_user_{i}", tracked_ip) in auth_module._login_failures

    # The tracked user still has progressive delay enforced (HTTP 429)
    res_tracked = client.post(
        "/api/auth/login",
        json={"username": "tracked_user_0", "password": "wrongpassword"},
        headers={"X-Forwarded-For": tracked_ip}
    )
    assert res_tracked.status_code == 429
    assert "Progressive delay active" in res_tracked.json()["detail"]

    auth_module.reset_auth_rate_limits()


def test_login_failures_timestamp_list_bounded(client: TestClient):
    """
    Verifies that repeated login failures for the same (account, IP) tuple
    are bounded to at most 10 timestamps, preventing list growth.
    """
    import time
    auth_module.reset_auth_rate_limits()

    test_ip = "198.51.100.33"
    account = "bounded_fail_account"
    tuple_key = (account, test_ip)

    # Pre-populate 10 failures
    now = time.time()
    auth_module._login_failures[tuple_key] = [now - 90.0 + i for i in range(10)]
    assert len(auth_module._login_failures[tuple_key]) == 10

    # Trigger another failure while bypassing delay check (last failure was 81s ago)
    res = client.post(
        "/api/auth/login",
        json={"username": account, "password": "wrongpassword"},
        headers={"X-Forwarded-For": test_ip}
    )
    assert res.status_code == 400

    # Must still be capped at 10 items
    assert len(auth_module._login_failures[tuple_key]) == 10

    auth_module.reset_auth_rate_limits()


def test_login_failures_normal_flow_and_pop_on_success(client: TestClient, db):
    """
    Verifies that normal progressive delay works as expected and that
    a successful login cleanly pops the failure record from _login_failures.
    """
    import time
    auth_module.reset_auth_rate_limits()

    # Create test user
    client.post("/auth/signup", json={
        "username": "pop_user",
        "email": "pop_user@example.com",
        "password": "CorrectPassword123!"
    })

    test_ip = "198.51.100.44"
    headers = {"X-Forwarded-For": test_ip}
    tuple_key = ("pop_user", test_ip)

    # Send 2 failed logins
    for _ in range(2):
        res = client.post("/api/auth/login", json={"username": "pop_user", "password": "badpassword"}, headers=headers)
        assert res.status_code == 400

    assert len(auth_module._login_failures.get(tuple_key, [])) == 2

    # Successful login must pop failure history
    res_success = client.post(
        "/api/auth/login",
        json={"username": "pop_user", "password": "CorrectPassword123!"},
        headers=headers
    )
    assert res_success.status_code == 200
    assert tuple_key not in auth_module._login_failures

    auth_module.reset_auth_rate_limits()


# =============================================================================
# 5. Password-Reset Atomic Claim, SQL Version Increment & Rollback Tests
# =============================================================================

def test_reset_password_uses_atomic_sql_claim_and_sql_version_increment(client: TestClient, db: Session, monkeypatch):
    """
    Verifies that reset_password atomically claims the token via conditional
    UPDATE ... WHERE used_at IS NULL ... RETURNING before updating the user,
    and increments users.token_version in SQL rather than Python read-modify-write.
    """
    from sqlalchemy import event

    captured_links = []
    monkeypatch.setattr(
        auth_module,
        "send_password_reset_email",
        lambda email, link: captured_links.append((email, link)),
    )
    auth_module.reset_auth_rate_limits()

    client.post("/auth/signup", json={
        "username": "atomic_sql_user",
        "email": "atomic_sql@example.com",
        "password": "OldPassword123!",
    })
    client.post("/auth/forgot-password", json={"email": "atomic_sql@example.com"})
    raw_token = captured_links[0][1].split("token=")[1]

    sql_statements = []

    def capture_sql(conn, cursor, statement, parameters, context, executemany):
        sql_statements.append(" ".join(statement.split()).lower())

    event.listen(db.get_bind(), "before_cursor_execute", capture_sql)
    try:
        resp = client.post("/auth/reset-password", json={
            "token": raw_token,
            "new_password": "NewPassword123!",
        })
        assert resp.status_code == 200
        assert resp.json()["message"] == "Password updated. You can now log in."
    finally:
        event.remove(db.get_bind(), "before_cursor_execute", capture_sql)

    claim_idx = next(
        i for i, stmt in enumerate(sql_statements)
        if stmt.startswith("update password_reset_tokens")
        and "used_at is null" in stmt
        and "returning" in stmt
    )
    user_upd_idx = next(
        i for i, stmt in enumerate(sql_statements)
        if stmt.startswith("update users") and "token_version=" in stmt
    )
    assert claim_idx < user_upd_idx
    assert "users.token_version + " in sql_statements[user_upd_idx] or "token_version + " in sql_statements[user_upd_idx]

    user = db.query(User).filter(User.username == "atomic_sql_user").first()
    db.refresh(user)
    assert user.token_version == 2


def test_reset_password_rolls_back_token_claim_on_db_failure(client: TestClient, db: Session, monkeypatch):
    """
    Verifies that if a database failure occurs after the reset token is claimed,
    token consumption (used_at), password update, and token_version increment
    are all rolled back atomically so the token remains valid and state is unchanged.
    """
    from unittest.mock import patch
    from fastapi.testclient import TestClient as FastAPITestClient
    from backend.main import app
    from backend.utils.security import verify_password

    captured_links = []
    monkeypatch.setattr(
        auth_module,
        "send_password_reset_email",
        lambda email, link: captured_links.append((email, link)),
    )
    auth_module.reset_auth_rate_limits()

    client.post("/auth/signup", json={
        "username": "rollback_user",
        "email": "rollback@example.com",
        "password": "InitialPassword123!",
    })
    client.post("/auth/forgot-password", json={"email": "rollback@example.com"})
    raw_token = captured_links[0][1].split("token=")[1]
    token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()

    prior_override = app.dependency_overrides.get(auth_module.get_db)
    app.dependency_overrides[auth_module.get_db] = lambda: db
    try:
        with FastAPITestClient(app, raise_server_exceptions=False) as err_client:
            with patch.object(db, "commit", side_effect=RuntimeError("Simulated commit failure")):
                err_resp = err_client.post("/auth/reset-password", json={
                    "token": raw_token,
                    "new_password": "FailedPassword456!",
                })
                assert err_resp.status_code == 500
    finally:
        if prior_override is not None:
            app.dependency_overrides[auth_module.get_db] = prior_override
        else:
            app.dependency_overrides.pop(auth_module.get_db, None)

    db.expire_all()
    user = db.query(User).filter(User.username == "rollback_user").first()
    token_row = db.query(PasswordResetToken).filter(PasswordResetToken.token_hash == token_hash).first()
    assert token_row.used_at is None
    assert user.token_version == 1
    assert verify_password("InitialPassword123!", user.hashed_password)
    assert not verify_password("FailedPassword456!", user.hashed_password)

    # Because rollback preserved used_at IS NULL, redeeming the token afterwards succeeds.
    ok_resp = client.post("/auth/reset-password", json={
        "token": raw_token,
        "new_password": "RecoveredPassword789!",
    })
    assert ok_resp.status_code == 200
    assert ok_resp.json()["message"] == "Password updated. You can now log in."

    db.expire_all()
    user = db.query(User).filter(User.username == "rollback_user").first()
    token_row = db.query(PasswordResetToken).filter(PasswordResetToken.token_hash == token_hash).first()
    assert token_row.used_at is not None
    assert user.token_version == 2
    assert verify_password("RecoveredPassword789!", user.hashed_password)


def test_reset_password_rolls_back_claim_for_inactive_user(client: TestClient, db: Session, monkeypatch):
    """
    Verifies that if an unused token belongs to an inactive user, claiming it
    is rolled back and returns the generic HTTP 400 message without mutating used_at.
    """
    captured_links = []
    monkeypatch.setattr(
        auth_module,
        "send_password_reset_email",
        lambda email, link: captured_links.append((email, link)),
    )
    auth_module.reset_auth_rate_limits()

    client.post("/auth/signup", json={
        "username": "inactive_reset_user",
        "email": "inactive_reset@example.com",
        "password": "InitialPassword123!",
    })
    client.post("/auth/forgot-password", json={"email": "inactive_reset@example.com"})
    raw_token = captured_links[0][1].split("token=")[1]
    token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()

    user = db.query(User).filter(User.username == "inactive_reset_user").first()
    user.is_active = False
    db.commit()

    resp = client.post("/auth/reset-password", json={
        "token": raw_token,
        "new_password": "NewPassword123!",
    })
    assert resp.status_code == 400
    assert resp.json()["detail"] == "This reset link is invalid or has expired."

    db.expire_all()
    token_row = db.query(PasswordResetToken).filter(PasswordResetToken.token_hash == token_hash).first()
    user = db.query(User).filter(User.username == "inactive_reset_user").first()
    assert token_row.used_at is None
    assert user.token_version == 1
