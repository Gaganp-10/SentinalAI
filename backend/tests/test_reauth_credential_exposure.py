"""
Regression tests for AUD8-01: Reauthentication credential exposure on deletion endpoints.

Verifies that DELETE /api/projects/{project_id} and DELETE /api/auth/me:
- Accept reauthentication credentials exclusively via the JSON request body.
- Reject passwords or Google tokens supplied via query parameters or custom headers.
- Preserve authorization, database cleanup, disk cleanup, Google OAuth, and logging safety.
"""

import inspect
import logging
import os
import time
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch
from uuid import uuid4

import pytest
from fastapi import HTTPException, status
from fastapi.testclient import TestClient

from backend.api.auth import delete_account, reset_auth_rate_limits
from backend.api.projects import delete_project
from backend.main import app
from backend.models.models import File as DBFile, Project, User
from backend.utils.config import settings
from backend.utils.security import create_access_token, get_password_hash


@pytest.fixture(autouse=True)
def _isolated_upload_dir_and_limits(tmp_path, monkeypatch):
    reset_auth_rate_limits()
    orig_client_id = settings.GOOGLE_CLIENT_ID
    settings.GOOGLE_CLIENT_ID = "test-google-client-id.apps.googleusercontent.com"
    monkeypatch.setattr(settings, "UPLOAD_DIR", str(tmp_path))
    yield tmp_path
    settings.GOOGLE_CLIENT_ID = orig_client_id
    reset_auth_rate_limits()


def _seed_password_user_with_project(db, username: str, email: str, password: str = "ValidSecretPass123!"):
    user = User(
        id=uuid4(),
        username=username,
        email=email,
        hashed_password=get_password_hash(password),
        is_active=True,
        token_version=1,
    )
    db.add(user)
    db.flush()

    proj = Project(id=uuid4(), user_id=user.id, project_name=f"{username}-project")
    db.add(proj)
    db.flush()

    proj_dir = os.path.abspath(os.path.join(settings.UPLOAD_DIR, str(proj.id)))
    os.makedirs(proj_dir, exist_ok=True)
    file_path = os.path.join(proj_dir, "sample.py")
    with open(file_path, "w", encoding="utf-8") as fh:
        fh.write("print('ok')\n")

    db.add(DBFile(id=uuid4(), project_id=proj.id, filename="sample.py", filepath=file_path, size=12))
    db.commit()
    token = create_access_token(user.id)
    return user, proj, proj_dir, {"Authorization": f"Bearer {token}"}


def _seed_oauth_user_with_project(db, username: str, email: str):
    user = User(
        id=uuid4(),
        username=username,
        email=email,
        hashed_password=None,
        is_active=True,
        token_version=1,
    )
    db.add(user)
    db.flush()

    proj = Project(id=uuid4(), user_id=user.id, project_name=f"{username}-oauth-project")
    db.add(proj)
    db.flush()

    proj_dir = os.path.abspath(os.path.join(settings.UPLOAD_DIR, str(proj.id)))
    os.makedirs(proj_dir, exist_ok=True)
    file_path = os.path.join(proj_dir, "oauth.py")
    with open(file_path, "w", encoding="utf-8") as fh:
        fh.write("print('oauth')\n")

    db.add(DBFile(id=uuid4(), project_id=proj.id, filename="oauth.py", filepath=file_path, size=15))
    db.commit()
    token = create_access_token(user.id)
    return user, proj, proj_dir, {"Authorization": f"Bearer {token}"}


def _mock_tokeninfo_response(payload: dict, status_code: int = 200):
    mock_resp = MagicMock()
    mock_resp.status_code = status_code
    mock_resp.json.return_value = payload
    mock_resp.text = "mock-tokeninfo"
    return mock_resp


# =============================================================================
# 1. Password-based accounts: DELETE /api/projects/{project_id} & DELETE /api/auth/me
# =============================================================================


@pytest.mark.parametrize("target", ["project", "account"])
def test_password_deletion_rejects_query_header_missing_wrong_and_allows_json_body(
    client: TestClient, db, target: str
):
    pw = "DummyDeleteSecret987!"
    user, proj, proj_dir, auth_headers = _seed_password_user_with_project(
        db, f"pw_{target}_user", f"pw_{target}@example.com", password=pw
    )
    url = f"/api/projects/{proj.id}" if target == "project" else "/api/auth/me"

    # 1. Missing body & credentials -> 401, nothing deleted
    r_missing = client.request("DELETE", url, headers=auth_headers)
    assert r_missing.status_code == 401
    assert os.path.exists(proj_dir)

    # 2. Empty JSON body -> 401, nothing deleted
    r_empty = client.request("DELETE", url, headers=auth_headers, json={})
    assert r_empty.status_code == 401
    assert os.path.exists(proj_dir)

    # 3. Wrong password in JSON body -> 401, nothing deleted
    r_wrong = client.request("DELETE", url, headers=auth_headers, json={"password": "WrongPassword999!"})
    assert r_wrong.status_code == 401
    assert os.path.exists(proj_dir)

    # 4. Correct password ONLY in query string -> 401, nothing deleted
    r_query = client.request("DELETE", url, headers=auth_headers, params={"password": pw})
    assert r_query.status_code == 401
    assert os.path.exists(proj_dir)

    # 5. Correct password ONLY in X-Confirm-Password header -> 401, nothing deleted
    r_header = client.request(
        "DELETE",
        url,
        headers={**auth_headers, "X-Confirm-Password": pw},
    )
    assert r_header.status_code == 401
    assert db.query(Project).filter(Project.id == proj.id).first() is not None
    assert db.query(User).filter(User.id == user.id).first() is not None
    assert os.path.exists(proj_dir)

    # 6. Correct password in JSON body -> 200, target DB records and disk files deleted
    r_ok = client.request("DELETE", url, headers=auth_headers, json={"password": pw})
    assert r_ok.status_code == 200
    assert db.query(Project).filter(Project.id == proj.id).first() is None
    assert not os.path.exists(proj_dir)
    if target == "account":
        assert db.query(User).filter(User.id == user.id).first() is None
    else:
        assert db.query(User).filter(User.id == user.id).first() is not None


# =============================================================================
# 2. Google OAuth accounts: DELETE /api/projects/{project_id} & DELETE /api/auth/me
# =============================================================================


@pytest.mark.parametrize("target", ["project", "account"])
def test_google_deletion_rejects_query_header_invalid_mismatch_and_allows_json_body(
    client: TestClient, db, target: str
):
    email = f"oauth_{target}@example.com"
    user, proj, proj_dir, auth_headers = _seed_oauth_user_with_project(
        db, f"oauth_{target}_user", email
    )
    url = f"/api/projects/{proj.id}" if target == "project" else "/api/auth/me"
    dummy_google_token = "dummy-fresh-google-token-aud8-01"
    patch_target = (
        "backend.api.projects.verify_google_token"
        if target == "project"
        else "backend.api.auth.verify_google_token"
    )

    matching_payload = {
        "email": email,
        "aud": settings.GOOGLE_CLIENT_ID,
        "email_verified": True,
        "exp": str(int(time.time()) + 3600),
    }

    with patch(patch_target, new_callable=AsyncMock) as mock_verify:
        mock_verify.return_value = matching_payload

        # 1. Token supplied ONLY via query param must NOT call verify_google_token or delete
        r_query = client.request("DELETE", url, headers=auth_headers, params={"google_token": dummy_google_token})
        assert r_query.status_code == 401
        assert mock_verify.call_count == 0
        assert os.path.exists(proj_dir)

        # 2. Token supplied ONLY via X-Confirm-Google-Token header must NOT call verify_google_token or delete
        r_header = client.request(
            "DELETE",
            url,
            headers={**auth_headers, "X-Confirm-Google-Token": dummy_google_token},
        )
        assert r_header.status_code == 401
        assert mock_verify.call_count == 0
        assert os.path.exists(proj_dir)

        # 3. Mismatched account email in verified Google token -> 401, nothing deleted
        mock_verify.return_value = {**matching_payload, "email": "other-person@example.com"}
        r_mismatch = client.request(
            "DELETE", url, headers=auth_headers, json={"google_token": dummy_google_token}
        )
        assert r_mismatch.status_code == 401
        assert "does not match the account email" in r_mismatch.json()["detail"]
        assert db.query(Project).filter(Project.id == proj.id).first() is not None
        assert db.query(User).filter(User.id == user.id).first() is not None
        assert os.path.exists(proj_dir)

        # 4. Invalid/expired Google token rejected -> 401, nothing deleted
        mock_verify.side_effect = HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired Google access token.",
        )
        r_invalid = client.request(
            "DELETE", url, headers=auth_headers, json={"google_token": "dummy-invalid-google-token"}
        )
        assert r_invalid.status_code == 401
        assert os.path.exists(proj_dir)

        # 5. Valid matching fresh Google token in JSON body -> 200, deleted cleanly
        mock_verify.side_effect = None
        mock_verify.return_value = matching_payload
        r_ok = client.request(
            "DELETE", url, headers=auth_headers, json={"google_token": dummy_google_token}
        )
        assert r_ok.status_code == 200
        assert db.query(Project).filter(Project.id == proj.id).first() is None
        assert not os.path.exists(proj_dir)
        if target == "account":
            assert db.query(User).filter(User.id == user.id).first() is None
        else:
            assert db.query(User).filter(User.id == user.id).first() is not None


# =============================================================================
# 3. Signature, OpenAPI, Log Safety, Caddyfile, & Normal Google Auth Parity
# =============================================================================


def test_deletion_signatures_and_openapi_expose_no_query_or_header_credentials():
    proj_params = set(inspect.signature(delete_project).parameters.keys())
    acct_params = set(inspect.signature(delete_account).parameters.keys())

    assert proj_params == {"project_id", "confirmation", "db", "current_user"}
    assert acct_params == {"confirmation", "current_user", "db"}

    schema = app.openapi()
    for proj_path in ("/api/projects/{project_id}", "/projects/{project_id}"):
        op = schema["paths"][proj_path]["delete"]
        param_names = [p["name"] for p in op.get("parameters", [])]
        assert param_names == ["project_id"], f"Unexpected parameters on {proj_path}: {param_names}"
        assert "requestBody" in op

    for acct_path in ("/api/auth/me", "/auth/me"):
        op = schema["paths"][acct_path]["delete"]
        assert op.get("parameters", []) == [], f"Unexpected parameters on {acct_path}: {op.get('parameters')}"
        assert "requestBody" in op


def test_deletion_credentials_never_appear_in_application_logs(client: TestClient, db, caplog):
    dummy_pw = "DummyAppLogSecretPass#42"
    dummy_gtok = "dummy-app-log-google-token-xyz"
    _, proj, _, pw_headers = _seed_password_user_with_project(
        db, "log_pw_user", "log_pw@example.com", password=dummy_pw
    )
    _, oauth_proj, _, oauth_headers = _seed_oauth_user_with_project(
        db, "log_oauth_user", "log_oauth@example.com"
    )

    with caplog.at_level(logging.DEBUG):
        # 1. Rejected query/header probes: application/server loggers must never record the secret
        client.request("DELETE", f"/api/projects/{proj.id}", headers=pw_headers, params={"password": dummy_pw})
        client.request(
            "DELETE",
            f"/api/projects/{proj.id}",
            headers={**pw_headers, "X-Confirm-Password": dummy_pw},
        )
        client.request(
            "DELETE",
            f"/api/projects/{oauth_proj.id}",
            headers=oauth_headers,
            params={"google_token": dummy_gtok},
        )
        client.request(
            "DELETE",
            "/api/auth/me",
            headers={**oauth_headers, "X-Confirm-Google-Token": dummy_gtok},
        )
        app_logs = "\n".join(
            rec.getMessage()
            for rec in caplog.records
            if rec.name.startswith(("backend", "fastapi", "uvicorn"))
        )
        assert dummy_pw not in app_logs
        assert dummy_gtok not in app_logs

        # 2. JSON-body reauthentication requests: neither application nor client HTTP loggers contain secrets
        caplog.clear()
        r_pw_proj = client.request("DELETE", f"/api/projects/{proj.id}", headers=pw_headers, json={"password": dummy_pw})
        r_pw_acct = client.request("DELETE", "/api/auth/me", headers=pw_headers, json={"password": dummy_pw})
        assert r_pw_proj.status_code == 200
        assert r_pw_acct.status_code == 200

        with patch("httpx.AsyncClient.post", new_callable=AsyncMock) as mock_post:
            mock_post.return_value = _mock_tokeninfo_response(
                {
                    "email": "log_oauth@example.com",
                    "aud": settings.GOOGLE_CLIENT_ID,
                    "email_verified": True,
                    "exp": str(int(time.time()) + 3600),
                }
            )
            r_g_proj = client.request(
                "DELETE",
                f"/api/projects/{oauth_proj.id}",
                headers=oauth_headers,
                json={"google_token": dummy_gtok},
            )
            r_g_acct = client.request(
                "DELETE",
                "/api/auth/me",
                headers=oauth_headers,
                json={"google_token": dummy_gtok},
            )
            assert r_g_proj.status_code == 200
            assert r_g_acct.status_code == 200

        assert dummy_pw not in caplog.text
        assert dummy_gtok not in caplog.text
        for resp in (r_pw_proj, r_pw_acct, r_g_proj, r_g_acct):
            assert dummy_pw not in resp.text
            assert dummy_gtok not in resp.text


def test_caddyfile_redacts_confirmation_and_auth_headers():
    import re

    caddyfile_path = Path(__file__).resolve().parents[2] / "Caddyfile"
    content = caddyfile_path.read_text(encoding="utf-8")

    for required_line in (
        "(redacted_json_log)",
        "import redacted_json_log",
        "request>headers>Authorization replace [REDACTED]",
        "request>headers>Cookie replace [REDACTED]",
        "request>headers>X-Confirm-Password replace [REDACTED]",
        "request>headers>X-Confirm-Google-Token replace [REDACTED]",
        "request>uri multi_regexp {",
    ):
        assert required_line in content

    assert content.count("import redacted_json_log") == 2

    rules = re.findall(r'regexp\s+"([^"]+)"\s+"\$\{1\}\$\{2\}\[REDACTED\]"', content)
    assert len(rules) == 5

    def _apply_caddy_rules(uri: str) -> str:
        out = uri
        for pattern in rules:
            out = re.sub(pattern, r"\g<1>\g<2>[REDACTED]", out)
        return out

    sensitive_sample = (
        "/api/auth/me?base=scan123"
        "&password=Secret1&Password=Secret2&PASSWORD=Secret3"
        "&%70assword=Secret4&%50%41%53%53%57%4F%52%44=Secret5"
        "&password=SecretRep1&PASSWORD=SecretRep2"
        "&google_token=SecretGt1&Google_Token=SecretGt2&GOOGLE_TOKEN=SecretGt3&google%5FToken=SecretGt4"
        "&access_token=SecretAt1&Access_Token=SecretAt2&ACCESS_TOKEN=SecretAt3&%61%63%63%65%73%73%5ftoken=SecretAt4"
        "&id_token=SecretIt1&Id_Token=SecretIt2&ID_TOKEN=SecretIt3&%49%64%5F%74%6F%6B%65%6E=SecretIt4"
        "&token=SecretTk1&Token=SecretTk2&TOKEN=SecretTk3&%54%6f%6b%65%6e=SecretTk4"
        "&password_hint=keep_hint"
    )
    redacted = _apply_caddy_rules(sensitive_sample)
    assert "base=scan123" in redacted
    assert "password_hint=keep_hint" in redacted
    for leaked in (
        "Secret1", "Secret2", "Secret3", "Secret4", "Secret5",
        "SecretRep1", "SecretRep2",
        "SecretGt1", "SecretGt2", "SecretGt3", "SecretGt4",
        "SecretAt1", "SecretAt2", "SecretAt3", "SecretAt4",
        "SecretIt1", "SecretIt2", "SecretIt3", "SecretIt4",
        "SecretTk1", "SecretTk2", "SecretTk3", "SecretTk4",
    ):
        assert leaked not in redacted, f"{leaked} was not redacted in: {redacted}"


def test_google_login_unaffected_after_deletion_remediation(client: TestClient):
    payload = {
        "email": "normal.google.login@example.com",
        "name": "Normal Google Login",
        "sub": "google-normal-123",
        "aud": settings.GOOGLE_CLIENT_ID,
        "email_verified": True,
        "exp": str(int(time.time()) + 3600),
    }
    with patch("httpx.AsyncClient.post", new_callable=AsyncMock) as mock_post:
        mock_post.return_value = _mock_tokeninfo_response(payload)
        res = client.post("/api/auth/google", json={"access_token": "dummy-normal-google-login-tok"})
    assert res.status_code == 200
    assert "access_token" in res.json()


# =============================================================================
# 4. Real HTTPX MockTransport & Exception Logging Tests (verify_google_token)
# =============================================================================


def _patch_async_client_with_mock_transport(transport):
    """Return a context manager replacing httpx.AsyncClient with MockTransport-backed clients."""
    import httpx
    orig_async_client = httpx.AsyncClient

    def make_client(*args, **kwargs):
        kwargs["transport"] = transport
        return orig_async_client(*args, **kwargs)

    return patch("backend.api.auth.httpx.AsyncClient", side_effect=make_client)


@pytest.mark.parametrize(
    "mode",
    ["access_token_success", "id_token_fallback_success", "non_200_error", "connect_error", "timeout_error"],
)
def test_httpx_google_token_verification_never_logs_raw_token(client: TestClient, db, caplog, mode: str):
    import httpx
    from urllib.parse import parse_qs

    dummy_tok = f"dummy-httpx-secret-token-{mode}-999"
    email = f"httpx_{mode}@example.com"
    seen_requests = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_requests.append((request.method, str(request.url), request.content.decode("utf-8")))
        assert dummy_tok not in str(request.url), f"Raw token must not appear in URL: {request.url}"

        if mode == "connect_error":
            raise httpx.ConnectError(
                f"dial failed for https://oauth2.googleapis.com/tokeninfo?access_token={dummy_tok}",
                request=request,
            )
        if mode == "timeout_error":
            raise httpx.ReadTimeout(
                f"timed out requesting https://oauth2.googleapis.com/tokeninfo?access_token={dummy_tok}",
                request=request,
            )

        form = parse_qs(request.content.decode("utf-8"))
        valid_payload = {
            "email": email,
            "name": "HTTPX Test User",
            "aud": settings.GOOGLE_CLIENT_ID,
            "email_verified": True,
            "exp": str(int(time.time()) + 3600),
        }

        if mode == "access_token_success":
            assert form.get("access_token") == [dummy_tok]
            return httpx.Response(200, json=valid_payload)
        if mode == "id_token_fallback_success":
            if "access_token" in form:
                return httpx.Response(400, json={"error": "invalid_token"})
            assert form.get("id_token") == [dummy_tok]
            return httpx.Response(200, json=valid_payload)
        if mode == "non_200_error":
            return httpx.Response(401, json={"error": "invalid_token", "submitted": dummy_tok})
        raise AssertionError(f"Unexpected mode {mode}")

    transport = httpx.MockTransport(handler)
    httpx_logger = logging.getLogger("httpx")
    orig_httpx_level = httpx_logger.level
    httpx_logger.setLevel(logging.INFO)
    try:
        with caplog.at_level(logging.INFO):
            with _patch_async_client_with_mock_transport(transport):
                resp = client.post("/api/auth/google", json={"access_token": dummy_tok})
    finally:
        httpx_logger.setLevel(orig_httpx_level)

    if mode in ("access_token_success", "id_token_fallback_success"):
        assert resp.status_code == 200
        assert "access_token" in resp.json()
    else:
        assert resp.status_code == 401
        assert resp.json()["detail"] == "Invalid or expired Google access token."

    assert len(seen_requests) >= 1
    assert all(m == "POST" and u == "https://oauth2.googleapis.com/tokeninfo" for m, u, _ in seen_requests)

    # Useful HTTPX diagnostics remain at INFO level on completed HTTP responses
    if mode in ("access_token_success", "id_token_fallback_success", "non_200_error"):
        assert any(
            rec.name == "httpx" and "POST https://oauth2.googleapis.com/tokeninfo" in rec.getMessage()
            for rec in caplog.records
        )

    # Useful application warning remains for failures without exposing raw tokens
    if mode in ("non_200_error", "connect_error", "timeout_error"):
        warn_msgs = [
            rec.getMessage()
            for rec in caplog.records
            if rec.name == "backend.api.auth" and "Google token verification failed:" in rec.getMessage()
        ]
        assert len(warn_msgs) == 1
        if mode == "non_200_error":
            assert "tokeninfo returned HTTP 401" in warn_msgs[0]
        elif mode == "connect_error":
            assert "ConnectError: upstream tokeninfo transport error" in warn_msgs[0]
        elif mode == "timeout_error":
            assert "ReadTimeout: upstream tokeninfo request timed out" in warn_msgs[0]

    assert dummy_tok not in caplog.text
    assert dummy_tok not in resp.text


def test_httpx_oauth_deletion_with_real_mock_transport_never_logs_token(client: TestClient, db, caplog):
    import httpx

    email = "httpx_delete_oauth@example.com"
    user, proj, proj_dir, auth_headers = _seed_oauth_user_with_project(db, "httpx_del_oauth", email)
    dummy_tok = "dummy-httpx-delete-oauth-token-777"

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.method == "POST"
        assert str(request.url) == "https://oauth2.googleapis.com/tokeninfo"
        return httpx.Response(
            200,
            json={
                "email": email,
                "aud": settings.GOOGLE_CLIENT_ID,
                "email_verified": True,
                "exp": str(int(time.time()) + 3600),
            },
        )

    transport = httpx.MockTransport(handler)
    with caplog.at_level(logging.INFO):
        with _patch_async_client_with_mock_transport(transport):
            r_proj = client.request(
                "DELETE",
                f"/api/projects/{proj.id}",
                headers=auth_headers,
                json={"google_token": dummy_tok},
            )
            r_acct = client.request(
                "DELETE",
                "/api/auth/me",
                headers=auth_headers,
                json={"google_token": dummy_tok},
            )

    assert r_proj.status_code == 200
    assert r_acct.status_code == 200
    assert not os.path.exists(proj_dir)
    assert db.query(User).filter(User.id == user.id).first() is None
    assert dummy_tok not in caplog.text


# =============================================================================
# 5. Uvicorn Access-Log Query Redaction & Trust-Boundary Verification
# =============================================================================


def test_redact_sensitive_query_params_unit():
    from backend.main import redact_sensitive_query_params

    assert redact_sensitive_query_params("/api/health") == "/api/health"
    assert redact_sensitive_query_params("/api/health?") == "/api/health?"
    assert (
        redact_sensitive_query_params(
            "/api/projects/123/scans/456/diff?base=scan1&password=DummyPw1!&google_token=DummyG2&access_token=DummyA3&id_token=DummyI4&token=DummyT5&Password=DummyUpperPw"
        )
        == "/api/projects/123/scans/456/diff?base=scan1&password=[REDACTED]&google_token=[REDACTED]&access_token=[REDACTED]&id_token=[REDACTED]&token=[REDACTED]&Password=[REDACTED]"
    )


def test_uvicorn_access_log_redacts_sensitive_query_params_live():
    import io
    import socket
    import threading
    import httpx
    import uvicorn
    from uvicorn.logging import AccessFormatter

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]

    dummy_pw = "DummyUvicornQueryPw901!"
    dummy_gtok = "DummyUvicornGoogleTok902"
    dummy_atok = "DummyUvicornAccessTok903"

    log_stream = io.StringIO()
    handler = logging.StreamHandler(log_stream)
    handler.setFormatter(AccessFormatter("%(client_addr)s - \"%(request_line)s\" %(status_code)s", use_colors=False))
    access_logger = logging.getLogger("uvicorn.access")

    server = uvicorn.Server(
        uvicorn.Config(app, host="127.0.0.1", port=port, log_level="info", access_log=True, workers=1)
    )
    srv_thread = threading.Thread(target=server.run, daemon=True)
    srv_thread.start()
    base_url = f"http://127.0.0.1:{port}"

    try:
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            try:
                if httpx.get(f"{base_url}/api/health", timeout=1.0, trust_env=False).status_code == 200:
                    break
            except Exception:
                time.sleep(0.05)

        access_logger.addHandler(handler)
        try:
            with httpx.Client(timeout=10.0, trust_env=False) as http_client:
                r1 = http_client.get(
                    f"{base_url}/api/health",
                    params={"base": "keep_me_ok", "password": dummy_pw},
                )
                r2 = http_client.delete(
                    f"{base_url}/api/auth/me",
                    params={
                        "base": "preserve_acct_param",
                        "password": dummy_pw,
                        "google_token": dummy_gtok,
                        "access_token": dummy_atok,
                    },
                )
                r3 = http_client.delete(
                    f"{base_url}/api/projects/00000000-0000-0000-0000-000000000001",
                    params={"google_token": dummy_gtok, "access_token": dummy_atok},
                )
        finally:
            access_logger.removeHandler(handler)

        assert r1.status_code == 200
        assert r2.status_code == 401
        assert r3.status_code == 401

        rendered_logs = log_stream.getvalue()
        assert "/api/health?base=keep_me_ok&password=[REDACTED]" in rendered_logs
        assert (
            "/api/auth/me?base=preserve_acct_param&password=[REDACTED]&google_token=[REDACTED]&access_token=[REDACTED]"
            in rendered_logs
        )
        assert "/api/projects/00000000-0000-0000-0000-000000000001?google_token=[REDACTED]&access_token=[REDACTED]" in rendered_logs
        assert "401 Unauthorized" in rendered_logs
        assert dummy_pw not in rendered_logs
        assert dummy_gtok not in rendered_logs
        assert dummy_atok not in rendered_logs
    finally:
        server.should_exit = True
        srv_thread.join(timeout=5.0)


# =============================================================================
# 6. Fail-Closed Google Verification Exception Sanitization Tests
# =============================================================================


@pytest.mark.parametrize(
    "case_name,expected_marker,forbidden_text",
    [
        ("json_decode_error", "JSONDecodeError: token verification failed", "UNTRUSTED_JSON_BODY_SECRET"),
        ("non_dict_json", "invalid tokeninfo payload", "UNTRUSTED_LIST_PAYLOAD_SECRET"),
        ("bad_exp_claim", "invalid expiration claim", "UNTRUSTED_BAD_EXP_SECRET"),
        ("nan_exp_claim", "token expired", "UNTRUSTED_NAN_EXP_CHECK"),
        ("bad_expires_in_claim", "invalid expiration claim", "UNTRUSTED_BAD_EXP_IN_SECRET"),
        ("http_protocol_error", "RemoteProtocolError: upstream tokeninfo transport error", "UNTRUSTED_PROTO_URL_SECRET"),
        ("connect_timeout", "ConnectTimeout: upstream tokeninfo request timed out", "UNTRUSTED_TIMEOUT_URL_SECRET"),
        ("unexpected_value_error", "ValueError: token verification failed", "UNTRUSTED_EXTERNAL_VALUEERROR_SECRET"),
        ("unexpected_runtime_error", "RuntimeError: token verification failed", "UNTRUSTED_RUNTIME_EXCEPTION_SECRET"),
    ],
)
def test_google_verify_fail_closed_exception_sanitization(
    client: TestClient, caplog, case_name: str, expected_marker: str, forbidden_text: str
):
    import httpx

    dummy_tok = f"dummy-failclosed-tok-{case_name}"

    def handler(request: httpx.Request) -> httpx.Response:
        if case_name == "json_decode_error":
            return httpx.Response(200, content=f"not-json {forbidden_text} {dummy_tok}".encode("utf-8"))
        if case_name == "non_dict_json":
            return httpx.Response(200, json=[forbidden_text, dummy_tok])
        if case_name == "bad_exp_claim":
            return httpx.Response(
                200,
                json={
                    "email": "user@example.com",
                    "aud": settings.GOOGLE_CLIENT_ID,
                    "email_verified": True,
                    "exp": forbidden_text,
                },
            )
        if case_name == "nan_exp_claim":
            return httpx.Response(
                200,
                json={
                    "email": "user@example.com",
                    "aud": settings.GOOGLE_CLIENT_ID,
                    "email_verified": True,
                    "exp": "NaN",
                },
            )
        if case_name == "bad_expires_in_claim":
            return httpx.Response(
                200,
                json={
                    "email": "user@example.com",
                    "aud": settings.GOOGLE_CLIENT_ID,
                    "email_verified": True,
                    "expires_in": forbidden_text,
                },
            )
        if case_name == "http_protocol_error":
            raise httpx.RemoteProtocolError(
                f"malformed upstream response from https://oauth2.googleapis.com/tokeninfo?{forbidden_text}={dummy_tok}",
                request=request,
            )
        if case_name == "connect_timeout":
            raise httpx.ConnectTimeout(
                f"connect timeout to https://oauth2.googleapis.com/tokeninfo?{forbidden_text}={dummy_tok}",
                request=request,
            )
        if case_name == "unexpected_value_error":
            raise ValueError(f"internal parser failure exposing {forbidden_text} and {dummy_tok}")
        if case_name == "unexpected_runtime_error":
            raise RuntimeError(f"unexpected transport panic exposing {forbidden_text} and {dummy_tok}")
        raise AssertionError(f"Unhandled case {case_name}")

    transport = httpx.MockTransport(handler)
    with caplog.at_level(logging.INFO):
        with _patch_async_client_with_mock_transport(transport):
            resp = client.post("/api/auth/google", json={"access_token": dummy_tok})

    assert resp.status_code == 401
    assert resp.json()["detail"] == "Invalid or expired Google access token."

    warn_msgs = [
        rec.getMessage()
        for rec in caplog.records
        if rec.name == "backend.api.auth" and "Google token verification failed:" in rec.getMessage()
    ]
    assert len(warn_msgs) == 1
    assert expected_marker in warn_msgs[0]
    assert dummy_tok not in caplog.text
    assert forbidden_text not in caplog.text
    assert dummy_tok not in resp.text
    assert forbidden_text not in resp.text


# =============================================================================
# 7. Live Caddy 2.11.9 Access & Error Log Mixed-Case / Encoded-Key Tests
# =============================================================================


def _docker_caddy_image_available() -> bool:
    import shutil
    import subprocess

    if not shutil.which("docker"):
        return False
    probe = subprocess.run(
        ["docker", "image", "inspect", "sentinel-caddy:local"],
        capture_output=True,
        text=True,
        timeout=10,
    )
    return probe.returncode == 0


@pytest.mark.skipif(
    not _docker_caddy_image_available(),
    reason="Requires Docker with local sentinel-caddy:local (Caddy 2.11.9) image",
)
def test_caddy_live_redacts_mixed_case_and_encoded_query_params_200_and_502():
    import http.client
    import json
    import socket
    import ssl
    import subprocess

    repo_root = Path(__file__).resolve().parents[2]
    caddyfile_path = repo_root / "Caddyfile"

    for subcmd in (
        ["caddy", "validate", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"],
        ["caddy", "adapt", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"],
    ):
        res = subprocess.run(
            [
                "docker", "run", "--rm",
                "-e", "DOMAIN=localhost",
                "-e", "ACME_EMAIL=test@example.com",
                "-e", "TLS_INTERNAL=tls internal",
                "-v", f"{caddyfile_path}:/etc/caddy/Caddyfile:ro",
                "sentinel-caddy:local",
                *subcmd,
            ],
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert res.returncode == 0, f"{subcmd} failed: {res.stderr}"

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        https_port = s.getsockname()[1]

    container_name = f"caddy-aud8-test-{uuid4().hex[:10]}"
    proc = subprocess.Popen(
        [
            "docker", "run", "--rm", "--name", container_name,
            "-p", f"127.0.0.1:{https_port}:443",
            "-e", "DOMAIN=localhost",
            "-e", "ACME_EMAIL=test@example.com",
            "-e", "TLS_INTERNAL=tls internal",
            "-v", f"{caddyfile_path}:/etc/caddy/Caddyfile:ro",
            "sentinel-caddy:local",
            "caddy", "run", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )

    class _LocalhostTLSConnection(http.client.HTTPSConnection):
        def connect(self):
            raw = socket.create_connection(("127.0.0.1", self.port), self.timeout)
            self.sock = self._context.wrap_socket(raw, server_hostname="localhost")

    def _send_https(method: str, target_uri: str, headers: dict) -> int:
        ctx = ssl._create_unverified_context()
        conn = _LocalhostTLSConnection("127.0.0.1", port=https_port, context=ctx, timeout=5.0)
        try:
            conn.request(method, target_uri, headers={"Host": "localhost", **headers})
            resp = conn.getresponse()
            resp.read()
            return resp.status
        finally:
            conn.close()

    secrets = [
        "DummyCaddy200PwLower",
        "DummyCaddy200PwTitle",
        "DummyCaddy200PwUpper",
        "DummyCaddy200PwEncLow",
        "DummyCaddy200PwEncAll",
        "DummyCaddy200PwRep1",
        "DummyCaddy200PwRep2",
        "DummyCaddy200GtLow",
        "DummyCaddy200GtMix",
        "DummyCaddy200GtUpper",
        "DummyCaddy200GtEnc1",
        "DummyCaddy200GtEnc2",
        "DummyCaddy200AtLow",
        "DummyCaddy200AtMix",
        "DummyCaddy200AtUpper",
        "DummyCaddy200AtEnc",
        "DummyCaddy200ItLow",
        "DummyCaddy200ItMix",
        "DummyCaddy200ItUpper",
        "DummyCaddy200ItEnc",
        "DummyCaddy200TkLow",
        "DummyCaddy200TkMix",
        "DummyCaddy200TkUpper",
        "DummyCaddy200TkEnc",
        "DummyCaddy200TkRep",
        "DummyCaddy502PwTitle",
        "DummyCaddy502PwUpper",
        "DummyCaddy502PwEnc",
        "DummyCaddy502GtMix",
        "DummyCaddy502GtEnc",
        "DummyCaddy502AtMix",
        "DummyCaddy502AtEnc",
        "DummyCaddy502ItMix",
        "DummyCaddy502ItEnc",
        "DummyCaddy502TkUpper",
        "DummyCaddy502TkEnc",
        "DummyCaddy502TkRep1",
        "DummyCaddy502TkRep2",
        "DummyCaddyHeaderBearer",
        "DummyCaddyHeaderCookie",
        "DummyCaddyHeaderConfirmPw",
        "DummyCaddyHeaderConfirmGt",
    ]

    try:
        deadline = time.monotonic() + 15.0
        while time.monotonic() < deadline:
            try:
                if _send_https("GET", "/", {}) == 200:
                    break
            except Exception:
                time.sleep(0.2)
        else:
            raise AssertionError("Timed out waiting for Caddy test container to respond")

        sensitive_headers = {
            "Authorization": "Bearer DummyCaddyHeaderBearer",
            "Cookie": "session=DummyCaddyHeaderCookie",
            "X-Confirm-Password": "DummyCaddyHeaderConfirmPw",
            "X-Confirm-Google-Token": "DummyCaddyHeaderConfirmGt",
        }

        s1 = _send_https(
            "GET",
            "/?base=scan123"
            "&password=DummyCaddy200PwLower"
            "&Password=DummyCaddy200PwTitle"
            "&PASSWORD=DummyCaddy200PwUpper"
            "&%70assword=DummyCaddy200PwEncLow"
            "&%50%41%53%53%57%4F%52%44=DummyCaddy200PwEncAll"
            "&password=DummyCaddy200PwRep1"
            "&Password=DummyCaddy200PwRep2",
            sensitive_headers,
        )
        s2 = _send_https(
            "GET",
            "/?base=scan123"
            "&google_token=DummyCaddy200GtLow"
            "&Google_Token=DummyCaddy200GtMix"
            "&GOOGLE_TOKEN=DummyCaddy200GtUpper"
            "&google%5ftoken=DummyCaddy200GtEnc1"
            "&%47oogle%5F%54oken=DummyCaddy200GtEnc2"
            "&access_token=DummyCaddy200AtLow"
            "&Access_Token=DummyCaddy200AtMix"
            "&ACCESS_TOKEN=DummyCaddy200AtUpper"
            "&%61%63%63%65%73%73%5F%74%6F%6B%65%6E=DummyCaddy200AtEnc"
            "&id_token=DummyCaddy200ItLow"
            "&Id_Token=DummyCaddy200ItMix"
            "&ID_TOKEN=DummyCaddy200ItUpper"
            "&id%5F%54oken=DummyCaddy200ItEnc"
            "&token=DummyCaddy200TkLow"
            "&Token=DummyCaddy200TkMix"
            "&TOKEN=DummyCaddy200TkUpper"
            "&%54%6f%6b%65%6e=DummyCaddy200TkEnc"
            "&token=DummyCaddy200TkRep",
            sensitive_headers,
        )
        s3 = _send_https(
            "DELETE",
            "/api/auth/me?base=scan123"
            "&Password=DummyCaddy502PwTitle"
            "&PASSWORD=DummyCaddy502PwUpper"
            "&%70%61%73%73%77%6f%72%64=DummyCaddy502PwEnc"
            "&Google_Token=DummyCaddy502GtMix"
            "&google%5FToken=DummyCaddy502GtEnc"
            "&Access_Token=DummyCaddy502AtMix"
            "&access%5ftoken=DummyCaddy502AtEnc"
            "&Id_Token=DummyCaddy502ItMix"
            "&%69%64%5ftoken=DummyCaddy502ItEnc"
            "&TOKEN=DummyCaddy502TkUpper"
            "&%54oken=DummyCaddy502TkEnc"
            "&token=DummyCaddy502TkRep1"
            "&TOKEN=DummyCaddy502TkRep2",
            sensitive_headers,
        )

        assert s1 == 200
        assert s2 == 200
        assert s3 == 502
        time.sleep(0.5)
    finally:
        subprocess.run(["docker", "rm", "-f", container_name], capture_output=True)
        logs_out, _ = proc.communicate(timeout=10)

    for secret in secrets:
        assert secret not in logs_out, f"Secret leaked in Caddy logs: {secret}"

    json_records = []
    for line in logs_out.splitlines():
        if line.strip().startswith("{"):
            try:
                json_records.append(json.loads(line))
            except json.JSONDecodeError:
                pass

    scan123_access = [
        r for r in json_records
        if r.get("logger") == "http.log.access.log0"
        and "base=scan123" in r.get("request", {}).get("uri", "")
    ]
    scan123_errors = [
        r for r in json_records
        if r.get("logger") == "http.log.error.log0"
        and "base=scan123" in r.get("request", {}).get("uri", "")
    ]

    # 3 distinct requests -> 3 access log entries (no duplicates) and 1 upstream 502 error entry
    assert len(scan123_access) == 3, f"Expected 3 access log records, got {len(scan123_access)}"
    assert len(scan123_errors) == 1, f"Expected 1 upstream error log record, got {len(scan123_errors)}"
    assert scan123_errors[0].get("status") == 502

    for rec in [*scan123_access, *scan123_errors]:
        uri = rec["request"]["uri"]
        assert "base=scan123" in uri
        assert "[REDACTED]" in uri
        hdrs = rec["request"]["headers"]
        assert hdrs.get("Authorization") == "[REDACTED]"
        assert hdrs.get("Cookie") == "[REDACTED]"
        assert hdrs.get("X-Confirm-Password") == "[REDACTED]"
        assert hdrs.get("X-Confirm-Google-Token") == "[REDACTED]"

