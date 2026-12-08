"""
Regression and route-audit tests for AUTHZ-01 and AUTHZ-02.

- AUTHZ-01: Scan diff endpoints must enforce ownership and project scoping on the
  indirect `base` scan query parameter, returning HTTP 404 consistently for
  nonexistent, cross-tenant, and other-project base scans.
- AUTHZ-02: Deactivated accounts (`is_active=False`) must be rejected with HTTP 401
  on password login, Google OAuth login, and `get_current_user`-protected endpoints,
  while preserving deleted-account, password-reset, and token_version invalidation.
- Route-audit: Every ID-bearing route in `app.routes` must enforce authentication
  plus either the shared ownership dependency or an explicit, documented allowlist entry.
"""

import hashlib
import secrets
import time
import typing
from datetime import datetime, timedelta
from typing import Optional
from unittest.mock import AsyncMock, MagicMock, patch
from uuid import UUID, uuid4

import pytest
from fastapi import APIRouter, Depends
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient
from pydantic import BaseModel

from backend.api.auth import get_current_user, reset_auth_rate_limits
from backend.api.files import download_file, list_files, upload_files
from backend.api.owasp import get_owasp_coverage
from backend.api.projects import delete_project, get_project
from backend.api.reports import download_project_report
from backend.api.scans import get_owned_scan, get_project_scan_history, trigger_scan
from backend.api.ai import ask_security_mentor
from backend.api.vulnerabilities import (
    apply_vulnerability_fix,
    get_vulnerability,
    list_vulnerabilities,
    regenerate_vulnerability_fix,
    update_vulnerability_status,
)
from backend.main import (
    api_root,
    app,
    csp_report,
    health_check,
    proxy_test,
    redirect_test,
    root,
)
from backend.api.auth import (
    forgot_password,
    google_auth,
    login,
    reset_password,
    signup,
)
from backend.models.models import PasswordResetToken, Project, ScanHistory, User
from backend.utils.config import settings
from backend.utils.security import create_access_token, get_password_hash


@pytest.fixture(autouse=True)
def _reset_auth_limits_and_google_client():
    reset_auth_rate_limits()
    orig_client_id = settings.GOOGLE_CLIENT_ID
    settings.GOOGLE_CLIENT_ID = "test-google-client-id.apps.googleusercontent.com"
    yield
    settings.GOOGLE_CLIENT_ID = orig_client_id
    reset_auth_rate_limits()


def _create_user_with_project_and_scans(
    db,
    username: str,
    email: str,
    password: str = "ValidSecretPass123!",
    is_active: bool = True,
):
    user = User(
        id=uuid4(),
        username=username,
        email=email,
        hashed_password=get_password_hash(password),
        is_active=is_active,
        token_version=1,
    )
    db.add(user)
    db.flush()

    proj = Project(id=uuid4(), user_id=user.id, project_name=f"{username}-proj-1")
    db.add(proj)
    db.flush()

    scan_old = ScanHistory(
        id=uuid4(),
        project_id=proj.id,
        status="completed",
        scan_time=datetime.utcnow() - timedelta(hours=2),
        engines_run='["bandit"]',
        scanned_files='["app.py"]',
    )
    scan_new = ScanHistory(
        id=uuid4(),
        project_id=proj.id,
        status="completed",
        scan_time=datetime.utcnow() - timedelta(hours=1),
        engines_run='["bandit"]',
        scanned_files='["app.py"]',
    )
    db.add_all([scan_old, scan_new])
    db.commit()

    token = create_access_token(user.id, token_version=user.token_version)
    return user, proj, scan_old, scan_new, {"Authorization": f"Bearer {token}"}


# =============================================================================
# AUTHZ-01: Indirect `base` scan ID ownership & project isolation
# =============================================================================


@pytest.mark.parametrize(
    "path_builder",
    [
        lambda proj_id, scan_id: f"/api/projects/{proj_id}/scans/{scan_id}/diff",
        lambda proj_id, scan_id: f"/api/scans/{scan_id}/diff",
        lambda proj_id, scan_id: f"/projects/{proj_id}/scans/{scan_id}/diff",
        lambda proj_id, scan_id: f"/scans/{scan_id}/diff",
    ],
)
def test_authz_01_scan_diff_base_returns_uniform_404_across_routes(client: TestClient, db, path_builder):
    _, proj_a, scan_a_old, scan_a_new, _ = _create_user_with_project_and_scans(
        db, "authz01_owner_a", "authz01_owner_a@example.com"
    )
    user_b, proj_b1, scan_b1_old, scan_b1_new, hdr_b = _create_user_with_project_and_scans(
        db, "authz01_user_b", "authz01_user_b@example.com"
    )

    # Second project owned by User B to verify cross-project same-user base scans also return 404
    proj_b2 = Project(id=uuid4(), user_id=user_b.id, project_name="authz01_user_b_proj_2")
    db.add(proj_b2)
    db.flush()
    scan_b2 = ScanHistory(
        id=uuid4(),
        project_id=proj_b2.id,
        status="completed",
        scan_time=datetime.utcnow() - timedelta(hours=3),
        engines_run='["bandit"]',
        scanned_files='["other.py"]',
    )
    db.add(scan_b2)
    db.commit()

    target_url = path_builder(proj_b1.id, scan_b1_new.id)
    nonexistent_base_id = uuid4()

    # 1. Nonexistent base UUID -> 404
    r_missing = client.get(f"{target_url}?base={nonexistent_base_id}", headers=hdr_b)
    # 2. Existing cross-tenant base UUID (User A's scan) -> identical 404
    r_cross_tenant = client.get(f"{target_url}?base={scan_a_new.id}", headers=hdr_b)
    # 3. Existing same-user other-project base UUID -> identical 404
    r_other_proj = client.get(f"{target_url}?base={scan_b2.id}", headers=hdr_b)

    assert r_missing.status_code == 404
    assert r_cross_tenant.status_code == 404
    assert r_other_proj.status_code == 404
    assert r_missing.json() == r_cross_tenant.json() == r_other_proj.json()

    # 4. Same-project valid base scan succeeds (200)
    r_valid = client.get(f"{target_url}?base={scan_b1_old.id}", headers=hdr_b)
    assert r_valid.status_code == 200

    # 5. Unauthenticated request is rejected (401)
    r_unauth = client.get(f"{target_url}?base={scan_a_old.id}")
    assert r_unauth.status_code == 401


def test_authz_01_project_path_mismatch_does_not_leak_other_tenant_project(client: TestClient, db):
    _, proj_a, _, _, _ = _create_user_with_project_and_scans(
        db, "authz01_proj_a", "authz01_proj_a@example.com"
    )
    user_b, proj_b1, _, scan_b1_new, hdr_b = _create_user_with_project_and_scans(
        db, "authz01_proj_b", "authz01_proj_b@example.com"
    )

    # Passing User A's project_id with User B's scan_id must return 404 (not 400 mismatch)
    r_cross_proj_path = client.get(f"/api/projects/{proj_a.id}/scans/{scan_b1_new.id}/diff", headers=hdr_b)
    assert r_cross_proj_path.status_code == 404

    # Passing User B's other owned project_id with User B's scan_id preserves 400 mismatch error
    proj_b2 = Project(id=uuid4(), user_id=user_b.id, project_name="authz01_proj_b2")
    db.add(proj_b2)
    db.commit()
    r_own_other_proj = client.get(f"/api/projects/{proj_b2.id}/scans/{scan_b1_new.id}/diff", headers=hdr_b)
    assert r_own_other_proj.status_code == 400


# =============================================================================
# AUTHZ-02: Inactive accounts rejected on login, Google auth, and get_current_user
# =============================================================================


def test_authz_02_inactive_user_rejected_on_password_login_and_api(client: TestClient, db):
    pw = "InactiveAccountSecret#1"
    user = User(
        id=uuid4(),
        username="inactive_pw_user",
        email="inactive_pw@example.com",
        hashed_password=get_password_hash(pw),
        is_active=True,
        token_version=1,
    )
    db.add(user)
    db.commit()

    # Active user obtains a valid token first
    r_login_active = client.post("/api/auth/login", json={"username": user.username, "password": pw})
    assert r_login_active.status_code == 200
    prior_token = r_login_active.json()["access_token"]
    assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {prior_token}"}).status_code == 200

    # Deactivate account
    user.is_active = False
    db.commit()

    # 1. Pre-deactivation token must fail with consistent 401 Unauthorized on protected endpoints
    for path in ("/api/auth/me", "/api/projects", "/auth/me"):
        r = client.get(path, headers={"Authorization": f"Bearer {prior_token}"})
        assert r.status_code == 401, f"Expected 401 on {path}, got {r.status_code}: {r.text}"
        assert r.headers.get("www-authenticate") == "Bearer"

    # 2. Password login with correct password must reject inactive account with 401 and no token
    r_login_inactive = client.post("/api/auth/login", json={"username": user.username, "password": pw})
    assert r_login_inactive.status_code == 401
    assert "access_token" not in r_login_inactive.json()

    # 3. Wrong password on inactive user still returns 400 Incorrect username/email or password
    r_login_wrong = client.post("/api/auth/login", json={"username": user.username, "password": "WrongPassword999!"})
    assert r_login_wrong.status_code == 400


def test_authz_02_inactive_user_rejected_on_google_auth(client: TestClient, db):
    user = User(
        id=uuid4(),
        username="inactive_google_user",
        email="inactive_google@example.com",
        hashed_password=None,
        is_active=False,
        token_version=1,
    )
    db.add(user)
    db.commit()

    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = {
        "email": user.email,
        "name": "Inactive Google User",
        "aud": settings.GOOGLE_CLIENT_ID,
        "email_verified": True,
        "exp": str(int(time.time()) + 3600),
    }

    with patch("httpx.AsyncClient.post", new_callable=AsyncMock) as mock_post:
        mock_post.return_value = mock_resp
        res = client.post("/api/auth/google", json={"access_token": "dummy-inactive-google-token"})

    assert res.status_code == 401
    assert "access_token" not in res.json()


def test_authz_02_preserves_deleted_and_password_reset_token_invalidation(client: TestClient, db):
    pw = "LifecycleSecretPass#2026"
    user = User(
        id=uuid4(),
        username="lifecycle_user",
        email="lifecycle@example.com",
        hashed_password=get_password_hash(pw),
        is_active=True,
        token_version=1,
    )
    db.add(user)
    db.commit()

    tok_before_reset = client.post("/api/auth/login", json={"username": user.username, "password": pw}).json()["access_token"]

    raw_reset = secrets.token_urlsafe(32)
    db.add(
        PasswordResetToken(
            user_id=user.id,
            token_hash=hashlib.sha256(raw_reset.encode("utf-8")).hexdigest(),
            created_at=datetime.utcnow(),
            expires_at=datetime.utcnow() + timedelta(minutes=30),
        )
    )
    db.commit()

    new_pw = "LifecycleSecretPass#2027"
    assert client.post("/api/auth/reset-password", json={"token": raw_reset, "new_password": new_pw}).status_code == 200
    assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {tok_before_reset}"}).status_code == 401

    tok_after_reset = client.post("/api/auth/login", json={"username": user.username, "password": new_pw}).json()["access_token"]
    assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {tok_after_reset}"}).status_code == 200

    # Delete account and verify token is rejected with 401
    assert client.request(
        "DELETE", "/api/auth/me", headers={"Authorization": f"Bearer {tok_after_reset}"}, json={"password": new_pw}
    ).status_code == 200
    assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {tok_after_reset}"}).status_code == 401


# =============================================================================
# Route Registration Audit: ID-based routes require ownership dependency or allowlist
# =============================================================================


def _iter_flattened_api_routes(routes, prefix=""):
    for route in routes:
        if isinstance(route, APIRoute):
            yield prefix + route.path, route
        elif hasattr(route, "original_router") and hasattr(route, "include_context"):
            inc_prefix = prefix + getattr(route.include_context, "prefix", "")
            yield from _iter_flattened_api_routes(route.original_router.routes, inc_prefix)
        elif hasattr(route, "routes"):
            yield from _iter_flattened_api_routes(route.routes, prefix + getattr(route, "path", ""))


def _collect_dep_names(dependant) -> set[str]:
    names = set()
    if getattr(dependant, "call", None) is not None:
        names.add(getattr(dependant.call, "__name__", str(dependant.call)))
    for sub in getattr(dependant, "dependencies", []):
        names.update(_collect_dep_names(sub))
    return names


def _extract_body_field_names(annotation) -> set[str]:
    """Recursively extract Pydantic field names across Optional, Union, and Annotated wrappers."""
    names = set()
    if annotation is None:
        return names
    model_fields = getattr(annotation, "model_fields", None)
    if isinstance(model_fields, dict):
        names.update(model_fields.keys())
    if typing.get_origin(annotation) is not None:
        for arg in typing.get_args(annotation):
            names.update(_extract_body_field_names(arg))
    return names


def _collect_dependant_param_names(dependant) -> set[str]:
    """Collect path, query, and unwrapped body field names from route and sub-dependencies."""
    names = {p.name for p in getattr(dependant, "path_params", ())}
    names.update(p.name for p in getattr(dependant, "query_params", ()))
    for body_field in getattr(dependant, "body_params", ()):
        names.update(_extract_body_field_names(body_field.field_info.annotation))
    for sub in getattr(dependant, "dependencies", ()):
        names.update(_collect_dependant_param_names(sub))
    return names


def _is_id_param(name: str) -> bool:
    return name == "id" or name.endswith("_id") or name == "base"


# Explicit, route-identity-keyed allowlist ONLY for non-scan ID routes using existing
# inline/helper ownership enforcement or indirect body lookup (never blanket exclusions).
EXPLICIT_ID_ROUTE_ALLOWLIST: dict[tuple[frozenset[str], str], tuple[object, str]] = {
    (frozenset({"GET"}), "/api/projects/{project_id}"): (get_project, "Inline Project.user_id == current_user.id filter returning 404"),
    (frozenset({"GET"}), "/projects/{project_id}"): (get_project, "Inline Project.user_id == current_user.id filter returning 404"),
    (frozenset({"DELETE"}), "/api/projects/{project_id}"): (delete_project, "Requires reauth (401) prior to Project.user_id == current_user.id check (404)"),
    (frozenset({"DELETE"}), "/projects/{project_id}"): (delete_project, "Requires reauth (401) prior to Project.user_id == current_user.id check (404)"),
    (frozenset({"POST"}), "/api/projects/{project_id}/files"): (upload_files, "Pre-checks Content-Length (413) then calls check_project_ownership (404)"),
    (frozenset({"POST"}), "/projects/{project_id}/files"): (upload_files, "Pre-checks Content-Length (413) then calls check_project_ownership (404)"),
    (frozenset({"GET"}), "/api/projects/{project_id}/files"): (list_files, "Calls check_project_ownership (404)"),
    (frozenset({"GET"}), "/projects/{project_id}/files"): (list_files, "Calls check_project_ownership (404)"),
    (frozenset({"GET"}), "/api/files/{file_id}/download"): (download_file, "Inline DBFile.join(Project).filter(Project.user_id == current_user.id) + commonpath check"),
    (frozenset({"GET"}), "/files/{file_id}/download"): (download_file, "Inline DBFile.join(Project).filter(Project.user_id == current_user.id) + commonpath check"),
    (frozenset({"POST"}), "/api/projects/{project_id}/scan"): (trigger_scan, "Inline Project.user_id == current_user.id filter returning 404"),
    (frozenset({"POST"}), "/projects/{project_id}/scan"): (trigger_scan, "Inline Project.user_id == current_user.id filter returning 404"),
    (frozenset({"GET"}), "/api/projects/{project_id}/scans"): (get_project_scan_history, "Inline Project.user_id == current_user.id filter returning 404"),
    (frozenset({"GET"}), "/projects/{project_id}/scans"): (get_project_scan_history, "Inline Project.user_id == current_user.id filter returning 404"),
    (frozenset({"GET"}), "/api/vulnerabilities"): (list_vulnerabilities, "Inline Project.user_id == current_user.id filter on query project_id"),
    (frozenset({"GET"}), "/vulnerabilities"): (list_vulnerabilities, "Inline Project.user_id == current_user.id filter on query project_id"),
    (frozenset({"GET"}), "/api/vulnerabilities/{vuln_id}"): (get_vulnerability, "Inline Vulnerability.join(File).join(Project).filter(Project.user_id == current_user.id)"),
    (frozenset({"GET"}), "/vulnerabilities/{vuln_id}"): (get_vulnerability, "Inline Vulnerability.join(File).join(Project).filter(Project.user_id == current_user.id)"),
    (frozenset({"PATCH"}), "/api/vulnerabilities/{vuln_id}"): (update_vulnerability_status, "Inline Vulnerability.join(File).join(Project).filter(Project.user_id == current_user.id)"),
    (frozenset({"PATCH"}), "/vulnerabilities/{vuln_id}"): (update_vulnerability_status, "Inline Vulnerability.join(File).join(Project).filter(Project.user_id == current_user.id)"),
    (frozenset({"POST"}), "/api/vulnerabilities/{vuln_id}/regenerate-fix"): (regenerate_vulnerability_fix, "Inline Vulnerability.join(File).join(Project).filter(Project.user_id == current_user.id)"),
    (frozenset({"POST"}), "/vulnerabilities/{vuln_id}/regenerate-fix"): (regenerate_vulnerability_fix, "Inline Vulnerability.join(File).join(Project).filter(Project.user_id == current_user.id)"),
    (frozenset({"POST"}), "/api/vulnerabilities/{vuln_id}/apply-fix"): (apply_vulnerability_fix, "Inline Vulnerability.join(File).join(Project).filter(Project.user_id == current_user.id)"),
    (frozenset({"POST"}), "/vulnerabilities/{vuln_id}/apply-fix"): (apply_vulnerability_fix, "Inline Vulnerability.join(File).join(Project).filter(Project.user_id == current_user.id)"),
    (frozenset({"POST"}), "/api/vulnerabilities/{vuln_id}/fix"): (apply_vulnerability_fix, "Inline Vulnerability.join(File).join(Project).filter(Project.user_id == current_user.id)"),
    (frozenset({"POST"}), "/vulnerabilities/{vuln_id}/fix"): (apply_vulnerability_fix, "Inline Vulnerability.join(File).join(Project).filter(Project.user_id == current_user.id)"),
    (frozenset({"GET"}), "/api/reports/{project_id}"): (download_project_report, "Inline Project.user_id == current_user.id filter returning 404"),
    (frozenset({"GET"}), "/reports/{project_id}"): (download_project_report, "Inline Project.user_id == current_user.id filter returning 404"),
    (frozenset({"GET"}), "/api/projects/{project_id}/owasp"): (get_owasp_coverage, "Inline Project.user_id == current_user.id filter returning 404"),
    (frozenset({"GET"}), "/projects/{project_id}/owasp"): (get_owasp_coverage, "Inline Project.user_id == current_user.id filter returning 404"),
    (frozenset({"POST"}), "/api/ai/ask"): (ask_security_mentor, "Indirect body IDs (vuln_id/project_id) verified against Project.user_id == current_user.id"),
    (frozenset({"POST"}), "/ai/ask"): (ask_security_mentor, "Indirect body IDs (vuln_id/project_id) verified against Project.user_id == current_user.id"),
}

PUBLIC_NO_RESOURCE_ID_ROUTES: dict[tuple[frozenset[str], str], object] = {
    (frozenset({"GET"}), "/"): root,
    (frozenset({"GET"}), "/api"): api_root,
    (frozenset({"GET"}), "/api/health"): health_check,
    (frozenset({"GET"}), "/api/proxy-test"): proxy_test,
    (frozenset({"POST"}), "/api/csp-report"): csp_report,
    (frozenset({"GET"}), "/api/redirect-test"): redirect_test,
    (frozenset({"POST"}), "/api/auth/signup"): signup,
    (frozenset({"POST"}), "/auth/signup"): signup,
    (frozenset({"POST"}), "/api/auth/login"): login,
    (frozenset({"POST"}), "/auth/login"): login,
    (frozenset({"POST"}), "/api/auth/google"): google_auth,
    (frozenset({"POST"}), "/auth/google"): google_auth,
    (frozenset({"POST"}), "/api/auth/forgot-password"): forgot_password,
    (frozenset({"POST"}), "/auth/forgot-password"): forgot_password,
    (frozenset({"POST"}), "/api/auth/reset-password"): reset_password,
    (frozenset({"POST"}), "/auth/reset-password"): reset_password,
}


def _assert_routes_enforce_ownership(routes) -> None:
    shared_ownership_deps = {get_owned_scan.__name__}
    seen_allowlist_keys: set[tuple[frozenset[str], str]] = set()

    for full_path, route in _iter_flattened_api_routes(routes):
        handler = route.endpoint
        route_key = (frozenset(route.methods or ()), full_path)
        dep_names = _collect_dep_names(route.dependant)
        param_names = _collect_dependant_param_names(route.dependant)

        matched_ids = {name for name in param_names if _is_id_param(name)}
        if matched_ids:
            assert get_current_user.__name__ in dep_names, (
                f"ID-bearing route {sorted(route.methods)} {full_path} ({handler.__name__}) "
                f"must require {get_current_user.__name__}, found deps={sorted(dep_names)}"
            )
            has_shared_ownership = bool(dep_names & shared_ownership_deps)
            if "scan_id" in matched_ids:
                assert has_shared_ownership, (
                    f"Scan route {sorted(route.methods)} {full_path} ({handler.__name__}) "
                    f"must depend on shared {get_owned_scan.__name__}"
                )
            elif not has_shared_ownership:
                entry = EXPLICIT_ID_ROUTE_ALLOWLIST.get(route_key)
                assert entry is not None and handler is entry[0], (
                    f"Unallowlisted ID-bearing route {sorted(route.methods)} {full_path} "
                    f"({handler.__name__}) with IDs={sorted(matched_ids)}"
                )
                seen_allowlist_keys.add(route_key)
        else:
            expected_public = PUBLIC_NO_RESOURCE_ID_ROUTES.get(route_key)
            assert (
                get_current_user.__name__ in dep_names
                or (expected_public is not None and handler is expected_public)
            ), f"Unexpected unauthenticated route {sorted(route.methods)} {full_path} ({handler.__name__})"

    # Ensure every allowlist entry matches a live route (prevent stale/unused exceptions)
    if routes is app.routes:
        assert seen_allowlist_keys == set(EXPLICIT_ID_ROUTE_ALLOWLIST.keys()), (
            f"Unused allowlist entries: {sorted((tuple(m), p) for m, p in (set(EXPLICIT_ID_ROUTE_ALLOWLIST.keys()) - seen_allowlist_keys))}"
        )


def test_route_registration_id_routes_require_ownership_or_explicit_allowlist():
    _assert_routes_enforce_ownership(app.routes)


def test_route_registration_guard_rejects_unprotected_id_routes():
    class OptionalProjectBody(BaseModel):
        project_id: Optional[UUID] = None

    # 1. Unallowlisted arbitrary *_id route (e.g. report_id) -> must fail
    r_report = APIRouter()
    @r_report.get("/unsafe/reports/{report_id}")
    def unsafe_report(report_id: UUID, current_user: User = Depends(get_current_user)):
        return {"report_id": report_id}
    with pytest.raises(AssertionError, match="Unallowlisted ID-bearing route"):
        _assert_routes_enforce_ownership(r_report.routes)

    # 2. Unprotected scan_id route missing get_owned_scan -> must fail
    r_scan = APIRouter()
    @r_scan.get("/unsafe/scans/{scan_id}")
    def unsafe_scan(scan_id: UUID, current_user: User = Depends(get_current_user)):
        return {"scan_id": scan_id}
    with pytest.raises(AssertionError, match=get_owned_scan.__name__):
        _assert_routes_enforce_ownership(r_scan.routes)

    # 3. Optional[BodyModel] carrying project_id -> must unwrap and fail
    r_opt_body = APIRouter()
    @r_opt_body.post("/unsafe/optional-body")
    def unsafe_opt_body(
        body: Optional[OptionalProjectBody] = None,
        current_user: User = Depends(get_current_user),
    ):
        return {"ok": True}
    with pytest.raises(AssertionError, match="Unallowlisted ID-bearing route"):
        _assert_routes_enforce_ownership(r_opt_body.routes)

    # 4. Reusing an allowlisted handler name ("get_project") on a new route -> must fail
    r_reuse_name = APIRouter()
    @r_reuse_name.get("/unsafe/reuse/{project_id}")
    def get_project(project_id: UUID, current_user: User = Depends(get_current_user)):  # noqa: F811
        return {"project_id": project_id}
    with pytest.raises(AssertionError, match="Unallowlisted ID-bearing route"):
        _assert_routes_enforce_ownership(r_reuse_name.routes)
