import os
import stat
import uuid
import pytest
from fastapi import HTTPException
from backend.utils.config import settings
from backend.utils.filesystem import resolve_project_file_path
from backend.models.models import User, Project, File, Vulnerability
from backend.utils.security import get_password_hash, create_access_token


def test_resolve_project_file_path_valid_file(tmp_path):
    project_id = uuid.uuid4()
    proj_dir = tmp_path / str(project_id)
    proj_dir.mkdir(parents=True)
    target = proj_dir / "subdir" / "app.py"
    target.parent.mkdir(parents=True)
    target.write_text("print('hello')", encoding="utf-8")

    resolved = resolve_project_file_path(
        project_id=project_id,
        relative_filepath="subdir/app.py",
        base_upload_dir=str(tmp_path)
    )
    assert resolved == os.path.realpath(str(target))


def test_resolve_project_file_path_rejects_empty_and_whitespace(tmp_path):
    project_id = uuid.uuid4()
    with pytest.raises(HTTPException) as exc_info:
        resolve_project_file_path(project_id, "", base_upload_dir=str(tmp_path))
    assert exc_info.value.status_code == 400

    with pytest.raises(HTTPException) as exc_info:
        resolve_project_file_path(project_id, "   ", base_upload_dir=str(tmp_path))
    assert exc_info.value.status_code == 400


def test_resolve_project_file_path_rejects_parent_directory_traversal(tmp_path):
    project_id = uuid.uuid4()
    proj_dir = tmp_path / str(project_id)
    proj_dir.mkdir(parents=True)

    secret_file = tmp_path / "secret.txt"
    secret_file.write_text("classified", encoding="utf-8")

    with pytest.raises(HTTPException) as exc_info:
        resolve_project_file_path(
            project_id=project_id,
            relative_filepath="../secret.txt",
            base_upload_dir=str(tmp_path)
        )
    assert exc_info.value.status_code == 403
    assert "Invalid file path or symlink escape" in exc_info.value.detail


def test_resolve_project_file_path_rejects_symlink_outside_project(tmp_path):
    project_id = uuid.uuid4()
    proj_dir = tmp_path / str(project_id)
    proj_dir.mkdir(parents=True)

    outside_target = tmp_path / "outside_target.py"
    outside_target.write_text("outside_content = True", encoding="utf-8")

    symlink_file = proj_dir / "symlink_escape.py"
    try:
        os.symlink(str(outside_target), str(symlink_file))
    except (OSError, NotImplementedError):
        pytest.skip("Symlink creation not supported or restricted on this platform.")

    with pytest.raises(HTTPException) as exc_info:
        resolve_project_file_path(
            project_id=project_id,
            relative_filepath="symlink_escape.py",
            base_upload_dir=str(tmp_path)
        )
    assert exc_info.value.status_code == 403
    assert "Invalid file path or symlink escape" in exc_info.value.detail


def test_resolve_project_file_path_rejects_invalid_project_identifier(tmp_path):
    with pytest.raises(HTTPException) as exc_info:
        resolve_project_file_path(
            project_id="../invalid_proj",
            relative_filepath="app.py",
            base_upload_dir=str(tmp_path)
        )
    assert exc_info.value.status_code == 400


# -------------------------------------------------------------------------
# Integration / Endpoint tests for apply-fix and regenerate-fix containment
# -------------------------------------------------------------------------

@pytest.fixture
def fix_containment_context(db, tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "UPLOAD_DIR", str(tmp_path))

    # Create user matching User model columns
    unique_id = uuid.uuid4().hex[:8]
    user = User(
        username=f"contain_{unique_id}",
        email=f"containment_{unique_id}@example.com",
        hashed_password=get_password_hash("password123"),
        is_active=True
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    token = create_access_token(str(user.id))
    headers = {"Authorization": f"Bearer {token}"}

    # Create project matching Project model columns
    project = Project(
        project_name="Containment Test Project",
        user_id=user.id
    )
    db.add(project)
    db.commit()
    db.refresh(project)

    # Establish legitimate project folder
    proj_dir = tmp_path / str(project.id)
    proj_dir.mkdir(parents=True, exist_ok=True)

    return {
        "user": user,
        "token": token,
        "headers": headers,
        "project": project,
        "proj_dir": proj_dir,
        "upload_dir": tmp_path
    }


def test_apply_and_regenerate_fix_reject_traversal_paths(client, db, fix_containment_context):
    headers = fix_containment_context["headers"]
    project = fix_containment_context["project"]
    upload_dir = fix_containment_context["upload_dir"]

    # Write a sensitive file outside project dir
    sensitive_file = upload_dir / "sensitive.txt"
    sensitive_file.write_text("api_key = 'super_secret'", encoding="utf-8")

    # Create file record with directory traversal filepath
    file_record = File(
        project_id=project.id,
        filename="sensitive.txt",
        filepath="../sensitive.txt",
        size=len("api_key = 'super_secret'")
    )
    db.add(file_record)
    db.commit()
    db.refresh(file_record)

    vuln = Vulnerability(
        file_id=file_record.id,
        line_number=1,
        type="hardcoded_secret",
        severity="HIGH",
        description="Possible hardcoded secret",
        source_tool="ast",
        code_snippet="api_key = 'super_secret'",
        suggested_fix="api_key = os.getenv('API_KEY')",
        auto_fixable=True,
        fixed=False
    )
    db.add(vuln)
    db.commit()
    db.refresh(vuln)

    # 1. Test regenerate-fix rejection
    regen_resp = client.post(f"/api/vulnerabilities/{vuln.id}/regenerate-fix", headers=headers)
    assert regen_resp.status_code == 403
    assert "Invalid file path or symlink escape" in regen_resp.text

    # 2. Test apply-fix rejection
    apply_resp = client.post(f"/api/vulnerabilities/{vuln.id}/apply-fix", headers=headers)
    assert apply_resp.status_code == 403
    assert "Invalid file path or symlink escape" in apply_resp.text

    # 3. Assert file on disk was NOT read into a patch or modified
    assert sensitive_file.read_text(encoding="utf-8") == "api_key = 'super_secret'"
    db.refresh(vuln)
    assert vuln.fixed is False


def test_apply_and_regenerate_fix_reject_symlink_escape(client, db, fix_containment_context):
    headers = fix_containment_context["headers"]
    project = fix_containment_context["project"]
    proj_dir = fix_containment_context["proj_dir"]
    upload_dir = fix_containment_context["upload_dir"]

    # Outside target file
    outside_file = upload_dir / "host_config.py"
    outside_file.write_text("DEBUG = True\nSECRET = 'abc'\n", encoding="utf-8")

    # Symlink inside project dir pointing to outside file
    symlink_path = proj_dir / "linked_config.py"
    try:
        os.symlink(str(outside_file), str(symlink_path))
    except (OSError, NotImplementedError):
        pytest.skip("Symlink creation not supported or restricted on this platform.")

    file_record = File(
        project_id=project.id,
        filename="linked_config.py",
        filepath="linked_config.py",
        size=len("DEBUG = True\nSECRET = 'abc'\n")
    )
    db.add(file_record)
    db.commit()
    db.refresh(file_record)

    vuln = Vulnerability(
        file_id=file_record.id,
        line_number=2,
        type="hardcoded_secret",
        severity="HIGH",
        description="Possible hardcoded secret",
        source_tool="ast",
        code_snippet="SECRET = 'abc'",
        suggested_fix="SECRET = os.getenv('SECRET')",
        auto_fixable=True,
        fixed=False
    )
    db.add(vuln)
    db.commit()
    db.refresh(vuln)

    # 1. Regenerate-fix rejects symlink escape
    regen_resp = client.post(f"/api/vulnerabilities/{vuln.id}/regenerate-fix", headers=headers)
    assert regen_resp.status_code == 403
    assert "Invalid file path or symlink escape" in regen_resp.text

    # 2. Apply-fix rejects symlink escape
    apply_resp = client.post(f"/api/vulnerabilities/{vuln.id}/apply-fix", headers=headers)
    assert apply_resp.status_code == 403
    assert "Invalid file path or symlink escape" in apply_resp.text

    # 3. Assert outside file was untouched
    assert outside_file.read_text(encoding="utf-8") == "DEBUG = True\nSECRET = 'abc'\n"
    db.refresh(vuln)
    assert vuln.fixed is False


def test_apply_fix_legitimate_file_succeeds(client, db, fix_containment_context):
    headers = fix_containment_context["headers"]
    project = fix_containment_context["project"]
    proj_dir = fix_containment_context["proj_dir"]

    # Create legitimate nested source file
    nested_dir = proj_dir / "src" / "utils"
    nested_dir.mkdir(parents=True, exist_ok=True)
    real_file = nested_dir / "db_helper.py"
    original_code = "def query():\n    return 'SELECT * FROM users WHERE id = %s' % user_id\n"
    real_file.write_text(original_code, encoding="utf-8")

    file_record = File(
        project_id=project.id,
        filename="db_helper.py",
        filepath="src/utils/db_helper.py",
        size=len(original_code)
    )
    db.add(file_record)
    db.commit()
    db.refresh(file_record)

    vuln = Vulnerability(
        file_id=file_record.id,
        line_number=2,
        type="sql_injection",
        severity="CRITICAL",
        description="SQL injection vulnerability",
        source_tool="ast",
        code_snippet="'SELECT * FROM users WHERE id = %s' % user_id",
        suggested_fix="'SELECT * FROM users WHERE id = :user_id', {'user_id': user_id}",
        auto_fixable=True,
        fixed=False,
        fix_source="template"
    )
    db.add(vuln)
    db.commit()
    db.refresh(vuln)

    apply_resp = client.post(f"/api/vulnerabilities/{vuln.id}/apply-fix", headers=headers)
    assert apply_resp.status_code == 200
    data = apply_resp.json()
    assert data["apply_status"] == "applied"
    assert data["vulnerability"]["id"] == str(vuln.id)
    assert data["vulnerability"]["fixed"] is True

    # Verify content was updated on disk
    updated_content = real_file.read_text(encoding="utf-8")
    assert "'SELECT * FROM users WHERE id = :user_id', {'user_id': user_id}" in updated_content
    db.refresh(vuln)
    assert vuln.fixed is True
