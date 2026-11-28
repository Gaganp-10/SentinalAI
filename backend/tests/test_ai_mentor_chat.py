import os
import pytest
from backend.models.models import User, Project, File, Vulnerability
from backend.api.auth import create_access_token
from backend.utils.config import settings
import uuid

def create_test_context(db):
    user = User(
        username="mentor_tester",
        email="mentor_test@example.com",
        hashed_password="fakehash"
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    project = Project(
        project_name="Security Test Project",
        user_id=user.id
    )
    db.add(project)
    db.commit()
    db.refresh(project)

    file_obj = File(
        project_id=project.id,
        filename="app.py",
        filepath="app.py",
        size=120
    )
    db.add(file_obj)
    db.commit()
    db.refresh(file_obj)

    vuln = Vulnerability(
        file_id=file_obj.id,
        type="SQL Injection",
        line_number=42,
        severity="high",
        description="User input directly concatenated into SQL statement",
        code_snippet="cursor.execute(f'SELECT * FROM users WHERE name = {user_name}')",
        source_tool="bandit"
    )
    db.add(vuln)
    db.commit()
    db.refresh(vuln)

    token = create_access_token(subject=str(user.id))
    headers = {"Authorization": f"Bearer {token}"}
    return user, vuln, headers

def test_unauthenticated_request_rejected(client):
    res = client.post("/api/ai/ask", json={"question": "What is SQL injection?"})
    assert res.status_code == 401

def test_question_over_2000_chars_rejected(client, db):
    _, _, headers = create_test_context(db)
    long_question = "A" * 2500
    res = client.post("/api/ai/ask", json={"question": long_question}, headers=headers)
    assert res.status_code == 422

def test_general_question_without_vuln_id(client, db):
    _, _, headers = create_test_context(db)
    res = client.post("/api/ai/ask", json={"question": "What is cross-site scripting?"}, headers=headers)
    assert res.status_code == 200
    data = res.json()
    assert "answer" in data
    assert isinstance(data["answer"], str)
    assert len(data["answer"]) > 0
    # Ensure no ugly "None" or empty code block leaks
    assert "None" not in data["answer"]
    assert "```\n\n```" not in data["answer"]

def test_question_with_vuln_id(client, db):
    _, vuln, headers = create_test_context(db)
    res = client.post(
        "/api/ai/ask",
        json={"vuln_id": str(vuln.id), "question": "Why is this finding dangerous?"},
        headers=headers
    )
    assert res.status_code == 200
    data = res.json()
    assert "answer" in data
    assert isinstance(data["answer"], str)
    assert len(data["answer"]) > 0

def test_multiturn_history(client, db):
    _, _, headers = create_test_context(db)
    history = [
        {"role": "user", "content": "What is SQL injection?"},
        {"role": "assistant", "content": "SQL injection occurs when untrusted input is included in SQL queries."},
    ]
    res = client.post(
        "/api/ai/ask",
        json={
            "question": "Can you show me an example in Python?",
            "history": history
        },
        headers=headers
    )
    assert res.status_code == 200
    data = res.json()
    assert "answer" in data
    assert isinstance(data["answer"], str)

def test_vulnerable_dependency_copilot_context(client, db, monkeypatch):
    from unittest.mock import MagicMock
    from backend.api import ai as ai_module

    user, _, headers = create_test_context(db)
    project = db.query(Project).filter(Project.user_id == user.id).first()

    req_file = File(
        project_id=project.id,
        filename="requirements.txt",
        filepath="requirements.txt",
        size=40
    )
    db.add(req_file)
    db.commit()
    db.refresh(req_file)

    dep_vuln = Vulnerability(
        file_id=req_file.id,
        type="vulnerable_dependency",
        line_number=1,
        severity="high",
        description="Package 'requests' version '2.19.0' in requirements.txt has 1 advisory(s). Recommended version: >= 2.32.0",
        code_snippet="requests==2.19.0",
        suggested_fix="Update requests to >= 2.32.0",
        recommendation=(
            "### Vulnerable Dependency: `requests` (PyPI)\n"
            "- **Installed Version**: `2.19.0`\n\n"
            "#### Known Vulnerabilities (1 advisories)\n"
            "- **[GHSA-j8r2-6x86-q33q](https://osv.dev/vulnerability/GHSA-j8r2-6x86-q33q) (CVE-2023-32681)** [medium]: Proxy-Authorization header leak in requests — Fixed in: `2.31.0`\n"
        ),
        source_tool="osv"
    )
    db.add(dep_vuln)
    db.commit()
    db.refresh(dep_vuln)

    mock_provider = MagicMock()
    mock_provider.ask_dependency_question.return_value = "Upgrade requests to 2.31.0 based on GHSA-j8r2-6x86-q33q."
    monkeypatch.setattr(ai_module, "get_ai_provider", lambda: mock_provider)

    res = client.post(
        "/api/ai/ask",
        json={
            "vuln_id": str(dep_vuln.id),
            "question": "How do I upgrade this safely?"
        },
        headers=headers
    )
    assert res.status_code == 200
    # Must route to the strict dependency method, NOT generic ask_question
    mock_provider.ask_dependency_question.assert_called_once()
    mock_provider.ask_question.assert_not_called()

    call_kwargs = mock_provider.ask_dependency_question.call_args[1]
    copilot_context = call_kwargs["dep_context"]
    dep_name = call_kwargs["dep_name"]
    dep_version = call_kwargs["dep_version"]

    # Grounding markers must be present
    assert "=== VERIFIED ADVISORY DATA" in copilot_context
    assert "=== END OF VERIFIED ADVISORY DATA ===" in copilot_context

    # Verified advisory data
    assert "requests==2.19.0" in copilot_context
    assert "GHSA-j8r2-6x86-q33q" in copilot_context
    assert "2.31.0" in copilot_context
    assert ">= 2.32.0" in copilot_context

    # dep_name / dep_version passed explicitly (not buried in context)
    assert dep_name == "requests"
    assert dep_version == "2.19.0"

    # Never sends full manifest
    assert "Vulnerable dependency in `requirements.txt`" in copilot_context


def test_ai_mentor_code_finding_valid_path_reads_source(client, db, monkeypatch, tmp_path):
    from unittest.mock import MagicMock
    from backend.api import ai as ai_module

    monkeypatch.setattr(settings, "UPLOAD_DIR", str(tmp_path))

    user, _, headers = create_test_context(db)
    project = db.query(Project).filter(Project.user_id == user.id).first()

    proj_dir = tmp_path / str(project.id)
    proj_dir.mkdir(parents=True, exist_ok=True)
    nested_dir = proj_dir / "src" / "api"
    nested_dir.mkdir(parents=True, exist_ok=True)
    real_file = nested_dir / "endpoints.py"
    source_content = "def execute_user_query(q):\n    eval(q)\n"
    real_file.write_text(source_content, encoding="utf-8")

    code_file = File(
        project_id=project.id,
        filename="endpoints.py",
        filepath="src/api/endpoints.py",
        size=len(source_content)
    )
    db.add(code_file)
    db.commit()
    db.refresh(code_file)

    code_vuln = Vulnerability(
        file_id=code_file.id,
        type="eval_used",
        line_number=2,
        severity="critical",
        description="Dynamic code execution with eval()",
        code_snippet="eval(q)",
        suggested_fix="ast.literal_eval(q)",
        source_tool="bandit"
    )
    db.add(code_vuln)
    db.commit()
    db.refresh(code_vuln)

    mock_provider = MagicMock()
    mock_provider.ask_question.return_value = "Avoid using eval() on untrusted user input."
    monkeypatch.setattr(ai_module, "get_ai_provider", lambda: mock_provider)

    res = client.post(
        "/api/ai/ask",
        json={
            "vuln_id": str(code_vuln.id),
            "question": "How do I fix this eval vulnerability?"
        },
        headers=headers
    )
    assert res.status_code == 200
    mock_provider.ask_question.assert_called_once()
    call_kwargs = mock_provider.ask_question.call_args[1]
    assert call_kwargs["full_file_source"] == source_content


def test_ai_mentor_rejects_parent_directory_traversal(client, db, monkeypatch, tmp_path):
    from unittest.mock import MagicMock
    from backend.api import ai as ai_module

    monkeypatch.setattr(settings, "UPLOAD_DIR", str(tmp_path))

    user, _, headers = create_test_context(db)
    project = db.query(Project).filter(Project.user_id == user.id).first()

    proj_dir = tmp_path / str(project.id)
    proj_dir.mkdir(parents=True, exist_ok=True)

    # Sensitive host/server file outside project directory
    secret_file = tmp_path / "host_secrets.txt"
    secret_file.write_text("SUPER_SECRET_KEY = 'secret123'\n", encoding="utf-8")

    traversal_file = File(
        project_id=project.id,
        filename="secrets.txt",
        filepath="../host_secrets.txt",
        size=30
    )
    db.add(traversal_file)
    db.commit()
    db.refresh(traversal_file)

    code_vuln = Vulnerability(
        file_id=traversal_file.id,
        type="hardcoded_secret",
        line_number=1,
        severity="high",
        description="Hardcoded secret detected",
        code_snippet="SUPER_SECRET_KEY = 'secret123'",
        suggested_fix="os.getenv('SECRET_KEY')",
        source_tool="ast"
    )
    db.add(code_vuln)
    db.commit()
    db.refresh(code_vuln)

    mock_provider = MagicMock()
    mock_provider.ask_question.return_value = "Never hardcode secrets in source files."
    monkeypatch.setattr(ai_module, "get_ai_provider", lambda: mock_provider)

    res = client.post(
        "/api/ai/ask",
        json={
            "vuln_id": str(code_vuln.id),
            "question": "How should I handle secrets?"
        },
        headers=headers
    )
    assert res.status_code == 200
    mock_provider.ask_question.assert_called_once()
    call_kwargs = mock_provider.ask_question.call_args[1]

    # Critical security assertion: full_file_source must be None; the outside file must NOT be read
    assert call_kwargs["full_file_source"] is None
    # Verify outside file was untouched
    assert secret_file.read_text(encoding="utf-8") == "SUPER_SECRET_KEY = 'secret123'\n"


def test_ai_mentor_rejects_symlink_escape(client, db, monkeypatch, tmp_path):
    from unittest.mock import MagicMock
    from backend.api import ai as ai_module

    monkeypatch.setattr(settings, "UPLOAD_DIR", str(tmp_path))

    user, _, headers = create_test_context(db)
    project = db.query(Project).filter(Project.user_id == user.id).first()

    proj_dir = tmp_path / str(project.id)
    proj_dir.mkdir(parents=True, exist_ok=True)

    # Outside target file
    outside_file = tmp_path / "outside_service.py"
    outside_file.write_text("DATABASE_PASSWORD = 'root'\n", encoding="utf-8")

    # Symlink within project pointing to outside file
    symlink_path = proj_dir / "symlink_service.py"
    try:
        os.symlink(str(outside_file), str(symlink_path))
    except (OSError, NotImplementedError):
        pytest.skip("Symlink creation not supported or restricted on this platform.")

    symlink_file = File(
        project_id=project.id,
        filename="symlink_service.py",
        filepath="symlink_service.py",
        size=26
    )
    db.add(symlink_file)
    db.commit()
    db.refresh(symlink_file)

    code_vuln = Vulnerability(
        file_id=symlink_file.id,
        type="hardcoded_secret",
        line_number=1,
        severity="high",
        description="Hardcoded password",
        code_snippet="DATABASE_PASSWORD = 'root'",
        suggested_fix="os.getenv('DB_PASS')",
        source_tool="ast"
    )
    db.add(code_vuln)
    db.commit()
    db.refresh(code_vuln)

    mock_provider = MagicMock()
    mock_provider.ask_question.return_value = "Use environment variables for passwords."
    monkeypatch.setattr(ai_module, "get_ai_provider", lambda: mock_provider)

    res = client.post(
        "/api/ai/ask",
        json={
            "vuln_id": str(code_vuln.id),
            "question": "How to secure database credentials?"
        },
        headers=headers
    )
    assert res.status_code == 200
    mock_provider.ask_question.assert_called_once()
    call_kwargs = mock_provider.ask_question.call_args[1]

    # Assert symlinked target outside project is NOT read into full_file_source
    assert call_kwargs["full_file_source"] is None
    assert outside_file.read_text(encoding="utf-8") == "DATABASE_PASSWORD = 'root'\n"


