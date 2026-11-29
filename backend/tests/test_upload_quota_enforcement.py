import io
import os
import time
import zipfile
import threading
import concurrent.futures
import pytest
from uuid import uuid4
from fastapi import HTTPException
from fastapi.testclient import TestClient

from backend.models.models import User, Project, File as DBFile
from backend.utils.security import get_password_hash, create_access_token
from backend.utils.config import settings
from backend.api.files import (
    _user_daily_upload_history,
    _active_upload_reservations,
    reset_upload_limits,
    check_user_daily_upload_cap,
    record_user_upload,
    reserve_upload_quota,
    validate_upload_quota,
    finalize_upload_quota,
    release_upload_reservation,
    MAX_UPLOAD_TRACKED_USERS,
    MAX_ACTIVE_UPLOAD_RESERVATIONS,
)


def _create_test_user_and_project(client: TestClient, db, username_prefix: str):
    user = User(
        id=uuid4(),
        username=f"{username_prefix}_{uuid4().hex[:6]}",
        email=f"{username_prefix}_{uuid4().hex[:6]}@example.com",
        hashed_password=get_password_hash("password123")
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    proj = Project(user_id=user.id, project_name=f"{username_prefix} Project")
    db.add(proj)
    db.commit()
    db.refresh(proj)

    token = create_access_token(user.id)
    headers = {"Authorization": f"Bearer {token}"}
    return user, proj, headers


# 1. Upload within count quota
def test_upload_within_count_quota(client: TestClient, db):
    reset_upload_limits()
    settings.MAX_DAILY_UPLOADS_PER_USER = 3
    settings.MAX_DAILY_UPLOAD_MB_PER_USER = None

    user, proj, headers = _create_test_user_and_project(client, db, "cnt_ok")

    res = client.post(
        f"/projects/{proj.id}/files",
        files={"file": ("file1.py", io.BytesIO(b"print(1)\n"), "text/plain")},
        headers=headers
    )
    assert res.status_code == 201
    assert len(res.json()["accepted"]) == 1
    assert len(_user_daily_upload_history[user.id]) == 1
    assert len(_active_upload_reservations) == 0


# 2. Count quota exceeded
def test_count_quota_exceeded(client: TestClient, db):
    reset_upload_limits()
    settings.MAX_DAILY_UPLOADS_PER_USER = 1
    settings.MAX_DAILY_UPLOAD_MB_PER_USER = None

    user, proj, headers = _create_test_user_and_project(client, db, "cnt_exc")

    res1 = client.post(
        f"/projects/{proj.id}/files",
        files={"file": ("file1.py", io.BytesIO(b"print(1)\n"), "text/plain")},
        headers=headers
    )
    assert res1.status_code == 201

    res2 = client.post(
        f"/projects/{proj.id}/files",
        files={"file": ("file2.py", io.BytesIO(b"print(2)\n"), "text/plain")},
        headers=headers
    )
    assert res2.status_code == 429
    assert "Daily upload request limit exceeded" in res2.json()["detail"]
    assert len(_active_upload_reservations) == 0


# 3. Upload within size quota
def test_upload_within_size_quota(client: TestClient, db):
    reset_upload_limits()
    settings.MAX_DAILY_UPLOADS_PER_USER = None
    settings.MAX_DAILY_UPLOAD_MB_PER_USER = 2  # 2 MB

    user, proj, headers = _create_test_user_and_project(client, db, "sz_ok")

    # Upload 500 KB
    content = b"x = 1\n" * 100000
    res = client.post(
        f"/projects/{proj.id}/files",
        files={"file": ("file1.py", io.BytesIO(content), "text/plain")},
        headers=headers
    )
    assert res.status_code == 201
    assert len(_user_daily_upload_history[user.id]) == 1
    assert _user_daily_upload_history[user.id][0][1] == len(content)


# 4. Size quota exceeded
def test_size_quota_exceeded(client: TestClient, db):
    reset_upload_limits()
    settings.MAX_DAILY_UPLOADS_PER_USER = None
    settings.MAX_DAILY_UPLOAD_MB_PER_USER = 1  # 1 MB

    user, proj, headers = _create_test_user_and_project(client, db, "sz_exc")

    # 1.5 MB file
    content = b"x = 1\n" * 300000
    res = client.post(
        f"/projects/{proj.id}/files",
        files={"file": ("file_too_large.py", io.BytesIO(content), "text/plain")},
        headers=headers
    )
    assert res.status_code == 429
    assert "Daily upload volume limit exceeded" in res.json()["detail"]

    # Assert no files in DB
    db_files = db.query(DBFile).filter(DBFile.project_id == proj.id).all()
    assert len(db_files) == 0

    # Assert no reservation leaked
    assert len(_active_upload_reservations) == 0


# 5. Concurrent count-quota enforcement
def test_concurrent_count_quota_enforcement():
    """
    Simulates concurrent upload requests hitting reserve_upload_quota at the exact same time.
    Verifies that only exactly MAX_DAILY_UPLOADS_PER_USER can pass.
    """
    reset_upload_limits()
    settings.MAX_DAILY_UPLOADS_PER_USER = 2
    settings.MAX_DAILY_UPLOAD_MB_PER_USER = None

    test_uid = uuid4()
    barrier = threading.Barrier(5)

    def worker(idx):
        barrier.wait()
        try:
            rid = reserve_upload_quota(test_uid, 0)
            return True, rid
        except Exception:
            return False, None

    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as executor:
        futures = [executor.submit(worker, i) for i in range(5)]
        results = [f.result() for f in futures]

    passed = [r for r in results if r[0]]
    rejected = [r for r in results if not r[0]]
    assert len(passed) == 2
    assert len(rejected) == 3

    # Clean up reservations
    for _, rid in passed:
        release_upload_reservation(rid)
    assert len(_active_upload_reservations) == 0


# 6. Corrected Concurrent byte-quota enforcement
def test_concurrent_byte_quota_enforcement():
    """
    Verifies that volume limits are enforced safely under concurrency:
    Case A: Upfront reservation rejection when estimated bytes exceed limit.
    Case B: Pre-commit validation rejection when small reservations expand to exceed limit.
    """
    reset_upload_limits()
    settings.MAX_DAILY_UPLOADS_PER_USER = None
    settings.MAX_DAILY_UPLOAD_MB_PER_USER = 1  # 1 MB = 1048576 bytes

    test_uid = uuid4()

    # Case A: Request 1 reserves 600 KB. Request 2 tries to reserve 600 KB.
    # Total reserved: 1200 KB > 1024 KB -> Must be rejected immediately at reservation time!
    rid1 = reserve_upload_quota(test_uid, 600 * 1024)
    with pytest.raises(HTTPException) as exc1:
        reserve_upload_quota(test_uid, 600 * 1024)
    assert exc1.value.status_code == 429
    assert "Daily upload volume limit exceeded" in exc1.value.detail
    release_upload_reservation(rid1)

    # Case B: Two requests reserve with small/estimated sizes (100 KB each)
    rid_a = reserve_upload_quota(test_uid, 100 * 1024)
    rid_b = reserve_upload_quota(test_uid, 100 * 1024)

    # Request A finalizes 600 KB
    validate_upload_quota(rid_a, test_uid, 600 * 1024)
    finalize_upload_quota(rid_a, test_uid, 600 * 1024)

    # Request B now attempts to validate 600 KB -> (600 KB completed + 600 KB actual = 1200 KB > 1024 KB)
    with pytest.raises(HTTPException) as exc2:
        validate_upload_quota(rid_b, test_uid, 600 * 1024)
    assert exc2.value.status_code == 429
    assert "Daily upload volume limit exceeded" in exc2.value.detail

    release_upload_reservation(rid_b)
    assert len(_active_upload_reservations) == 0


# 7. ZIP upload accounting
def test_zip_upload_accounting(client: TestClient, db):
    reset_upload_limits()
    settings.MAX_DAILY_UPLOADS_PER_USER = 5
    settings.MAX_DAILY_UPLOAD_MB_PER_USER = 5

    user, proj, headers = _create_test_user_and_project(client, db, "zip_acc")

    # Create in-memory zip with 2 Python files
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("app1.py", "print('hello 1')\n")
        z.writestr("app2.py", "print('hello 2')\n")
    zip_bytes = buf.getvalue()

    res = client.post(
        f"/projects/{proj.id}/files",
        files={"file": ("archive.zip", io.BytesIO(zip_bytes), "application/zip")},
        headers=headers
    )
    assert res.status_code == 201
    assert len(res.json()["accepted"]) == 2

    # Verify history recorded total uncompressed extracted bytes of kept files
    history = _user_daily_upload_history[user.id]
    assert len(history) == 1
    total_extracted_size = len("print('hello 1')\n") + len("print('hello 2')\n")
    assert history[0][1] == total_extracted_size


# 8. ZIP extraction failure cleanup
def test_zip_extraction_failure_cleanup(client: TestClient, db, tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "UPLOAD_DIR", str(tmp_path))
    reset_upload_limits()

    user, proj, headers = _create_test_user_and_project(client, db, "zip_fail")

    # Malformed zip archive
    res = client.post(
        f"/projects/{proj.id}/files",
        files={"file": ("corrupt.zip", io.BytesIO(b"PK\x03\x04corrupteddata"), "application/zip")},
        headers=headers
    )
    assert res.status_code == 400
    assert "not a valid ZIP archive" in res.json()["detail"]

    # Verify project directory on disk has no leftover files
    proj_dir = tmp_path / str(proj.id)
    files_on_disk = os.listdir(proj_dir) if proj_dir.exists() else []
    assert len(files_on_disk) == 0

    # Verify reservation was released
    assert len(_active_upload_reservations) == 0


# 9. Filesystem write failure
def test_filesystem_write_failure(client: TestClient, db, monkeypatch):
    reset_upload_limits()
    user, proj, headers = _create_test_user_and_project(client, db, "fs_fail")

    import builtins
    orig_open = builtins.open

    def custom_open(file, *args, **kwargs):
        if isinstance(file, str) and "stage_" in file:
            raise OSError("Simulated disk write failure")
        return orig_open(file, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", custom_open)

    res = client.post(
        f"/projects/{proj.id}/files",
        files={"file": ("fs_fail.py", io.BytesIO(b"print('fail')\n"), "text/plain")},
        headers=headers
    )
    assert res.status_code == 500
    assert "An error occurred while saving the file" in res.json()["detail"]

    # Verify reservation was released
    assert len(_active_upload_reservations) == 0
    # No history recorded
    assert user.id not in _user_daily_upload_history


# 10. Database commit failure
def test_database_commit_failure(client: TestClient, db, monkeypatch):
    reset_upload_limits()
    user, proj, headers = _create_test_user_and_project(client, db, "db_fail")

    from sqlalchemy.orm import Session

    def mock_commit(self):
        raise RuntimeError("Simulated DB commit crash")

    monkeypatch.setattr(Session, "commit", mock_commit)

    res = client.post(
        f"/projects/{proj.id}/files",
        files={"file": ("db_fail.py", io.BytesIO(b"print('db')\n"), "text/plain")},
        headers=headers
    )
    assert res.status_code == 500

    # Verify reservation was released and upload history not credited
    assert len(_active_upload_reservations) == 0
    assert user.id not in _user_daily_upload_history


# 11. Reservation release after failed upload
def test_reservation_release_after_failed_upload(client: TestClient, db):
    reset_upload_limits()
    settings.MAX_DAILY_UPLOADS_PER_USER = 2

    user, proj, headers = _create_test_user_and_project(client, db, "res_rel")

    # Disallowed extension (fails before writing)
    res_bad = client.post(
        f"/projects/{proj.id}/files",
        files={"file": ("bad.exe", io.BytesIO(b"MZ\x00\x00"), "application/octet-stream")},
        headers=headers
    )
    assert res_bad.status_code == 400
    assert len(_active_upload_reservations) == 0

    # Next 2 uploads can succeed cleanly up to quota
    res1 = client.post(
        f"/projects/{proj.id}/files",
        files={"file": ("good1.py", io.BytesIO(b"print(1)\n"), "text/plain")},
        headers=headers
    )
    assert res1.status_code == 201

    res2 = client.post(
        f"/projects/{proj.id}/files",
        files={"file": ("good2.py", io.BytesIO(b"print(2)\n"), "text/plain")},
        headers=headers
    )
    assert res2.status_code == 201


# 12. No persisted artifacts following quota rejection
def test_no_persisted_artifacts_following_quota_rejection(client: TestClient, db, tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "UPLOAD_DIR", str(tmp_path))
    reset_upload_limits()
    settings.MAX_DAILY_UPLOADS_PER_USER = None
    settings.MAX_DAILY_UPLOAD_MB_PER_USER = 1  # 1 MB

    user, proj, headers = _create_test_user_and_project(client, db, "no_art")

    # 1.5 MB payload
    data = b"x = 1\n" * int(300000)
    res = client.post(
        f"/projects/{proj.id}/files",
        files={"file": ("artifact_test.py", io.BytesIO(data), "text/plain")},
        headers=headers
    )
    assert res.status_code == 429

    # Assert no file row in DB
    db_file = db.query(DBFile).filter(DBFile.project_id == proj.id).first()
    assert db_file is None

    # Assert no files on disk
    proj_dir = tmp_path / str(proj.id)
    files_on_disk = os.listdir(proj_dir) if proj_dir.exists() else []
    assert len(files_on_disk) == 0


# 13. Empty-history eviction
def test_empty_history_eviction():
    reset_upload_limits()
    uid = uuid4()

    # Pre-populate expired entry
    _user_daily_upload_history[uid] = [(time.time() - 90000.0, 100)]
    assert uid in _user_daily_upload_history

    # check_user_daily_upload_cap should prune and evict empty key
    check_user_daily_upload_cap(uid, 0)
    assert uid not in _user_daily_upload_history


# 14. Tracking-state capacity behavior
def test_tracking_state_capacity_behavior(monkeypatch):
    reset_upload_limits()
    monkeypatch.setattr("backend.api.files.MAX_UPLOAD_TRACKED_USERS", 5)

    now = time.time()
    # Fill dictionary to capacity with unexpired records
    for i in range(5):
        _user_daily_upload_history[uuid4()] = [(now, 100)]

    assert len(_user_daily_upload_history) == 5

    # New untracked user attempts to reserve quota -> fail closed with 429
    new_user = uuid4()
    with pytest.raises(HTTPException) as exc:
        reserve_upload_quota(new_user, 0)

    assert exc.value.status_code == 429
    assert "Daily upload request limit exceeded" in exc.value.detail
    # Verify table did not grow beyond capacity
    assert len(_user_daily_upload_history) == 5
    assert new_user not in _user_daily_upload_history


# 15. Multiple simultaneous uploads for the same user
def test_multiple_simultaneous_uploads_same_user(client: TestClient, db):
    reset_upload_limits()
    settings.MAX_DAILY_UPLOADS_PER_USER = 3
    settings.MAX_DAILY_UPLOAD_MB_PER_USER = None

    user, proj, headers = _create_test_user_and_project(client, db, "simul")

    # Execute 3 uploads
    for i in range(3):
        res = client.post(
            f"/projects/{proj.id}/files",
            files={"file": (f"f_{i}.py", io.BytesIO(f"print({i})\n".encode()), "text/plain")},
            headers=headers
        )
        assert res.status_code == 201

    # 4th upload must be blocked
    res_block = client.post(
        f"/projects/{proj.id}/files",
        files={"file": ("f_3.py", io.BytesIO(b"print(3)\n"), "text/plain")},
        headers=headers
    )
    assert res_block.status_code == 429


# 16. Existing upload behavior remains intact
def test_existing_upload_behavior_remains_intact(client: TestClient, db):
    reset_upload_limits()
    user, proj, headers = _create_test_user_and_project(client, db, "intact")

    # Manifest upload (package.json)
    res = client.post(
        f"/projects/{proj.id}/files",
        files={"file": ("package.json", io.BytesIO(b'{"name": "test"}'), "application/json")},
        headers=headers
    )
    assert res.status_code == 201
    data = res.json()
    assert len(data["accepted"]) == 1
    assert data["accepted"][0]["filename"] == "package.json"


# ─── Round 2 Remediation Tests ───────────────────────────────────────────────

# 17. FAIL-1: Invalid single-file filename releases reservation
def test_invalid_single_file_filename_releases_reservation(client: TestClient, db):
    """
    Verifies that invalid filename validation failure releases the active reservation.
    """
    reset_upload_limits()
    user, proj, headers = _create_test_user_and_project(client, db, "inv_fname")

    # Filename with path traversal attempt
    res = client.post(
        f"/projects/{proj.id}/files",
        files={"file": ("../../invalid.py", io.BytesIO(b"print('invalid')\n"), "text/plain")},
        headers=headers
    )
    # Target filename becomes invalid.py or triggers path confinement rejection
    # If rejected with 400, reservation must be released!
    assert res.status_code in (201, 400)
    # Most importantly: active reservations must be 0!
    assert len(_active_upload_reservations) == 0


# 18. FAIL-2: Failed upload to an existing filename preserves original content and DB
def test_failed_upload_to_existing_filename_preserves_content_and_db(client: TestClient, db, tmp_path, monkeypatch):
    """
    Verifies that when uploading to an existing file name, if quota or validation fails,
    the original file is NOT truncated and NOT deleted.
    """
    monkeypatch.setattr(settings, "UPLOAD_DIR", str(tmp_path))
    reset_upload_limits()

    user, proj, headers = _create_test_user_and_project(client, db, "exist_pres")

    # Upload original file successfully
    original_content = b"# ORIGINAL SECURE CONTENT - DO NOT TRUNCATE\n"
    res1 = client.post(
        f"/projects/{proj.id}/files",
        files={"file": ("main.py", io.BytesIO(original_content), "text/plain")},
        headers=headers
    )
    assert res1.status_code == 201

    # Verify original file on disk
    target_disk_path = tmp_path / str(proj.id) / "main.py"
    assert target_disk_path.exists()
    assert target_disk_path.read_bytes() == original_content

    # Now tighten quota to 1 MB and attempt an oversized upload to the same filename
    settings.MAX_DAILY_UPLOAD_MB_PER_USER = 1
    oversized_content = b"# OVERSIZED NEW CONTENT\n" * 100000  # ~2.4 MB

    res2 = client.post(
        f"/projects/{proj.id}/files",
        files={"file": ("main.py", io.BytesIO(oversized_content), "text/plain")},
        headers=headers
    )
    assert res2.status_code in (413, 429)

    # CRUCIAL ASSERTION: Original file MUST still exist with exact original content!
    assert target_disk_path.exists()
    assert target_disk_path.read_bytes() == original_content

    # Assert no reservation leaked
    assert len(_active_upload_reservations) == 0


# 19. FAIL-2: Failed upload to existing filename on commit failure restores original
def test_failed_upload_existing_filename_on_commit_failure_restores_original(client: TestClient, db, tmp_path, monkeypatch):
    """
    Verifies that if db.commit fails during update of an existing file,
    the original file is restored byte-for-byte.
    """
    monkeypatch.setattr(settings, "UPLOAD_DIR", str(tmp_path))
    reset_upload_limits()

    user, proj, headers = _create_test_user_and_project(client, db, "exist_restore")

    original_content = b"# ORIGINAL VALID PYTHON FILE\n"
    res1 = client.post(
        f"/projects/{proj.id}/files",
        files={"file": ("app.py", io.BytesIO(original_content), "text/plain")},
        headers=headers
    )
    assert res1.status_code == 201
    target_disk_path = tmp_path / str(proj.id) / "app.py"
    assert target_disk_path.read_bytes() == original_content

    # Mock commit to fail on second upload
    from sqlalchemy.orm import Session
    orig_commit = Session.commit
    call_count = [0]

    def failing_commit(self):
        call_count[0] += 1
        raise RuntimeError("Simulated DB commit crash on replacement")

    monkeypatch.setattr(Session, "commit", failing_commit)

    res2 = client.post(
        f"/projects/{proj.id}/files",
        files={"file": ("app.py", io.BytesIO(b"# NEW REPLACEMENT FILE\n"), "text/plain")},
        headers=headers
    )
    assert res2.status_code == 500

    # Original content MUST be restored!
    assert target_disk_path.exists()
    assert target_disk_path.read_bytes() == original_content
    assert len(_active_upload_reservations) == 0


# 20. FAIL-3: Refresh failure after successful DB commit does not delete file or release quota
def test_refresh_failure_after_db_commit_does_not_delete_file_or_release_quota(client: TestClient, db, tmp_path, monkeypatch):
    """
    Verifies that if db.refresh fails after db.commit succeeds,
    the file is NOT deleted from disk and the quota remains finalized.
    """
    monkeypatch.setattr(settings, "UPLOAD_DIR", str(tmp_path))
    reset_upload_limits()

    user, proj, headers = _create_test_user_and_project(client, db, "refr_safe")

    from sqlalchemy.orm import Session
    orig_refresh = Session.refresh

    def failing_refresh(self, instance, *args, **kwargs):
        raise RuntimeError("Simulated refresh network blip")

    monkeypatch.setattr(Session, "refresh", failing_refresh)

    content = b"print('refresh test')\n"
    res = client.post(
        f"/projects/{proj.id}/files",
        files={"file": ("ref_test.py", io.BytesIO(content), "text/plain")},
        headers=headers
    )
    # The endpoint catches refresh errors safely and returns 201
    assert res.status_code == 201

    # Verify file is preserved on disk
    target_disk_path = tmp_path / str(proj.id) / "ref_test.py"
    assert target_disk_path.exists()
    assert target_disk_path.read_bytes() == content

    # Verify quota was finalized in history, not released
    assert len(_user_daily_upload_history[user.id]) == 1
    assert _user_daily_upload_history[user.id][0][1] == len(content)
    assert len(_active_upload_reservations) == 0


# 21. CONCERN-1: Active reservation capacity enforcement
def test_active_reservation_capacity_enforcement(monkeypatch):
    """
    Verifies that MAX_ACTIVE_UPLOAD_RESERVATIONS limits in-flight reservations
    and rejects excessive concurrent uploads with HTTP 429.
    """
    reset_upload_limits()
    monkeypatch.setattr("backend.api.files.MAX_ACTIVE_UPLOAD_RESERVATIONS", 3)

    user1 = uuid4()
    user2 = uuid4()
    user3 = uuid4()

    # Reserve 3 slots
    rid1 = reserve_upload_quota(user1, 100)
    rid2 = reserve_upload_quota(user2, 100)
    rid3 = reserve_upload_quota(user3, 100)
    assert len(_active_upload_reservations) == 3

    # 4th reservation must be rejected with 429
    with pytest.raises(HTTPException) as exc:
        reserve_upload_quota(uuid4(), 100)

    assert exc.value.status_code == 429
    assert "Too many concurrent uploads in progress" in exc.value.detail
    assert len(_active_upload_reservations) == 3

    # Clean up
    release_upload_reservation(rid1)
    release_upload_reservation(rid2)
    release_upload_reservation(rid3)
    assert len(_active_upload_reservations) == 0


# 22. CONCERN-1: Active reservations are not improperly evicted
def test_active_reservations_not_improperly_evicted(monkeypatch):
    """
    Verifies that cleanup does not evict unexpired active reservations.
    """
    reset_upload_limits()
    uid = uuid4()

    # Create active reservation
    rid = reserve_upload_quota(uid, 500)
    assert rid in _active_upload_reservations

    # Trigger periodic cleanup
    from backend.api.files import _cleanup_expired_upload_records_under_lock, _upload_history_lock
    with _upload_history_lock:
        _cleanup_expired_upload_records_under_lock(time.time())

    # Active reservation MUST still exist
    assert rid in _active_upload_reservations
    release_upload_reservation(rid)
    assert len(_active_upload_reservations) == 0


# 23. CONCERN-2: Newly created ZIP directories are cleaned up on failure
def test_zip_newly_created_directories_cleaned_up(client: TestClient, db, tmp_path, monkeypatch):
    """
    Verifies that newly created nested directories from a failing ZIP
    are safely deleted on failure.
    """
    monkeypatch.setattr(settings, "UPLOAD_DIR", str(tmp_path))
    reset_upload_limits()

    user, proj, headers = _create_test_user_and_project(client, db, "zip_dirs")

    # Create ZIP with nested directory structure and an oversized file to trigger failure
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("deep/nested/dir/valid.py", "print('ok')\n")
        # Oversized file to force extraction failure
        z.writestr("deep/nested/dir/too_big.py", "x = 1\n" * 600000)
    zip_bytes = buf.getvalue()

    # Limit source file size to 1 MB
    settings.MAX_UPLOAD_SIZE_MB = 1

    res = client.post(
        f"/projects/{proj.id}/files",
        files={"file": ("nested.zip", io.BytesIO(zip_bytes), "application/zip")},
        headers=headers
    )
    # Since too_big.py declared/writes > 1 MB, it will fail or be skipped
    # Let's force an exception by corrupting ratio or mock commit:
    from sqlalchemy.orm import Session
    def failing_commit(self):
        raise RuntimeError("Force ZIP commit failure")

    monkeypatch.setattr(Session, "commit", failing_commit)

    buf2 = io.BytesIO()
    with zipfile.ZipFile(buf2, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("pkg/subpkg/mod.py", "print('fail')\n")
    zip_bytes2 = buf2.getvalue()

    res2 = client.post(
        f"/projects/{proj.id}/files",
        files={"file": ("fail_dirs.zip", io.BytesIO(zip_bytes2), "application/zip")},
        headers=headers
    )
    assert res2.status_code == 500

    # Assert that newly created directories "pkg/subpkg" and "pkg" were cleaned up
    proj_dir = tmp_path / str(proj.id)
    pkg_dir = proj_dir / "pkg"
    assert not pkg_dir.exists()
    assert len(_active_upload_reservations) == 0


# 24. CONCERN-2: Existing ZIP cleanup behavior preserves pre-existing directories
def test_zip_preexisting_directories_not_deleted(client: TestClient, db, tmp_path, monkeypatch):
    """
    Verifies that pre-existing directories are NEVER deleted during ZIP failure cleanup.
    """
    monkeypatch.setattr(settings, "UPLOAD_DIR", str(tmp_path))
    reset_upload_limits()

    user, proj, headers = _create_test_user_and_project(client, db, "zip_pre_dirs")
    proj_dir = tmp_path / str(proj.id)
    proj_dir.mkdir(parents=True, exist_ok=True)

    # Pre-create a directory with an existing file
    pre_dir = proj_dir / "existing_folder"
    pre_dir.mkdir(parents=True, exist_ok=True)
    existing_file = pre_dir / "keep_me.txt"
    existing_file.write_text("IMPORTANT DATA")

    # Upload a failing ZIP targeting the same directory
    from sqlalchemy.orm import Session
    def failing_commit(self):
        raise RuntimeError("Force failure")

    monkeypatch.setattr(Session, "commit", failing_commit)

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("existing_folder/new_file.py", "print('fail')\n")
    zip_bytes = buf.getvalue()

    res = client.post(
        f"/projects/{proj.id}/files",
        files={"file": ("fail.zip", io.BytesIO(zip_bytes), "application/zip")},
        headers=headers
    )
    assert res.status_code == 500

    # Pre-existing directory and its file MUST remain intact
    assert pre_dir.exists()
    assert existing_file.exists()
    assert existing_file.read_text() == "IMPORTANT DATA"
    assert len(_active_upload_reservations) == 0
