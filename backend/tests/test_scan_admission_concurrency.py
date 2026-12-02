"""
Deterministic concurrency and lifecycle tests for AUD7-01 atomic scan admission.

Note: ``backend/tests/conftest.py`` enforces in-memory SQLite under ``pytest``;
these tests verify the SQLite single-process fallback mutex, cross-user
admission enforcement, lock release on scan completion/failure, transaction
failure recovery, disabled-limit semantics, and PostgreSQL advisory-lock
ordering/rollback behavior.
"""

import concurrent.futures
import threading
from unittest.mock import MagicMock, patch
from uuid import UUID, uuid4

import pytest
from fastapi import BackgroundTasks, HTTPException
from sqlalchemy.exc import OperationalError

from backend.api.scans import (
    SENTINEL_SCAN_ADMISSION_LOCK_ID,
    _admit_scan_atomically,
    trigger_scan,
)
from backend.database.migration import SENTINEL_MIGRATION_LOCK_ID
from backend.database.session import SessionLocal
from backend.models.models import File as DBFile, Project, ScanHistory, User
from backend.utils.config import settings
from backend.utils.security import create_access_token, get_password_hash


def _create_user_with_project(db, username: str, email: str, project_name: str):
    user = User(
        id=uuid4(),
        username=username,
        email=email,
        hashed_password=get_password_hash("Password123!"),
        is_active=True,
    )
    db.add(user)
    db.flush()
    project = Project(id=uuid4(), user_id=user.id, project_name=project_name)
    db.add(project)
    db.flush()
    db.add(
        DBFile(
            id=uuid4(),
            project_id=project.id,
            filename="app.py",
            filepath=f"/tmp/{project.id}/app.py",
            size=64,
        )
    )
    db.commit()
    db.refresh(user)
    db.refresh(project)
    return user, project


@pytest.fixture(autouse=True)
def _restore_concurrency_setting():
    orig = settings.MAX_CONCURRENT_SCANS
    try:
        yield
    finally:
        settings.MAX_CONCURRENT_SCANS = orig


class TestScanAdmissionConcurrency:
    """SQLite fallback and PostgreSQL advisory-lock unit/concurrency verification."""

    def test_sqlite_concurrent_requests_enforce_limit_two(self, db):
        """
        5 concurrent scan admissions under MAX_CONCURRENT_SCANS=2 on SQLite:
        synchronize threads BEFORE lock acquisition; exactly 2 succeed (ScanHistory
        created) and 3 fail with HTTP 429 without exceeding capacity.
        """
        settings.MAX_CONCURRENT_SCANS = 2
        _, proj = _create_user_with_project(db, "conc_u1", "conc_u1@example.com", "ConcProj1")
        proj_id = proj.id

        n_requests = 5
        pre_lock_barrier = threading.Barrier(n_requests, timeout=10.0)

        def worker():
            local_db = SessionLocal()
            try:
                pre_lock_barrier.wait()
                scan = _admit_scan_atomically(local_db, proj_id, settings.MAX_CONCURRENT_SCANS)
                return 202, str(scan.id)
            except HTTPException as exc:
                return exc.status_code, exc.detail
            finally:
                local_db.close()

        with concurrent.futures.ThreadPoolExecutor(max_workers=n_requests) as pool:
            results = [f.result(timeout=15.0) for f in [pool.submit(worker) for _ in range(n_requests)]]

        codes = [c for c, _ in results]
        assert codes.count(202) == 2, f"Expected 2 admitted scans, got {results}"
        assert codes.count(429) == 3, f"Expected 3 rejections, got {results}"

        active_count = (
            db.query(ScanHistory)
            .filter(ScanHistory.status.in_(["pending", "running"]))
            .count()
        )
        assert active_count == 2

    def test_cross_user_concurrent_requests_enforce_limit_one(self, db):
        """
        4 concurrent admission attempts from 2 distinct users' projects with
        MAX_CONCURRENT_SCANS=1 on SQLite: exactly 1 admission and 3 HTTP 429 rejections.
        """
        settings.MAX_CONCURRENT_SCANS = 1
        _, p1 = _create_user_with_project(db, "cross_u1", "cross_u1@example.com", "CrossP1")
        _, p2 = _create_user_with_project(db, "cross_u2", "cross_u2@example.com", "CrossP2")
        targets = [p1.id, p2.id, p1.id, p2.id]

        pre_lock_barrier = threading.Barrier(len(targets), timeout=10.0)

        def worker(pid):
            local_db = SessionLocal()
            try:
                pre_lock_barrier.wait()
                scan = _admit_scan_atomically(local_db, pid, settings.MAX_CONCURRENT_SCANS)
                return 202, str(scan.id)
            except HTTPException as exc:
                return exc.status_code, exc.detail
            finally:
                local_db.close()

        with concurrent.futures.ThreadPoolExecutor(max_workers=len(targets)) as pool:
            results = [
                f.result(timeout=15.0)
                for f in [pool.submit(worker, pid) for pid in targets]
            ]

        codes = [c for c, _ in results]
        assert codes.count(202) == 1, f"Expected 1 admission across users, got {results}"
        assert codes.count(429) == 3, f"Expected 3 rejections across users, got {results}"
        active_count = (
            db.query(ScanHistory)
            .filter(ScanHistory.status.in_(["pending", "running"]))
            .count()
        )
        assert active_count == 1

    def test_lock_released_allows_admission_after_scan_completes_or_fails(self, client, db):
        """
        Fill capacity (1), confirm 429 rejection, mark existing scan terminal
        ('completed' and then 'failed'), and confirm subsequent scans are admitted.
        """
        settings.MAX_CONCURRENT_SCANS = 1
        user, proj = _create_user_with_project(db, "rel_u", "rel_u@example.com", "RelProj")
        headers = {"Authorization": f"Bearer {create_access_token(user.id)}"}

        with patch("backend.api.scans.run_background_scan"):
            r1 = client.post(f"/api/projects/{proj.id}/scan", headers=headers)
            assert r1.status_code == 202
            scan1_id = UUID(r1.json()["id"])

            r_rejected = client.post(f"/api/projects/{proj.id}/scan", headers=headers)
            assert r_rejected.status_code == 429

            s1 = db.query(ScanHistory).filter(ScanHistory.id == scan1_id).first()
            s1.status = "completed"
            db.commit()

            r2 = client.post(f"/api/projects/{proj.id}/scan", headers=headers)
            assert r2.status_code == 202
            scan2_id = UUID(r2.json()["id"])

            r_rejected_again = client.post(f"/api/projects/{proj.id}/scan", headers=headers)
            assert r_rejected_again.status_code == 429

            s2 = db.query(ScanHistory).filter(ScanHistory.id == scan2_id).first()
            s2.status = "failed"
            db.commit()

            r3 = client.post(f"/api/projects/{proj.id}/scan", headers=headers)
            assert r3.status_code == 202

    def test_transaction_failure_releases_lock_and_allows_subsequent_request(self, db):
        """
        Simulate a commit failure inside admission; verify rollback occurs strictly
        AFTER commit failure, no scan is persisted or queued, and a subsequent
        request acquires the lock and succeeds cleanly.
        """
        settings.MAX_CONCURRENT_SCANS = 1
        user, proj = _create_user_with_project(db, "txfail_u", "txfail@example.com", "TxFailProj")

        tx_events = []
        orig_rollback = db.rollback

        def spy_rollback():
            tx_events.append("rollback")
            return orig_rollback()

        def failing_commit():
            tx_events.append("commit_fail")
            raise RuntimeError("simulated commit failure")

        with patch.object(db, "commit", side_effect=failing_commit), \
             patch.object(db, "rollback", side_effect=spy_rollback):
            bg_fail = BackgroundTasks()
            with pytest.raises(RuntimeError, match="simulated commit failure"):
                trigger_scan(proj.id, bg_fail, db=db, current_user=user)
            assert len(bg_fail.tasks) == 0

        assert "commit_fail" in tx_events
        fail_idx = tx_events.index("commit_fail")
        assert tx_events[fail_idx:] == ["commit_fail", "rollback"], (
            f"Expected rollback strictly after commit failure; got event order {tx_events}"
        )
        assert db.query(ScanHistory).count() == 0

        bg_ok = BackgroundTasks()
        res = trigger_scan(proj.id, bg_ok, db=db, current_user=user)
        assert res.status == "pending"
        assert len(bg_ok.tasks) == 1

    def test_disabled_limit_admits_without_lock(self, client, db):
        """When MAX_CONCURRENT_SCANS is None or <= 0, admissions succeed without rejection."""
        user, proj = _create_user_with_project(db, "nolim_u", "nolim@example.com", "NoLimProj")
        headers = {"Authorization": f"Bearer {create_access_token(user.id)}"}
        db.add(ScanHistory(project_id=proj.id, status="running"))
        db.commit()

        for disabled_val in (None, 0, -1):
            settings.MAX_CONCURRENT_SCANS = disabled_val
            with patch("backend.api.scans.run_background_scan"):
                r = client.post(f"/api/projects/{proj.id}/scan", headers=headers)
                assert r.status_code == 202

    def test_postgresql_advisory_lock_order_and_snapshot_reset(self):
        """
        Verify exact PostgreSQL admission ordering:
        1. Dedicated 64-bit lock ID distinct from SENTINEL_MIGRATION_LOCK_ID.
        2. Pre-existing read transaction is rolled back before locking.
        3. SET TRANSACTION ISOLATION LEVEL READ COMMITTED runs as FIRST statement.
        4. SET LOCAL lock_timeout and pg_advisory_xact_lock execute BEFORE COUNT(*) and INSERT.
        """
        assert SENTINEL_SCAN_ADMISSION_LOCK_ID != SENTINEL_MIGRATION_LOCK_ID

        ops = []
        mock_db = MagicMock()
        mock_bind = MagicMock()
        mock_bind.dialect.name = "postgresql"
        mock_db.get_bind.return_value = mock_bind
        mock_db.in_transaction.return_value = True

        mock_db.rollback.side_effect = lambda: ops.append("rollback")

        def record_execute(stmt, params=None):
            sql = str(stmt)
            if "SET TRANSACTION ISOLATION LEVEL READ COMMITTED" in sql:
                assert "SET LOCAL TRANSACTION" not in sql
                ops.append("set_isolation_read_committed")
            elif "lock_timeout" in sql:
                ops.append("set_lock_timeout")
            elif "pg_advisory_xact_lock" in sql:
                ops.append(("advisory_lock", params.get("lock_id") if params else None))
            return MagicMock()

        mock_db.execute.side_effect = record_execute
        mock_db.query.return_value.filter.return_value.count.side_effect = (
            lambda: (ops.append("count_active_scans"), 0)[1]
        )
        mock_db.add.side_effect = lambda obj: ops.append(("add_scan", obj.status))
        mock_db.commit.side_effect = lambda: ops.append("commit")

        scan = _admit_scan_atomically(mock_db, uuid4(), max_concurrent_scans=2)
        assert scan.status == "pending"
        assert ops == [
            "rollback",
            "set_isolation_read_committed",
            "set_lock_timeout",
            ("advisory_lock", SENTINEL_SCAN_ADMISSION_LOCK_ID),
            "count_active_scans",
            ("add_scan", "pending"),
            "commit",
        ]

    def test_postgresql_capacity_exhaustion_rolls_back_after_advisory_lock(self):
        """
        When capacity is exhausted on PostgreSQL, transaction rolls back to release
        pg_advisory_xact_lock before raising HTTP 429, and no row is added/committed.
        """
        ops = []
        mock_db = MagicMock()
        mock_bind = MagicMock()
        mock_bind.dialect.name = "postgresql"
        mock_db.get_bind.return_value = mock_bind
        mock_db.in_transaction.side_effect = [True, True]

        mock_db.rollback.side_effect = lambda: ops.append("rollback")

        def record_execute(stmt, params=None):
            sql = str(stmt)
            if "SET TRANSACTION ISOLATION LEVEL READ COMMITTED" in sql:
                ops.append("set_isolation_read_committed")
            elif "lock_timeout" in sql:
                ops.append("set_lock_timeout")
            elif "pg_advisory_xact_lock" in sql:
                ops.append("advisory_lock")
            return MagicMock()

        mock_db.execute.side_effect = record_execute
        mock_db.query.return_value.filter.return_value.count.side_effect = (
            lambda: (ops.append("count_active_scans"), 2)[1]
        )

        with pytest.raises(HTTPException) as exc:
            _admit_scan_atomically(mock_db, uuid4(), max_concurrent_scans=2)
        assert exc.value.status_code == 429
        mock_db.add.assert_not_called()
        mock_db.commit.assert_not_called()
        assert ops == [
            "rollback",
            "set_isolation_read_committed",
            "set_lock_timeout",
            "advisory_lock",
            "count_active_scans",
            "rollback",
        ]

    def test_postgresql_lock_timeout_55p03_rolls_back_and_raises_503(self):
        """
        PostgreSQL SQLSTATE 55P03 (LockNotAvailable) during advisory lock wait must
        roll back the session and raise HTTP 503 Service Unavailable.
        """
        class LockNotAvailable(Exception):
            pgcode = "55P03"

        events = []
        mock_db = MagicMock()
        mock_bind = MagicMock()
        mock_bind.dialect.name = "postgresql"
        mock_db.get_bind.return_value = mock_bind
        mock_db.in_transaction.return_value = True
        mock_db.rollback.side_effect = lambda: events.append("rollback")

        def exec_side_effect(stmt, params=None):
            if "pg_advisory_xact_lock" in str(stmt):
                events.append("lock_timeout_error")
                raise OperationalError("SELECT pg_advisory_xact_lock", {}, LockNotAvailable("lock timeout"))
            return MagicMock()

        mock_db.execute.side_effect = exec_side_effect

        with pytest.raises(HTTPException) as exc:
            _admit_scan_atomically(mock_db, uuid4(), max_concurrent_scans=2)

        assert exc.value.status_code == 503
        assert events == ["rollback", "lock_timeout_error", "rollback"]

    def test_postgresql_unrelated_operational_error_not_translated_to_503(self):
        """
        Non-55P03 OperationalError (e.g. SQLSTATE 08006 connection error) must roll
        back and propagate as OperationalError rather than being masked as HTTP 503.
        """
        class FakeConnError(Exception):
            pgcode = "08006"

        events = []
        mock_db = MagicMock()
        mock_bind = MagicMock()
        mock_bind.dialect.name = "postgresql"
        mock_db.get_bind.return_value = mock_bind
        mock_db.in_transaction.return_value = True
        mock_db.rollback.side_effect = lambda: events.append("rollback")

        def exec_side_effect(stmt, params=None):
            if "pg_advisory_xact_lock" in str(stmt):
                events.append("db_error")
                raise OperationalError("SELECT pg_advisory_xact_lock", {}, FakeConnError("conn lost"))
            return MagicMock()

        mock_db.execute.side_effect = exec_side_effect

        with pytest.raises(OperationalError):
            _admit_scan_atomically(mock_db, uuid4(), max_concurrent_scans=2)

        assert events == ["rollback", "db_error", "rollback"]
