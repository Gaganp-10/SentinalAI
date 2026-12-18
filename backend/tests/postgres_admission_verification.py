"""
Live PostgreSQL scan-admission concurrency verification suite (AUD7-01).

Executed directly against a live PostgreSQL instance (with ``TESTING`` unset
and ``DATABASE_URL`` pointing to PostgreSQL), e.g. in CI's
``postgres-migration-smoke`` job via:

    python -m backend.tests.postgres_admission_verification

Intentionally does NOT import ``pytest`` so ``backend.database.session`` binds to
PostgreSQL rather than falling back to in-memory SQLite. Fails loudly if
PostgreSQL is not active (never skips).
"""

import concurrent.futures
import socket
import threading
import time
from unittest.mock import patch
from uuid import uuid4

import httpx
import psycopg2
import uvicorn
from sqlalchemy import create_engine, event, text
from sqlalchemy.orm import Session as SASession, sessionmaker

from backend.api.scans import SENTINEL_SCAN_ADMISSION_LOCK_ID, _admit_scan_atomically
from backend.database.migration import init_db_schema_and_migrations
from backend.database.session import Base, SessionLocal, engine
from backend.main import app
from backend.models.models import File as DBFile, Project, ScanHistory, User
from backend.utils.config import settings
from backend.utils.security import create_access_token, get_password_hash


def _get_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _seed_user(db, username: str, email: str, project_name: str):
    u = User(
        id=uuid4(),
        username=username,
        email=email,
        hashed_password=get_password_hash("Password123!"),
        is_active=True,
    )
    db.add(u)
    db.flush()
    p = Project(id=uuid4(), user_id=u.id, project_name=project_name)
    db.add(p)
    db.flush()
    db.add(
        DBFile(
            id=uuid4(),
            project_id=p.id,
            filename="app.py",
            filepath=f"/tmp/{p.id}/app.py",
            size=64,
        )
    )
    db.commit()
    return str(p.id), create_access_token(u.id), p.id


def _count_held_advisory_locks(dsn: str) -> int:
    with psycopg2.connect(dsn) as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND objid = %s",
                (SENTINEL_SCAN_ADMISSION_LOCK_ID,),
            )
            return cur.fetchone()[0]


def run_postgres_admission_verification():
    assert engine.url.drivername.startswith("postgresql"), (
        f"Expected PostgreSQL engine, got {engine.url.drivername}. "
        "Ensure TESTING is unset and DATABASE_URL targets PostgreSQL."
    )
    dsn = engine.url.set(drivername="postgresql").render_as_string(hide_password=False)
    init_db_schema_and_migrations(engine, base=Base)

    setup_db = SessionLocal()
    try:
        setup_db.query(ScanHistory).delete()
        setup_db.query(DBFile).delete()
        setup_db.query(Project).delete()
        setup_db.query(User).delete()
        setup_db.commit()

        p0_str, t0, p0_uuid = _seed_user(setup_db, "pg_adm_u0", "pg_adm_0@example.com", "PGAdmProj0")
        p1_str, t1, p1_uuid = _seed_user(setup_db, "pg_adm_u1", "pg_adm_1@example.com", "PGAdmProj1")
    finally:
        setup_db.close()

    port = _get_free_port()
    server = uvicorn.Server(
        uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning", workers=1)
    )
    srv_thread = threading.Thread(target=server.run, daemon=True)
    srv_thread.start()
    base_url = f"http://127.0.0.1:{port}"

    orig_limit = settings.MAX_CONCURRENT_SCANS
    try:
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            try:
                if httpx.get(f"{base_url}/api/health", timeout=1.0).status_code == 200:
                    break
            except Exception:
                time.sleep(0.05)

        def reset_scans():
            s = SessionLocal()
            try:
                s.query(ScanHistory).delete()
                s.commit()
            finally:
                s.close()

        def count_active() -> int:
            s = SessionLocal()
            try:
                return s.query(ScanHistory).filter(ScanHistory.status.in_(["pending", "running"])).count()
            finally:
                s.close()

        def fire_http(pid: str, tok: str):
            with httpx.Client(timeout=15.0) as c:
                r = c.post(f"{base_url}/api/projects/{pid}/scan", headers={"Authorization": f"Bearer {tok}"})
                return r.status_code, r.text

        # 1. 5 concurrent HTTP requests, limit=2, distinct PostgreSQL connections
        reset_scans()
        settings.MAX_CONCURRENT_SCANS = 2
        barrier1 = threading.Barrier(5, timeout=10.0)
        real_admit = _admit_scan_atomically
        pids_seen = set()
        pids_lock = threading.Lock()

        def admit_1(sess, pid, limit):
            backend_pid = sess.execute(text("SELECT pg_backend_pid()")).scalar()
            with pids_lock:
                pids_seen.add(backend_pid)
            barrier1.wait()
            return real_admit(sess, pid, limit)

        with patch("backend.api.scans._admit_scan_atomically", side_effect=admit_1), \
             patch("backend.api.scans.run_background_scan"):
            with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
                res1 = [f.result(timeout=15.0) for f in [pool.submit(fire_http, p0_str, t0) for _ in range(5)]]

        codes1 = [c for c, _ in res1]
        assert codes1.count(202) == 2 and codes1.count(429) == 3, f"Test 1 failed: {res1}"
        assert count_active() == 2
        assert len(pids_seen) >= 2, f"Expected independent PG connections, saw PIDs {pids_seen}"
        assert _count_held_advisory_locks(dsn) == 0
        print(f"PG Check 1 PASSED: 5 concurrent (limit=2) -> 2x202, 3x429, 2 active rows, {len(pids_seen)} PG PIDs.")

        # 2. 4 concurrent HTTP requests across 2 users, limit=1
        reset_scans()
        settings.MAX_CONCURRENT_SCANS = 1
        barrier2 = threading.Barrier(4, timeout=10.0)

        def admit_2(sess, pid, limit):
            barrier2.wait()
            return real_admit(sess, pid, limit)

        targets2 = [(p0_str, t0), (p1_str, t1), (p0_str, t0), (p1_str, t1)]
        with patch("backend.api.scans._admit_scan_atomically", side_effect=admit_2), \
             patch("backend.api.scans.run_background_scan"):
            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                res2 = [f.result(timeout=15.0) for f in [pool.submit(fire_http, pid, tok) for pid, tok in targets2]]

        codes2 = [c for c, _ in res2]
        assert codes2.count(202) == 1 and codes2.count(429) == 3, f"Test 2 failed: {res2}"
        assert count_active() == 1
        assert _count_held_advisory_locks(dsn) == 0
        print("PG Check 2 PASSED: 4 cross-user concurrent (limit=1) -> 1x202, 3x429, 1 active row.")

        # 3. Completed and failed scans release capacity
        with patch("backend.api.scans.run_background_scan"):
            assert httpx.post(f"{base_url}/api/projects/{p0_str}/scan", headers={"Authorization": f"Bearer {t0}"}).status_code == 429
            s = SessionLocal()
            try:
                row = s.query(ScanHistory).filter(ScanHistory.status.in_(["pending", "running"])).first()
                row.status = "completed"
                s.commit()
            finally:
                s.close()

            r_after_complete = httpx.post(
                f"{base_url}/api/projects/{p1_str}/scan",
                headers={"Authorization": f"Bearer {t1}"},
            )
            assert r_after_complete.status_code == 202
            s = SessionLocal()
            try:
                row2 = s.query(ScanHistory).filter(ScanHistory.status.in_(["pending", "running"])).first()
                row2.status = "failed"
                s.commit()
            finally:
                s.close()

            r_after_fail = httpx.post(
                f"{base_url}/api/projects/{p0_str}/scan",
                headers={"Authorization": f"Bearer {t0}"},
            )
            assert r_after_fail.status_code == 202
        print("PG Check 3 PASSED: completed and failed scans reopen admission capacity.")

        # 4. Insert failure AND commit failure release advisory lock cleanly
        reset_scans()
        settings.MAX_CONCURRENT_SCANS = 1

        def fail_before_insert(mapper, connection, target):
            raise RuntimeError("simulated insert error")

        event.listen(ScanHistory, "before_insert", fail_before_insert)
        try:
            with patch("backend.api.scans.run_background_scan"):
                r_ins = httpx.post(f"{base_url}/api/projects/{p0_str}/scan", headers={"Authorization": f"Bearer {t0}"})
                assert r_ins.status_code == 500
        finally:
            event.remove(ScanHistory, "before_insert", fail_before_insert)
        assert count_active() == 0 and _count_held_advisory_locks(dsn) == 0

        orig_commit = SASession.commit

        def fail_commit(self):
            if any(isinstance(o, ScanHistory) for o in self.new):
                raise RuntimeError("simulated commit error")
            return orig_commit(self)

        with patch.object(SASession, "commit", fail_commit), \
             patch("backend.api.scans.run_background_scan"):
            r_com = httpx.post(f"{base_url}/api/projects/{p0_str}/scan", headers={"Authorization": f"Bearer {t0}"})
            assert r_com.status_code == 500
        assert count_active() == 0 and _count_held_advisory_locks(dsn) == 0

        with patch("backend.api.scans.run_background_scan"):
            r_ok = httpx.post(f"{base_url}/api/projects/{p0_str}/scan", headers={"Authorization": f"Bearer {t0}"})
            assert r_ok.status_code == 202 and count_active() == 1
        print("PG Check 4 PASSED: insert and commit failures release advisory lock and recover.")

        # 5. REPEATABLE READ regression test: prove READ COMMITTED enforcement prevents stale snapshot bypass
        reset_scans()
        settings.MAX_CONCURRENT_SCANS = 1
        rr_engine = create_engine(engine.url, pool_pre_ping=True, isolation_level="REPEATABLE READ")
        try:
            RRSession = sessionmaker(autocommit=False, autoflush=False, bind=rr_engine)

            # Confirm PostgreSQL starts these sessions in REPEATABLE READ
            probe = RRSession()
            try:
                initial_iso = probe.execute(text("SHOW transaction_isolation")).scalar()
                assert initial_iso == "repeatable read", f"Expected repeatable read, got {initial_iso!r}"
            finally:
                probe.close()

            rr_barrier = threading.Barrier(2, timeout=10.0)
            observed_effective_isos = []
            iso_lock = threading.Lock()

            def rr_worker(pid_uuid):
                sess = RRSession()
                try:
                    # Open an implicit REPEATABLE READ transaction before admission (mimics get_current_user/ownership)
                    pre_iso = sess.execute(text("SHOW transaction_isolation")).scalar()
                    assert pre_iso == "repeatable read"
                    rr_barrier.wait()

                    # Spy effective transaction_isolation right when COUNT(*) executes inside _admit_scan_atomically
                    orig_query = sess.query

                    def spy_query(*qargs, **qkwargs):
                        if qargs and qargs[0] is ScanHistory:
                            eff = sess.execute(text("SHOW transaction_isolation")).scalar()
                            with iso_lock:
                                observed_effective_isos.append(eff)
                        return orig_query(*qargs, **qkwargs)

                    sess.query = spy_query
                    scan = _admit_scan_atomically(sess, pid_uuid, 1)
                    return 202, str(scan.id)
                except Exception as exc:
                    return getattr(exc, "status_code", 500), str(exc)
                finally:
                    sess.close()

            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                rr_results = [
                    f.result(timeout=15.0)
                    for f in [pool.submit(rr_worker, p0_uuid), pool.submit(rr_worker, p1_uuid)]
                ]

            rr_codes = [c for c, _ in rr_results]
            assert rr_codes.count(202) == 1 and rr_codes.count(429) == 1, f"REPEATABLE READ bypass! {rr_results}"
            assert count_active() == 1
            assert observed_effective_isos == ["read committed", "read committed"], (
                f"Expected READ COMMITTED inside admission, saw {observed_effective_isos}"
            )
            assert _count_held_advisory_locks(dsn) == 0
            print("PG Check 5 PASSED: REPEATABLE READ contention safely downgraded to READ COMMITTED (1x202, 1x429).")
        finally:
            rr_engine.dispose()

        # 6. Lock timeout contention -> HTTP 503, 0 leaked locks, recovers after holder releases
        reset_scans()
        settings.MAX_CONCURRENT_SCANS = 1
        holder_conn = psycopg2.connect(dsn)
        holder_conn.autocommit = False
        try:
            with holder_conn.cursor() as cur:
                cur.execute("SELECT pg_advisory_xact_lock(%s)", (SENTINEL_SCAN_ADMISSION_LOCK_ID,))
            assert _count_held_advisory_locks(dsn) == 1

            with patch("backend.api.scans.run_background_scan"):
                r_503 = httpx.post(
                    f"{base_url}/api/projects/{p0_str}/scan",
                    headers={"Authorization": f"Bearer {t0}"},
                    timeout=15.0,
                )
            assert r_503.status_code == 503, f"Expected 503 on lock timeout, got {r_503.status_code}: {r_503.text}"
            assert count_active() == 0
        finally:
            holder_conn.rollback()
            holder_conn.close()

        assert _count_held_advisory_locks(dsn) == 0
        with patch("backend.api.scans.run_background_scan"):
            r_recovered = httpx.post(
                f"{base_url}/api/projects/{p0_str}/scan",
                headers={"Authorization": f"Bearer {t0}"},
            )
            assert r_recovered.status_code == 202 and count_active() == 1
        print("PG Check 6 PASSED: PostgreSQL lock timeout returns HTTP 503 with 0 leaked locks and recovers cleanly.")

        # 7. Exact PostgreSQL SQL execution order verification
        reset_scans()
        sql_trace = []

        def trace_sql(conn, cursor, statement, parameters, context, executemany):
            sql_trace.append(statement)

        event.listen(engine, "before_cursor_execute", trace_sql)
        try:
            with patch("backend.api.scans.run_background_scan"):
                r_trace = httpx.post(
                    f"{base_url}/api/projects/{p0_str}/scan",
                    headers={"Authorization": f"Bearer {t0}"},
                )
                assert r_trace.status_code == 202
        finally:
            event.remove(engine, "before_cursor_execute", trace_sql)

        iso_idx = next(i for i, s in enumerate(sql_trace) if "SET TRANSACTION ISOLATION LEVEL READ COMMITTED" in s)
        to_idx = next(i for i, s in enumerate(sql_trace) if i > iso_idx and "lock_timeout" in s)
        lock_idx = next(i for i, s in enumerate(sql_trace) if i > to_idx and "pg_advisory_xact_lock" in s)
        count_idx = next(i for i, s in enumerate(sql_trace) if i > lock_idx and "scan_history" in s and "count" in s.lower())
        insert_idx = next(i for i, s in enumerate(sql_trace) if i > count_idx and "INSERT INTO scan_history" in s)
        assert iso_idx < to_idx < lock_idx < count_idx < insert_idx
        print("PG Check 7 PASSED: Exact PostgreSQL sequence confirmed (ISOLATION -> lock_timeout -> advisory_lock -> COUNT -> INSERT).")
    finally:
        settings.MAX_CONCURRENT_SCANS = orig_limit
        server.should_exit = True
        srv_thread.join(timeout=5.0)


if __name__ == "__main__":
    run_postgres_admission_verification()
