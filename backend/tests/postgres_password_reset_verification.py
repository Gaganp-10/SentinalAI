"""
Live PostgreSQL password-reset token concurrency verification suite.

Executed directly against a live PostgreSQL instance (with ``TESTING`` unset
and ``DATABASE_URL`` pointing to PostgreSQL), e.g. in CI's
``postgres-migration-smoke`` job via:

    python -m backend.tests.postgres_password_reset_verification

Intentionally does NOT import ``pytest`` so ``backend.database.session`` binds to
PostgreSQL rather than falling back to in-memory SQLite. Fails loudly if
PostgreSQL is not active (never skips).
"""

import concurrent.futures
import hashlib
import secrets
import socket
import threading
import time
from datetime import datetime, timedelta
from unittest.mock import patch
from uuid import uuid4

import httpx
import psycopg2
import uvicorn
from sqlalchemy import event, text

import backend.api.auth as auth_mod
from backend.database.migration import init_db_schema_and_migrations
from backend.database.session import Base, SessionLocal, engine
from backend.main import app
from backend.models.models import PasswordResetToken, User
from backend.utils.security import get_password_hash, verify_password


def _get_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _is_claim_update(statement: str) -> bool:
    normalized = " ".join(statement.split()).lower()
    return (
        normalized.startswith("update password_reset_tokens")
        and "returning" in normalized
        and "used_at is null" in normalized
    )


def _is_user_for_update(statement: str) -> bool:
    normalized = " ".join(statement.split()).lower()
    return (
        normalized.startswith("select ")
        and " from users" in normalized
        and "for update" in normalized
    )


def _create_user_and_token(
    username: str,
    email: str,
    initial_password: str,
    expires_delta: timedelta = timedelta(minutes=30),
):
    sess = SessionLocal()
    try:
        user = User(
            id=uuid4(),
            username=username,
            email=email,
            hashed_password=get_password_hash(initial_password),
            is_active=True,
            token_version=1,
        )
        sess.add(user)
        sess.flush()

        raw_token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        now = datetime.utcnow()
        token_row = PasswordResetToken(
            id=uuid4(),
            user_id=user.id,
            token_hash=token_hash,
            created_at=now,
            expires_at=now + expires_delta,
            used_at=None,
        )
        sess.add(token_row)
        sess.commit()
        return user.id, token_row.id, raw_token
    finally:
        sess.close()


def _create_extra_token(user_id, expires_delta: timedelta = timedelta(minutes=30)):
    sess = SessionLocal()
    try:
        raw_token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        now = datetime.utcnow()
        token_row = PasswordResetToken(
            id=uuid4(),
            user_id=user_id,
            token_hash=token_hash,
            created_at=now,
            expires_at=now + expires_delta,
            used_at=None,
        )
        sess.add(token_row)
        sess.commit()
        return token_row.id, raw_token
    finally:
        sess.close()


def _cleanup_test_records(usernames: list[str]):
    sess = SessionLocal()
    try:
        users = sess.query(User).filter(User.username.in_(usernames)).all()
        user_ids = [u.id for u in users]
        if user_ids:
            sess.query(PasswordResetToken).filter(
                PasswordResetToken.user_id.in_(user_ids)
            ).delete(synchronize_session=False)
            sess.query(User).filter(User.id.in_(user_ids)).delete(synchronize_session=False)
        sess.commit()
    finally:
        sess.close()


def run_postgres_password_reset_verification():
    assert engine.url.drivername.startswith("postgresql"), (
        f"Expected PostgreSQL engine, got {engine.url.drivername}. "
        "Ensure TESTING is unset and DATABASE_URL targets PostgreSQL."
    )
    dsn = engine.url.set(drivername="postgresql").render_as_string(hide_password=False)
    init_db_schema_and_migrations(engine, base=Base)

    with psycopg2.connect(dsn) as conn:
        with conn.cursor() as cur:
            cur.execute("SHOW transaction_isolation")
            isolation = cur.fetchone()[0]
            assert isolation == "read committed", f"Expected read committed, got {isolation!r}"

    test_usernames = [
        "pg_reset_u1",
        "pg_reset_u2",
        "pg_reset_u3",
        "pg_reset_u4",
        "pg_reset_u5",
        "pg_reset_u6",
        "pg_reset_u7",
    ]
    _cleanup_test_records(test_usernames)
    auth_mod.reset_auth_rate_limits()

    port = _get_free_port()
    server = uvicorn.Server(
        uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning", workers=1)
    )
    srv_thread = threading.Thread(target=server.run, daemon=True)
    srv_thread.start()
    base_url = f"http://127.0.0.1:{port}"

    try:
        try:
            deadline = time.monotonic() + 10.0
            while time.monotonic() < deadline:
                try:
                    if httpx.get(f"{base_url}/api/health", timeout=1.0).status_code == 200:
                        break
                except Exception:
                    time.sleep(0.05)

            # ------------------------------------------------------------------
            # Check 1: Deterministic mid-transaction overlap + lock contention
            # ------------------------------------------------------------------
            pw_init_1 = "InitialPgPass123!"
            pw_win_1 = "WinningPgPass456!"
            pw_lose_1 = "LosingPgPass789!"

            u1_id, tok1_id, raw_tok1 = _create_user_and_token(
                "pg_reset_u1", "pg_reset_u1@example.com", pw_init_1
            )
            tok1_older_id, _ = _create_extra_token(u1_id)

            login_before = httpx.post(
                f"{base_url}/auth/login",
                json={"username": "pg_reset_u1", "password": pw_init_1},
                timeout=10.0,
            )
            assert login_before.status_code == 200, login_before.text
            pre_jwt = login_before.json()["access_token"]
            assert (
                httpx.get(
                    f"{base_url}/auth/me",
                    headers={"Authorization": f"Bearer {pre_jwt}"},
                    timeout=10.0,
                ).status_code
                == 200
            )

            pids_seen = set()
            pids_lock = threading.Lock()
            claim_seq = 0
            claim_seq_lock = threading.Lock()
            winner_claimed = threading.Event()
            loser_dispatched = threading.Event()
            loser_pid_holder = {}
            loser_blocked_observed = False

            def check1_before_cursor(conn, cursor, statement, parameters, context, executemany):
                nonlocal claim_seq
                if not _is_user_for_update(statement):
                    return
                backend_pid = cursor.connection.info.backend_pid
                with pids_lock:
                    pids_seen.add(backend_pid)
                with claim_seq_lock:
                    claim_seq += 1
                    seq_num = claim_seq
                if seq_num == 2:
                    # Ensure the second transaction hits SELECT ... FOR UPDATE on User ONLY AFTER
                    # the first transaction holds the User lock + claimed the token and is inside get_password_hash.
                    assert winner_claimed.wait(timeout=10.0), "Timed out waiting for winner claim"
                    loser_pid_holder["pid"] = backend_pid
                    loser_dispatched.set()

            orig_hash = auth_mod.get_password_hash

            def check1_hash(password: str) -> str:
                nonlocal loser_blocked_observed
                winner_claimed.set()
                assert loser_dispatched.wait(timeout=10.0), "Timed out waiting for loser claim dispatch"
                loser_pid = loser_pid_holder["pid"]
                # Observe the second PostgreSQL backend actively blocked on the transaction lock.
                wait_deadline = time.monotonic() + 5.0
                with psycopg2.connect(dsn) as mon_conn:
                    with mon_conn.cursor() as cur:
                        while time.monotonic() < wait_deadline:
                            cur.execute(
                                "SELECT wait_event_type, state FROM pg_stat_activity WHERE pid = %s",
                                (loser_pid,),
                            )
                            row = cur.fetchone()
                            if row and row[0] == "Lock" and row[1] == "active":
                                loser_blocked_observed = True
                                break
                            time.sleep(0.02)
                assert loser_blocked_observed, (
                    f"Expected loser PG PID {loser_pid} to block on transaction lock"
                )
                return orig_hash(password)

            def post_reset(raw_tok: str, new_pw: str):
                with httpx.Client(timeout=15.0) as client:
                    resp = client.post(
                        f"{base_url}/auth/reset-password",
                        json={"token": raw_tok, "new_password": new_pw},
                    )
                    return new_pw, resp.status_code, resp.json()

            event.listen(engine, "before_cursor_execute", check1_before_cursor)
            try:
                with patch.object(auth_mod, "get_password_hash", side_effect=check1_hash):
                    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                        f1 = pool.submit(post_reset, raw_tok1, pw_win_1)
                        # Let f1 enter claim_stmt slightly ahead of f2 so seq_num==1 is f1.
                        assert winner_claimed.wait(timeout=5.0)
                        f2 = pool.submit(post_reset, raw_tok1, pw_lose_1)
                        res_1 = f1.result(timeout=15.0)
                        res_2 = f2.result(timeout=15.0)
            finally:
                event.remove(engine, "before_cursor_execute", check1_before_cursor)

            assert len(pids_seen) == 2, f"Expected 2 distinct PostgreSQL backend PIDs, got {pids_seen}"
            assert res_1 == (pw_win_1, 200, {"message": "Password updated. You can now log in."}), res_1
            assert res_2 == (pw_lose_1, 400, {"detail": "This reset link is invalid or has expired."}), res_2

            verify_s = SessionLocal()
            try:
                u1 = verify_s.query(User).filter(User.id == u1_id).first()
                t1 = verify_s.query(PasswordResetToken).filter(PasswordResetToken.id == tok1_id).first()
                t1_old = verify_s.query(PasswordResetToken).filter(PasswordResetToken.id == tok1_older_id).first()
                assert u1.token_version == 2, f"Expected token_version=2, got {u1.token_version}"
                assert t1.used_at is not None, "Primary token must be marked used"
                assert t1_old.used_at is not None, "Other unused tokens for user must be invalidated"
                assert verify_password(pw_win_1, u1.hashed_password)
                assert not verify_password(pw_lose_1, u1.hashed_password)
                assert not verify_password(pw_init_1, u1.hashed_password)
            finally:
                verify_s.close()

            # Previously issued JWT is rejected with 401
            revoked_resp = httpx.get(
                f"{base_url}/auth/me",
                headers={"Authorization": f"Bearer {pre_jwt}"},
                timeout=10.0,
            )
            assert revoked_resp.status_code == 401, revoked_resp.text

            # Sequential second redemption rejected with 400 and token_version remains 2
            seq_resp = httpx.post(
                f"{base_url}/auth/reset-password",
                json={"token": raw_tok1, "new_password": "SequentialRetry999!"},
                timeout=10.0,
            )
            assert seq_resp.status_code == 400
            assert seq_resp.json()["detail"] == "This reset link is invalid or has expired."

            verify_s = SessionLocal()
            try:
                u1_after_seq = verify_s.query(User).filter(User.id == u1_id).first()
                assert u1_after_seq.token_version == 2
            finally:
                verify_s.close()

            # Login succeeds with winning password, fails with losing password
            assert (
                httpx.post(
                    f"{base_url}/auth/login",
                    json={"username": "pg_reset_u1", "password": pw_win_1},
                    timeout=10.0,
                ).status_code
                == 200
            )
            assert (
                httpx.post(
                    f"{base_url}/auth/login",
                    json={"username": "pg_reset_u1", "password": pw_lose_1},
                    timeout=10.0,
                ).status_code
                == 400
            )
            print("PG Reset Check 1 PASSED: Lock contention, single 200 / single 400, token_version==2, JWT revoked, sequential rejected.")

            # ------------------------------------------------------------------
            # Check 2: Barrier-synchronized symmetric concurrent burst (unpatched handler)
            # ------------------------------------------------------------------
            pw_init_2 = "InitialBurst123!"
            pw_a = "BurstPasswordAlpha123!"
            pw_b = "BurstPasswordBeta456!"
            u2_id, tok2_id, raw_tok2 = _create_user_and_token(
                "pg_reset_u2", "pg_reset_u2@example.com", pw_init_2
            )

            burst_barrier = threading.Barrier(2, timeout=10.0)
            burst_pids = set()
            burst_lock = threading.Lock()

            def check2_before_cursor(conn, cursor, statement, parameters, context, executemany):
                if not _is_user_for_update(statement):
                    return
                backend_pid = cursor.connection.info.backend_pid
                with burst_lock:
                    burst_pids.add(backend_pid)
                burst_barrier.wait()

            event.listen(engine, "before_cursor_execute", check2_before_cursor)
            try:
                with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                    fa = pool.submit(post_reset, raw_tok2, pw_a)
                    fb = pool.submit(post_reset, raw_tok2, pw_b)
                    burst_results = [fa.result(timeout=15.0), fb.result(timeout=15.0)]
            finally:
                event.remove(engine, "before_cursor_execute", check2_before_cursor)

            assert len(burst_pids) == 2, f"Expected 2 PostgreSQL connections, got {burst_pids}"
            statuses = sorted(r[1] for r in burst_results)
            assert statuses == [200, 400], f"Expected [200, 400], got {burst_results}"
            winning_pw = next(pw for pw, code, _ in burst_results if code == 200)
            losing_pw = next(pw for pw, code, _ in burst_results if code == 400)

            verify_s = SessionLocal()
            try:
                u2 = verify_s.query(User).filter(User.id == u2_id).first()
                t2 = verify_s.query(PasswordResetToken).filter(PasswordResetToken.id == tok2_id).first()
                assert u2.token_version == 2
                assert t2.used_at is not None
                assert verify_password(winning_pw, u2.hashed_password)
                assert not verify_password(losing_pw, u2.hashed_password)
            finally:
                verify_s.close()
            print("PG Reset Check 2 PASSED: Barrier-synchronized burst produced exactly 1x200 and 1x400 with winning password persisted.")

            # ------------------------------------------------------------------
            # Check 3: Expired token rejection
            # ------------------------------------------------------------------
            pw_init_3 = "InitialExpired123!"
            u3_id, tok3_id, raw_tok3 = _create_user_and_token(
                "pg_reset_u3",
                "pg_reset_u3@example.com",
                pw_init_3,
                expires_delta=timedelta(minutes=-5),
            )
            exp_resp = httpx.post(
                f"{base_url}/auth/reset-password",
                json={"token": raw_tok3, "new_password": "ShouldNotApply123!"},
                timeout=10.0,
            )
            assert exp_resp.status_code == 400
            assert exp_resp.json()["detail"] == "This reset link is invalid or has expired."

            verify_s = SessionLocal()
            try:
                u3 = verify_s.query(User).filter(User.id == u3_id).first()
                t3 = verify_s.query(PasswordResetToken).filter(PasswordResetToken.id == tok3_id).first()
                assert t3.used_at is None
                assert u3.token_version == 1
                assert verify_password(pw_init_3, u3.hashed_password)
            finally:
                verify_s.close()
            print("PG Reset Check 3 PASSED: Expired token rejected with 400 and state untouched.")

            # ------------------------------------------------------------------
            # Check 4: Database failure mid-transaction rolls back claim & password
            # ------------------------------------------------------------------
            pw_init_4 = "InitialRollback123!"
            pw_fail_4 = "FailedUpdatePass123!"
            pw_recover_4 = "RecoveredUpdatePass123!"
            u4_id, tok4_id, raw_tok4 = _create_user_and_token(
                "pg_reset_u4", "pg_reset_u4@example.com", pw_init_4
            )

            fail_state = {"fail_next_user_update": True}

            def inject_db_failure(conn, cursor, statement, parameters, context, executemany):
                normalized = " ".join(statement.split()).lower()
                if fail_state["fail_next_user_update"] and normalized.startswith("update users"):
                    fail_state["fail_next_user_update"] = False
                    raise RuntimeError("Simulated PostgreSQL failure on UPDATE users")

            event.listen(engine, "before_cursor_execute", inject_db_failure)
            try:
                err_resp = httpx.post(
                    f"{base_url}/auth/reset-password",
                    json={"token": raw_tok4, "new_password": pw_fail_4},
                    timeout=10.0,
                )
                assert err_resp.status_code == 500, f"Expected 500 on injected DB failure, got {err_resp.status_code}"
            finally:
                event.remove(engine, "before_cursor_execute", inject_db_failure)

            verify_s = SessionLocal()
            try:
                u4 = verify_s.query(User).filter(User.id == u4_id).first()
                t4 = verify_s.query(PasswordResetToken).filter(PasswordResetToken.id == tok4_id).first()
                assert t4.used_at is None, "Token claim must be rolled back on DB failure"
                assert u4.token_version == 1, "token_version must remain unchanged on DB failure"
                assert verify_password(pw_init_4, u4.hashed_password)
                assert not verify_password(pw_fail_4, u4.hashed_password)
            finally:
                verify_s.close()

            # Token must remain usable after rollback
            recover_resp = httpx.post(
                f"{base_url}/auth/reset-password",
                json={"token": raw_tok4, "new_password": pw_recover_4},
                timeout=10.0,
            )
            assert recover_resp.status_code == 200, recover_resp.text
            verify_s = SessionLocal()
            try:
                u4 = verify_s.query(User).filter(User.id == u4_id).first()
                t4 = verify_s.query(PasswordResetToken).filter(PasswordResetToken.id == tok4_id).first()
                assert t4.used_at is not None
                assert u4.token_version == 2
                assert verify_password(pw_recover_4, u4.hashed_password)
            finally:
                verify_s.close()
            print("PG Reset Check 4 PASSED: Mid-transaction DB failure rolled back token consumption and password state cleanly.")

            # ------------------------------------------------------------------
            # Check 5: SQL statement verification (conditional claim + SQL increment)
            # ------------------------------------------------------------------
            u5_id, _, raw_tok5 = _create_user_and_token(
                "pg_reset_u5", "pg_reset_u5@example.com", "InitialSqlTrace123!"
            )
            sql_trace = []

            def trace_sql(conn, cursor, statement, parameters, context, executemany):
                sql_trace.append(" ".join(statement.split()).lower())

            event.listen(engine, "before_cursor_execute", trace_sql)
            try:
                ok_resp = httpx.post(
                    f"{base_url}/auth/reset-password",
                    json={"token": raw_tok5, "new_password": "FinalSqlTrace456!"},
                    timeout=10.0,
                )
                assert ok_resp.status_code == 200, ok_resp.text
            finally:
                event.remove(engine, "before_cursor_execute", trace_sql)

            lookup_idx = next(
                i
                for i, s in enumerate(sql_trace)
                if s.startswith("select password_reset_tokens.user_id")
            )
            user_lock_idx = next(
                i for i, s in enumerate(sql_trace) if i > lookup_idx and _is_user_for_update(s)
            )
            claim_idx = next(
                i for i, s in enumerate(sql_trace) if i > user_lock_idx and _is_claim_update(s)
            )
            user_upd_idx = next(
                i
                for i, s in enumerate(sql_trace)
                if i > claim_idx and s.startswith("update users") and "token_version=" in s
            )
            assert lookup_idx < user_lock_idx < claim_idx < user_upd_idx
            assert "returning" in sql_trace[claim_idx]
            assert "token_version + " in sql_trace[user_upd_idx] or "users.token_version +" in sql_trace[user_upd_idx], (
                f"Expected SQL-side token_version increment, got: {sql_trace[user_upd_idx]}"
            )
            print("PG Reset Check 5 PASSED: Verified User FOR UPDATE -> conditional UPDATE...RETURNING -> SQL token_version increment.")

            # ------------------------------------------------------------------
            # Check 6: Different-token concurrency for a single user (no deadlock)
            # ------------------------------------------------------------------
            # (a) Deterministic mid-transaction overlap: tokA locks User first,
            #     tokB contends on User FOR UPDATE lock and observes invalidation cleanly (400).
            pw_init_6 = "InitialDiffTok123!"
            pw_win_6 = "DiffTokWinner456!"
            pw_lose_6 = "DiffTokLoser789!"
            u6_id, tok6_a_id, raw_tok6_a = _create_user_and_token(
                "pg_reset_u6", "pg_reset_u6@example.com", pw_init_6
            )
            tok6_b_id, raw_tok6_b = _create_extra_token(u6_id)

            diff_pids = set()
            diff_pids_lock = threading.Lock()
            diff_seq = 0
            diff_seq_lock = threading.Lock()
            diff_winner_claimed = threading.Event()
            diff_loser_dispatched = threading.Event()
            diff_loser_pid = {}
            diff_loser_blocked = False

            def check6_before_cursor(conn, cursor, statement, parameters, context, executemany):
                nonlocal diff_seq
                if not _is_user_for_update(statement):
                    return
                backend_pid = cursor.connection.info.backend_pid
                with diff_pids_lock:
                    diff_pids.add(backend_pid)
                with diff_seq_lock:
                    diff_seq += 1
                    seq_num = diff_seq
                if seq_num == 2:
                    assert diff_winner_claimed.wait(timeout=10.0), "Timed out waiting for winner claim in Check 6"
                    diff_loser_pid["pid"] = backend_pid
                    diff_loser_dispatched.set()

            def check6_hash(password: str) -> str:
                nonlocal diff_loser_blocked
                diff_winner_claimed.set()
                assert diff_loser_dispatched.wait(timeout=10.0), "Timed out waiting for loser dispatch in Check 6"
                loser_pid = diff_loser_pid["pid"]
                wait_deadline = time.monotonic() + 5.0
                with psycopg2.connect(dsn) as mon_conn:
                    with mon_conn.cursor() as cur:
                        while time.monotonic() < wait_deadline:
                            cur.execute(
                                "SELECT wait_event_type, state FROM pg_stat_activity WHERE pid = %s",
                                (loser_pid,),
                            )
                            row = cur.fetchone()
                            if row and row[0] == "Lock" and row[1] == "active":
                                diff_loser_blocked = True
                                break
                            time.sleep(0.02)
                assert diff_loser_blocked, (
                    f"Expected different-token PG PID {loser_pid} to block on User row lock"
                )
                return orig_hash(password)

            event.listen(engine, "before_cursor_execute", check6_before_cursor)
            try:
                with patch.object(auth_mod, "get_password_hash", side_effect=check6_hash):
                    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                        fa = pool.submit(post_reset, raw_tok6_a, pw_win_6)
                        assert diff_winner_claimed.wait(timeout=5.0)
                        fb = pool.submit(post_reset, raw_tok6_b, pw_lose_6)
                        res6_a = fa.result(timeout=15.0)
                        res6_b = fb.result(timeout=15.0)
            finally:
                event.remove(engine, "before_cursor_execute", check6_before_cursor)

            assert len(diff_pids) == 2, f"Expected 2 distinct PG PIDs in Check 6a, got {diff_pids}"
            assert res6_a == (pw_win_6, 200, {"message": "Password updated. You can now log in."}), res6_a
            assert res6_b == (pw_lose_6, 400, {"detail": "This reset link is invalid or has expired."}), res6_b

            verify_s = SessionLocal()
            try:
                u6 = verify_s.query(User).filter(User.id == u6_id).first()
                t6_a = verify_s.query(PasswordResetToken).filter(PasswordResetToken.id == tok6_a_id).first()
                t6_b = verify_s.query(PasswordResetToken).filter(PasswordResetToken.id == tok6_b_id).first()
                assert u6.token_version == 2, f"Expected token_version=2, got {u6.token_version}"
                assert t6_a.used_at is not None and t6_b.used_at is not None
                assert verify_password(pw_win_6, u6.hashed_password)
                assert not verify_password(pw_lose_6, u6.hashed_password)
                assert not verify_password(pw_init_6, u6.hashed_password)
            finally:
                verify_s.close()

            # (b) Symmetric barrier-synchronized unpatched different-token burst
            pw_init_7 = "InitialDiffBurst123!"
            pw7_a = "DiffBurstAlpha123!"
            pw7_b = "DiffBurstBeta456!"
            u7_id, tok7_a_id, raw_tok7_a = _create_user_and_token(
                "pg_reset_u7", "pg_reset_u7@example.com", pw_init_7
            )
            tok7_b_id, raw_tok7_b = _create_extra_token(u7_id)

            diff_burst_barrier = threading.Barrier(2, timeout=10.0)
            diff_burst_pids = set()
            diff_burst_lock = threading.Lock()

            def check6_burst_before_cursor(conn, cursor, statement, parameters, context, executemany):
                if not _is_user_for_update(statement):
                    return
                backend_pid = cursor.connection.info.backend_pid
                with diff_burst_lock:
                    diff_burst_pids.add(backend_pid)
                diff_burst_barrier.wait()

            event.listen(engine, "before_cursor_execute", check6_burst_before_cursor)
            try:
                with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                    f7_a = pool.submit(post_reset, raw_tok7_a, pw7_a)
                    f7_b = pool.submit(post_reset, raw_tok7_b, pw7_b)
                    diff_burst_results = [f7_a.result(timeout=15.0), f7_b.result(timeout=15.0)]
            finally:
                event.remove(engine, "before_cursor_execute", check6_burst_before_cursor)

            assert len(diff_burst_pids) == 2, f"Expected 2 PG PIDs in Check 6b, got {diff_burst_pids}"
            assert sorted(r[1] for r in diff_burst_results) == [200, 400], (
                f"Expected [200, 400] with zero 500s, got {diff_burst_results}"
            )
            win7_pw = next(pw for pw, code, _ in diff_burst_results if code == 200)
            lose7_pw = next(pw for pw, code, _ in diff_burst_results if code == 400)

            verify_s = SessionLocal()
            try:
                u7 = verify_s.query(User).filter(User.id == u7_id).first()
                t7_a = verify_s.query(PasswordResetToken).filter(PasswordResetToken.id == tok7_a_id).first()
                t7_b = verify_s.query(PasswordResetToken).filter(PasswordResetToken.id == tok7_b_id).first()
                assert u7.token_version == 2
                assert t7_a.used_at is not None and t7_b.used_at is not None
                assert verify_password(win7_pw, u7.hashed_password)
                assert not verify_password(lose7_pw, u7.hashed_password)
            finally:
                verify_s.close()
            print("PG Reset Check 6 PASSED: Different-token concurrency serialized on User lock (1x200, 1x400, 0x500, token_version==2, both tokens marked used).")
        finally:
            auth_mod.reset_auth_rate_limits()
            _cleanup_test_records(test_usernames)
    finally:
        server.should_exit = True
        srv_thread.join(timeout=5.0)


if __name__ == "__main__":
    run_postgres_password_reset_verification()
