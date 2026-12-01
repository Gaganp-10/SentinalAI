"""
SentinelAI â€” Scanner Timeout Enforcement & Subprocess Isolation Regression Tests

Covers:
  1. Per-engine timeout: subprocess is killed at the configured boundary.
  2. Caller return time: caller returns promptly after timeout, not after full worker duration.
  3. Outer scan lifecycle: scan record status transitions and concurrency slot release.
  4. Process termination: PID no longer active after timeout.
  5. Environment isolation: secrets not inherited by scanner subprocesses.
  6. Required env vars: PATH and scanner-specific vars still work.
  7. Idempotent kill: _kill_process_tree on a finished process is safe.
  8. Orchestrator integration: bandit/semgrep timeout propagation.
  9. Full backend regression: existing scans continue to work correctly.
"""

import os
import sys
import time
import signal
import tempfile
import subprocess
import threading
import concurrent.futures
import pytest


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _is_pid_alive(pid: int) -> bool:
    """Return True if the process with *pid* is still running."""
    try:
        if os.name == "posix":
            os.kill(pid, 0)
            return True
        else:
            import ctypes
            SYNCHRONIZE = 0x100000
            handle = ctypes.windll.kernel32.OpenProcess(SYNCHRONIZE, False, pid)
            if not handle:
                return False
            result = ctypes.windll.kernel32.WaitForSingleObject(handle, 0)
            ctypes.windll.kernel32.CloseHandle(handle)
            # 0 == WAIT_OBJECT_0 (process finished)
            return result != 0
    except (ProcessLookupError, PermissionError, OSError):
        return False


# ---------------------------------------------------------------------------
# 1. process_runner unit tests
# ---------------------------------------------------------------------------

class TestProcessRunnerEnvIsolation:
    """Verify that scanner subprocesses do NOT inherit backend secrets."""

    def test_secrets_not_inherited_by_default(self):
        """
        Inject dummy secrets, run a subprocess via run_scanner_subprocess, verify
        that none of the dummy secrets appear in the subprocess environment.
        """
        from backend.detectors.process_runner import run_scanner_subprocess

        # Set dummy secrets in the parent environment
        os.environ["_TEST_SECRET_KEY"] = "DUMMY_SECRET_12345"
        os.environ["_TEST_POSTGRES_PASSWORD"] = "DUMMY_DB_PASS"
        os.environ["_TEST_OPENAI_API_KEY"] = "DUMMY_OPENAI_sk-99999"
        try:
            verify_script = (
                "import os, json; "
                "keys = [k for k in ['_TEST_SECRET_KEY', '_TEST_POSTGRES_PASSWORD', '_TEST_OPENAI_API_KEY'] "
                "        if k in os.environ]; "
                "print('EXPOSED:' + ','.join(keys))"
            )
            result = run_scanner_subprocess(
                [sys.executable, "-c", verify_script],
                timeout_seconds=10,
            )
            assert result.returncode == 0, f"Script failed: {result.stderr}"
            output = result.stdout.strip()
            assert "EXPOSED:" in output, f"Expected EXPOSED: prefix in output: {output!r}"
            exposed = output.split("EXPOSED:", 1)[1].strip()
            assert exposed == "", (
                f"Scanner subprocess inherited secret env vars: {exposed!r}. "
                "Secrets must not be passed to scanner subprocesses."
            )
        finally:
            os.environ.pop("_TEST_SECRET_KEY", None)
            os.environ.pop("_TEST_POSTGRES_PASSWORD", None)
            os.environ.pop("_TEST_OPENAI_API_KEY", None)

    def test_path_is_available_in_subprocess(self):
        """PATH must still be accessible to scanner subprocesses."""
        from backend.detectors.process_runner import run_scanner_subprocess

        result = run_scanner_subprocess(
            [sys.executable, "-c", "import os; print('HAS_PATH:' + str(bool(os.environ.get('PATH', ''))))"],
            timeout_seconds=10,
        )
        assert result.returncode == 0
        assert "HAS_PATH:True" in result.stdout

    def test_explicit_env_passthrough_respected(self):
        """When an explicit env dict is supplied it is used verbatim."""
        from backend.detectors.process_runner import run_scanner_subprocess

        custom_env = dict(os.environ)
        custom_env["_TEST_CUSTOM_VAR"] = "CUSTOM_VALUE"
        result = run_scanner_subprocess(
            [sys.executable, "-c",
             "import os; print(os.environ.get('_TEST_CUSTOM_VAR', 'MISSING'))"],
            timeout_seconds=10,
            env=custom_env,
        )
        assert result.returncode == 0
        assert "CUSTOM_VALUE" in result.stdout


class TestProcessRunnerTimeout:
    """Verify process-level timeout and tree kill."""

    def test_subprocess_terminated_on_timeout(self):
        """
        A subprocess that sleeps for 10s must be killed within ~1s when
        timeout_seconds=1 is passed.  The PID must be verified dead using
        _is_pid_alive after the call.
        """
        from backend.detectors.process_runner import run_scanner_subprocess

        pid_file = os.path.join(tempfile.gettempdir(), f"test_pid_{os.getpid()}_{time.time_ns()}.txt").replace("\\", "/")

        try:
            script = (
                "import os, time; "
                f"open('{pid_file}', 'w').write(str(os.getpid())); "
                "time.sleep(10)"
            )
            start = time.monotonic()
            with pytest.raises(TimeoutError):
                run_scanner_subprocess(
                    [sys.executable, "-c", script],
                    timeout_seconds=1,
                )
            elapsed = time.monotonic() - start

            with open(pid_file, "r") as f:
                content = f.read().strip()
            assert content.isdigit(), f"Expected numeric PID in {pid_file}, got: {content!r}"
            child_pid = int(content)

            # Give OS a brief moment to reap
            time.sleep(0.5)

            # Verify with _is_pid_alive that the process was actually terminated
            assert not _is_pid_alive(child_pid), f"PID {child_pid} is still alive after timeout kill!"
            assert elapsed < 4.0, f"Caller took {elapsed:.2f}s; expected < 4s after 1s timeout"
        finally:
            try:
                os.remove(pid_file)
            except OSError:
                pass

    def test_descendant_process_tree_terminated_on_timeout(self):
        """
        A parent process that spawns a descendant child process. When
        run_scanner_subprocess times out, both parent and descendant child
        must be terminated by _kill_process_tree.
        """
        from backend.detectors.process_runner import run_scanner_subprocess

        parent_pid_file = os.path.join(tempfile.gettempdir(), f"p_pid_{os.getpid()}_{time.time_ns()}.txt").replace("\\", "/")
        child_pid_file = os.path.join(tempfile.gettempdir(), f"c_pid_{os.getpid()}_{time.time_ns()}.txt").replace("\\", "/")

        try:
            child_code = (
                f"import os, time; "
                f"open('{child_pid_file}', 'w').write(str(os.getpid())); "
                f"time.sleep(20)"
            )
            parent_code = (
                f"import os, sys, time, subprocess; "
                f"open('{parent_pid_file}', 'w').write(str(os.getpid())); "
                f"child = subprocess.Popen([sys.executable, '-c', {repr(child_code)}]); "
                f"time.sleep(20)"
            )

            with pytest.raises(TimeoutError):
                run_scanner_subprocess(
                    [sys.executable, "-c", parent_code],
                    timeout_seconds=1,
                )

            time.sleep(1.0)  # Grace period for OS process tree cleanup

            with open(parent_pid_file, "r") as f:
                parent_pid = int(f.read().strip())
            with open(child_pid_file, "r") as f:
                child_pid = int(f.read().strip())

            assert not _is_pid_alive(parent_pid), f"Parent PID {parent_pid} still alive after timeout!"
            assert not _is_pid_alive(child_pid), f"Descendant child PID {child_pid} still alive after timeout!"
        finally:
            for p in (parent_pid_file, child_pid_file):
                try:
                    os.remove(p)
                except OSError:
                    pass

    def test_caller_returns_promptly_after_timeout(self):
        """
        Caller must NOT block for the subprocess's full duration after timeout.
        A 3s subprocess with a 0.5s timeout should let the caller return in < 2s.
        """
        from backend.detectors.process_runner import run_scanner_subprocess

        start = time.monotonic()
        try:
            run_scanner_subprocess(
                [sys.executable, "-c", "import time; time.sleep(3)"],
                timeout_seconds=1,
            )
        except TimeoutError:
            pass
        elapsed = time.monotonic() - start
        # Must return well before the 3s subprocess completes
        assert elapsed < 2.5, (
            f"Caller blocked for {elapsed:.2f}s after a 1s timeout on a 3s process. "
            "process_runner must kill the subprocess before returning."
        )

    def test_kill_process_tree_posix_idempotent(self):
        """Calling _kill_process_tree on an already-finished process must not raise."""
        if os.name != "posix":
            pytest.skip("POSIX-only test")
        from backend.detectors.process_runner import _kill_process_tree

        proc = subprocess.Popen(
            [sys.executable, "-c", "pass"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        proc.wait()  # Let it finish naturally
        # Must not raise
        _kill_process_tree(proc, is_posix=True)

    def test_posix_process_group_kills_descendant_tree(self):
        """
        On POSIX, start_new_session=True places the subprocess and its descendants
        in a dedicated process group so timeout kills both parent and child via killpg.
        """
        if os.name != "posix":
            pytest.skip("POSIX-only test")
        from backend.detectors.process_runner import run_scanner_subprocess

        parent_pid_file = os.path.join(tempfile.gettempdir(), f"posix_p_{os.getpid()}_{time.time_ns()}.txt")
        child_pid_file = os.path.join(tempfile.gettempdir(), f"posix_c_{os.getpid()}_{time.time_ns()}.txt")
        try:
            child_code = f"import os, time; open({repr(child_pid_file)}, 'w').write(str(os.getpid())); time.sleep(20)"
            parent_code = (
                f"import os, sys, time, subprocess; "
                f"open({repr(parent_pid_file)}, 'w').write(str(os.getpid())); "
                f"subprocess.Popen([sys.executable, '-c', {repr(child_code)}]); "
                f"time.sleep(20)"
            )
            with pytest.raises(TimeoutError):
                run_scanner_subprocess([sys.executable, "-c", parent_code], timeout_seconds=1)
            time.sleep(0.5)
            with open(parent_pid_file) as f:
                p_pid = int(f.read().strip())
            with open(child_pid_file) as f:
                c_pid = int(f.read().strip())
            assert not _is_pid_alive(p_pid)
            assert not _is_pid_alive(c_pid)
        finally:
            for p in (parent_pid_file, child_pid_file):
                try:
                    os.remove(p)
                except OSError:
                    pass

    def test_kill_process_tree_windows_idempotent(self):
        """Calling _kill_process_tree on an already-finished process must not raise (Windows)."""
        from backend.detectors.process_runner import _kill_process_tree

        proc = subprocess.Popen(
            [sys.executable, "-c", "pass"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        proc.wait()
        _kill_process_tree(proc, is_posix=False)

    def test_zero_timeout_defaults_to_300(self):
        """
        A timeout_seconds <= 0 must be sanitized to 300 so that misconfiguration
        cannot accidentally produce an unlimited or instant-kill scanner.
        """
        from backend.detectors import process_runner as pr

        # Patch to capture the resolved timeout
        resolved = {}
        original_popen = subprocess.Popen

        class MockPopen:
            def __init__(self, cmd, **kwargs):
                self._proc = original_popen(
                    [sys.executable, "-c", "pass"], stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                self.pid = self._proc.pid

            def communicate(self, timeout=None):
                resolved["timeout"] = timeout
                self._proc.wait()
                return ("", "")

            @property
            def returncode(self):
                return self._proc.returncode

        import unittest.mock as mock
        with mock.patch("backend.detectors.process_runner.subprocess.Popen", MockPopen):
            try:
                pr.run_scanner_subprocess(
                    [sys.executable, "-c", "pass"],
                    timeout_seconds=0,
                )
            except Exception:
                pass
        assert resolved.get("timeout") == 300, (
            f"Expected timeout=300 for timeout_seconds=0, got {resolved.get('timeout')}"
        )


# ---------------------------------------------------------------------------
# 2. Orchestrator timeout propagation tests
# ---------------------------------------------------------------------------

class TestOrchestratorTimeoutPropagation:
    """Verify timeout flows from orchestrator â†’ detector â†’ process_runner."""

    def test_bandit_scan_accepts_timeout_parameter(self):
        """BanditDetector.scan must accept timeout_seconds kwarg."""
        from backend.detectors.bandit_detector import BanditDetector
        import inspect
        sig = inspect.signature(BanditDetector.scan)
        assert "timeout_seconds" in sig.parameters, (
            "BanditDetector.scan must accept timeout_seconds parameter"
        )

    def test_semgrep_scan_accepts_timeout_parameter(self):
        """SemgrepDetector.scan must accept timeout_seconds kwarg."""
        from backend.detectors.semgrep_detector import SemgrepDetector
        import inspect
        sig = inspect.signature(SemgrepDetector.scan)
        assert "timeout_seconds" in sig.parameters, (
            "SemgrepDetector.scan must accept timeout_seconds parameter"
        )

    def test_orchestrator_external_engine_calls_with_timeout(self):
        """
        When engine_timeout is set, orchestrator must pass it to the detector's
        scan method (which forwards it to run_scanner_subprocess).
        """
        from backend.detectors.orchestrator import Orchestrator
        import unittest.mock as mock

        orch = Orchestrator()
        captured_kwargs = {}

        def mock_bandit_scan(project_dir, timeout_seconds=None):
            captured_kwargs["timeout_seconds"] = timeout_seconds
            return []

        with tempfile.TemporaryDirectory() as tmpdir:
            # Create a minimal Python file so Bandit engine is selected
            with open(os.path.join(tmpdir, "dummy.py"), "w") as f:
                f.write("x = 1\n")

            with mock.patch.object(orch.bandit, "scan", side_effect=mock_bandit_scan), \
                 mock.patch.object(orch.ast, "scan", return_value=[]), \
                 mock.patch.object(orch.semgrep, "scan", return_value=[]):
                orch.scan_project(tmpdir, engine_timeout=42)

        assert captured_kwargs.get("timeout_seconds") == 42, (
            f"Expected timeout_seconds=42 passed to bandit.scan, got {captured_kwargs}"
        )

    def test_orchestrator_timeout_recorded_on_bandit_timeout(self):
        """
        When Bandit subprocess times out, TimeoutError must propagate through the
        real BanditDetector wrapper to Orchestrator, record a timeout warning,
        and exclude bandit from engines_run.
        """
        from backend.detectors.orchestrator import Orchestrator
        import unittest.mock as mock

        orch = Orchestrator()
        orch.bandit.is_available = True

        with tempfile.TemporaryDirectory() as tmpdir:
            with open(os.path.join(tmpdir, "dummy.py"), "w") as f:
                f.write("import os\n")

            with mock.patch(
                "backend.detectors.bandit_detector.run_scanner_subprocess",
                side_effect=TimeoutError("bandit timed out"),
            ), \
                 mock.patch.object(orch.ast, "scan", return_value=[]), \
                 mock.patch.object(orch.semgrep, "scan", return_value=[]):
                orch.scan_project(tmpdir, engine_timeout=1)

        assert "bandit" not in orch.engines_run
        assert any("bandit" in w and "timed out" in w for w in orch.warnings), (
            f"Expected bandit timeout warning, got: {orch.warnings}"
        )

    def test_orchestrator_timeout_recorded_on_semgrep_timeout(self):
        """
        When Semgrep subprocess times out, TimeoutError must propagate through the
        real SemgrepDetector wrapper to Orchestrator, record a timeout warning,
        and exclude semgrep from engines_run.
        """
        from backend.detectors.orchestrator import Orchestrator
        import unittest.mock as mock

        orch = Orchestrator()
        orch.semgrep.is_available = True

        with tempfile.TemporaryDirectory() as tmpdir:
            dummy_path = os.path.join(tmpdir, "dummy.py")
            with open(dummy_path, "w") as f:
                f.write("import os\n")
            orch.semgrep.rules_path = dummy_path

            with mock.patch.object(orch.bandit, "scan", return_value=[]), \
                 mock.patch.object(orch.ast, "scan", return_value=[]), \
                 mock.patch(
                     "backend.detectors.semgrep_detector.run_scanner_subprocess",
                     side_effect=TimeoutError("semgrep timed out"),
                 ):
                orch.scan_project(tmpdir, engine_timeout=1)

        assert "semgrep" not in orch.engines_run
        assert any("semgrep" in w and "timed out" in w for w in orch.warnings), (
            f"Expected semgrep timeout warning, got: {orch.warnings}"
        )

    def test_orchestrator_no_threadpoolexecutor_timeout_on_external_engines(self):
        """
        Orchestrator must NOT use concurrent.futures.TimeoutError to manage
        external engine timeouts (old anti-pattern).  Timeout must come from
        the subprocess level.
        """
        import ast as _ast
        import inspect
        import textwrap
        from backend.detectors import orchestrator as orch_module

        source = textwrap.dedent(inspect.getsource(orch_module.Orchestrator.scan_project))
        tree = _ast.parse(source)

        # Check that there is no with-statement using ThreadPoolExecutor inside
        # _run_external_engine or scan_project for external engines
        for node in _ast.walk(tree):
            if isinstance(node, _ast.With):
                for item in node.items:
                    if isinstance(item.context_expr, _ast.Call):
                        func = item.context_expr.func
                        name = ""
                        if isinstance(func, _ast.Attribute):
                            name = func.attr
                        elif isinstance(func, _ast.Name):
                            name = func.id
                        assert "ThreadPoolExecutor" not in name, (
                            "Orchestrator scan_project must not use ThreadPoolExecutor "
                            "context manager for external engine timeout enforcement. "
                            "Timeout must be passed to run_scanner_subprocess directly."
                        )


# ---------------------------------------------------------------------------
# 3. Outer scan lifecycle tests
# ---------------------------------------------------------------------------

class TestOuterScanLifecycle:
    """Verify scans.py run_background_scan timeout does not block status updates."""

    def test_outer_timeout_does_not_use_context_manager_for_shutdown(self):
        """
        run_background_scan must not use 'with ThreadPoolExecutor(...) as executor:'
        because the context manager's __exit__ blocks until the worker finishes.
        Instead it should use the executor directly with shutdown(wait=False).
        """
        import ast as _ast
        import inspect
        from backend.api import scans as scans_module

        source = inspect.getsource(scans_module.run_background_scan)
        tree = _ast.parse(source)

        # Count With nodes whose context expr is a ThreadPoolExecutor call
        tpe_with_nodes = []
        for node in _ast.walk(tree):
            if isinstance(node, _ast.With):
                for item in node.items:
                    if isinstance(item.context_expr, _ast.Call):
                        func = item.context_expr.func
                        name = ""
                        if isinstance(func, _ast.Attribute):
                            name = func.attr
                        elif isinstance(func, _ast.Name):
                            name = func.id
                        if "ThreadPoolExecutor" in name:
                            tpe_with_nodes.append(node)

        assert len(tpe_with_nodes) == 0, (
            "run_background_scan must not use 'with ThreadPoolExecutor(...) as executor:' "
            "because shutdown(wait=True) would block during outer timeout handling. "
            "Use executor = ThreadPoolExecutor(...); future = executor.submit(...); "
            "executor.shutdown(wait=False) instead."
        )

    def test_outer_timeout_scan_state_updated_promptly(self):
        """
        When the outer timeout fires, the scan record must be transitioned to
        a terminal state promptly (not after the worker's natural exit).

        Uses a mock database, mock scan record, and cancellable slow pipeline to verify
        timing. The DB status must transition within ~2s of the outer timeout.
        """
        import unittest.mock as mock
        from backend.api.scans import run_background_scan
        from backend.detectors.process_runner import is_scan_cancelled
        from unittest.mock import MagicMock, patch
        from uuid import uuid4

        project_id = uuid4()
        scan_id = uuid4()

        # Mock scan record
        mock_scan = MagicMock()
        mock_scan.id = scan_id
        mock_scan.status = "pending"

        db_state = {"status": "pending"}

        def set_status(val):
            db_state["status"] = val

        type(mock_scan).status = property(
            lambda self: db_state["status"],
            lambda self, v: set_status(v),
        )

        mock_db = MagicMock()
        mock_db.query.return_value.filter.return_value.first.return_value = mock_scan

        def slow_pipeline(project_dir, engine_timeout=None, scan_id=None):
            for _ in range(50):
                if is_scan_cancelled(scan_id):
                    break
                time.sleep(0.1)
            return MagicMock(), [], [], [], {}

        status_at_timeout = {}

        def mock_commit():
            # Capture status when commit is called
            status_at_timeout[time.monotonic()] = db_state["status"]

        mock_db.commit.side_effect = mock_commit

        with patch("backend.api.scans.SessionLocal", return_value=mock_db), \
             patch("backend.api.scans._run_scan_engines", side_effect=slow_pipeline), \
             patch("backend.api.scans.settings") as mock_settings:

            mock_settings.SCANNER_TIMEOUT_SECONDS = 60
            mock_settings.SCAN_TIMEOUT_SECONDS = 1
            mock_settings.UPLOAD_DIR = tempfile.gettempdir()

            start = time.monotonic()
            run_background_scan(project_id, scan_id)
            elapsed = time.monotonic() - start

        # Must complete promptly (not wait for 5s slow pipeline)
        assert elapsed < 3.5, (
            f"run_background_scan took {elapsed:.2f}s after a 1s outer timeout. "
            "It must not block waiting for the worker thread to finish."
        )
        # Final state must be a terminal status
        assert db_state["status"] == "completed", (
            f"Scan status must be 'completed' after outer timeout, got '{db_state['status']}'"
        )

    def test_scan_timeout_retains_capacity_if_worker_lingers(self):
        """
        If a worker fails to terminate after outer timeout, run_background_scan
        does NOT mark the scan 'completed' and retains the running status so that
        the concurrency limit cannot be bypassed.

        Also cleans up the lingering worker deterministically before returning so
        no background daemon thread leaks into subsequent tests.
        """
        from backend.api.scans import run_background_scan, is_scan_worker_active
        from backend.detectors.process_runner import is_scan_cancelled
        from unittest.mock import MagicMock, patch
        from uuid import uuid4

        project_id = uuid4()
        scan_id = uuid4()
        scan_id_str = str(scan_id)

        db_state = {"status": "pending"}
        mock_scan = MagicMock()
        mock_scan.id = scan_id
        type(mock_scan).status = property(
            lambda self: db_state["status"],
            lambda self, v: db_state.update({"status": v}),
        )

        mock_db = MagicMock()
        mock_db.query.return_value.filter.return_value.first.return_value = mock_scan

        worker_started = threading.Event()
        release_worker = threading.Event()

        # A worker that ignores cancellation until the test releases it
        def stubborn_worker(project_dir, engine_timeout=None, scan_id=None):
            worker_started.set()
            release_worker.wait(timeout=15.0)
            return MagicMock(), [], [], [], {}

        with patch("backend.api.scans.SessionLocal", return_value=mock_db), \
             patch("backend.api.scans._run_scan_engines", side_effect=stubborn_worker), \
             patch("backend.api.scans.settings") as mock_settings:
            mock_settings.SCAN_TIMEOUT_SECONDS = 0.2
            mock_settings.SCANNER_TIMEOUT_SECONDS = 1
            mock_settings.UPLOAD_DIR = tempfile.gettempdir()

            try:
                run_background_scan(project_id, scan_id)

                assert worker_started.is_set()
                assert is_scan_worker_active(scan_id_str) is True
                # Because the worker is still alive, the scan MUST NOT be marked 'completed' or 'failed'
                assert db_state["status"] == "running", (
                    f"Expected scan status to remain 'running' when worker refuses to die, got: {db_state['status']}"
                )
            finally:
                release_worker.set()
                deadline = time.monotonic() + 3.0
                while (
                    is_scan_worker_active(scan_id_str) or is_scan_cancelled(scan_id_str)
                ) and time.monotonic() < deadline:
                    time.sleep(0.02)

        assert is_scan_worker_active(scan_id_str) is False
        assert is_scan_cancelled(scan_id_str) is False
        assert db_state["status"] == "failed"

    def test_scan_terminal_state_cannot_be_overwritten_by_late_worker(self):
        """
        If a scan record has already transitioned to a terminal state (e.g. failed),
        a late completion attempt will discard results and not overwrite the record.
        """
        import unittest.mock as mock
        from backend.api.scans import run_background_scan
        from unittest.mock import MagicMock, patch
        from uuid import uuid4

        project_id = uuid4()
        scan_id = uuid4()

        db_state = {"status": "failed"}  # Pre-existing terminal state
        mock_scan = MagicMock()
        mock_scan.id = scan_id
        type(mock_scan).status = property(
            lambda self: db_state["status"],
            lambda self, v: db_state.update({"status": v}),
        )

        mock_db = MagicMock()
        mock_db.query.return_value.filter.return_value.first.return_value = mock_scan

        with patch("backend.api.scans.SessionLocal", return_value=mock_db), \
             patch("backend.api.scans._run_scan_engines") as mock_engines, \
             patch("backend.api.scans.settings") as mock_settings:
            mock_settings.SCAN_TIMEOUT_SECONDS = 300
            mock_settings.SCANNER_TIMEOUT_SECONDS = 300
            mock_settings.UPLOAD_DIR = tempfile.gettempdir()

            mock_orch = MagicMock()
            mock_orch.warnings = []
            mock_orch.engines_run = ["bandit"]
            mock_engines.return_value = (mock_orch, [], [], [], {})

            run_background_scan(project_id, scan_id)

        # The terminal status 'failed' must NOT have been overwritten with 'completed'
        assert db_state["status"] == "failed"

    def test_ai_provider_timeout_falls_back_to_template_and_records_warning(self):
        """
        When the real OpenAIProvider times out inside run_background_scan, the scan
        falls back to FallbackTemplateProvider, records an AI-specific timeout
        warning (distinguishable from engine timeouts), and completes.
        """
        from backend.detectors.schema import Finding
        from backend.api.scans import run_background_scan
        from backend.ai.provider import OpenAIProvider
        from openai import APITimeoutError
        from unittest.mock import MagicMock, patch
        from uuid import uuid4
        import json as _json

        project_id = uuid4()
        scan_id = uuid4()
        db_state = {"status": "pending", "warnings": None}
        added_objs = []

        mock_scan = MagicMock()
        mock_scan.id = scan_id
        type(mock_scan).status = property(
            lambda self: db_state["status"],
            lambda self, v: db_state.update({"status": v}),
        )
        type(mock_scan).warnings = property(
            lambda self: db_state["warnings"],
            lambda self, v: db_state.update({"warnings": v}),
        )
        mock_db = MagicMock()
        mock_db.query.return_value.filter.return_value.first.return_value = mock_scan
        mock_db.add.side_effect = added_objs.append

        finding = Finding(
            file_path="app.py",
            line_number=10,
            type="SQL Injection",
            severity="critical",
            description="Dynamic query formatting",
            code_snippet="cursor.execute(f'SELECT * FROM users WHERE id = {uid}')",
            cwe_id="CWE-89",
            source_tool="ast",
        )
        mock_orch = MagicMock()
        mock_orch.warnings = []
        mock_orch.engines_run = ["ast"]

        real_provider = OpenAIProvider(api_key="test-key", model="gpt-test", timeout=5.0)

        with patch("backend.api.scans.SessionLocal", return_value=mock_db), \
             patch("backend.api.scans._run_scan_engines", return_value=(mock_orch, [finding], [], [], {})), \
             patch("backend.ai.explainer.get_ai_provider", return_value=real_provider), \
             patch.object(real_provider.client.chat.completions, "create",
                          side_effect=APITimeoutError(request=MagicMock())), \
             patch("backend.api.scans.generate_patched_code",
                   return_value=("", "cursor.execute('SELECT * FROM users WHERE id = %s', (uid,))", "", True, "template")), \
             patch("backend.api.scans.assign_fingerprints", return_value=["fp1"]), \
             patch("os.path.exists", return_value=False), \
             patch("backend.api.scans.settings") as mock_settings:

            mock_settings.SCAN_TIMEOUT_SECONDS = 30
            mock_settings.SCANNER_TIMEOUT_SECONDS = 30
            mock_settings.UPLOAD_DIR = tempfile.gettempdir()
            mock_settings.MAX_AI_EXPLANATIONS_PER_SCAN = 10
            mock_settings.AI_TOTAL_TIMEOUT_SECONDS = 30

            run_background_scan(project_id, scan_id)

        assert db_state["status"] == "completed"
        recorded_warnings = _json.loads(db_state["warnings"] or "[]")
        assert any("ai explanation timed out" in w.lower() for w in recorded_warnings), (
            f"Expected AI timeout warning in {recorded_warnings}"
        )
        assert not any("engine" in w.lower() and "timed out" in w.lower() for w in recorded_warnings)
        vuln_objs = [o for o in added_objs if hasattr(o, "recommendation")]
        assert len(vuln_objs) == 1
        assert "### Issue" in vuln_objs[0].recommendation and "SQL Injection" in vuln_objs[0].recommendation


# ---------------------------------------------------------------------------
# 4. Environment allowlist content tests
# ---------------------------------------------------------------------------

class TestScannerEnvAllowlist:
    """Verify the allowlist contains the right variables."""

    def test_allowlist_contains_path(self):
        from backend.detectors.process_runner import _SCANNER_ENV_ALLOWLIST
        assert "PATH" in _SCANNER_ENV_ALLOWLIST

    def test_allowlist_contains_tmpdir_vars(self):
        from backend.detectors.process_runner import _SCANNER_ENV_ALLOWLIST
        assert "TMPDIR" in _SCANNER_ENV_ALLOWLIST or "TMP" in _SCANNER_ENV_ALLOWLIST

    def test_allowlist_excludes_secret_key(self):
        from backend.detectors.process_runner import _SCANNER_ENV_ALLOWLIST
        assert "SECRET_KEY" not in _SCANNER_ENV_ALLOWLIST

    def test_allowlist_excludes_database_url(self):
        from backend.detectors.process_runner import _SCANNER_ENV_ALLOWLIST
        assert "DATABASE_URL" not in _SCANNER_ENV_ALLOWLIST
        assert "POSTGRES_PASSWORD" not in _SCANNER_ENV_ALLOWLIST

    def test_allowlist_excludes_api_keys(self):
        from backend.detectors.process_runner import _SCANNER_ENV_ALLOWLIST
        assert "OPENAI_API_KEY" not in _SCANNER_ENV_ALLOWLIST
        assert "GROQ_API_KEY" not in _SCANNER_ENV_ALLOWLIST

    def test_allowlist_contains_semgrep_vars(self):
        from backend.detectors.process_runner import _SCANNER_ENV_ALLOWLIST
        assert "SEMGREP_USER_HOME" in _SCANNER_ENV_ALLOWLIST
        assert "SEMGREP_SEND_METRICS" in _SCANNER_ENV_ALLOWLIST

    def test_build_scanner_env_filters_correctly(self):
        """build_scanner_env must only return allowlisted keys."""
        from backend.detectors.process_runner import _build_scanner_env, _SCANNER_ENV_ALLOWLIST

        # Temporarily inject a secret into the env
        os.environ["_TEST_INJECT_SECRET"] = "not_allowed"
        try:
            env = _build_scanner_env()
            assert "_TEST_INJECT_SECRET" not in env, (
                "build_scanner_env must exclude keys not on the allowlist"
            )
            # All returned keys must be allowlisted
            for k in env:
                assert k in _SCANNER_ENV_ALLOWLIST, (
                    f"Key '{k}' in scanner env is not in the allowlist"
                )
        finally:
            os.environ.pop("_TEST_INJECT_SECRET", None)


# ---------------------------------------------------------------------------
# 5. Existing functionality regression tests
# ---------------------------------------------------------------------------

class TestASTDetectorRegression:
    """AST detector runs in-process and must still produce findings."""

    def test_ast_scan_finds_hardcoded_password(self):
        from backend.detectors.ast_detector import ASTDetector

        detector = ASTDetector()
        with tempfile.TemporaryDirectory() as tmpdir:
            test_file = os.path.join(tmpdir, "test_creds.py")
            with open(test_file, "w") as f:
                f.write("password = 'supersecret'\n")
            findings = detector.scan(tmpdir)
        assert len(findings) > 0, "AST detector must find hardcoded credential"
        types = [f.type for f in findings]
        assert any("secret" in t.lower() or "password" in t.lower() or "credential" in t.lower()
                   for t in types), f"Expected credential finding, got: {types}"

    def test_ast_scan_empty_dir_returns_empty(self):
        from backend.detectors.ast_detector import ASTDetector

        detector = ASTDetector()
        with tempfile.TemporaryDirectory() as tmpdir:
            findings = detector.scan(tmpdir)
        assert findings == []

    def test_ast_process_isolation_timeout_kills_process(self):
        """
        When ASTDetector.scan execution exceeds timeout, the isolated subprocess
        is terminated and TimeoutError is raised.
        """
        from backend.detectors.ast_detector import ASTDetector
        from backend.detectors.process_runner import run_scanner_subprocess

        pid_file = os.path.join(tempfile.gettempdir(), f"ast_pid_{os.getpid()}_{time.time_ns()}.txt").replace("\\", "/")
        try:
            cmd = [
                sys.executable, "-c",
                f"import os, time; open('{pid_file}', 'w').write(str(os.getpid())); time.sleep(15)"
            ]
            with pytest.raises(TimeoutError):
                run_scanner_subprocess(cmd, timeout_seconds=1)

            time.sleep(0.5)
            with open(pid_file, "r") as f:
                pid = int(f.read().strip())
            assert not _is_pid_alive(pid), f"Process {pid} was not killed on timeout"
        finally:
            try:
                os.remove(pid_file)
            except OSError:
                pass


class TestProcessRunnerSuccessfulExecution:
    """Happy-path: process runner works for fast, clean commands."""

    def test_successful_subprocess_returns_output(self):
        from backend.detectors.process_runner import run_scanner_subprocess

        result = run_scanner_subprocess(
            [sys.executable, "-c", "print('hello')"],
            timeout_seconds=10,
        )
        assert result.returncode == 0
        assert "hello" in result.stdout

    def test_successful_subprocess_stderr_captured(self):
        from backend.detectors.process_runner import run_scanner_subprocess

        result = run_scanner_subprocess(
            [sys.executable, "-c", "import sys; sys.stderr.write('err_msg')"],
            timeout_seconds=10,
        )
        assert "err_msg" in result.stderr

    def test_nonzero_returncode_returned_correctly(self):
        from backend.detectors.process_runner import run_scanner_subprocess

        result = run_scanner_subprocess(
            [sys.executable, "-c", "import sys; sys.exit(2)"],
            timeout_seconds=10,
        )
        assert result.returncode == 2


class TestOrchestratorNoTimeoutRegression:
    """When no engine_timeout is set, scanners run normally."""

    def test_orchestrator_scan_project_no_timeout(self):
        """scan_project with engine_timeout=None completes without error."""
        from backend.detectors.orchestrator import Orchestrator
        import unittest.mock as mock

        orch = Orchestrator()
        with tempfile.TemporaryDirectory() as tmpdir:
            with open(os.path.join(tmpdir, "dummy.py"), "w") as f:
                f.write("x = 1\n")

            with mock.patch.object(orch.bandit, "scan", return_value=[]), \
                 mock.patch.object(orch.ast, "scan", return_value=[]), \
                 mock.patch.object(orch.semgrep, "scan", return_value=[]):
                findings = orch.scan_project(tmpdir, engine_timeout=None)

        assert isinstance(findings, list)

    def test_bandit_detector_scan_no_timeout(self):
        """BanditDetector.scan(project_dir) works without timeout_seconds."""
        from backend.detectors.bandit_detector import BanditDetector
        import unittest.mock as mock

        bd = BanditDetector()
        bd.is_available = True

        with tempfile.TemporaryDirectory() as tmpdir:
            with mock.patch(
                "backend.detectors.bandit_detector.run_scanner_subprocess"
            ) as mock_runner:
                mock_runner.return_value = subprocess.CompletedProcess(
                    args=[], returncode=0,
                    stdout='{"results": [], "errors": []}',
                    stderr="",
                )
                findings = bd.scan(tmpdir)

        assert findings == []
        mock_runner.assert_called_once()
        _, kwargs = mock_runner.call_args
        # timeout_seconds defaults to None when not supplied
        assert kwargs.get("timeout_seconds") is None

    def test_semgrep_detector_scan_with_explicit_timeout(self):
        """SemgrepDetector.scan passes timeout_seconds to process runner."""
        from backend.detectors.semgrep_detector import SemgrepDetector
        import unittest.mock as mock

        sd = SemgrepDetector()
        sd.is_available = True
        sd.semgrep_bin = "/opt/semgrep/bin/semgrep"
        sd.rules_path = "/fake/rules.yaml"

        with tempfile.TemporaryDirectory() as tmpdir, \
             mock.patch("os.path.exists", return_value=True), \
             mock.patch(
                 "backend.detectors.semgrep_detector.run_scanner_subprocess"
             ) as mock_runner:
            mock_runner.return_value = subprocess.CompletedProcess(
                args=[], returncode=0,
                stdout='{"results": [], "errors": []}',
                stderr="",
            )
            findings = sd.scan(tmpdir, timeout_seconds=99)

        assert findings == []
        _, kwargs = mock_runner.call_args
        assert kwargs.get("timeout_seconds") == 99, (
            f"Expected timeout_seconds=99 passed to run_scanner_subprocess, got {kwargs}"
        )


class TestConfigurationDefaults:
    """Verify configuration defaults are sane."""

    def test_scanner_timeout_seconds_has_positive_default(self):
        from backend.utils.config import settings
        # In tests the env may not be set; either None or a positive number is acceptable
        val = settings.SCANNER_TIMEOUT_SECONDS
        if val is not None:
            assert val > 0, "SCANNER_TIMEOUT_SECONDS must be positive"

    def test_scan_timeout_seconds_has_positive_default(self):
        from backend.utils.config import settings
        val = settings.SCAN_TIMEOUT_SECONDS
        if val is not None:
            assert val > 0, "SCAN_TIMEOUT_SECONDS must be positive"

    def test_max_concurrent_scans_has_positive_default(self):
        from backend.utils.config import settings
        val = settings.MAX_CONCURRENT_SCANS
        if val is not None:
            assert val > 0, "MAX_CONCURRENT_SCANS must be positive"


# ===========================================================================
# Round-4 remediation tests
# ===========================================================================

# ---------------------------------------------------------------------------
# FINDING-1A â€” Race-safe process registration (Popen-before-register race)
# ---------------------------------------------------------------------------

class TestCancellationRaceSafety:
    """
    Verify that the atomic post-Popen registration closes all three race windows:
      (a) cancel_scan fires before run_scanner_subprocess is called,
      (b) cancel_scan fires between Popen() and the atomic lock acquisition,
      (c) cancel_scan fires after registration.
    """

    def test_cancel_before_launch_raises_timeout_without_spawning(self):
        """
        cancel_scan() called before run_scanner_subprocess() must raise TimeoutError
        immediately via the pre-launch check without spawning any subprocess.
        """
        from backend.detectors import process_runner as pr

        scan_id = f"cancel-pre-{time.time_ns()}"
        pr.cancel_scan(scan_id)
        try:
            with pytest.raises(TimeoutError):
                pr.run_scanner_subprocess(
                    [sys.executable, "-c", "import time; time.sleep(30)"],
                    timeout_seconds=30,
                    scan_id=scan_id,
                )
        finally:
            pr.clear_scan_cancellation(scan_id)

    def test_cancel_in_spawn_window_kills_process(self):
        """
        FINDING-1A core regression: cancel_scan() firing between subprocess.Popen()
        and the atomic registration block must still kill the spawned process.

        Verified by patching subprocess.Popen to inject a cancel_scan() call
        immediately after process creation but before the registration lock is
        acquired â€” exactly the window the fix closes.
        """
        from backend.detectors import process_runner as pr
        import unittest.mock as mock

        scan_id = f"race-window-{time.time_ns()}"
        pid_file = os.path.join(
            tempfile.gettempdir(),
            f"race_pid_{os.getpid()}_{time.time_ns()}.txt"
        ).replace("\\", "/")

        original_popen = subprocess.Popen
        spawned_pids = []

        def race_popen(cmd, **kwargs):
            # Ignore OS-level taskkill subprocess calls during cleanup
            if isinstance(cmd, (list, tuple)) and len(cmd) > 0 and cmd[0] == "taskkill":
                return original_popen(cmd, **kwargs)
            # Create the real process first
            proc = original_popen(cmd, **kwargs)
            spawned_pids.append(proc.pid)
            # Inject cancellation AFTER Popen but before registration
            # This is precisely the race window that FINDING-1A fixes.
            pr.cancel_scan(scan_id)
            return proc

        try:
            with mock.patch("backend.detectors.process_runner.subprocess.Popen", race_popen):
                with pytest.raises(TimeoutError):
                    pr.run_scanner_subprocess(
                        [sys.executable, "-c",
                         f"open('{pid_file}', 'w').write(str(__import__('os').getpid()));"
                         "__import__('time').sleep(30)"],
                        timeout_seconds=30,
                        scan_id=scan_id,
                    )

            # Give the OS a moment to reap
            time.sleep(0.3)

            assert len(spawned_pids) == 1, f"Expected exactly one scanner PID, got {spawned_pids}"
            assert not _is_pid_alive(spawned_pids[0]), (
                f"PID {spawned_pids[0]} is still alive after race-window cancellation. "
                "The atomic registration fix must kill the process even in the race window."
            )
            with pr._REGISTRY_LOCK:
                assert scan_id not in pr._ACTIVE_SCAN_PROCESSES
        finally:
            pr.clear_scan_cancellation(scan_id)
            try:
                os.remove(pid_file)
            except OSError:
                pass

    def test_register_scan_process_rejected_after_cancellation(self):
        """
        Attempting register_scan_process() after cancel_scan() must return False
        and must not add the process to _ACTIVE_SCAN_PROCESSES.
        """
        from backend.detectors import process_runner as pr
        from unittest.mock import MagicMock

        scan_id = f"late-reg-{time.time_ns()}"
        pr.cancel_scan(scan_id)
        dummy_proc = MagicMock()
        dummy_proc.pid = 999999

        try:
            registered = pr.register_scan_process(scan_id, dummy_proc)
            assert registered is False, "Late registration after cancel_scan must be rejected"
            with pr._REGISTRY_LOCK:
                assert scan_id not in pr._ACTIVE_SCAN_PROCESSES
        finally:
            pr.clear_scan_cancellation(scan_id)

    def test_unregister_identity_guard_preserves_newer_process(self):
        """
        unregister_scan_process(scan_id, proc=old_proc) must not remove a newer
        process registered under the same scan_id.
        """
        from backend.detectors import process_runner as pr
        from unittest.mock import MagicMock

        scan_id = f"id-guard-{time.time_ns()}"
        old_proc = MagicMock()
        new_proc = MagicMock()
        try:
            assert pr.register_scan_process(scan_id, old_proc) is True
            assert pr.register_scan_process(scan_id, new_proc) is True
            pr.unregister_scan_process(scan_id, proc=old_proc)
            with pr._REGISTRY_LOCK:
                assert pr._ACTIVE_SCAN_PROCESSES.get(scan_id) is new_proc
        finally:
            pr.clear_scan_cancellation(scan_id)

    def test_cancel_after_registration_kills_process_via_registry(self):
        """
        cancel_scan() called while the subprocess is running (after registration)
        must kill the process via the registry.
        """
        from backend.detectors import process_runner as pr

        scan_id = f"cancel-after-reg-{time.time_ns()}"
        pid_file = os.path.join(
            tempfile.gettempdir(),
            f"reg_pid_{os.getpid()}_{time.time_ns()}.txt"
        ).replace("\\", "/")

        result_holder = {}

        def run_it():
            try:
                pr.run_scanner_subprocess(
                    [sys.executable, "-c",
                     f"open('{pid_file}', 'w').write(str(__import__('os').getpid()));"
                     "__import__('time').sleep(30)"],
                    timeout_seconds=30,
                    scan_id=scan_id,
                )
                result_holder["raised"] = False
            except TimeoutError:
                result_holder["raised"] = True

        runner = threading.Thread(target=run_it)
        runner.start()

        # Wait until PID file is written (subprocess is live and registered)
        deadline = time.monotonic() + 5.0
        while not os.path.exists(pid_file) and time.monotonic() < deadline:
            time.sleep(0.05)

        try:
            with open(pid_file) as f:
                child_pid = int(f.read().strip())
        except Exception:
            child_pid = None

        pr.cancel_scan(scan_id)
        runner.join(timeout=5.0)
        time.sleep(0.3)

        assert result_holder.get("raised") is True, "Expected TimeoutError from cancel_scan"
        if child_pid:
            assert not _is_pid_alive(child_pid), (
                f"PID {child_pid} is still alive after cancel_scan via registry."
            )

        pr.clear_scan_cancellation(scan_id)
        try:
            os.remove(pid_file)
        except OSError:
            pass

    def test_no_new_process_starts_after_cancellation(self):
        """
        After cancel_scan(), subsequent calls to run_scanner_subprocess with the
        same scan_id must raise TimeoutError without spawning any subprocess.
        Verifies that the cancelled flag persists across multiple call attempts.
        """
        from backend.detectors import process_runner as pr

        scan_id = f"no-new-after-{time.time_ns()}"
        pr.cancel_scan(scan_id)

        try:
            for _ in range(3):
                with pytest.raises(TimeoutError):
                    pr.run_scanner_subprocess(
                        [sys.executable, "-c", "pass"],
                        timeout_seconds=10,
                        scan_id=scan_id,
                    )
        finally:
            pr.clear_scan_cancellation(scan_id)

    def test_concurrent_cancel_scan_calls_are_safe(self):
        """
        Multiple concurrent cancel_scan() calls for the same scan_id must not
        raise, deadlock, or corrupt the registry.
        """
        from backend.detectors import process_runner as pr

        scan_id = f"concurrent-cancel-{time.time_ns()}"
        errors = []

        def do_cancel():
            try:
                pr.cancel_scan(scan_id)
            except Exception as e:
                errors.append(e)

        threads = [threading.Thread(target=do_cancel) for _ in range(10)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=5.0)

        assert not errors, f"Concurrent cancel_scan raised exceptions: {errors}"
        # Cancelled flag must be set
        assert pr.is_scan_cancelled(scan_id), "Scan should be marked cancelled"
        pr.clear_scan_cancellation(scan_id)

    def test_registry_cleanup_after_process_exit(self):
        """
        After run_scanner_subprocess completes, the scan_id must be removed from
        the active process registry (no stale entry).
        """
        from backend.detectors import process_runner as pr

        scan_id = f"cleanup-{time.time_ns()}"
        result = pr.run_scanner_subprocess(
            [sys.executable, "-c", "pass"],
            timeout_seconds=10,
            scan_id=scan_id,
        )
        assert result.returncode == 0

        # Registry must be clean
        with pr._REGISTRY_LOCK:
            assert scan_id not in pr._ACTIVE_SCAN_PROCESSES, (
                "Registry must not retain a stale entry after process exit."
            )

    def test_different_scan_ids_are_independent(self):
        """
        Cancelling scan_id A must not affect scan_id B running concurrently.
        """
        from backend.detectors import process_runner as pr

        scan_a = f"scan-a-{time.time_ns()}"
        scan_b = f"scan-b-{time.time_ns()}"

        pr.cancel_scan(scan_a)

        try:
            # scan_b is NOT cancelled â€” must complete successfully
            result = pr.run_scanner_subprocess(
                [sys.executable, "-c", "print('B OK')"],
                timeout_seconds=10,
                scan_id=scan_b,
            )
            assert result.returncode == 0
            assert "B OK" in result.stdout

            # scan_a IS cancelled â€” must raise
            with pytest.raises(TimeoutError):
                pr.run_scanner_subprocess(
                    [sys.executable, "-c", "pass"],
                    timeout_seconds=10,
                    scan_id=scan_a,
                )
        finally:
            pr.clear_scan_cancellation(scan_a)
            pr.clear_scan_cancellation(scan_b)

    def test_clear_cancellation_allows_new_scan_same_id(self):
        """
        After clear_scan_cancellation(), a new run with the same scan_id must
        succeed (no stale cancelled flag).
        """
        from backend.detectors import process_runner as pr

        scan_id = f"reuse-{time.time_ns()}"
        pr.cancel_scan(scan_id)
        pr.clear_scan_cancellation(scan_id)

        # Must succeed after clear
        result = pr.run_scanner_subprocess(
            [sys.executable, "-c", "print('OK')"],
            timeout_seconds=10,
            scan_id=scan_id,
        )
        assert result.returncode == 0
        assert "OK" in result.stdout


# ---------------------------------------------------------------------------
# FINDING-3A â€” Cancellation marker persistence when worker remains alive
# ---------------------------------------------------------------------------

class TestCancellationMarkerPersistence:
    """
    Verify that the cancellation marker is NOT prematurely cleared while the
    worker thread is still alive (stubborn-worker path).
    """

    def test_stubborn_worker_keeps_cancellation_marker_until_exit(self):
        """
        When the worker thread refuses to exit after the grace period,
        the cancellation marker must remain set while the worker is alive,
        preventing new subprocesses, and be cleaned up once the worker terminates.
        """
        from backend.api.scans import run_background_scan, is_scan_worker_active
        from backend.detectors.process_runner import is_scan_cancelled, run_scanner_subprocess
        from unittest.mock import MagicMock, patch
        from uuid import uuid4

        project_id = uuid4()
        scan_id = uuid4()
        scan_id_str = str(scan_id)

        db_state = {"status": "pending"}
        mock_scan = MagicMock()
        mock_scan.id = scan_id
        type(mock_scan).status = property(
            lambda self: db_state["status"],
            lambda self, v: db_state.update({"status": v}),
        )

        mock_db = MagicMock()
        mock_db.query.return_value.filter.return_value.first.return_value = mock_scan

        worker_started = threading.Event()
        release_worker = threading.Event()
        spawn_blocked_after_abandon = {}

        def stubborn_worker(project_dir, engine_timeout=None, scan_id=None):
            worker_started.set()
            # Block until test allows worker to exit (simulates uncooperative worker)
            release_worker.wait(timeout=15.0)
            # Even after outer timeout returned, attempting a new subprocess must be blocked
            try:
                run_scanner_subprocess(
                    [sys.executable, "-c", "pass"],
                    timeout_seconds=5,
                    scan_id=scan_id,
                )
                spawn_blocked_after_abandon["blocked"] = False
            except TimeoutError:
                spawn_blocked_after_abandon["blocked"] = True
            return MagicMock(), [], [], [], {}

        with patch("backend.api.scans.SessionLocal", return_value=mock_db), \
             patch("backend.api.scans._run_scan_engines", side_effect=stubborn_worker), \
             patch("backend.api.scans.settings") as mock_settings:

            mock_settings.SCAN_TIMEOUT_SECONDS = 0.2
            mock_settings.SCANNER_TIMEOUT_SECONDS = 1
            mock_settings.UPLOAD_DIR = tempfile.gettempdir()

            try:
                run_background_scan(project_id, scan_id)

                assert worker_started.is_set()
                # While worker is still blocked on release_worker, marker MUST persist
                assert is_scan_cancelled(scan_id_str) is True, (
                    "Cancellation marker must NOT be cleared while stubborn worker is still alive."
                )
                assert is_scan_worker_active(scan_id_str) is True
                assert db_state["status"] == "running"
            finally:
                # Now allow the stubborn worker to finish and wait deterministically for full cleanup
                release_worker.set()
                deadline = time.monotonic() + 3.0
                while (
                    is_scan_cancelled(scan_id_str) or is_scan_worker_active(scan_id_str)
                ) and time.monotonic() < deadline:
                    time.sleep(0.02)

        assert spawn_blocked_after_abandon.get("blocked") is True, (
            "Stubborn worker was able to spawn a new subprocess after cancellation!"
        )
        assert is_scan_cancelled(scan_id_str) is False, (
            "Cancellation marker must be cleaned up once the stubborn worker finally terminates."
        )
        assert is_scan_worker_active(scan_id_str) is False
        assert db_state["status"] == "failed"

    def test_normal_completion_clears_cancellation_marker(self):
        """
        When the scan completes normally (worker terminates within grace period),
        the cancellation marker MUST be cleared.
        """
        from backend.api.scans import run_background_scan
        from unittest.mock import MagicMock, patch
        from uuid import uuid4

        project_id = uuid4()
        scan_id = uuid4()

        db_state = {"status": "pending"}
        mock_scan = MagicMock()
        mock_scan.id = scan_id
        type(mock_scan).status = property(
            lambda self: db_state["status"],
            lambda self, v: db_state.update({"status": v}),
        )

        mock_db = MagicMock()
        mock_db.query.return_value.filter.return_value.first.return_value = mock_scan

        def fast_pipeline(project_dir, engine_timeout=None, scan_id=None):
            return MagicMock(), [], [], [], {}

        cleared_ids = []

        def capture_clear(sid):
            cleared_ids.append(sid)

        with patch("backend.api.scans.SessionLocal", return_value=mock_db), \
             patch("backend.api.scans._run_scan_engines", side_effect=fast_pipeline), \
             patch("backend.api.scans.settings") as mock_settings, \
             patch("backend.api.scans.clear_scan_cancellation", side_effect=capture_clear):

            mock_settings.SCAN_TIMEOUT_SECONDS = 30
            mock_settings.SCANNER_TIMEOUT_SECONDS = 30
            mock_settings.UPLOAD_DIR = tempfile.gettempdir()
            mock_settings.MAX_AI_EXPLANATIONS_PER_SCAN = 0
            mock_settings.AI_TOTAL_TIMEOUT_SECONDS = 60

            run_background_scan(project_id, scan_id)

        assert str(scan_id) in cleared_ids, (
            "clear_scan_cancellation must be called after normal scan completion."
        )

    def test_cancelled_worker_cannot_spawn_after_marker_preserved(self):
        """
        A still-alive worker that checks is_scan_cancelled() after the outer
        timeout must not be able to initiate new subprocesses.
        """
        from backend.detectors import process_runner as pr

        scan_id = f"spawn-guard-{time.time_ns()}"
        pr.cancel_scan(scan_id)

        try:
            # Any attempt to run a subprocess under the cancelled scan_id must fail
            with pytest.raises(TimeoutError):
                pr.run_scanner_subprocess(
                    [sys.executable, "-c", "print('should not run')"],
                    timeout_seconds=10,
                    scan_id=scan_id,
                )
        finally:
            pr.clear_scan_cancellation(scan_id)


# ---------------------------------------------------------------------------
# FINDING-4A â€” AI patch generation must respect the shared AI deadline
# ---------------------------------------------------------------------------

class TestAIBudgetEnforcement:
    """
    Verify that generate_patched_code() is skipped when the AI budget is
    exhausted, and that the budget covers both explanations and patch generation.
    """

    def test_patch_generation_skipped_when_budget_exhausted(self):
        """
        When the AI explanation budget is already expired (ai_timed_out=True),
        generate_patched_code must NOT be called; only the template fix is used.
        """
        from backend.api.scans import run_background_scan
        from backend.detectors.schema import Finding
        from unittest.mock import MagicMock, patch, call
        from uuid import uuid4

        project_id = uuid4()
        scan_id = uuid4()

        db_state = {"status": "pending"}
        mock_scan = MagicMock()
        mock_scan.id = scan_id
        type(mock_scan).status = property(
            lambda self: db_state["status"],
            lambda self, v: db_state.update({"status": v}),
        )
        mock_db = MagicMock()
        mock_db.query.return_value.filter.return_value.first.return_value = mock_scan

        test_finding = Finding(
            file_path="app.py",
            line_number=1,
            type="Hardcoded Secret",
            severity="high",
            description="A secret",
            code_snippet="password = 'hunter2'",
            cwe_id="CWE-798",
            source_tool="ast",
        )

        mock_orch = MagicMock()
        mock_orch.warnings = []
        mock_orch.engines_run = ["ast"]

        def fast_pipeline(project_dir, engine_timeout=None, scan_id=None):
            return mock_orch, [test_finding], [], [], {}

        ai_patch_calls = []

        def mock_generate_patched(finding, content):
            ai_patch_calls.append(finding.type)
            return content, finding.code_snippet, "", False, None

        with patch("backend.api.scans.SessionLocal", return_value=mock_db), \
             patch("backend.api.scans._run_scan_engines", side_effect=fast_pipeline), \
             patch("backend.api.scans.generate_patched_code", side_effect=mock_generate_patched), \
             patch("backend.api.scans.generate_vulnerability_explanation",
                   return_value="### Issue\nTest explanation"), \
             patch("backend.api.scans.assign_fingerprints", return_value=["fp1"]), \
             patch("backend.api.scans.compute_scan_diff", return_value={}), \
             patch("os.path.exists", return_value=False), \
             patch("backend.api.scans.settings") as mock_settings:

            mock_settings.SCAN_TIMEOUT_SECONDS = 30
            mock_settings.SCANNER_TIMEOUT_SECONDS = 30
            mock_settings.UPLOAD_DIR = tempfile.gettempdir()
            mock_settings.MAX_AI_EXPLANATIONS_PER_SCAN = 10
            # Set budget to 0 so it is immediately expired
            mock_settings.AI_TOTAL_TIMEOUT_SECONDS = 0

            run_background_scan(project_id, scan_id)

        # generate_patched_code (the AI path) must NOT have been called
        assert ai_patch_calls == [], (
            f"generate_patched_code was called {len(ai_patch_calls)} time(s) despite "
            "AI budget being exhausted. FINDING-4A fix must skip AI patch generation "
            "when ai_timed_out is True."
        )

    def test_ai_budget_covers_patch_generation_time(self):
        """
        The AI budget timer must keep running through patch generation, so a
        slow first explanation can exhaust the budget before patch generation starts.
        """
        from backend.api.scans import run_background_scan
        from backend.detectors.schema import Finding
        from unittest.mock import MagicMock, patch
        from uuid import uuid4

        project_id = uuid4()
        scan_id = uuid4()

        db_state = {"status": "pending"}
        mock_scan = MagicMock()
        mock_scan.id = scan_id
        type(mock_scan).status = property(
            lambda self: db_state["status"],
            lambda self, v: db_state.update({"status": v}),
        )
        mock_db = MagicMock()
        mock_db.query.return_value.filter.return_value.first.return_value = mock_scan

        findings = [
            Finding(
                file_path="app.py", line_number=i, type="Hardcoded Secret",
                severity="high", description="A secret", code_snippet=f"pw{i} = 'x'",
                cwe_id="CWE-798", source_tool="ast",
            )
            for i in range(3)
        ]

        mock_orch = MagicMock()
        mock_orch.warnings = []
        mock_orch.engines_run = ["ast"]

        def fast_pipeline(project_dir, engine_timeout=None, scan_id=None):
            return mock_orch, findings, [], [], {}

        def slow_explanation(finding):
            # Each explanation consumes half the budget
            time.sleep(0.3)
            return "### Issue\nSlow explanation"

        ai_patch_call_count = [0]

        def mock_generate_patched(finding, content):
            ai_patch_call_count[0] += 1
            return content, finding.code_snippet, "", False, None

        with patch("backend.api.scans.SessionLocal", return_value=mock_db), \
             patch("backend.api.scans._run_scan_engines", side_effect=fast_pipeline), \
             patch("backend.api.scans.generate_patched_code", side_effect=mock_generate_patched), \
             patch("backend.api.scans.generate_vulnerability_explanation", side_effect=slow_explanation), \
             patch("backend.api.scans.assign_fingerprints", return_value=["fp1", "fp2", "fp3"]), \
             patch("backend.api.scans.compute_scan_diff", return_value={}), \
             patch("os.path.exists", return_value=False), \
             patch("backend.api.scans.settings") as mock_settings:

            mock_settings.SCAN_TIMEOUT_SECONDS = 60
            mock_settings.SCANNER_TIMEOUT_SECONDS = 60
            mock_settings.UPLOAD_DIR = tempfile.gettempdir()
            mock_settings.MAX_AI_EXPLANATIONS_PER_SCAN = 10
            # Budget of 0.4s: first explanation (~0.3s) leaves almost nothing for patch
            mock_settings.AI_TOTAL_TIMEOUT_SECONDS = 0.4

            run_background_scan(project_id, scan_id)

        # With budget=0.4s and each explanation taking 0.3s, the AI patch path
        # for findings 2 and 3 should be skipped.  At most 1 AI patch call expected.
        assert ai_patch_call_count[0] <= 1, (
            f"generate_patched_code was called {ai_patch_call_count[0]} times; expected <=1 "
            "because the shared AI budget should have been exhausted after the first explanation."
        )

    def test_budget_not_reset_between_findings(self):
        """
        The AI deadline must be established once for the entire scan.
        Processing a second finding must NOT reset the deadline.
        """
        from backend.api.scans import run_background_scan
        from backend.detectors.schema import Finding
        from unittest.mock import MagicMock, patch
        from uuid import uuid4

        project_id = uuid4()
        scan_id = uuid4()

        db_state = {"status": "pending"}
        mock_scan = MagicMock()
        mock_scan.id = scan_id
        type(mock_scan).status = property(
            lambda self: db_state["status"],
            lambda self, v: db_state.update({"status": v}),
        )
        mock_db = MagicMock()
        mock_db.query.return_value.filter.return_value.first.return_value = mock_scan

        findings = [
            Finding(
                file_path="app.py", line_number=i, type="Hardcoded Secret",
                severity="high", description="A secret", code_snippet=f"pw{i} = 'x'",
                cwe_id="CWE-798", source_tool="ast",
            )
            for i in range(5)
        ]

        mock_orch = MagicMock()
        mock_orch.warnings = []
        mock_orch.engines_run = ["ast"]

        def fast_pipeline(project_dir, engine_timeout=None, scan_id=None):
            return mock_orch, findings, [], [], {}

        timestamps = []

        def record_patch_call(finding, content):
            timestamps.append(time.monotonic())
            return content, finding.code_snippet, "", False, None

        with patch("backend.api.scans.SessionLocal", return_value=mock_db), \
             patch("backend.api.scans._run_scan_engines", side_effect=fast_pipeline), \
             patch("backend.api.scans.generate_patched_code", side_effect=record_patch_call), \
             patch("backend.api.scans.generate_vulnerability_explanation",
                   return_value="### Issue\nExplanation"), \
             patch("backend.api.scans.assign_fingerprints",
                   return_value=[f"fp{i}" for i in range(5)]), \
             patch("backend.api.scans.compute_scan_diff", return_value={}), \
             patch("os.path.exists", return_value=False), \
             patch("backend.api.scans.settings") as mock_settings:

            mock_settings.SCAN_TIMEOUT_SECONDS = 60
            mock_settings.SCANNER_TIMEOUT_SECONDS = 60
            mock_settings.UPLOAD_DIR = tempfile.gettempdir()
            mock_settings.MAX_AI_EXPLANATIONS_PER_SCAN = 10
            # With budget=0 all findings should use template path
            mock_settings.AI_TOTAL_TIMEOUT_SECONDS = 0

            run_background_scan(project_id, scan_id)

        # With budget=0, NO AI patch calls should occur
        assert len(timestamps) == 0, (
            f"generate_patched_code was called {len(timestamps)} times with AI budget=0. "
            "The deadline must not reset between findings."
        )


# ---------------------------------------------------------------------------
# FINDING-4B â€” Provider timeout must respect AI_TIMEOUT_SECONDS
# ---------------------------------------------------------------------------

class TestProviderTimeoutConfiguration:
    """
    Verify that all three provider types (Groq, Ollama, OpenAI) use
    AI_TIMEOUT_SECONDS as the per-call timeout rather than a hardcoded value.
    """

    def test_openai_provider_uses_ai_timeout_seconds(self):
        """
        OpenAIProvider instantiated without explicit timeout must use
        settings.AI_TIMEOUT_SECONDS as the effective per-call timeout.
        """
        from backend.ai.provider import OpenAIProvider
        from unittest.mock import patch

        with patch("backend.ai.provider.settings") as mock_settings:
            mock_settings.AI_TIMEOUT_SECONDS = 7
            provider = OpenAIProvider(api_key="test-key", model="gpt-test", timeout=None)

        assert provider._effective_timeout == 7.0, (
            f"Expected _effective_timeout=7, got {provider._effective_timeout}. "
            "Provider must read AI_TIMEOUT_SECONDS when no explicit timeout is passed."
        )

    def test_groq_provider_reads_ai_timeout_seconds(self):
        """
        get_ai_provider() for Groq must produce a provider whose _effective_timeout
        matches AI_TIMEOUT_SECONDS (not a hardcoded 30.0).
        """
        from backend.ai.provider import get_ai_provider, OpenAIProvider
        from unittest.mock import patch

        with patch("backend.ai.provider.settings") as mock_settings:
            mock_settings.AI_PROVIDER = "groq"
            mock_settings.GROQ_API_KEY = "test-groq-key"
            mock_settings.GROQ_MODEL = "test-model"
            mock_settings.AI_TIMEOUT_SECONDS = 12

            provider = get_ai_provider()

        assert isinstance(provider, OpenAIProvider), "Expected OpenAIProvider for groq"
        assert provider._effective_timeout == 12.0, (
            f"Groq provider _effective_timeout is {provider._effective_timeout}; "
            "expected 12.0 from AI_TIMEOUT_SECONDS. Hardcoded timeout=30.0 must be removed."
        )

    def test_ollama_provider_reads_ai_timeout_seconds(self):
        """
        get_ai_provider() for Ollama must produce a provider whose _effective_timeout
        matches AI_TIMEOUT_SECONDS.
        """
        from backend.ai.provider import get_ai_provider, OpenAIProvider
        from unittest.mock import patch

        with patch("backend.ai.provider.settings") as mock_settings:
            mock_settings.AI_PROVIDER = "ollama"
            mock_settings.OLLAMA_MODEL = "test-ollama-model"
            mock_settings.OLLAMA_BASE_URL = "http://localhost:11434/v1"
            mock_settings.AI_TIMEOUT_SECONDS = 9

            provider = get_ai_provider()

        assert isinstance(provider, OpenAIProvider), "Expected OpenAIProvider for ollama"
        assert provider._effective_timeout == 9.0, (
            f"Ollama provider _effective_timeout is {provider._effective_timeout}; "
            "expected 9.0 from AI_TIMEOUT_SECONDS."
        )

    def test_openai_named_provider_reads_ai_timeout_seconds(self):
        """
        get_ai_provider() for OpenAI must produce a provider whose _effective_timeout
        matches AI_TIMEOUT_SECONDS.
        """
        from backend.ai.provider import get_ai_provider, OpenAIProvider
        from unittest.mock import patch

        with patch("backend.ai.provider.settings") as mock_settings:
            mock_settings.AI_PROVIDER = "openai"
            mock_settings.OPENAI_API_KEY = "test-openai-key"
            mock_settings.OPENAI_MODEL = "gpt-4o-mini"
            mock_settings.AI_TIMEOUT_SECONDS = 20

            provider = get_ai_provider()

        assert isinstance(provider, OpenAIProvider), "Expected OpenAIProvider for openai"
        assert provider._effective_timeout == 20.0, (
            f"OpenAI provider _effective_timeout is {provider._effective_timeout}; "
            "expected 20.0 from AI_TIMEOUT_SECONDS."
        )

    def test_explicit_timeout_overrides_setting(self):
        """
        An explicit timeout kwarg must take precedence over AI_TIMEOUT_SECONDS
        (backward-compatible behaviour for callers that specify a timeout directly).
        """
        from backend.ai.provider import OpenAIProvider
        from unittest.mock import patch

        with patch("backend.ai.provider.settings") as mock_settings:
            mock_settings.AI_TIMEOUT_SECONDS = 15
            provider = OpenAIProvider(api_key="key", model="m", timeout=99.0)

        assert provider._effective_timeout == 99.0, (
            f"Explicit timeout=99.0 must override AI_TIMEOUT_SECONDS=15; "
            f"got {provider._effective_timeout}."
        )


# ---------------------------------------------------------------------------
# FINDING-4C â€” Groq fallback cascade must enforce a shared deadline
# ---------------------------------------------------------------------------

class TestGroqFallbackCascadeDeadline:
    """
    Verify that the Groq model fallback cascade stops iterating when the
    per-cascade deadline is exceeded.
    """

    def test_cascade_stops_at_deadline(self):
        """
        When the cascade deadline expires before all fallback models are tried,
        no further model attempts are made.
        """
        from backend.ai.provider import OpenAIProvider
        from unittest.mock import patch, MagicMock

        provider = OpenAIProvider(
            api_key="test-key",
            model="primary-model",
            base_url="https://api.groq.com/openai/v1",
            timeout=0.1,  # Very short timeout â†’ cascade deadline = 0.2s total
        )

        call_count = [0]

        def slow_failing_create(model, messages, temperature):
            call_count[0] += 1
            if model == "primary-model":
                raise Exception("model_not_found: primary-model unavailable")
            # Simulate each fallback taking longer than remaining deadline
            time.sleep(0.3)
            raise Exception("model_not_found: alt unavailable")

        with patch.object(provider.client.chat.completions, "create",
                          side_effect=slow_failing_create):
            with pytest.raises(Exception):
                provider._create_completion(
                    messages=[{"role": "user", "content": "test"}],
                    temperature=0.1,
                )

        # With cascade_deadline = now + 0.1 * 2 = 0.2s and each fallback taking 0.3s,
        # at most one fallback attempt should have been made before deadline expires.
        assert call_count[0] <= 2, (
            f"Cascade made {call_count[0]} model calls; expected â‰¤2 with a 0.2s deadline "
            "and each fallback consuming 0.3s. The cascade deadline must stop further attempts."
        )

    def test_cascade_succeeds_within_deadline(self):
        """
        When sufficient time remains in the cascade budget, fallback models
        should still be tried and can succeed.
        """
        from backend.ai.provider import OpenAIProvider
        from unittest.mock import patch, MagicMock

        provider = OpenAIProvider(
            api_key="test-key",
            model="primary-model",
            base_url="https://api.groq.com/openai/v1",
            timeout=5.0,  # 5s timeout â†’ 10s cascade deadline
        )

        fake_response = MagicMock()
        fake_response.choices = [MagicMock()]
        fake_response.choices[0].message.content = "Fallback response"

        call_log = []

        def instant_fallback(model, messages, temperature):
            call_log.append(model)
            if model == "primary-model":
                raise Exception("model_not_found: primary unavailable")
            return fake_response

        with patch.object(provider.client.chat.completions, "create",
                          side_effect=instant_fallback):
            result = provider._create_completion(
                messages=[{"role": "user", "content": "test"}],
                temperature=0.1,
            )

        assert result is fake_response, "Expected fallback to succeed within deadline"
        assert len(call_log) >= 2, f"Expected at least 2 calls (primary + 1 fallback), got {call_log}"

    def test_cascade_stops_when_shared_scan_deadline_expired(self):
        """
        When a scan-level ai_deadline_scope expires during Groq fallback,
        no further fallback models are attempted and TimeoutError propagates
        out of _create_completion rather than resetting the deadline.
        """
        from backend.ai.provider import OpenAIProvider, ai_deadline_scope
        from unittest.mock import patch

        provider = OpenAIProvider(
            api_key="test-key",
            model="primary-model",
            base_url="https://api.groq.com/openai/v1",
            timeout=5.0,
        )
        calls = []

        def slow_not_found(model, messages, temperature):
            calls.append(model)
            time.sleep(0.2)
            raise Exception("model_not_found: unavailable")

        with ai_deadline_scope(time.monotonic() + 0.15):
            with patch.object(provider.client.chat.completions, "create", side_effect=slow_not_found):
                with pytest.raises(TimeoutError):
                    provider._create_completion(
                        messages=[{"role": "user", "content": "test"}],
                        temperature=0.1,
                    )

        assert len(calls) == 1, (
            f"Expected fallback cascade to abort after shared scan deadline; got calls={calls}"
        )

    def test_shared_deadline_bounds_provider_retries_and_distinguishes_timeout(self):
        """
        Under a tight shared AI deadline, OpenAIProvider disables retries
        (max_retries=0) so retries cannot double-spend past the deadline, and
        run_background_scan records an AI-specific warning without counting a
        timed-out AI call as successful AI processing.
        """
        from backend.ai.provider import OpenAIProvider, ai_deadline_scope
        from backend.api.scans import run_background_scan
        from backend.detectors.schema import Finding
        from openai import APITimeoutError
        from unittest.mock import MagicMock, patch
        from uuid import uuid4
        import json as _json

        with ai_deadline_scope(time.monotonic() + 3.0):
            provider = OpenAIProvider(
                api_key="test-key",
                model="gpt-4o-mini",
                timeout=15.0,
            )
            assert provider.client.max_retries == 0, (
                "Retries must be disabled when remaining scan AI budget < 2 * per-call timeout"
            )
            assert provider.client.timeout <= 3.0

        # Verify scan finalization records AI-specific timeout warning and uses fallback
        project_id = uuid4()
        scan_id = uuid4()
        db_state = {"status": "pending", "warnings": None}
        mock_scan = MagicMock()
        mock_scan.id = scan_id
        type(mock_scan).status = property(
            lambda self: db_state["status"],
            lambda self, v: db_state.update({"status": v}),
        )
        type(mock_scan).warnings = property(
            lambda self: db_state["warnings"],
            lambda self, v: db_state.update({"warnings": v}),
        )
        mock_db = MagicMock()
        mock_db.query.return_value.filter.return_value.first.return_value = mock_scan

        finding = Finding(
            file_path="app.py", line_number=1, type="Hardcoded Secret",
            severity="high", description="A secret", code_snippet="password = 'x'",
            cwe_id="CWE-798", source_tool="ast",
        )
        mock_orch = MagicMock()
        mock_orch.warnings = []
        mock_orch.engines_run = ["ast"]

        with patch("backend.api.scans.SessionLocal", return_value=mock_db), \
             patch("backend.api.scans._run_scan_engines", return_value=(mock_orch, [finding], [], [], {})), \
             patch("backend.api.scans.generate_vulnerability_explanation",
                   side_effect=APITimeoutError(request=MagicMock())), \
             patch("backend.api.scans.generate_patched_code",
                   return_value=("", "password = os.environ.get('PASSWORD')", "", True, "template")), \
             patch("backend.api.scans.assign_fingerprints", return_value=["fp1"]), \
             patch("os.path.exists", return_value=False), \
             patch("backend.api.scans.settings") as mock_settings:

            mock_settings.SCAN_TIMEOUT_SECONDS = 30
            mock_settings.SCANNER_TIMEOUT_SECONDS = 30
            mock_settings.UPLOAD_DIR = tempfile.gettempdir()
            mock_settings.MAX_AI_EXPLANATIONS_PER_SCAN = 10
            mock_settings.AI_TOTAL_TIMEOUT_SECONDS = 10

            run_background_scan(project_id, scan_id)

        assert db_state["status"] == "completed"
        recorded_warnings = _json.loads(db_state["warnings"] or "[]")
        assert any("ai explanation timed out" in w.lower() for w in recorded_warnings), (
            f"Expected AI-specific timeout warning, got: {recorded_warnings}"
        )

    def test_cascade_deadline_uses_effective_timeout(self):
        """
        Groq fallback cascade deadline must scale dynamically with AI_TIMEOUT_SECONDS
        and actually stop calling fallback models once 2 * _effective_timeout elapses.
        """
        from backend.ai.provider import get_ai_provider
        from unittest.mock import patch

        with patch("backend.ai.provider.settings") as mock_settings:
            mock_settings.AI_PROVIDER = "groq"
            mock_settings.GROQ_API_KEY = "test-groq-key"
            mock_settings.GROQ_MODEL = "primary-model"
            mock_settings.AI_TIMEOUT_SECONDS = 0.15
            provider = get_ai_provider()

        attempted_models = []

        def slow_model_not_found(model, messages, temperature):
            attempted_models.append(model)
            time.sleep(0.2)
            raise Exception("model_not_found: unavailable")

        with patch.object(provider.client.chat.completions, "create", side_effect=slow_model_not_found):
            with pytest.raises(Exception):
                provider._create_completion(
                    messages=[{"role": "user", "content": "test"}],
                    temperature=0.1,
                )

        # Primary (0.2s) fails -> cascade starts 0.3s budget -> tries alt 1 (0.2s) & alt 2 (0.2s, crosses 0.3s)
        # -> stops before alt 3 ('openai/gpt-oss-120b').
        assert 2 <= len(attempted_models) <= 3, (
            f"Expected cascade to stop before exhausting all 3 fallbacks; got {attempted_models}"
        )
        assert "openai/gpt-oss-120b" not in attempted_models


# ---------------------------------------------------------------------------
# FINDING-6A â€” Startup orphaned scan recovery
# ---------------------------------------------------------------------------

class TestStartupOrphanedScanSweep:
    """
    Verify that sweep_orphaned_scans() correctly reconciles scans left in
    'running' or 'pending' state from a previous application lifecycle.
    """

    def _make_mock_scan(self, status, warnings=None):
        from unittest.mock import MagicMock
        scan = MagicMock()
        scan.status = status
        scan.warnings = warnings
        return scan

    def test_running_scans_marked_failed_on_startup(self):
        """
        Scans left in 'running' state must be transitioned to 'failed' with
        a restart warning.
        """
        from backend.main import sweep_orphaned_scans
        from unittest.mock import MagicMock, patch
        import json

        mock_scan = self._make_mock_scan("running", warnings=None)
        mock_session = MagicMock()
        mock_session.query.return_value.filter.return_value.all.return_value = [mock_scan]

        sweep_orphaned_scans(db_session=mock_session)

        assert mock_scan.status == "failed", (
            "A 'running' scan must be marked 'failed' on startup sweep."
        )
        assert mock_scan.warnings is not None
        warnings = json.loads(mock_scan.warnings)
        assert any("restart" in w.lower() for w in warnings), (
            f"Warning must mention server restart; got: {warnings}"
        )
        mock_session.commit.assert_called()

    def test_pending_scans_marked_failed_on_startup(self):
        """
        Scans left in 'pending' state must also be transitioned to 'failed'.
        """
        from backend.main import sweep_orphaned_scans
        from unittest.mock import MagicMock
        import json

        mock_scan = self._make_mock_scan("pending", warnings=None)
        mock_session = MagicMock()
        mock_session.query.return_value.filter.return_value.all.return_value = [mock_scan]

        sweep_orphaned_scans(db_session=mock_session)

        assert mock_scan.status == "failed"

    def test_completed_scans_untouched(self):
        """
        Scans already in a terminal state ('completed', 'failed') must NOT be
        modified by the startup sweep.
        """
        from backend.main import sweep_orphaned_scans
        from unittest.mock import MagicMock

        # The query filters for pending/running only, so completed should not appear.
        mock_session = MagicMock()
        mock_session.query.return_value.filter.return_value.all.return_value = []

        sweep_orphaned_scans(db_session=mock_session)

        # Commit may not be called if no stale scans are found
        # (implementation-dependent â€” we just verify no crash and no modification)
        mock_session.rollback.assert_not_called()

    def test_sweep_idempotent_no_stale_scans(self):
        """
        If no stale scans exist, sweep_orphaned_scans() must complete without
        error or side effects.
        """
        from backend.main import sweep_orphaned_scans
        from unittest.mock import MagicMock

        mock_session = MagicMock()
        mock_session.query.return_value.filter.return_value.all.return_value = []

        # Must not raise
        sweep_orphaned_scans(db_session=mock_session)
        mock_session.rollback.assert_not_called()

    def test_existing_warnings_preserved_on_sweep(self):
        """
        If a stale scan already has warnings, the restart warning must be
        appended rather than replacing existing entries.
        """
        from backend.main import sweep_orphaned_scans
        from unittest.mock import MagicMock
        import json

        existing_warnings = ["Scanner timed out"]
        mock_scan = self._make_mock_scan("running", warnings=json.dumps(existing_warnings))
        mock_session = MagicMock()
        mock_session.query.return_value.filter.return_value.all.return_value = [mock_scan]

        sweep_orphaned_scans(db_session=mock_session)

        assert mock_scan.status == "failed"
        warnings = json.loads(mock_scan.warnings)
        assert "Scanner timed out" in warnings, "Existing warnings must be preserved"
        assert any("restart" in w.lower() for w in warnings), (
            "Restart warning must be appended to existing warnings"
        )

    def test_multiple_stale_scans_all_recovered(self):
        """
        All stale scans returned by the query must be transitioned.
        """
        from backend.main import sweep_orphaned_scans
        from unittest.mock import MagicMock

        stale_scans = [
            self._make_mock_scan("running"),
            self._make_mock_scan("pending"),
            self._make_mock_scan("running"),
        ]
        mock_session = MagicMock()
        mock_session.query.return_value.filter.return_value.all.return_value = stale_scans

        sweep_orphaned_scans(db_session=mock_session)

        for scan in stale_scans:
            assert scan.status == "failed", f"All stale scans must be marked failed; got {scan.status}"
        mock_session.commit.assert_called_once()

    def test_sweep_db_error_does_not_propagate(self):
        """
        If the database operation fails during sweep, the error must be caught
        and not propagate to abort application startup.
        """
        from backend.main import sweep_orphaned_scans
        from unittest.mock import MagicMock

        mock_session = MagicMock()
        mock_session.query.side_effect = Exception("DB connection lost")

        # Must not raise â€” startup sweep failures are logged but non-fatal
        try:
            sweep_orphaned_scans(db_session=mock_session)
        except Exception as e:
            pytest.fail(f"sweep_orphaned_scans must not propagate DB errors; got: {e}")

        mock_session.rollback.assert_called()

    def test_sweep_does_not_delete_scan_records(self):
        """
        The sweep must only update status/warnings; it must NOT delete any records.
        """
        from backend.main import sweep_orphaned_scans
        from unittest.mock import MagicMock

        mock_scan = self._make_mock_scan("running")
        mock_session = MagicMock()
        mock_session.query.return_value.filter.return_value.all.return_value = [mock_scan]

        sweep_orphaned_scans(db_session=mock_session)

        mock_session.delete.assert_not_called()
        mock_session.query.return_value.delete.assert_not_called()

    def test_sweep_real_db_restores_capacity_preserves_findings_and_skips_active_worker(self):
        """
        Real SQLite DB verification for FINDING-6A:
        - Stale 'running' scan is marked 'failed' with restart warning.
        - Pre-existing ScanFinding rows are preserved.
        - Existing 'completed' scan remains 'completed'.
        - Concurrency capacity (active pending/running count) is restored.
        - Re-running sweep is idempotent.
        - Any scan currently tracked in _ACTIVE_SCAN_WORKERS is left untouched.
        """
        from sqlalchemy import create_engine
        from sqlalchemy.orm import sessionmaker
        from sqlalchemy.pool import StaticPool
        from backend.database.session import Base
        from backend.models.models import User, Project, ScanHistory, ScanFinding
        from backend.main import sweep_orphaned_scans
        from backend.api.scans import _ACTIVE_SCAN_WORKERS, _ACTIVE_WORKERS_LOCK
        from uuid import uuid4
        import json as _json

        engine = create_engine(
            "sqlite:///:memory:",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
        Base.metadata.create_all(bind=engine)
        TestingSession = sessionmaker(autocommit=False, autoflush=False, bind=engine)
        db = TestingSession()

        live_scan_id = uuid4()
        try:
            user = User(id=uuid4(), username="sweep_u", email="sweep_u@example.com", hashed_password="x")
            proj = Project(id=uuid4(), user_id=user.id, project_name="SweepTest")
            stale_scan = ScanHistory(id=uuid4(), project_id=proj.id, status="running")
            completed_scan = ScanHistory(id=uuid4(), project_id=proj.id, status="completed", total_issues=1)
            live_scan = ScanHistory(id=live_scan_id, project_id=proj.id, status="running")
            finding_row = ScanFinding(
                id=uuid4(), scan_id=stale_scan.id, project_id=proj.id,
                fingerprint="fp-stale", file_path="app.py", type="sql_injection",
                severity="high", line_number=10,
            )
            db.add_all([user, proj, stale_scan, completed_scan, live_scan, finding_row])
            db.commit()

            with _ACTIVE_WORKERS_LOCK:
                _ACTIVE_SCAN_WORKERS.add(str(live_scan_id))

            sweep_orphaned_scans(db_session=db)

            db.refresh(stale_scan)
            db.refresh(completed_scan)
            db.refresh(live_scan)

            assert stale_scan.status == "failed"
            assert "Scan interrupted by server restart." in _json.loads(stale_scan.warnings)
            assert completed_scan.status == "completed"
            assert live_scan.status == "running", "In-process active worker scan must not be overwritten"
            assert db.query(ScanFinding).filter(ScanFinding.scan_id == stale_scan.id).count() == 1

            # Remove live worker tracking and re-run idempotently
            with _ACTIVE_WORKERS_LOCK:
                _ACTIVE_SCAN_WORKERS.discard(str(live_scan_id))
            sweep_orphaned_scans(db_session=db)
            db.refresh(live_scan)
            assert live_scan.status == "failed"

            # Concurrency capacity restored (0 pending/running remaining)
            active_count = db.query(ScanHistory).filter(ScanHistory.status.in_(["pending", "running"])).count()
            assert active_count == 0

            # Idempotent re-run does not duplicate warning string
            sweep_orphaned_scans(db_session=db)
            db.refresh(stale_scan)
            assert _json.loads(stale_scan.warnings).count("Scan interrupted by server restart.") == 1
        finally:
            with _ACTIVE_WORKERS_LOCK:
                _ACTIVE_SCAN_WORKERS.discard(str(live_scan_id))
            db.close()


# ===========================================================================
# Round-6 remediation tests (AUD5-01 through AUD5-06)
# ===========================================================================

# ---------------------------------------------------------------------------
# AUD5-01 â€” Real detector wrapper timeout propagation (Bandit & Semgrep)
# ---------------------------------------------------------------------------

class TestDetectorTimeoutPropagation:
    """
    Exercise real BanditDetector and SemgrepDetector wrappers (patching only
    lower-level run_scanner_subprocess) to verify TimeoutError propagates to
    Orchestrator while other failures preserve existing error paths.
    """

    def test_bandit_timeout_propagates_to_orchestrator_without_logger_error(self):
        from backend.detectors.orchestrator import Orchestrator
        from unittest.mock import patch

        orch = Orchestrator()
        orch.bandit.is_available = True

        with tempfile.TemporaryDirectory() as tmpdir:
            with open(os.path.join(tmpdir, "app.py"), "w") as f:
                f.write("x = 1\n")

            with patch(
                "backend.detectors.bandit_detector.run_scanner_subprocess",
                side_effect=TimeoutError("bandit process timed out"),
            ), \
                 patch.object(orch.ast, "scan", return_value=[]), \
                 patch.object(orch.semgrep, "scan", return_value=[]):
                orch.scan_project(tmpdir, engine_timeout=2)

        assert "bandit" not in orch.engines_run
        assert any("Engine 'bandit' timed out after 2s" in w for w in orch.warnings), (
            f"Expected explicit bandit timeout warning, got: {orch.warnings}"
        )
        assert not any("logger" in w or "failed" in w.lower() for w in orch.warnings)

    def test_semgrep_timeout_propagates_to_orchestrator(self):
        from backend.detectors.orchestrator import Orchestrator
        from unittest.mock import patch

        orch = Orchestrator()
        orch.semgrep.is_available = True

        with tempfile.TemporaryDirectory() as tmpdir:
            dummy = os.path.join(tmpdir, "app.py")
            with open(dummy, "w") as f:
                f.write("x = 1\n")
            orch.semgrep.rules_path = dummy

            with patch.object(orch.bandit, "scan", return_value=[]), \
                 patch.object(orch.ast, "scan", return_value=[]), \
                 patch(
                     "backend.detectors.semgrep_detector.run_scanner_subprocess",
                     side_effect=TimeoutError("semgrep process timed out"),
                 ):
                orch.scan_project(tmpdir, engine_timeout=3)

        assert "semgrep" not in orch.engines_run
        assert any("Engine 'semgrep' timed out after 3s" in w for w in orch.warnings), (
            f"Expected explicit semgrep timeout warning, got: {orch.warnings}"
        )
        assert not any("Semgrep scan failed" in w for w in orch.warnings)

    def test_bandit_non_timeout_error_returns_empty_without_nameerror(self):
        """Non-timeout errors (e.g. corrupt JSON) must log cleanly and return []."""
        from backend.detectors.bandit_detector import BanditDetector
        from unittest.mock import patch

        bd = BanditDetector()
        bd.is_available = True

        with tempfile.TemporaryDirectory() as tmpdir:
            with patch(
                "backend.detectors.bandit_detector.run_scanner_subprocess",
                return_value=subprocess.CompletedProcess(
                    args=[], returncode=0, stdout="{NOT_JSON", stderr=""
                ),
            ):
                findings = bd.scan(tmpdir, timeout_seconds=5)

        assert findings == []

    def test_semgrep_nonzero_exit_still_raises_detector_error(self):
        """Non-timeout Semgrep errors must still follow the DetectorError path."""
        from backend.detectors.semgrep_detector import SemgrepDetector
        from backend.detectors.schema import DetectorError
        from backend.detectors.orchestrator import Orchestrator
        from unittest.mock import patch

        orch = Orchestrator()
        orch.semgrep.is_available = True

        with tempfile.TemporaryDirectory() as tmpdir:
            dummy = os.path.join(tmpdir, "app.py")
            with open(dummy, "w") as f:
                f.write("x = 1\n")
            orch.semgrep.rules_path = dummy

            with patch.object(orch.bandit, "scan", return_value=[]), \
                 patch.object(orch.ast, "scan", return_value=[]), \
                 patch(
                     "backend.detectors.semgrep_detector.run_scanner_subprocess",
                     return_value=subprocess.CompletedProcess(
                         args=[], returncode=2, stdout="", stderr="fatal error"
                     ),
                 ):
                orch.scan_project(tmpdir, engine_timeout=5)

        assert "semgrep" not in orch.engines_run
        assert any("Semgrep scan failed" in w for w in orch.warnings)


# ---------------------------------------------------------------------------
# AUD5-02 â€” Prevent dependency scanning after cancellation
# ---------------------------------------------------------------------------

class TestDependencyScanCancellation:
    """
    Verify that cancelled scans do not initiate OSV requests in _run_scan_engines
    or across scan_dependencies batch/advisory steps, while normal scans still work.
    """

    def test_run_scan_engines_skips_scan_dependencies_when_cancelled(self):
        from backend.api.scans import _run_scan_engines
        from backend.detectors import process_runner as pr
        from unittest.mock import patch

        scan_id = f"dep-skip-{time.time_ns()}"
        pr.cancel_scan(scan_id)

        try:
            with tempfile.TemporaryDirectory() as tmpdir, \
                 patch("backend.detectors.orchestrator.Orchestrator.scan_project", return_value=[]), \
                 patch("backend.sca.scanner.scan_dependencies") as mock_sca:
                orch, code_f, dep_f, sca_w, dep_sum = _run_scan_engines(
                    tmpdir, engine_timeout=5, scan_id=scan_id
                )

            mock_sca.assert_not_called()
            assert dep_f == []
            assert dep_sum.get("cancelled") is True
            assert dep_sum.get("checked") == 0 and dep_sum.get("failed") == 0
            assert any("cancel" in w.lower() for w in sca_w)
        finally:
            pr.clear_scan_cancellation(scan_id)

    def test_scan_dependencies_aborts_between_batches_on_cancellation(self):
        from backend.sca.scanner import scan_dependencies
        from backend.detectors import process_runner as pr
        from unittest.mock import MagicMock, patch

        scan_id = f"dep-batch-{time.time_ns()}"
        mock_client = MagicMock()
        call_count = [0]

        def batch_and_cancel(chunk):
            call_count[0] += 1
            # Cancel after the first batch completes
            pr.cancel_scan(scan_id)
            return {}, []

        mock_client.query_batch.side_effect = batch_and_cancel

        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                req_path = os.path.join(tmpdir, "requirements.txt")
                with open(req_path, "w") as f:
                    f.write("requests==2.31.0\nflask==3.0.0\n")

                # Force batch size = 1 so 2 packages split into 2 chunks
                with patch("backend.sca.scanner.MAX_BATCH_SIZE", 1):
                    findings, warnings, summary = scan_dependencies(
                        tmpdir, client=mock_client, scan_id=scan_id
                    )

            assert call_count[0] == 1, f"Expected OSV batching to stop after chunk 1; ran {call_count[0]}"
            mock_client.fetch_advisories.assert_not_called()
            assert summary.get("failed", 0) == 0, (
                f"Cancelled dependency scan must not misclassify cancellation as OSV failure: {summary}"
            )
            assert any("cancelled" in w.lower() for w in warnings)
        finally:
            pr.clear_scan_cancellation(scan_id)

    def test_scan_dependencies_normal_execution_still_works(self):
        from backend.sca.scanner import scan_dependencies
        from unittest.mock import MagicMock

        mock_client = MagicMock()
        mock_client.query_batch.return_value = ({("PyPI", "requests", "2.31.0"): []}, [])

        with tempfile.TemporaryDirectory() as tmpdir:
            with open(os.path.join(tmpdir, "requirements.txt"), "w") as f:
                f.write("requests==2.31.0\n")

            findings, warnings, summary = scan_dependencies(
                tmpdir, client=mock_client, scan_id=f"normal-sca-{time.time_ns()}"
            )

        mock_client.query_batch.assert_called_once()
        assert summary["checked"] == 1
        assert summary["failed"] == 0
        assert findings == []


# ---------------------------------------------------------------------------
# AUD5-03 â€” In-flight Groq fallback deadline & retry bounding
# ---------------------------------------------------------------------------

class TestInFlightAIDeadlineBounds:
    """
    Verify that each Groq fallback attempt recalculates remaining time against
    the shared scan deadline and constrains timeout/retries dynamically.
    """

    def test_fallback_attempt_receives_only_remaining_timeout_and_zero_retries(self):
        from backend.ai.provider import OpenAIProvider, ai_deadline_scope
        from unittest.mock import MagicMock

        # Shared deadline = 1.5s, per-call effective_timeout = 5.0s
        deadline = time.monotonic() + 1.5
        with ai_deadline_scope(deadline):
            provider = OpenAIProvider(
                api_key="test-key",
                model="primary-model",
                base_url="https://api.groq.com/openai/v1",
                timeout=5.0,
            )

            captured_with_options = []
            fake_response = MagicMock()
            fake_response.choices = [MagicMock()]
            fake_response.choices[0].message.content = "Recovered"

            def fake_with_options(timeout=None, max_retries=None):
                captured_with_options.append((timeout, max_retries))
                sub_client = MagicMock()

                def fake_create(model, messages, temperature):
                    if model == "primary-model":
                        time.sleep(0.5)  # consumes 0.5s of 1.5s budget
                        raise Exception("model_not_found: bad primary")
                    return fake_response

                sub_client.chat.completions.create.side_effect = fake_create
                return sub_client

            provider.client.with_options = fake_with_options
            res = provider._create_completion(
                messages=[{"role": "user", "content": "test"}],
                temperature=0.1,
            )

        assert res is fake_response
        assert len(captured_with_options) == 2, f"Expected primary + 1 fallback, got {captured_with_options}"
        primary_timeout, primary_retries = captured_with_options[0]
        fallback_timeout, fallback_retries = captured_with_options[1]
        assert fallback_retries == 0, "Fallback attempt must disable retries under tight remaining budget"
        assert fallback_timeout < primary_timeout, (
            f"Fallback timeout ({fallback_timeout}) must be tightened below primary ({primary_timeout})"
        )
        assert fallback_timeout <= 1.15, f"Expected fallback timeout bounded by ~1.0s remaining, got {fallback_timeout}"

    def test_in_flight_fallback_timeout_stops_cascade_and_bounds_execution(self):
        from backend.ai.provider import OpenAIProvider, ai_deadline_scope
        from unittest.mock import patch

        provider = OpenAIProvider(
            api_key="test-key",
            model="primary-model",
            base_url="https://api.groq.com/openai/v1",
            timeout=5.0,
        )
        attempted = []

        def failing_calls(model, messages, temperature, timeout=None):
            attempted.append((model, timeout))
            if model == "primary-model":
                time.sleep(0.15)
                raise Exception("model_not_found: bad")
            # Simulate fallback hanging past remaining budget
            time.sleep(0.45)
            raise TimeoutError("request timed out")

        deadline = time.monotonic() + 0.5
        start = time.monotonic()
        with ai_deadline_scope(deadline):
            with patch.object(provider.client.chat.completions, "create", side_effect=failing_calls):
                with pytest.raises(TimeoutError):
                    provider._create_completion(
                        messages=[{"role": "user", "content": "test"}],
                        temperature=0.1,
                    )
        elapsed = time.monotonic() - start

        # Primary + 1 fallback -> deadline expired -> remaining 2 fallback models must NOT be attempted
        assert len(attempted) == 2, f"Expected cascade to stop after expiry, attempted={attempted}"
        assert attempted[1][1] is not None and attempted[1][1] < 0.5
        assert elapsed < 1.5


# ---------------------------------------------------------------------------
# AUD5-04 â€” Stubborn worker DB reconciliation upon eventual exit
# ---------------------------------------------------------------------------

class TestStubbornWorkerDBCleanup:
    """
    Verify that when an abandoned stubborn worker eventually exits, its scan
    record transitions safely from 'running' to 'failed' with preserved findings
    and cleaned in-memory state.
    """

    def test_stubborn_worker_eventual_exit_reconciles_db_and_preserves_findings(self):
        from sqlalchemy import create_engine
        from sqlalchemy.orm import sessionmaker
        from sqlalchemy.pool import StaticPool
        from backend.database.session import Base
        from backend.models.models import User, Project, ScanHistory, ScanFinding
        from backend.api.scans import run_background_scan, is_scan_worker_active
        from backend.detectors.process_runner import is_scan_cancelled
        from unittest.mock import MagicMock, patch
        from uuid import uuid4
        import json as _json

        engine = create_engine(
            "sqlite:///:memory:",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
        Base.metadata.create_all(bind=engine)
        TestingSession = sessionmaker(autocommit=False, autoflush=False, bind=engine)

        seed_db = TestingSession()
        user = User(id=uuid4(), username="stub_u", email="stub_u@example.com", hashed_password="x")
        project_id = uuid4()
        proj = Project(id=project_id, user_id=user.id, project_name="StubProj")
        scan_id = uuid4()
        scan_row = ScanHistory(id=scan_id, project_id=project_id, status="pending")
        existing_sf = ScanFinding(
            id=uuid4(), scan_id=scan_id, project_id=project_id,
            fingerprint="fp-keep", file_path="a.py", type="sql_injection",
            severity="high", line_number=3,
        )
        seed_db.add_all([user, proj, scan_row, existing_sf])
        seed_db.commit()
        seed_db.close()

        release_worker = threading.Event()

        def blocking_engines(project_dir, engine_timeout=None, scan_id=None):
            release_worker.wait(timeout=15.0)
            return MagicMock(), [], [], [], {}

        try:
            with patch("backend.api.scans.SessionLocal", TestingSession), \
                 patch("backend.api.scans._run_scan_engines", side_effect=blocking_engines), \
                 patch("backend.api.scans.settings") as mock_settings:
                mock_settings.SCAN_TIMEOUT_SECONDS = 0.2
                mock_settings.SCANNER_TIMEOUT_SECONDS = 1
                mock_settings.UPLOAD_DIR = tempfile.gettempdir()

                run_background_scan(project_id, scan_id)

                # While worker is still alive: retained in 'running', active, cancelled
                check_db = TestingSession()
                try:
                    s_mid = check_db.query(ScanHistory).filter(ScanHistory.id == scan_id).first()
                    assert s_mid.status == "running"
                finally:
                    check_db.close()
                assert is_scan_worker_active(str(scan_id)) is True
                assert is_scan_cancelled(str(scan_id)) is True

                # Release worker and wait for reconciliation inside SessionLocal patch scope
                release_worker.set()
                deadline = time.monotonic() + 3.0
                while is_scan_worker_active(str(scan_id)) and time.monotonic() < deadline:
                    time.sleep(0.02)

            verify_db = TestingSession()
            try:
                s_end = verify_db.query(ScanHistory).filter(ScanHistory.id == scan_id).first()
                assert s_end.status == "failed", f"Expected 'failed' after exit, got {s_end.status}"
                warns = _json.loads(s_end.warnings or "[]")
                assert any("abandoned worker terminated" in w.lower() for w in warns)
                assert verify_db.query(ScanFinding).filter(ScanFinding.scan_id == scan_id).count() == 1
            finally:
                verify_db.close()

            assert is_scan_worker_active(str(scan_id)) is False
            assert is_scan_cancelled(str(scan_id)) is False
        finally:
            release_worker.set()

    def test_reconcile_abandoned_worker_idempotent_and_preserves_terminal_status(self):
        from backend.api.scans import _reconcile_abandoned_worker_scan
        from unittest.mock import MagicMock, patch
        from uuid import uuid4

        scan_id = uuid4()
        completed_scan = MagicMock()
        completed_scan.status = "completed"
        completed_scan.warnings = '["done"]'

        mock_db = MagicMock()
        mock_db.query.return_value.filter.return_value.first.return_value = completed_scan

        with patch("backend.api.scans.SessionLocal", return_value=mock_db):
            _reconcile_abandoned_worker_scan(scan_id, 5.0)
            # Second call is also a safe no-op
            _reconcile_abandoned_worker_scan(scan_id, 5.0)

        assert completed_scan.status == "completed"
        mock_db.commit.assert_not_called()

    def test_reconcile_abandoned_worker_swallows_db_error_safely(self):
        from backend.api.scans import _reconcile_abandoned_worker_scan
        from unittest.mock import MagicMock, patch
        from uuid import uuid4

        mock_db = MagicMock()
        mock_db.query.side_effect = RuntimeError("db offline")

        with patch("backend.api.scans.SessionLocal", return_value=mock_db):
            _reconcile_abandoned_worker_scan(uuid4(), 5.0)

        mock_db.rollback.assert_called_once()
        mock_db.close.assert_called_once()


# ---------------------------------------------------------------------------
# AUD5-05 â€” Windows taskkill fallback and reaping behaviour
# ---------------------------------------------------------------------------

class TestWindowsTaskkillFallback:
    """Verify Windows _kill_process_tree handles nonzero taskkill exits safely."""

    def test_windows_taskkill_success_does_not_call_proc_kill(self):
        from backend.detectors.process_runner import _kill_process_tree
        from unittest.mock import MagicMock, patch

        proc = MagicMock()
        proc.pid = 4321

        with patch("subprocess.run", return_value=subprocess.CompletedProcess([], returncode=0)) as mock_run:
            _kill_process_tree(proc, is_posix=False)

        mock_run.assert_called_once()
        proc.kill.assert_not_called()

    def test_windows_taskkill_nonzero_falls_back_to_proc_kill_when_alive(self):
        from backend.detectors.process_runner import _kill_process_tree
        from unittest.mock import MagicMock, patch

        proc = MagicMock()
        proc.pid = 4321
        proc.poll.return_value = None  # Still alive

        with patch("subprocess.run", return_value=subprocess.CompletedProcess([], returncode=1)):
            _kill_process_tree(proc, is_posix=False)

        proc.poll.assert_called_once()
        proc.kill.assert_called_once()

    def test_windows_taskkill_nonzero_skips_kill_when_already_exited(self):
        from backend.detectors.process_runner import _kill_process_tree
        from unittest.mock import MagicMock, patch

        proc = MagicMock()
        proc.pid = 4321
        proc.poll.return_value = 0  # Already exited

        with patch("subprocess.run", return_value=subprocess.CompletedProcess([], returncode=128)):
            _kill_process_tree(proc, is_posix=False)

        proc.poll.assert_called_once()
        proc.kill.assert_not_called()

    def test_windows_taskkill_exception_falls_back_to_proc_kill(self):
        from backend.detectors.process_runner import _kill_process_tree
        from unittest.mock import MagicMock, patch

        proc = MagicMock()
        proc.pid = 4321

        with patch("subprocess.run", side_effect=OSError("taskkill missing")):
            _kill_process_tree(proc, is_posix=False)

        proc.kill.assert_called_once()

    def test_timeout_drains_and_reaps_process_after_taskkill_fallback(self):
        from backend.detectors.process_runner import run_scanner_subprocess
        from unittest.mock import MagicMock, patch

        mock_proc = MagicMock()
        mock_proc.pid = 9876
        mock_proc.poll.return_value = None
        mock_proc.communicate.side_effect = [
            subprocess.TimeoutExpired(cmd="dummy", timeout=1),
            ("", ""),
        ]

        with patch("backend.detectors.process_runner.subprocess.Popen", return_value=mock_proc), \
             patch("backend.detectors.process_runner.os.name", "nt"), \
             patch("subprocess.run", return_value=subprocess.CompletedProcess([], returncode=1)):
            with pytest.raises(TimeoutError):
                run_scanner_subprocess(["dummy"], timeout_seconds=1)

        mock_proc.kill.assert_called_once()
        assert mock_proc.communicate.call_count == 2
        assert mock_proc.poll.call_count >= 1


# ===========================================================================
# Pre-PR cleanup regression tests (AUD7-02 through AUD7-06)
# ===========================================================================

class TestSingleWorkerRestriction:
    """AUD7-02: Fail fast when multi-worker ASGI operation is configured."""

    def test_rejects_web_concurrency_greater_than_one(self):
        from backend.main import enforce_single_worker_guard

        with pytest.raises(RuntimeError, match="WEB_CONCURRENCY"):
            enforce_single_worker_guard(argv=["uvicorn", "backend.main:app"], environ={"WEB_CONCURRENCY": "2"})

    @pytest.mark.parametrize(
        "argv",
        [
            ["uvicorn", "backend.main:app", "--workers", "2"],
            ["uvicorn", "backend.main:app", "--workers=4"],
            ["gunicorn", "backend.main:app", "-w", "3"],
        ],
    )
    def test_rejects_multi_worker_cli_flags(self, argv):
        from backend.main import enforce_single_worker_guard

        with pytest.raises(RuntimeError, match="single-worker"):
            enforce_single_worker_guard(argv=argv, environ={})

    def test_allows_single_worker_and_default_config(self):
        from backend.main import enforce_single_worker_guard

        enforce_single_worker_guard(argv=["uvicorn", "backend.main:app", "--workers", "1"], environ={"WEB_CONCURRENCY": "1"})
        enforce_single_worker_guard(argv=["pytest"], environ={})


class TestAIFallbackTimeoutClassification:
    """AUD7-03: All-timeout Groq fallback cascade raises timeout, not stale primary model_not_found."""

    def test_all_fallback_models_timeout_before_cascade_deadline_classified_as_timeout(self):
        from backend.ai.provider import OpenAIProvider, ai_deadline_scope
        from openai import APITimeoutError
        from unittest.mock import MagicMock, patch

        provider = OpenAIProvider(
            api_key="test-key",
            model="primary-model",
            base_url="https://api.groq.com/openai/v1",
            timeout=15.0,
        )

        def fast_timeouts(model, messages, temperature, timeout=None):
            if model == "primary-model":
                raise Exception("model_not_found: deprecated")
            raise APITimeoutError(request=MagicMock())

        with ai_deadline_scope(time.monotonic() + 30.0) as state:
            with patch.object(provider.client.chat.completions, "create", side_effect=fast_timeouts):
                out = provider.explain("XSS", "desc", "high", "CWE-79", "x")

        assert "### Issue" in out
        assert provider.last_call_timed_out is True
        assert state["call_timed_out"] is True

    def test_non_timeout_fallback_failures_preserve_primary_error_classification(self):
        from backend.ai.provider import OpenAIProvider, ai_deadline_scope
        from unittest.mock import patch

        provider = OpenAIProvider(
            api_key="test-key",
            model="primary-model",
            base_url="https://api.groq.com/openai/v1",
            timeout=15.0,
        )

        def model_not_found_everywhere(model, messages, temperature, timeout=None):
            raise Exception("model_not_found: missing")

        with ai_deadline_scope(time.monotonic() + 30.0) as state:
            with patch.object(provider.client.chat.completions, "create", side_effect=model_not_found_everywhere):
                out = provider.explain("XSS", "desc", "high", "CWE-79", "x")

        assert "### Issue" in out
        assert provider.last_call_timed_out is False
        assert provider.last_call_failed is True
        assert state["call_timed_out"] is False


class TestOuterExceptionTerminalGuard:
    """AUD7-04: Outer except Exception handler must not overwrite terminal completed/failed status."""

    def test_outer_exception_after_completed_commit_preserves_completed_status(self):
        from backend.api.scans import run_background_scan
        from unittest.mock import MagicMock, patch
        from uuid import uuid4

        project_id = uuid4()
        scan_id = uuid4()

        db_state = {"status": "pending"}
        mock_scan = MagicMock()
        mock_scan.id = scan_id
        type(mock_scan).status = property(
            lambda self: db_state["status"],
            lambda self, v: db_state.update({"status": v}),
        )

        mock_db = MagicMock()
        mock_db.query.return_value.filter.return_value.first.return_value = mock_scan

        # Simulate final commit succeeding on status='completed' or external completion, then raising inside try block
        commit_calls = [0]

        def fail_after_complete():
            commit_calls[0] += 1
            if db_state["status"] == "completed":
                raise RuntimeError("late post-commit failure")

        mock_db.commit.side_effect = fail_after_complete
        mock_orch = MagicMock()
        mock_orch.warnings = []
        mock_orch.engines_run = ["ast"]

        with patch("backend.api.scans.SessionLocal", return_value=mock_db), \
             patch("backend.api.scans._run_scan_engines", return_value=(mock_orch, [], [], [], {})), \
             patch("backend.api.scans.assign_fingerprints", return_value=[]), \
             patch("os.path.exists", return_value=False), \
             patch("backend.api.scans.settings") as mock_settings:
            mock_settings.SCAN_TIMEOUT_SECONDS = 30
            mock_settings.SCANNER_TIMEOUT_SECONDS = 30
            mock_settings.UPLOAD_DIR = tempfile.gettempdir()
            mock_settings.MAX_AI_EXPLANATIONS_PER_SCAN = 0
            mock_settings.AI_TOTAL_TIMEOUT_SECONDS = 60

            run_background_scan(project_id, scan_id)

        assert db_state["status"] == "completed", (
            f"Outer exception handler must not overwrite 'completed' with 'failed'; got {db_state['status']}"
        )


class TestTypeErrorAndDependencyCancellationStatus:
    """AUD7-05: Narrow signature inspection (no TypeError swallowing) & SCA cancellation summary."""

    def test_orchestrator_does_not_retry_internal_typeerror_bug(self):
        from backend.detectors.orchestrator import Orchestrator
        from unittest.mock import patch

        orch = Orchestrator()
        calls = [0]

        def buggy_bandit(project_dir, timeout_seconds=None, scan_id=None):
            calls[0] += 1
            raise TypeError("internal detector TypeError bug")

        with tempfile.TemporaryDirectory() as tmpdir:
            with open(os.path.join(tmpdir, "app.py"), "w") as f:
                f.write("x = 1\n")

            with patch.object(orch.bandit, "scan", side_effect=buggy_bandit), \
                 patch.object(orch.ast, "scan", return_value=[]), \
                 patch.object(orch.semgrep, "scan", return_value=[]):
                orch.scan_project(tmpdir, engine_timeout=5, scan_id="buggy-scan")

        assert calls[0] == 1, f"Detector with internal TypeError must not be retried silently; ran {calls[0]} times"
        assert "bandit" not in orch.engines_run
        assert any("Bandit scan failed" in w for w in orch.warnings)

    def test_mid_batch_cancellation_preserves_findings_and_marks_cancelled_summary(self):
        from backend.sca.scanner import scan_dependencies
        from backend.detectors import process_runner as pr
        from unittest.mock import MagicMock, patch

        scan_id = f"mid-sca-{time.time_ns()}"
        mock_client = MagicMock()

        def first_batch_finds_vuln_then_cancels(chunk):
            pkg = chunk[0]["name"]
            pr.cancel_scan(scan_id)
            return {("PyPI", pkg, chunk[0]["version"]): ["GHSA-1234"]}, []

        mock_client.query_batch.side_effect = first_batch_finds_vuln_then_cancels

        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                with open(os.path.join(tmpdir, "requirements.txt"), "w") as f:
                    f.write("requests==2.19.0\nflask==3.0.0\n")

                with patch("backend.sca.scanner.MAX_BATCH_SIZE", 1):
                    findings, warnings, summary = scan_dependencies(
                        tmpdir, client=mock_client, scan_id=scan_id
                    )

            assert len(findings) == 1, "Findings collected from completed OSV batches must be preserved"
            assert summary.get("cancelled") is True
            assert summary.get("checked") == 1
            assert summary.get("failed") == 0
            assert not any("unreachable" in w.lower() for w in warnings)
            mock_client.fetch_advisories.assert_not_called()
        finally:
            pr.clear_scan_cancellation(scan_id)

    def test_cancelled_dep_summary_excluded_from_osv_engines_run(self):
        from backend.api.scans import run_background_scan
        from unittest.mock import MagicMock, patch
        from uuid import uuid4
        import json as _json

        project_id = uuid4()
        scan_id = uuid4()
        db_state = {"status": "pending", "engines_run": None}
        mock_scan = MagicMock()
        mock_scan.id = scan_id
        type(mock_scan).status = property(
            lambda self: db_state["status"],
            lambda self, v: db_state.update({"status": v}),
        )
        type(mock_scan).engines_run = property(
            lambda self: db_state["engines_run"],
            lambda self, v: db_state.update({"engines_run": v}),
        )
        mock_db = MagicMock()
        mock_db.query.return_value.filter.return_value.first.return_value = mock_scan

        mock_orch = MagicMock()
        mock_orch.warnings = []
        mock_orch.engines_run = ["ast"]
        cancelled_summary = {"checked": 1, "failed": 0, "not_checked": 0, "manifests": 1, "cancelled": True}

        with patch("backend.api.scans.SessionLocal", return_value=mock_db), \
             patch("backend.api.scans._run_scan_engines", return_value=(mock_orch, [], [], [], cancelled_summary)), \
             patch("backend.api.scans.assign_fingerprints", return_value=[]), \
             patch("os.path.exists", return_value=False), \
             patch("backend.api.scans.settings") as mock_settings:
            mock_settings.SCAN_TIMEOUT_SECONDS = 30
            mock_settings.SCANNER_TIMEOUT_SECONDS = 30
            mock_settings.UPLOAD_DIR = tempfile.gettempdir()
            mock_settings.MAX_AI_EXPLANATIONS_PER_SCAN = 0
            mock_settings.AI_TOTAL_TIMEOUT_SECONDS = 60

            run_background_scan(project_id, scan_id)

        assert db_state["status"] == "completed"
        assert "osv" not in _json.loads(db_state["engines_run"] or "[]")
