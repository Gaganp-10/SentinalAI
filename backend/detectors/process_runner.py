import os
import signal
import subprocess
import logging
import threading
from typing import List, Optional, Dict, Set

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Global scan process registry for coordinated cancellation.
#
# Race-safety design (FINDING-1A)
# --------------------------------
# The registry lock (_REGISTRY_LOCK) is the single authority for all state
# transitions on (_ACTIVE_SCAN_PROCESSES, _CANCELLED_SCANS).
#
# cancel_scan() acquires the lock, sets the cancelled flag, and reads the
# current proc — all atomically.
#
# run_scanner_subprocess() spawns Popen(), then immediately acquires the lock
# to either (a) register the proc if the scan is not cancelled, or (b) detect
# that cancellation arrived in the window between Popen() and registration and
# kill the just-spawned process.
#
# Because both paths hold the same lock for their critical section, the two
# operations are mutually exclusive:
#   • cancel_scan before Popen  → pre-launch check raises TimeoutError.
#   • cancel_scan between Popen and lock → flag is set; post-Popen atomic
#     block detects it and kills the new process before returning.
#   • cancel_scan after registration → sees proc in registry and kills it.
# ---------------------------------------------------------------------------
_REGISTRY_LOCK = threading.Lock()
_ACTIVE_SCAN_PROCESSES: Dict[str, subprocess.Popen] = {}
_CANCELLED_SCANS: Set[str] = set()


def is_scan_cancelled(scan_id: Optional[str]) -> bool:
    if not scan_id:
        return False
    with _REGISTRY_LOCK:
        return scan_id in _CANCELLED_SCANS


def cancel_scan(scan_id: str) -> None:
    """
    Cancel an active scan: atomically marks it cancelled and captures any
    registered subprocess, then kills the process tree outside the lock.

    Thread-safety: _CANCELLED_SCANS and _ACTIVE_SCAN_PROCESSES are updated
    together under _REGISTRY_LOCK so that run_scanner_subprocess's post-Popen
    atomic registration block cannot miss the cancellation.
    """
    with _REGISTRY_LOCK:
        _CANCELLED_SCANS.add(scan_id)
        proc = _ACTIVE_SCAN_PROCESSES.get(scan_id)
    # Kill outside the lock — _kill_process_tree may be slow on Windows
    # (taskkill subprocess call).  Double-kills are safe (idempotent).
    if proc is not None:
        logger.info("Cancelling active scan %s: killing process PID %s", scan_id, proc.pid)
        _kill_process_tree(proc, os.name == "posix")


def clear_scan_cancellation(scan_id: str) -> None:
    """
    Remove the cancellation marker and any stale registry entry for scan_id.
    Must only be called once the scan worker has fully terminated so that the
    cancellation marker cannot be cleared while a live worker is still running.
    """
    with _REGISTRY_LOCK:
        _CANCELLED_SCANS.discard(scan_id)
        _ACTIVE_SCAN_PROCESSES.pop(scan_id, None)


def register_scan_process(scan_id: str, proc: subprocess.Popen) -> bool:
    """
    Atomically register ``proc`` under ``scan_id`` only if ``scan_id`` has not
    already been cancelled. Returns True if registered, False if cancelled
    (in which case ``proc`` is NOT added to _ACTIVE_SCAN_PROCESSES).
    """
    with _REGISTRY_LOCK:
        if scan_id in _CANCELLED_SCANS:
            return False
        _ACTIVE_SCAN_PROCESSES[scan_id] = proc
        return True


def unregister_scan_process(scan_id: str, proc: Optional[subprocess.Popen] = None) -> None:
    """
    Remove ``scan_id`` from _ACTIVE_SCAN_PROCESSES. When ``proc`` is supplied,
    only pops the entry if it still refers to ``proc`` so cleanup of a finished
    subprocess cannot remove another active process's registration.
    """
    with _REGISTRY_LOCK:
        if proc is None or _ACTIVE_SCAN_PROCESSES.get(scan_id) is proc:
            _ACTIVE_SCAN_PROCESSES.pop(scan_id, None)

# ---------------------------------------------------------------------------
# Minimal environment allowlist for scanner subprocesses.
# Scanner tools (Bandit, Semgrep) only need a working PATH, temporary-directory
# variables and optional locale/Unicode settings.  They must NOT inherit
# application secrets (database credentials, API keys, JWT secret, SMTP
# passwords) from the backend process environment.
# ---------------------------------------------------------------------------
_SCANNER_ENV_ALLOWLIST = frozenset({
    # Shell / execution
    "PATH",
    "SHELL",
    # Temporary directory (Semgrep writes cache; Bandit may use tempfiles)
    "TMPDIR",
    "TEMP",
    "TMP",
    "XDG_CACHE_HOME",
    # Locale / Unicode (prevents UnicodeDecodeError in scanner output)
    "LANG",
    "LANGUAGE",
    "LC_ALL",
    "LC_CTYPE",
    # Semgrep-specific variables for the isolated venv
    "SEMGREP_USER_HOME",
    "SEMGREP_SEND_METRICS",
    "SEMGREP_SETTINGS_FILE",
    # Python runtime (required when running from a venv)
    "PYTHONPATH",
    "PYTHONDONTWRITEBYTECODE",
    "VIRTUAL_ENV",
    # HOME is needed by Semgrep for its settings file even with SEMGREP_USER_HOME
    "HOME",
    "USERPROFILE",    # Windows equivalent of HOME
    "SYSTEMROOT",     # Windows: needed by many system calls
    "SYSTEMDRIVE",    # Windows: drive letter (usually C:)
    "COMSPEC",        # Windows: cmd.exe path
    "WINDIR",         # Windows: Windows directory
})


def _build_scanner_env(override_env: Optional[dict] = None) -> dict:
    """
    Build a sanitized environment for scanner subprocesses by copying only
    variables on the explicit allowlist from the current process environment.

    ``override_env`` may supply additional key/value pairs (e.g. for testing).
    """
    if override_env is not None:
        # Caller provided a fully-constructed environment — use it verbatim.
        return override_env
    return {k: v for k, v in os.environ.items() if k in _SCANNER_ENV_ALLOWLIST}


def _kill_process_tree(proc: subprocess.Popen, is_posix: bool) -> None:
    """
    Terminate the process and all of its descendants.

    POSIX: The process was started in its own session (``start_new_session=True``),
    meaning PGID == proc.pid.  ``os.killpg(proc.pid, signal.SIGKILL)`` delivers
    SIGKILL to the entire process group, terminating all spawned workers even if
    the leader process has already exited.

    Windows: ``taskkill /F /T /PID`` terminates the process tree recursively,
    including child processes that ``proc.kill()`` alone would miss.
    """
    if is_posix:
        try:
            # Under start_new_session=True, pgid equals proc.pid.
            os.killpg(proc.pid, signal.SIGKILL)
            logger.debug("POSIX: sent SIGKILL to process group %s", proc.pid)
        except (ProcessLookupError, PermissionError) as exc:
            try:
                pgid = os.getpgid(proc.pid)
                os.killpg(pgid, signal.SIGKILL)
            except OSError:
                try:
                    proc.kill()
                except OSError:
                    pass
    else:
        # Windows: kill the full process tree with taskkill
        try:
            import subprocess as _sp
            res = _sp.run(
                ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                stdout=_sp.DEVNULL,
                stderr=_sp.DEVNULL,
                timeout=5,
            )
            logger.debug("Windows: taskkill /F /T /PID %s exited with %s", proc.pid, res.returncode)
            if res.returncode != 0 and proc.poll() is None:
                logger.warning(
                    "Windows: taskkill returned non-zero (%s) while PID %s is still alive; falling back to proc.kill()",
                    res.returncode, proc.pid,
                )
                try:
                    proc.kill()
                except OSError:
                    pass
        except Exception as exc:
            logger.debug("taskkill failed (%s); falling back to proc.kill()", exc)
            try:
                proc.kill()
            except OSError:
                pass


def run_scanner_subprocess(
    cmd: List[str],
    timeout_seconds: Optional[int] = None,
    cwd: Optional[str] = None,
    env: Optional[dict] = None,
    scan_id: Optional[str] = None,
) -> subprocess.CompletedProcess:
    """
    Execute a scanner subprocess with an explicit timeout, process-group isolation,
    cancellation registry coordination and a sanitized environment.

    Args:
        cmd:             Command list (no shell=True — never constructed from user input).
        timeout_seconds: Hard wall-clock limit in seconds.  Defaults to the
                         ``SCANNER_TIMEOUT_SECONDS`` environment variable (or 300 s).
        cwd:             Working directory for the subprocess.
        env:             If provided, used verbatim as the subprocess environment.
                         If None, a sanitized subset of the parent environment is
                         used (see ``_build_scanner_env``).
        scan_id:         Optional identifier of the parent scan for cancellation
                         tracking and active process registration.

    Returns:
        subprocess.CompletedProcess with stdout/stderr captured as text.

    Raises:
        TimeoutError: When the subprocess exceeds ``timeout_seconds`` or the parent
                      scan is cancelled. The process (and its entire group/tree) is
                      terminated before the exception propagates.
    """
    if scan_id and is_scan_cancelled(scan_id):
        raise TimeoutError(f"Scan {scan_id} was cancelled prior to starting {cmd[0]}.")

    # Resolve timeout
    if timeout_seconds is None:
        try:
            timeout_seconds = int(os.environ.get("SCANNER_TIMEOUT_SECONDS", "300"))
        except ValueError:
            timeout_seconds = 300
    # Guard: never allow an unlimited timeout via misconfiguration
    if timeout_seconds <= 0:
        timeout_seconds = 300

    is_posix = os.name == "posix"
    scanner_env = _build_scanner_env(env)

    kwargs = {
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "text": True,
        "cwd": cwd,
        "env": scanner_env,
    }
    if is_posix:
        # Place the subprocess in its own session so we can kill the full group.
        kwargs["start_new_session"] = True

    proc = subprocess.Popen(cmd, **kwargs)

    # ---------------------------------------------------------------------------
    # Atomic post-Popen cancellation check and registration (FINDING-1A fix).
    #
    # cancel_scan() holds _REGISTRY_LOCK when it writes _CANCELLED_SCANS.
    # We hold the same lock here when we read _CANCELLED_SCANS and write
    # _ACTIVE_SCAN_PROCESSES.  The two critical sections are therefore
    # mutually exclusive:
    #
    #   cancel_scan before this block → flag already set → we detect and kill.
    #   cancel_scan after this block  → sees proc in registry → kills it.
    #
    # In neither case can a newly spawned process escape cancellation.
    # ---------------------------------------------------------------------------
    _cancelled_during_spawn = False
    if scan_id:
        _cancelled_during_spawn = not register_scan_process(scan_id, proc)

    if _cancelled_during_spawn:
        # Cancellation arrived between Popen() and registration; kill immediately.
        logger.info(
            "Scan %s was cancelled in the spawn window; killing PID %s before execution.",
            scan_id, proc.pid,
        )
        _kill_process_tree(proc, is_posix)
        try:
            proc.communicate(timeout=2)
        except Exception:
            pass
        try:
            proc.poll()
        except Exception:
            pass
        raise TimeoutError(
            f"Scan {scan_id} was cancelled; {cmd[0]} killed before execution."
        )

    try:
        stdout, stderr = proc.communicate(timeout=timeout_seconds)
        if scan_id and is_scan_cancelled(scan_id):
            _kill_process_tree(proc, is_posix)
            raise TimeoutError(f"Scan {scan_id} was cancelled during execution of {cmd[0]}.")
        return subprocess.CompletedProcess(
            args=cmd,
            returncode=proc.returncode,
            stdout=stdout,
            stderr=stderr,
        )
    except subprocess.TimeoutExpired:
        logger.warning(
            "Scanner subprocess '%s' (PID %s) timed out after %ss. Killing process tree.",
            cmd[0], proc.pid, timeout_seconds,
        )
        _kill_process_tree(proc, is_posix)
        # Drain pipes to release resources; reap process
        try:
            proc.communicate(timeout=2)
        except Exception:
            pass
        try:
            proc.poll()
        except Exception:
            pass
        raise TimeoutError(
            f"Process {cmd[0]} timed out after {timeout_seconds}s and was terminated."
        )
    finally:
        if scan_id:
            unregister_scan_process(scan_id, proc=proc)

