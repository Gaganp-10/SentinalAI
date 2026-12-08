import os
import logging
from datetime import datetime
from fastapi import APIRouter, Depends, HTTPException, BackgroundTasks, status
from sqlalchemy import text
from sqlalchemy.orm import Session
from typing import List, Optional
from uuid import UUID, uuid4

from backend.database.session import get_db, SessionLocal
from backend.models.models import Project, ScanHistory, File, Vulnerability, User, ScanFinding
from backend.models.schemas import ScanHistoryOut
from backend.api.auth import get_current_user
from backend.utils.config import settings
from backend.detectors.fingerprint import assign_fingerprints
from backend.detectors.diff import compute_scan_diff

router = APIRouter(tags=["Scans"])

logger = logging.getLogger(__name__)

import json
import time
import inspect
import threading
from backend.ai.explainer import generate_vulnerability_explanation
from backend.fixer.fix_generator import generate_patched_code, generate_template_fix
from backend.ai.provider import FallbackTemplateProvider, ai_deadline_scope
from backend.detectors.process_runner import cancel_scan, clear_scan_cancellation, is_scan_cancelled
_SEV_PRIORITY = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

# In-process registry of currently executing scan worker IDs (single-worker assumption).
_ACTIVE_WORKERS_LOCK = threading.Lock()
_ACTIVE_SCAN_WORKERS: set = set()

# Dedicated 64-bit PostgreSQL transaction-scoped advisory lock identifier for
# global scan admission serialization (AUD7-01). Distinct from
# SENTINEL_MIGRATION_LOCK_ID (74928174) in backend/database/migration.py.
SENTINEL_SCAN_ADMISSION_LOCK_ID = 74928175

# Single-process fallback mutex used strictly for non-PostgreSQL execution
# (such as SQLite in automated tests). Never a substitute for PostgreSQL
# advisory locking in multi-process or multi-replica deployments.
_SQLITE_ADMISSION_LOCK = threading.Lock()


def is_scan_worker_active(scan_id: str) -> bool:
    """Return True if a scan worker for ``scan_id`` is currently active in this process."""
    with _ACTIVE_WORKERS_LOCK:
        return str(scan_id) in _ACTIVE_SCAN_WORKERS


def _reconcile_abandoned_worker_scan(scan_history_id: UUID, outer_timeout: float) -> None:
    """
    Safely transition a scan left in 'running' after worker abandonment once the
    stubborn worker thread finally exits (AUD5-04).

    Preserves existing findings/history, never overwrites an already-terminal
    state, is idempotent, and swallows DB errors so cleanup never crashes the
    worker thread.
    """
    cleanup_db = SessionLocal()
    try:
        stale_scan = cleanup_db.query(ScanHistory).filter(ScanHistory.id == scan_history_id).first()
        if stale_scan and stale_scan.status == "running":
            stale_scan.status = "failed"
            try:
                warnings = json.loads(stale_scan.warnings) if stale_scan.warnings else []
                if not isinstance(warnings, list):
                    warnings = [str(warnings)]
            except (ValueError, TypeError):
                warnings = [str(stale_scan.warnings)] if stale_scan.warnings else []
            abandon_msg = (
                f"Scan timed out after exceeding {outer_timeout}s limit; "
                "abandoned worker terminated after grace period."
            )
            if abandon_msg not in warnings:
                warnings.append(abandon_msg)
            stale_scan.warnings = json.dumps(warnings)
            cleanup_db.commit()
    except Exception as cleanup_err:
        logger.error(f"Failed to reconcile abandoned scan {scan_history_id} on worker exit: {cleanup_err}")
        try:
            cleanup_db.rollback()
        except Exception:
            pass
    finally:
        try:
            cleanup_db.close()
        except Exception:
            pass


def _call_accepting_optional_kwargs(fn, *args, **optional_kwargs):
    """Invoke ``fn`` passing only those ``optional_kwargs`` accepted by its signature."""
    target_fn = getattr(fn, "side_effect", None) if callable(getattr(fn, "side_effect", None)) else fn
    try:
        params = inspect.signature(target_fn).parameters
        accepts_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
        filtered = (
            optional_kwargs
            if accepts_var_kw
            else {k: v for k, v in optional_kwargs.items() if k in params}
        )
    except (ValueError, TypeError):
        filtered = {}
    return fn(*args, **filtered)


def _run_scan_engines(project_dir: str, engine_timeout: int = None, scan_id: str = None):
    from backend.detectors.orchestrator import Orchestrator
    from backend.sca.scanner import scan_dependencies

    orchestrator = Orchestrator()
    code_findings = orchestrator.scan_project(project_dir, engine_timeout=engine_timeout, scan_id=scan_id)
    if scan_id and is_scan_cancelled(scan_id):
        logger.info("Skipping dependency scanning for cancelled scan %s.", scan_id)
        return orchestrator, code_findings, [], ["Dependency scan skipped due to scan cancellation."], {
            "checked": 0,
            "failed": 0,
            "not_checked": 0,
            "manifests": 0,
            "cancelled": True,
        }
    dep_findings, sca_warnings, dep_summary = _call_accepting_optional_kwargs(
        scan_dependencies, project_dir, scan_id=scan_id
    )
    return orchestrator, code_findings, dep_findings, sca_warnings, dep_summary

def run_background_scan(project_id: UUID, scan_history_id: UUID):
    """
    Executes linter tools and dependency SCA on the uploaded files, processes the results,
    invokes the AI layer ONLY for code findings, and updates the scan database with findings,
    warnings, and dependency summary.

    Timeout & worker lifecycle strategy
    -----------------------------------
    ``SCANNER_TIMEOUT_SECONDS`` is propagated directly to each scanner subprocess via
    ``run_scanner_subprocess``, which terminates the subprocess (and its entire process
    group/tree) at expiry without relying on ThreadPoolExecutor shutdown.

    ``SCAN_TIMEOUT_SECONDS`` is the outer wall for the engine execution phase.  Engines
    run inside a managed daemon ``threading.Thread`` joined with ``timeout=outer_timeout``.
    On expiry, ``cancel_scan()`` immediately kills any active subprocess tree and marks
    ``scan_id`` cancelled across orchestrator/SCA boundaries, then waits a 5 s grace
    period.  If the worker remains alive past the grace period, capacity and the
    cancellation marker are conservatively retained until the worker exits (at which
    point ``_reconcile_abandoned_worker_scan`` transitions ``running`` to ``failed``
    and clears the markers).

    The AI processing phase enforces a single shared monotonic deadline
    (``AI_TOTAL_TIMEOUT_SECONDS``) across explanations, patch generation, retries,
    and model fallbacks via ``ai_deadline_scope``.
    """
    # Create isolated database session for the background thread
    db = SessionLocal()
    # Flag: True when the scan worker is still alive at the end of run_background_scan.
    # When True, the cancellation marker is preserved for the alive worker (FINDING-3A).
    _keep_cancellation = False
    try:
        # Get scan history row
        scan = db.query(ScanHistory).filter(ScanHistory.id == scan_history_id).first()
        if not scan:
            logger.error(f"Scan history {scan_history_id} not found in database.")
            return
        if scan.status in ["completed", "failed"]:
            logger.warning(f"Scan {scan_history_id} is already in terminal status '{scan.status}'. Aborting execution.")
            return
            
        scan.status = "running"
        db.commit()
        
        project_dir = os.path.abspath(os.path.join(settings.UPLOAD_DIR, str(project_id)))
        
        all_warnings: List[str] = []

        # Enforce scan timeout. SCANNER_TIMEOUT_SECONDS applies per-engine subprocess.
        # SCAN_TIMEOUT_SECONDS is the hard outer wall for the entire scan pipeline.
        engine_timeout = settings.SCANNER_TIMEOUT_SECONDS or None
        outer_timeout = settings.SCAN_TIMEOUT_SECONDS or 300

        # Execute scan engines in a managed worker thread with coordinated cancellation.
        # When outer_timeout expires, cancel_scan() kills the active subprocess tree
        # immediately and prevents subsequent engines from starting.  The worker thread
        # is joined before any status transitions to ensure underlying execution is dead
        # before releasing execution capacity.
        scan_id_str = str(scan_history_id)
        worker_res = {}
        worker_err = {}
        worker_done = threading.Event()
        worker_state_lock = threading.Lock()
        abandon_cleanup_armed = False

        with _ACTIVE_WORKERS_LOCK:
            _ACTIVE_SCAN_WORKERS.add(scan_id_str)

        def _worker():
            try:
                worker_res["data"] = _call_accepting_optional_kwargs(
                    _run_scan_engines, project_dir, engine_timeout, scan_id=scan_id_str
                )
            except Exception as exc:
                worker_err["error"] = exc
            finally:
                worker_done.set()
                with worker_state_lock:
                    should_clear_after_abandon = abandon_cleanup_armed
                if should_clear_after_abandon:
                    # Stubborn worker has finally terminated after run_background_scan exited;
                    # reconcile stale DB 'running' status safely before releasing tracking.
                    _reconcile_abandoned_worker_scan(scan_history_id, outer_timeout)
                    clear_scan_cancellation(scan_id_str)
                    with _ACTIVE_WORKERS_LOCK:
                        _ACTIVE_SCAN_WORKERS.discard(scan_id_str)

        worker_thread = threading.Thread(
            target=_worker,
            name=f"scan-worker-{scan_id_str}",
            daemon=True,
        )
        worker_thread.start()
        worker_thread.join(timeout=outer_timeout)

        timed_out = False
        if worker_thread.is_alive():
            timed_out = True
            logger.error(f"Scan {scan_history_id} exceeded outer timeout limit of {outer_timeout}s")
            cancel_scan(scan_id_str)
            # Wait grace period for active subprocess termination and worker thread exit
            worker_thread.join(timeout=5.0)

            if worker_thread.is_alive():
                # Conservative handling: execution could not be verified terminated.
                # Do NOT mark complete or release capacity to prevent concurrency bypass.
                # Also preserve the cancellation marker so the alive worker cannot spawn
                # new subprocesses or write results (FINDING-3A fix).
                with worker_state_lock:
                    if not worker_done.is_set():
                        abandon_cleanup_armed = True
                        _keep_cancellation = True
                if _keep_cancellation:
                    logger.critical(
                        f"Scan {scan_history_id} worker thread failed to terminate after cancellation grace period. "
                        "Capacity retained to prevent concurrency bypass."
                    )
                    return

        if timed_out:
            # Outer wall hit: entire scan pipeline exceeded the hard limit.
            # Set to 'completed' with a warning so the UI renders the warning badge.
            scan = db.query(ScanHistory).filter(ScanHistory.id == scan_history_id).first()
            if scan and scan.status == "running":
                scan.status = "completed"
                scan.warnings = json.dumps([f"Scan timed out after exceeding {outer_timeout}s limit. No findings recorded."])
                scan.engines_run = json.dumps([])
                scan.total_issues = 0
                db.commit()
            return

        if "error" in worker_err:
            raise worker_err["error"]

        orchestrator, code_findings, dep_findings, sca_warnings, dep_summary = worker_res["data"]

        all_warnings.extend(orchestrator.warnings)
        all_warnings.extend(sca_warnings)

        all_findings = code_findings + dep_findings
        # Prioritize findings by severity so top findings receive AI explanations
        all_findings.sort(key=lambda f: _SEV_PRIORITY.get((f.severity or "").lower(), 5))
        
        # 3. Clear old vulnerabilities for this project's files to allow fresh scans
        project_files = db.query(File).filter(File.project_id == project_id).all()
        file_ids = [f.id for f in project_files]
        if file_ids:
            db.query(Vulnerability).filter(Vulnerability.file_id.in_(file_ids)).delete(synchronize_session=False)
            db.commit()
            
        critical_count = 0
        high_count = 0
        medium_count = 0
        low_count = 0
        
        # 4. Assign fingerprints and process each unique finding
        fingerprints = assign_fingerprints(all_findings)
        scan_findings_to_insert = []
        ai_explanations_count = 0
        max_ai_explanations = settings.MAX_AI_EXPLANATIONS_PER_SCAN if settings.MAX_AI_EXPLANATIONS_PER_SCAN is not None else 10
        ai_budget = (
            float(settings.AI_TOTAL_TIMEOUT_SECONDS)
            if settings.AI_TOTAL_TIMEOUT_SECONDS is not None
            else 60.0
        )
        ai_deadline = time.monotonic() + max(0.0, ai_budget)
        ai_timed_out = False
        ai_budget_warned = False

        with ai_deadline_scope(ai_deadline) as ai_state:
            for idx, finding in enumerate(all_findings):
                norm_path = os.path.normpath(finding.file_path).replace("\\", "/")
                # Map back to DB File record
                db_file = db.query(File).filter(
                    File.project_id == project_id,
                    File.filepath == norm_path
                ).first()
                if not db_file:
                    db_file = db.query(File).filter(
                        File.project_id == project_id,
                        File.filename == os.path.basename(norm_path)
                    ).first()
                if not db_file:
                    continue

                if finding.type == "vulnerable_dependency":
                    # CRITICAL: Dependency findings must NOT go through AI explain or fix generation
                    explanation = finding.recommendation
                    corrected_snippet = finding.suggested_fix
                    auto_fixable = False
                    fix_source = None
                else:
                    # Read full source code for code findings
                    full_file_path = os.path.join(project_dir, finding.file_path)
                    full_file_content = ""
                    if os.path.exists(full_file_path):
                        try:
                            with open(full_file_path, "r", encoding="utf-8", errors="ignore") as f:
                                full_file_content = f.read()
                        except Exception as file_err:
                            logger.warning(f"Could not read {full_file_path} content: {file_err}")

                    # Check if shared AI deadline is exceeded (covers explanations + patch generation)
                    if time.monotonic() >= ai_deadline and not ai_timed_out:
                        ai_timed_out = True
                        logger.warning(f"Scan {scan_history_id} exceeded AI budget of {ai_budget}s. Falling back to template provider.")
                        if not ai_budget_warned:
                            ai_budget_warned = True
                            all_warnings.append("AI budget exceeded; deterministic templates used for remaining findings.")

                    # Generate AI explanation (capped by MAX_AI_EXPLANATIONS_PER_SCAN and shared AI deadline)
                    if ai_explanations_count < max_ai_explanations and not ai_timed_out:
                        ai_state["call_timed_out"] = False
                        ai_state["call_failed"] = False
                        try:
                            explanation = generate_vulnerability_explanation(finding)
                            if ai_state.get("call_timed_out"):
                                logger.warning(f"AI explanation timed out for {finding.type}; fallback template used.")
                                all_warnings.append(f"AI explanation timed out for {finding.type}; fallback template used.")
                            elif ai_state.get("call_failed"):
                                logger.warning(f"AI explanation failed for {finding.type}; fallback template used.")
                                all_warnings.append(f"AI explanation failed for {finding.type}; fallback template used.")
                            else:
                                ai_explanations_count += 1
                        except Exception as ai_err:
                            err_str = str(ai_err).lower()
                            is_ai_timeout = isinstance(ai_err, TimeoutError) or "timeout" in err_str or "timed out" in err_str
                            if is_ai_timeout:
                                logger.warning(f"AI explanation timed out for {finding.type}: {ai_err}")
                                all_warnings.append(f"AI explanation timed out for {finding.type}; fallback template used.")
                            else:
                                logger.warning(f"AI explanation failed for {finding.type}: {ai_err}")
                                all_warnings.append(f"AI explanation failed for {finding.type}; fallback template used.")
                            explanation = FallbackTemplateProvider().explain(
                                type_name=finding.type,
                                description=finding.description,
                                severity=finding.severity,
                                cwe_id=finding.cwe_id,
                                code_snippet=finding.code_snippet
                            )
                    else:
                        explanation = FallbackTemplateProvider().explain(
                            type_name=finding.type,
                            description=finding.description,
                            severity=finding.severity,
                            cwe_id=finding.cwe_id,
                            code_snippet=finding.code_snippet
                        )

                    # Re-check shared AI deadline after explanation before initiating patch generation
                    if not ai_timed_out and time.monotonic() >= ai_deadline:
                        ai_timed_out = True
                        logger.warning(
                            f"Scan {scan_history_id} AI budget exhausted after explanation; "
                            "AI patch generation skipped for remaining findings."
                        )
                        if not ai_budget_warned:
                            ai_budget_warned = True
                            all_warnings.append(
                                "AI patch generation skipped for remaining findings; AI budget exhausted."
                            )

                    # Generate code fix.  When the AI deadline is exhausted, skip the AI fix path
                    # and use only the deterministic template fix (FINDING-4A fix).
                    if not ai_timed_out:
                        ai_state["call_timed_out"] = False
                        ai_state["call_failed"] = False
                        _, corrected_snippet, _, auto_fixable, fix_source = generate_patched_code(finding, full_file_content)
                        if ai_state.get("call_timed_out"):
                            all_warnings.append(f"AI patch generation timed out for {finding.type}; fallback applied.")
                            if time.monotonic() >= ai_deadline:
                                ai_timed_out = True
                                if not ai_budget_warned:
                                    ai_budget_warned = True
                                    all_warnings.append("AI budget exhausted after patch timeout; template fallback used.")
                    else:
                        # Template-only fix: deterministic, no AI call, always bounded.
                        corrected_snippet, auto_fixable = generate_template_fix(finding, full_file_content)
                        fix_source = "template" if auto_fixable else None
                    orig_norm = " ".join((finding.code_snippet or "").split())
                    fix_norm = " ".join((corrected_snippet or "").split())
                    if not corrected_snippet or fix_norm == orig_norm:
                        auto_fixable = False
                
                # Count severity
                sev = finding.severity.lower()
                if sev == "critical":
                    critical_count += 1
                elif sev == "high":
                    high_count += 1
                elif sev == "medium":
                    medium_count += 1
                else:
                    low_count += 1

                # Save vulnerability
                db_vuln = Vulnerability(
                    file_id=db_file.id,
                    type=finding.type,
                    line_number=finding.line_number,
                    severity=finding.severity,
                    description=finding.description,
                    recommendation=explanation,
                    code_snippet=finding.code_snippet,
                    suggested_fix=corrected_snippet,
                    cwe_id=finding.cwe_id,
                    owasp_category=finding.owasp_category,
                    confidence=finding.confidence,
                    source_tool=finding.source_tool,
                    fixed=False,
                    auto_fixable=auto_fixable,
                    fix_source=fix_source
                )
                db.add(db_vuln)
                db.flush()

                # Prepare historical snapshot record
                tools_list = [t.strip() for t in (finding.source_tool or "").split(",") if t.strip()]
                scan_finding = ScanFinding(
                    id=uuid4(),
                    scan_id=scan.id,
                    project_id=project_id,
                    fingerprint=fingerprints[idx],
                    file_path=norm_path,
                    type=finding.type,
                    issue_class=finding.issue_class,
                    rule_id=finding.rule_id,
                    cwe_id=finding.cwe_id,
                    severity=finding.severity,
                    line_number=finding.line_number,
                    source_tools=json.dumps(tools_list),
                    vulnerability_id=db_vuln.id,
                    package_name=getattr(finding, "package_name", None),
                    package_version=getattr(finding, "package_version", None),
                )
                scan_findings_to_insert.append(scan_finding)

        # Bulk insert scan findings snapshot
        if scan_findings_to_insert:
            db.bulk_save_objects(scan_findings_to_insert)

        # 5. Determine engines that ran successfully
        engines_run = list(orchestrator.engines_run)
        if dep_summary and not dep_summary.get("cancelled"):
            if dep_summary.get("failed", 0) == 0 or dep_summary.get("checked", 0) > 0:
                engines_run.append("osv")
            
        # Collect per-scan file coverage (exact paths, normalized separators, no .lower())
        scanned_files_set = set()
        if os.path.exists(project_dir):
            for root, _, files in os.walk(project_dir):
                for file in files:
                    rel_p = os.path.relpath(os.path.join(root, file), project_dir).replace("\\", "/")
                    scanned_files_set.add(rel_p)
        for pf in project_files:
            if pf.filepath:
                scanned_files_set.add(os.path.normpath(pf.filepath).replace("\\", "/"))
        scanned_files_list = sorted(list(scanned_files_set))

        # 6. Finalize scan metadata
        # Guard against conflicting terminal state overwrite:
        current_scan = db.query(ScanHistory).filter(ScanHistory.id == scan_history_id).first()
        if not current_scan or current_scan.status != "running":
            logger.warning(f"Scan {scan_history_id} status changed to {getattr(current_scan, 'status', None)} before final commit; discarding results.")
            return

        scan.total_issues = len(all_findings)
        scan.critical_count = critical_count
        scan.high_count = high_count
        scan.medium_count = medium_count
        scan.low_count = low_count
        scan.warnings = json.dumps(all_warnings) if all_warnings else None
        scan.dependency_summary = json.dumps(dep_summary) if dep_summary else None
        scan.engines_run = json.dumps(engines_run)
        scan.scanned_files = json.dumps(scanned_files_list)
        scan.status = "completed"
        
        # Update parent project date
        project = db.query(Project).filter(Project.id == project_id).first()
        if project:
            project.scan_date = datetime.utcnow()

        # 7. Retention pruning: keep ScanFinding rows for the 20 most recent scans per project
        completed_scans = (
            db.query(ScanHistory.id)
            .filter(ScanHistory.project_id == project_id, ScanHistory.status == "completed")
            .order_by(ScanHistory.scan_time.desc())
            .all()
        )
        if len(completed_scans) > 20:
            old_scan_ids = [s.id for s in completed_scans[20:]]
            db.query(ScanFinding).filter(
                ScanFinding.project_id == project_id,
                ScanFinding.scan_id.in_(old_scan_ids)
            ).delete(synchronize_session=False)
            
        db.commit()
        logger.info(f"Scan {scan_history_id} completed successfully. Issues: {len(all_findings)}, Warnings: {len(all_warnings)}, Engines: {engines_run}")
        
    except Exception as e:
        logger.error(f"Critical error during scan {scan_history_id}: {e}")
        try:
            scan = db.query(ScanHistory).filter(ScanHistory.id == scan_history_id).first()
            if scan and scan.status not in ("completed", "failed"):
                scan.status = "failed"
                db.commit()
        except Exception as db_err:
            logger.error(f"Failed to set scan status to FAILED: {db_err}")
    finally:
        # Only clear the cancellation marker and worker tracking when the worker is
        # verified terminated. If _keep_cancellation is True the worker is still alive
        # and will perform cleanup in its own finally block once it exits (FINDING-3A).
        if not _keep_cancellation:
            clear_scan_cancellation(str(scan_history_id))
            with _ACTIVE_WORKERS_LOCK:
                _ACTIVE_SCAN_WORKERS.discard(str(scan_history_id))
        db.close()


def _is_pg_lock_not_available(exc: Exception) -> bool:
    """Return True strictly for PostgreSQL SQLSTATE 55P03 (lock_not_available)."""
    orig = getattr(exc, "orig", exc)
    pgcode = getattr(orig, "pgcode", None) or getattr(orig, "sqlstate", None)
    if pgcode == "55P03":
        return True
    return type(orig).__name__ == "LockNotAvailable"


def _admit_scan_atomically(db: Session, project_id: UUID, max_concurrent_scans: Optional[int]) -> ScanHistory:
    """
    Atomically check global active scan capacity and persist a new 'pending'
    ScanHistory row within a single transaction (AUD7-01).

    - When ``max_concurrent_scans`` is disabled (``None`` or ``<= 0``), inserts
      and commits directly without acquiring an admission lock.
    - On PostgreSQL, rolls back any pre-existing read-only transaction, sets
      ``SET TRANSACTION ISOLATION LEVEL READ COMMITTED`` as the first statement
      in the fresh transaction, bounds lock waits via ``SET LOCAL lock_timeout``,
      and acquires transaction-scoped ``pg_advisory_xact_lock`` before counting
      active scans. Lock timeouts (SQLSTATE ``55P03`` / ``LockNotAvailable``)
      roll back cleanly and raise HTTP 503; other errors roll back and re-raise.
    - On non-PostgreSQL backends (e.g. SQLite in tests), serializes the entire
      check-and-insert critical section under ``_SQLITE_ADMISSION_LOCK``.
    """
    if max_concurrent_scans is None or max_concurrent_scans <= 0:
        scan = ScanHistory(project_id=project_id, status="pending")
        db.add(scan)
        db.commit()
        db.refresh(scan)
        return scan

    bind = db.get_bind() if hasattr(db, "get_bind") else getattr(db, "bind", None)
    is_postgres = getattr(getattr(bind, "dialect", None), "name", None) == "postgresql"

    def _run_admission() -> ScanHistory:
        try:
            if db.in_transaction():
                # Clear any read snapshot opened by auth/ownership/file checks
                # so the fresh transaction can enforce READ COMMITTED before locking.
                db.rollback()

            if is_postgres:
                # Must be first statement in the transaction before snapshots or locks.
                db.execute(text("SET TRANSACTION ISOLATION LEVEL READ COMMITTED"))
                db.execute(text("SET LOCAL lock_timeout = '5000ms'"))
                db.execute(
                    text("SELECT pg_advisory_xact_lock(CAST(:lock_id AS BIGINT))"),
                    {"lock_id": SENTINEL_SCAN_ADMISSION_LOCK_ID},
                )

            active_scans = (
                db.query(ScanHistory)
                .filter(ScanHistory.status.in_(["pending", "running"]))
                .count()
            )
            if active_scans >= max_concurrent_scans:
                db.rollback()
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail=(
                        f"Scan concurrency limit reached ({max_concurrent_scans} active scans). "
                        "Please wait for active scans to finish."
                    ),
                )

            scan = ScanHistory(project_id=project_id, status="pending")
            db.add(scan)
            db.commit()
            db.refresh(scan)
            return scan
        except HTTPException:
            raise
        except Exception as exc:
            try:
                db.rollback()
            except Exception:
                pass
            if is_postgres and _is_pg_lock_not_available(exc):
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail="Scan admission is temporarily busy due to lock contention. Please retry shortly.",
                ) from exc
            raise

    if is_postgres:
        return _run_admission()
    with _SQLITE_ADMISSION_LOCK:
        return _run_admission()


@router.post("/projects/{project_id}/scan", response_model=ScanHistoryOut, status_code=status.HTTP_202_ACCEPTED)
def trigger_scan(
    project_id: UUID,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    """
    Triggers an asynchronous scan for the given project.
    Creates a scan_history record set to 'pending' and starts background workers.
    """
    # Verify ownership
    project = db.query(Project).filter(
        Project.id == project_id,
        Project.user_id == current_user.id
    ).first()
    if not project:
        raise HTTPException(status_code=404, detail="Project not found")
        
    # Check if files exist
    files_count = db.query(File).filter(File.project_id == project_id).count()
    if files_count == 0:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Project has no uploaded files to scan. Upload files first."
        )

    # Atomically check global scan concurrency limit and register scan row
    scan = _admit_scan_atomically(db, project_id, settings.MAX_CONCURRENT_SCANS)

    # Schedule background execution only after scan admission commits
    background_tasks.add_task(run_background_scan, project_id, scan.id)

    return scan


def _resolve_owned_scan(db: Session, scan_id: UUID, user_id: UUID) -> ScanHistory:
    """Resolve a scan by ID only if its parent project is owned by user_id."""
    scan = (
        db.query(ScanHistory)
        .join(Project)
        .filter(
            ScanHistory.id == scan_id,
            Project.user_id == user_id,
        )
        .first()
    )
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    return scan


def get_owned_scan(
    scan_id: UUID,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> ScanHistory:
    """Shared FastAPI ownership dependency for scan_id-scoped routes."""
    return _resolve_owned_scan(db, scan_id, current_user.id)


@router.get("/scans/{scan_id}", response_model=ScanHistoryOut)
def get_scan_status(
    scan: ScanHistory = Depends(get_owned_scan),
):
    """
    Polls the status and aggregate results of a security scan.
    """
    return scan


@router.get("/projects/{project_id}/scans", response_model=List[ScanHistoryOut])
def get_project_scan_history(
    project_id: UUID,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    """
    Returns the scan history list for the specified project.
    """
    # Verify ownership
    project = db.query(Project).filter(
        Project.id == project_id,
        Project.user_id == current_user.id
    ).first()
    if not project:
        raise HTTPException(status_code=404, detail="Project not found")
        
    scans = db.query(ScanHistory).filter(ScanHistory.project_id == project_id).order_by(ScanHistory.scan_time.desc()).all()
    return scans


def handle_scan_diff(
    scan_id: UUID,
    base: Optional[UUID],
    db: Session,
    current_user: User,
    project_id: Optional[UUID] = None,
    target_scan: Optional[ScanHistory] = None,
):
    # Verify target scan and project ownership
    if target_scan is None:
        target_scan = _resolve_owned_scan(db, scan_id, current_user.id)

    project = (
        db.query(Project)
        .filter(Project.id == target_scan.project_id, Project.user_id == current_user.id)
        .first()
    )
    if not project:
        raise HTTPException(status_code=404, detail="Project not found")

    if project_id is not None:
        requested_project = (
            db.query(Project)
            .filter(Project.id == project_id, Project.user_id == current_user.id)
            .first()
        )
        if not requested_project:
            raise HTTPException(status_code=404, detail="Project not found")
        if project.id != requested_project.id:
            raise HTTPException(status_code=400, detail="Scan does not belong to the specified project")

    if target_scan.status == "failed":
        raise HTTPException(status_code=400, detail="Cannot compare a scan with failed status")

    # Determine base scan
    if not base:
        base_scan = (
            db.query(ScanHistory)
            .filter(
                ScanHistory.project_id == project.id,
                ScanHistory.status == "completed",
                ScanHistory.scan_time < target_scan.scan_time,
            )
            .order_by(ScanHistory.scan_time.desc())
            .first()
        )
        if not base_scan:
            return {
                "baseline": True,
                "scan_id": str(scan_id),
                "notes": ["first scan, nothing to compare"],
            }
    else:
        if base == scan_id:
            raise HTTPException(status_code=400, detail="A scan cannot be compared with itself")

        base_scan = (
            db.query(ScanHistory)
            .join(Project)
            .filter(
                ScanHistory.id == base,
                ScanHistory.project_id == target_scan.project_id,
                Project.user_id == current_user.id,
            )
            .first()
        )
        if not base_scan:
            raise HTTPException(status_code=404, detail="Base scan not found")

        if base_scan.status == "failed":
            raise HTTPException(status_code=400, detail="Base scan has failed status and cannot be used for comparison")

        # Retention window check (must be within the 20 most recent completed scans)
        retained = (
            db.query(ScanHistory.id)
            .filter(ScanHistory.project_id == project.id, ScanHistory.status == "completed")
            .order_by(ScanHistory.scan_time.desc())
            .limit(20)
            .all()
        )
        retained_ids = {s.id for s in retained}
        if base_scan.id not in retained_ids:
            raise HTTPException(status_code=400, detail="Base scan is older than the retention window of 20 scans")

    return compute_scan_diff(db, target_scan, base_scan, project)


@router.get("/projects/{project_id}/scans/{scan_id}/diff")
def get_project_scan_diff(
    project_id: UUID,
    scan_id: UUID,
    base: Optional[UUID] = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    target_scan: ScanHistory = Depends(get_owned_scan),
):
    """
    Compares the given scan against a base scan (defaults to previous completed scan).
    Returns categorized findings: new, resolved, persisting, regressed, not_comparable.
    """
    return handle_scan_diff(scan_id, base, db, current_user, project_id=project_id, target_scan=target_scan)


@router.get("/scans/{scan_id}/diff")
def get_scan_diff(
    scan_id: UUID,
    base: Optional[UUID] = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    target_scan: ScanHistory = Depends(get_owned_scan),
):
    """
    Double-mounted scan diff endpoint.
    """
    return handle_scan_diff(scan_id, base, db, current_user, target_scan=target_scan)

