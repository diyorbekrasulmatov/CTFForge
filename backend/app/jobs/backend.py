"""JobBackend abstraction (Inline test/dev-local and Redis/RQ worker) + SSE event bus."""

from __future__ import annotations

import hashlib
import logging
import os
import queue
import re
import secrets
import threading
import uuid
import warnings
from abc import ABC, abstractmethod
from collections import defaultdict
from concurrent.futures import Future, ThreadPoolExecutor
from typing import Any

from redis import Redis
from rq import Queue
from sqlalchemy import event, false, select, update
from sqlalchemy.orm import Session, sessionmaker

from app.config import JobBackendType, RunMode, Settings
from app.core.crypto import VaultCipher
from app.db.session import refresh_readonly_regex
from app.db.base import utc_now
from app.db.models import Challenge, ChallengeFile, Job, JobArtifact
from app.services.challenges import add_encrypted_flag
from app.services.timeline import record_timeline
from app.uploads.storage import (
    _ensure_owner_dir,
    blob_publish_lock,
    cleanup_unreferenced_blob_in_lock,
    get_challenge_quota_lock,
    resolve_blob_path,
)
from engines.file_analyzer.analyzer import (
    EXIFTOOL_JSON_WITHHELD_NOTICE,
    sanitize_exiftool_stderr,
    sanitize_exiftool_stdout,
    sanitize_exiftool_text_line,
)
from engines.flags import (
    compile_safe_flag_regex,
    extract_custom_literal_prefixes,
    extract_flag_candidates,
    redact_flags_in_text,
)
from runner.executor import (
    INCOMPLETE_TERMINATION_NOTICE,
    TRUNCATED_LINE_NOTICE,
    run_tool_job,
    sanitize_job_workdir_paths,
)
from runner.validators import get_offline_tool


_SAFE_RUNNER_ERROR_RE = re.compile(
    r"^(?:Job cancelled by operator|Output stream processing aborted safely|"
    r"Execution timed out after \d+s|Process exited with code \d+|"
    r"Process terminated by signal \d+)$"
)
ORPHANED_JOB_RESTART_ERROR = "Interrupted by service restart"


def reconcile_orphaned_jobs(
    session_factory: sessionmaker[Session],
    *,
    event_bus: JobEventBus | None = None,
) -> int:
    """Mark orphaned queued/running jobs as failed after an inline-backend service restart (QA-I-01)."""
    now = utc_now()
    with session_factory() as db:
        orphaned = db.scalars(
            select(Job).where(Job.status.in_(("queued", "running")))
        ).all()
        orphan_rows = [
            (
                job.id,
                job.challenge_id,
                job.created_by,
                job.tool_id,
            )
            for job in orphaned
            if not (event_bus is not None and event_bus.is_active(str(job.id)))
        ]
        # Release the SELECT snapshot before starting write-first UPDATE transactions in SQLite WAL.
        db.rollback()
        reconciled = 0
        for o_job_id, o_ch_id, o_created_by, o_tool_id in orphan_rows:
            upd = db.execute(
                update(Job)
                .where(Job.id == o_job_id, Job.status.in_(("queued", "running")))
                .values(
                    status="failed",
                    error_message=ORPHANED_JOB_RESTART_ERROR,
                    finished_at=now,
                )
            )
            if upd.rowcount > 0:
                reconciled += 1
                record_timeline(
                    db,
                    challenge_id=o_ch_id,
                    actor_user_id=o_created_by,
                    event_type="job.failed",
                    summary=f"Tool '{o_tool_id}' failed: {ORPHANED_JOB_RESTART_ERROR}",
                    details={
                        "job_id": str(o_job_id),
                        "tool_id": o_tool_id,
                        "reason": "service_restart",
                    },
                )
        if reconciled > 0:
            db.commit()
        else:
            db.rollback()
    return reconciled


def _strip_truncated_partial_line(
    text: str,
    *,
    was_truncated: bool,
    notice: str = TRUNCATED_LINE_NOTICE,
) -> str:
    """Fail closed on any incomplete trailing line when stream output was truncated/terminated."""
    if not text or not was_truncated or text.endswith("\n"):
        return text
    last_nl = text.rfind("\n")
    if last_nl == -1:
        return notice
    return text[: last_nl + 1] + notice


class JobEventBus:
    """Thread-safe pub-sub event bus for live job output streaming."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._subscribers: dict[str, list[queue.Queue[dict[str, Any]]]] = defaultdict(list)
        self._active_jobs: set[str] = set()

    def mark_active(self, job_id: str) -> None:
        with self._lock:
            self._active_jobs.add(job_id)

    def mark_inactive(self, job_id: str) -> None:
        with self._lock:
            self._active_jobs.discard(job_id)

    def is_active(self, job_id: str) -> bool:
        with self._lock:
            return job_id in self._active_jobs

    def subscribe(self, job_id: str) -> queue.Queue[dict[str, Any]]:
        q: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=500)
        with self._lock:
            self._subscribers[job_id].append(q)
        return q

    def unsubscribe(self, job_id: str, q: queue.Queue[dict[str, Any]]) -> None:
        with self._lock:
            subs = self._subscribers.get(job_id)
            if subs and q in subs:
                subs.remove(q)
            if subs == []:
                self._subscribers.pop(job_id, None)

    def publish(self, job_id: str, event: dict[str, Any]) -> None:
        with self._lock:
            subs = list(self._subscribers.get(job_id, ()))
        for q in subs:
            try:
                q.put_nowait(event)
            except queue.Full:
                pass


def _store_text_artifact(
    db: Session,
    *,
    settings: Settings,
    job: Job,
    artifact_type: str,
    name: str,
    content_text: str,
    lock_already_held: bool = False,
) -> tuple[str, bool] | None:
    if not content_text:
        return None
    raw = content_text.encode("utf-8", errors="replace")
    sha256_hex = hashlib.sha256(raw).hexdigest()
    relpath = f"{sha256_hex[:2]}/{sha256_hex}"
    tmp_dir = settings.storage_dir / ".tmp"
    _ensure_owner_dir(tmp_dir)
    tmp_path = tmp_dir / f"art_{secrets.token_hex(12)}.part"
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    created_new = False
    try:
        try:
            os.fchmod(fd, 0o600)
        except OSError:
            pass
        with os.fdopen(fd, "wb") as out:
            out.write(raw)

        def _publish_dest() -> None:
            nonlocal created_new
            dest_dir = settings.storage_dir / sha256_hex[:2]
            _ensure_owner_dir(dest_dir)
            dest_path = dest_dir / sha256_hex
            if dest_path.is_symlink():
                raise ValueError("Invalid symlink at artifact destination")
            if not dest_path.exists():
                os.replace(tmp_path, dest_path)
                os.chmod(dest_path, 0o600)
                created_new = True
            else:
                tmp_path.unlink(missing_ok=True)

        if lock_already_held:
            _publish_dest()
        else:
            with blob_publish_lock(settings.storage_dir):
                _publish_dest()
    finally:
        tmp_path.unlink(missing_ok=True)

    art = JobArtifact(
        job_id=job.id,
        challenge_id=job.challenge_id,
        artifact_type=artifact_type,
        name=name,
        sha256=sha256_hex,
        size_bytes=len(raw),
        storage_relpath=relpath,
    )
    db.add(art)
    return relpath, created_new


def _get_or_create_cancel_event(
    cancel_flags: dict[str, threading.Event],
    job_key: str,
    cancel_lock: threading.Lock | None,
) -> threading.Event:
    """Return or initialize the per-job cancel Event with consistent lock synchronization."""
    if cancel_lock is not None:
        with cancel_lock:
            return cancel_flags.setdefault(job_key, threading.Event())
    return cancel_flags.setdefault(job_key, threading.Event())


def _pop_cancel_event(
    cancel_flags: dict[str, threading.Event],
    job_key: str,
    cancel_lock: threading.Lock | None,
) -> None:
    """Remove a completed/exited job cancel Event under the synchronized cancellation lock."""
    if cancel_lock is not None:
        with cancel_lock:
            cancel_flags.pop(job_key, None)
    else:
        cancel_flags.pop(job_key, None)


class _CancelledDuringPersistence(Exception):
    """Roll back a pending success, including newly published blobs."""


class JobBackendShutdownError(RuntimeError):
    """Raised when enqueue is attempted after the JobBackend has been shut down."""


def _recover_job_terminal_status(
    session_factory: sessionmaker[Session],
    job_id: uuid.UUID,
    *,
    from_statuses: tuple[str, ...],
    error_message: str,
) -> str:
    """Best-effort write-first recovery ensuring a job never remains orphaned in 'queued'/'running'.

    Must be invoked strictly OUTSIDE any active ``blob_publish_lock`` context (canonical lock order:
    ``get_challenge_quota_lock`` -> ``SQLite RESERVED`` -> ``blob_publish_lock`` ->
    ``InlineJobBackend._cancel_lock`` -> ``JobEventBus._lock``).
    """
    persisted_status = "failed"
    try:
        with session_factory() as err_db:
            upd_fail = err_db.execute(
                update(Job)
                .where(Job.id == job_id, Job.status.in_(from_statuses))
                .values(
                    status="failed",
                    error_message=error_message,
                    finished_at=utc_now(),
                )
            )
            if upd_fail.rowcount > 0:
                err_db.commit()
                persisted_status = "failed"
            else:
                err_db.rollback()
                cur = err_db.get(Job, job_id)
                if cur is not None:
                    persisted_status = cur.status
    except Exception as rec_exc:
        logging.getLogger("ctfforge").warning(
            "Recovery DB update failed for job %s (%s)", job_id, type(rec_exc).__name__
        )
    return persisted_status


def _log_future_exception(fut: Future[Any]) -> None:
    if fut.cancelled():
        return
    try:
        exc = fut.exception()
    except Exception:
        return
    if exc is not None:
        logging.getLogger("ctfforge").error(
            "Background inline job worker raised %s", type(exc).__name__
        )


def _transition_queued_job_status(
    db: Session,
    job_id: uuid.UUID,
    *,
    from_statuses: tuple[str, ...],
    target_status: str,
    error_message: str,
) -> dict[str, Any]:
    """Commit a pre-execution terminal transition while preserving concurrent cancel status."""
    upd = db.execute(
        update(Job)
        .where(Job.id == job_id, Job.status.in_(from_statuses))
        .values(
            status=target_status,
            error_message=error_message,
            finished_at=utc_now(),
        )
    )
    if upd.rowcount > 0:
        db.commit()
        return {"type": "done", "status": target_status, "exit_code": None}
    db.rollback()
    cur = db.get(Job, job_id)
    return {
        "type": "done",
        "status": cur.status if cur is not None else "cancelled",
        "exit_code": cur.exit_code if cur is not None else None,
    }


def execute_persisted_job(
    job_id: uuid.UUID,
    *,
    session_factory: sessionmaker[Session],
    settings: Settings,
    event_bus: JobEventBus,
    cancel_flags: dict[str, threading.Event],
    cancel_lock: threading.Lock | None = None,
    shutdown_event: threading.Event | None = None,
) -> None:
    """Execute a persisted Job inside runner.executor and record outputs/artifacts."""
    job_key = str(job_id)
    cancel_ev = _get_or_create_cancel_event(cancel_flags, job_key, cancel_lock)
    def _is_cancelled() -> bool:
        return cancel_ev.is_set() or (shutdown_event is not None and shutdown_event.is_set())
    event_bus.mark_active(job_key)
    done_event: dict[str, Any] | None = None
    job_missing = False
    transitioned_to_running = False

    try:
        try:
            with session_factory() as db:
                job = db.get(Job, job_id)
                if job is None:
                    job_missing = True
                    return
                initial_status = job.status
                job_file_id = job.file_id
                tool_id = job.tool_id
                worker_profile = job.worker_profile
                params = dict(job.params_json or {})
                challenge_id_val = job.challenge_id
                cf_storage_relpath: str | None = None
                if job_file_id is not None:
                    cf = db.get(ChallengeFile, job_file_id)
                    if cf is not None:
                        cf_storage_relpath = cf.storage_relpath
                # Release initial SHARED read snapshot before any write-first UPDATE jobs so SQLite WAL
                # never fails with SQLITE_BUSY_SNAPSHOT on concurrent writes (POST-R6-AUDIT-06).
                db.rollback()

                if initial_status == "cancelled" or _is_cancelled():
                    done_event = _transition_queued_job_status(
                        db,
                        job_id,
                        from_statuses=("queued", "running"),
                        target_status="cancelled",
                        error_message="Job cancelled by operator",
                    )
                    return

                if worker_profile != "offline" or get_offline_tool(tool_id) is None:
                    done_event = _transition_queued_job_status(
                        db,
                        job_id,
                        from_statuses=("queued",),
                        target_status="rejected",
                        error_message="Only approved offline jobs can run",
                    )
                    return

                if job_file_id is None:
                    done_event = _transition_queued_job_status(
                        db,
                        job_id,
                        from_statuses=("queued",),
                        target_status="rejected",
                        error_message="Missing target file_id",
                    )
                    return

                if cf_storage_relpath is None:
                    done_event = _transition_queued_job_status(
                        db,
                        job_id,
                        from_statuses=("queued",),
                        target_status="failed",
                        error_message="Target file not found",
                    )
                    return

                try:
                    blob_path = resolve_blob_path(settings.storage_dir, cf_storage_relpath)
                except Exception as exc:
                    done_event = _transition_queued_job_status(
                        db,
                        job_id,
                        from_statuses=("queued",),
                        target_status="rejected",
                        error_message=f"Unsafe or missing file blob: {type(exc).__name__}",
                    )
                    return

                with get_challenge_quota_lock(challenge_id_val):
                    # Reserve the SQLite writer before reading committed metadata.
                    # The no-op touches no rows and never upgrades a read snapshot.
                    if db.get_bind().dialect.name == "sqlite":
                        db.connection().execute(
                            update(Job.__table__).where(false()).values(status=Job.status)
                        )
                    flag_regex = db.scalar(
                        select(Challenge.flag_format_regex).where(Challenge.id == challenge_id_val)
                    )
                    refresh_readonly_regex(db, challenge_id_val)
                    # Recheck the tool and profile atomically after releasing the read snapshot.
                    started_res = db.execute(
                        update(Job)
                        .where(
                            Job.id == job_id,
                            Job.status == "queued",
                            Job.worker_profile == "offline",
                            Job.tool_id == tool_id,
                        )
                        .values(status="running", started_at=utc_now())
                    )
                    if started_res.rowcount == 0:
                        done_event = _transition_queued_job_status(
                            db,
                            job_id,
                            from_statuses=("queued",),
                            target_status="rejected",
                            error_message="The approved offline tool or profile changed",
                        )
                        return
                    db.commit()
                    transitioned_to_running = True
                    compiled_flag_rx = compile_safe_flag_regex(flag_regex)
                    is_exiftool_job = tool_id == "exiftool"
                    exiftool_json_mode = bool(is_exiftool_job and params.get("json_output"))
                    exiftool_custom_prefixes = (
                        extract_custom_literal_prefixes(flag_regex) if is_exiftool_job else ()
                    )
                event_bus.publish(job_key, {"type": "status", "status": "running"})
        except Exception:
            if not job_missing and done_event is None:
                from_st = ("running",) if transitioned_to_running else ("queued", "running")
                rec_st = _recover_job_terminal_status(
                    session_factory,
                    job_id,
                    from_statuses=from_st,
                    error_message="Job initialization failed",
                )
                done_event = {"type": "done", "status": rec_st, "exit_code": None}
            raise

        _MAX_SSE_LINE_BUF = 262_144
        _SSE_OVERFLOW_NOTICE = "[line withheld: exceeded 262144-byte SSE safety buffer]\n"
        stream_buffers: dict[str, str] = {"stdout": "", "stderr": ""}
        stream_overflowed: dict[str, bool] = {"stdout": False, "stderr": False}
        stream_buf_lock = threading.Lock()
        exiftool_json_had_stdout = False

        def _scrub_host_paths(text: str) -> str:
            return sanitize_job_workdir_paths(
                text,
                workdir_base=settings.workdir_dir,
                storage_dir=settings.storage_dir,
            )

        def _publish_redacted_line(stream_name: str, text: str) -> None:
            if not text:
                return
            text = _scrub_host_paths(text)
            if is_exiftool_job:
                if stream_name == "stdout" and exiftool_json_mode:
                    return
                if stream_name == "stdout":
                    parts = text.split("\n")
                    lf_lines = [p + "\n" for p in parts[:-1]]
                    if parts[-1]:
                        lf_lines.append(parts[-1])
                    chunk_out = "".join(
                        sanitize_exiftool_text_line(
                            ln,
                            compiled_custom=compiled_flag_rx,
                            custom_literal_prefixes=exiftool_custom_prefixes,
                        )
                        for ln in lf_lines
                    )
                else:
                    chunk_out = sanitize_exiftool_stderr(
                        text,
                        compiled_custom=compiled_flag_rx,
                        custom_literal_prefixes=exiftool_custom_prefixes,
                    )
            else:
                chunk_out = redact_flags_in_text(text, compiled_custom=compiled_flag_rx)
            event_bus.publish(
                job_key,
                {
                    "type": "output",
                    "stream": stream_name,
                    "chunk": chunk_out,
                },
            )

        def _flush_stream_text(
            stream_name: str,
            *,
            flush_all: bool,
            discard_partial: bool = False,
            discard_notice: str = TRUNCATED_LINE_NOTICE,
        ) -> None:
            if not flush_all:
                return
            if is_exiftool_job and exiftool_json_mode and stream_name == "stdout":
                stream_overflowed[stream_name] = False
                stream_buffers[stream_name] = ""
                return
            if stream_overflowed.get(stream_name, False):
                stream_overflowed[stream_name] = False
                stream_buffers[stream_name] = ""
                event_bus.publish(
                    job_key,
                    {
                        "type": "output",
                        "stream": stream_name,
                        "chunk": _SSE_OVERFLOW_NOTICE,
                    },
                )
                return
            buf = stream_buffers.get(stream_name, "")
            if not buf:
                return
            stream_buffers[stream_name] = ""
            if discard_partial:
                event_bus.publish(
                    job_key,
                    {
                        "type": "output",
                        "stream": stream_name,
                        "chunk": discard_notice,
                    },
                )
                return
            _publish_redacted_line(stream_name, buf)

        def _on_chunk(stream_name: str, chunk: str) -> None:
            nonlocal exiftool_json_had_stdout
            if not chunk:
                return
            with stream_buf_lock:
                if is_exiftool_job and exiftool_json_mode and stream_name == "stdout":
                    exiftool_json_had_stdout = True
                    return
                parts = chunk.split("\n")
                if len(parts) == 1:
                    if stream_overflowed.get(stream_name, False):
                        return
                    updated = stream_buffers.get(stream_name, "") + chunk
                    if len(updated) > _MAX_SSE_LINE_BUF:
                        stream_overflowed[stream_name] = True
                        stream_buffers[stream_name] = ""
                    else:
                        stream_buffers[stream_name] = updated
                    return

                first_seg = parts[0]
                if stream_overflowed.get(stream_name, False):
                    stream_overflowed[stream_name] = False
                    stream_buffers[stream_name] = ""
                    event_bus.publish(
                        job_key,
                        {
                            "type": "output",
                            "stream": stream_name,
                            "chunk": _SSE_OVERFLOW_NOTICE,
                        },
                    )
                else:
                    complete_first = stream_buffers.get(stream_name, "") + first_seg + "\n"
                    stream_buffers[stream_name] = ""
                    _publish_redacted_line(stream_name, complete_first)

                for mid_seg in parts[1:-1]:
                    _publish_redacted_line(stream_name, mid_seg + "\n")

                tail_seg = parts[-1]
                if len(tail_seg) > _MAX_SSE_LINE_BUF:
                    stream_overflowed[stream_name] = True
                    stream_buffers[stream_name] = ""
                else:
                    stream_buffers[stream_name] = tail_seg

        if _is_cancelled():
            with session_factory() as cancel_db:
                done_event = _transition_queued_job_status(
                    cancel_db,
                    job_id,
                    from_statuses=("queued", "running"),
                    target_status="cancelled",
                    error_message="Job cancelled by operator",
                )
            return

        try:
            res = run_tool_job(
                tool_id=tool_id,
                params=params,
                blob_path=blob_path,
                workdir_base=settings.workdir_dir,
                on_output_chunk=_on_chunk,
                cancel_check=_is_cancelled,
                # Direct workers without a shared cancellation owner keep
                # the original runner interface. Inline workers always pass
                # their lock so launch stays ordered against shutdown.
                **({"launch_lock": cancel_lock} if cancel_lock is not None else {}),
            )
        except Exception as exc:
            was_cancelled = _is_cancelled()
            with stream_buf_lock:
                for sname in ("stdout", "stderr"):
                    try:
                        _flush_stream_text(
                            sname,
                            flush_all=True,
                            discard_partial=True,
                            discard_notice=INCOMPLETE_TERMINATION_NOTICE,
                        )
                    except Exception:
                        stream_buffers[sname] = ""
                        stream_overflowed[sname] = False
            if is_exiftool_job and exiftool_json_mode and exiftool_json_had_stdout:
                try:
                    event_bus.publish(
                        job_key,
                        {
                            "type": "output",
                            "stream": "stdout",
                            "chunk": EXIFTOOL_JSON_WITHHELD_NOTICE,
                        },
                    )
                except Exception:
                    pass
            final_status = "cancelled" if was_cancelled else "rejected"
            err_text = (
                "Job cancelled by operator"
                if was_cancelled
                else redact_flags_in_text(
                    f"Tool execution failed ({type(exc).__name__})",
                    compiled_custom=compiled_flag_rx,
                )
            )
            try:
                with session_factory() as db:
                    upd = db.execute(
                        update(Job)
                        .where(Job.id == job_id, Job.status == "running")
                        .values(
                            status=final_status,
                            error_message=err_text,
                            finished_at=utc_now(),
                        )
                    )
                    if upd.rowcount == 0:
                        db.rollback()
                        cur = db.get(Job, job_id)
                        if cur is not None:
                            final_status = cur.status
                    db.commit()
            except Exception:
                final_status = _recover_job_terminal_status(
                    session_factory,
                    job_id,
                    from_statuses=("running",),
                    error_message=err_text,
                )
            done_event = {"type": "done", "status": final_status, "exit_code": None}
            return

        # Keep the cancel event installed until the terminal transaction completes.
        if shutdown_event is not None and shutdown_event.is_set():
            with session_factory() as cancel_db:
                done_event = _transition_queued_job_status(
                    cancel_db, job_id, from_statuses=("running",),
                    target_status="cancelled", error_message="Job cancelled by operator",
                )
            return

        terminated_early = (
            res.status in ("timed_out", "cancelled")
            or res.terminated_by_signal
            or res.drain_error
            or (res.exit_code is not None and res.exit_code < 0)
            or _is_cancelled()
        )
        stdout_truncated = res.stdout_truncated or (res.is_truncated and not res.stderr_truncated)
        stderr_truncated = res.stderr_truncated or (res.is_truncated and not res.stdout_truncated)
        stdout_incomplete = stdout_truncated or terminated_early
        stderr_incomplete = stderr_truncated or terminated_early
        stdout_notice = (
            TRUNCATED_LINE_NOTICE
            if stdout_truncated and not (res.drain_error or res.terminated_by_signal)
            else INCOMPLETE_TERMINATION_NOTICE
        )
        stderr_notice = (
            TRUNCATED_LINE_NOTICE
            if stderr_truncated and not (res.drain_error or res.terminated_by_signal)
            else INCOMPLETE_TERMINATION_NOTICE
        )

        with stream_buf_lock:
            for sname, is_incomplete, s_notice in (
                ("stdout", stdout_incomplete, stdout_notice),
                ("stderr", stderr_incomplete, stderr_notice),
            ):
                try:
                    _flush_stream_text(
                        sname,
                        flush_all=True,
                        discard_partial=is_incomplete,
                        discard_notice=s_notice,
                    )
                except Exception:
                    stream_buffers[sname] = ""
                    stream_overflowed[sname] = False

        safe_stdout = _scrub_host_paths(
            _strip_truncated_partial_line(
                res.stdout, was_truncated=stdout_incomplete, notice=stdout_notice
            )
        )
        safe_stderr = _scrub_host_paths(
            _strip_truncated_partial_line(
                res.stderr, was_truncated=stderr_incomplete, notice=stderr_notice
            )
        )
        if is_exiftool_job:
            redacted_stdout = sanitize_exiftool_stdout(
                safe_stdout,
                json_output=exiftool_json_mode,
                was_truncated=stdout_incomplete,
                compiled_custom=compiled_flag_rx,
                custom_literal_prefixes=exiftool_custom_prefixes,
            )
            redacted_stderr = sanitize_exiftool_stderr(
                safe_stderr,
                compiled_custom=compiled_flag_rx,
                custom_literal_prefixes=exiftool_custom_prefixes,
            )
            if res.error_message:
                redacted_err = (
                    res.error_message
                    if _SAFE_RUNNER_ERROR_RE.fullmatch(res.error_message)
                    else sanitize_exiftool_stderr(
                        res.error_message,
                        compiled_custom=compiled_flag_rx,
                        custom_literal_prefixes=exiftool_custom_prefixes,
                    )
                )
            else:
                redacted_err = None
        else:
            redacted_stdout = redact_flags_in_text(safe_stdout, compiled_custom=compiled_flag_rx)
            redacted_stderr = redact_flags_in_text(safe_stderr, compiled_custom=compiled_flag_rx)
            redacted_err = (
                redact_flags_in_text(_scrub_host_paths(res.error_message), compiled_custom=compiled_flag_rx)
                if res.error_message
                else None
            )

        final_status = res.status
        commit_exc: Exception | None = None
        deleted_during_exec = False
        try:
            with session_factory() as db:
                # Atomic transition from 'running' ensures a concurrent POST /cancel cannot be overwritten.
                upd = db.execute(
                    update(Job)
                    .where(Job.id == job_id, Job.status == "running")
                    .values(
                        status=res.status,
                        exit_code=res.exit_code,
                        stdout_preview=redacted_stdout[:65536],
                        stderr_preview=redacted_stderr[:16384],
                        is_truncated=res.is_truncated,
                        error_message=redacted_err,
                        finished_at=utc_now(),
                    )
                )
                if upd.rowcount == 0:
                    db.rollback()
                    job_status = db.scalar(select(Job.status).where(Job.id == job_id))
                    # Release SQLite SHARED read snapshot immediately before CPU redaction and
                    # write-first UPDATE so WAL mode cannot fail with SQLITE_BUSY_SNAPSHOT (POST-R6-AUDIT-06).
                    db.rollback()
                    if job_status is None:
                        deleted_during_exec = True
                        done_event = {"type": "done", "status": "cancelled", "exit_code": None}
                        return
                    final_status = job_status
                    if job_status == "cancelled" and not terminated_early:
                        # Cancel raced right after subprocess exit: enforce incomplete-line fail-closed trim.
                        safe_stdout = _strip_truncated_partial_line(
                            safe_stdout, was_truncated=True, notice=INCOMPLETE_TERMINATION_NOTICE
                        )
                        safe_stderr = _strip_truncated_partial_line(
                            safe_stderr, was_truncated=True, notice=INCOMPLETE_TERMINATION_NOTICE
                        )
                        if is_exiftool_job:
                            redacted_stdout = sanitize_exiftool_stdout(
                                safe_stdout,
                                json_output=exiftool_json_mode,
                                was_truncated=True,
                                compiled_custom=compiled_flag_rx,
                                custom_literal_prefixes=exiftool_custom_prefixes,
                            )
                            redacted_stderr = sanitize_exiftool_stderr(
                                safe_stderr,
                                compiled_custom=compiled_flag_rx,
                                custom_literal_prefixes=exiftool_custom_prefixes,
                            )
                        else:
                            redacted_stdout = redact_flags_in_text(
                                safe_stdout, compiled_custom=compiled_flag_rx
                            )
                            redacted_stderr = redact_flags_in_text(
                                safe_stderr, compiled_custom=compiled_flag_rx
                            )
                    # Acquire SQLite RESERVED write lock FIRST (write-first transaction, zero prior SELECT)
                    # and strictly BEFORE blob_publish_lock (canonical order: QA-D-05 + POST-R6-AUDIT-06).
                    # Preserve concurrent cancel status/error/finished_at.
                    upd_cancel = db.execute(
                        update(Job)
                        .where(Job.id == job_id)
                        .values(
                            exit_code=res.exit_code,
                            stdout_preview=redacted_stdout[:65536],
                            stderr_preview=redacted_stderr[:16384],
                            is_truncated=res.is_truncated,
                        )
                    )
                    if upd_cancel.rowcount == 0:
                        db.rollback()
                        deleted_during_exec = True
                        done_event = {"type": "done", "status": "cancelled", "exit_code": None}
                        return
                    job = db.scalar(
                        select(Job).where(Job.id == job_id).execution_options(populate_existing=True)
                    )
                    if job is None:
                        db.rollback()
                        deleted_during_exec = True
                        done_event = {"type": "done", "status": "cancelled", "exit_code": None}
                        return
                    final_status = job.status
                    db.flush()
                else:
                    job = db.get(Job, job_id)
                    if job is None:
                        db.rollback()
                        deleted_during_exec = True
                        done_event = {"type": "done", "status": "cancelled", "exit_code": None}
                        return

                if final_status != "cancelled" and _is_cancelled():
                    raise _CancelledDuringPersistence
                with blob_publish_lock(settings.storage_dir):
                    published_new_blobs: list[str] = []
                    try:
                        out_pub = _store_text_artifact(
                            db,
                            settings=settings,
                            job=job,
                            artifact_type="stdout",
                            name=f"{job.tool_id}.stdout.txt",
                            content_text=redacted_stdout,
                            lock_already_held=True,
                        )
                        if out_pub is not None and out_pub[1]:
                            published_new_blobs.append(out_pub[0])
                        err_pub = _store_text_artifact(
                            db,
                            settings=settings,
                            job=job,
                            artifact_type="stderr",
                            name=f"{job.tool_id}.stderr.txt",
                            content_text=redacted_stderr,
                            lock_already_held=True,
                        )
                        if err_pub is not None and err_pub[1]:
                            published_new_blobs.append(err_pub[0])
                        record_timeline(
                            db,
                            challenge_id=job.challenge_id,
                            actor_user_id=job.created_by,
                            event_type=f"job.{final_status}",
                            summary=f"Tool '{job.tool_id}' {final_status} (exit={job.exit_code})",
                            details={"job_id": str(job.id), "tool_id": job.tool_id, "exit_code": job.exit_code},
                        )
                        challenge = db.get(Challenge, job.challenge_id)
                        if challenge is not None and (safe_stdout or safe_stderr):
                            cipher = VaultCipher(settings.encryption_keys, settings.secret_key)
                            for stream_text in (safe_stdout, safe_stderr):
                                for candidate_val in extract_flag_candidates(
                                    stream_text, compiled_custom=compiled_flag_rx
                                ):
                                    flag_row, created = add_encrypted_flag(
                                        db,
                                        cipher=cipher,
                                        challenge=challenge,
                                        raw_value=candidate_val,
                                        status_val="candidate",
                                        source_type="job",
                                        source_ref_id=str(job.id),
                                        actor_user_id=job.created_by,
                                    )
                                    if created:
                                        record_timeline(
                                            db,
                                            challenge_id=job.challenge_id,
                                            actor_user_id=job.created_by,
                                            event_type="flag.candidate_detected",
                                            summary=f"Job '{job.tool_id}' detected flag candidate ({flag_row.value_masked})",
                                            details={"flag_id": str(flag_row.id), "job_id": str(job.id)},
                                        )
                        # SQLAlchemy fires the connection event after session
                        # before_commit hooks and flushes, immediately before
                        # the driver commit. Order it against cancellation.
                        guard_held = False

                        def _commit_guard(_connection: Any) -> None:
                            nonlocal guard_held
                            if cancel_lock is not None:
                                cancel_lock.acquire()
                                guard_held = True
                            if _is_cancelled():
                                raise _CancelledDuringPersistence

                        if final_status != "cancelled":
                            event.listen(db.connection(), "commit", _commit_guard, once=True)
                        try:
                            db.commit()
                        finally:
                            if guard_held and cancel_lock is not None:
                                cancel_lock.release()
                    except Exception:
                        db.rollback()
                        for relpath in published_new_blobs:
                            try:
                                cleanup_unreferenced_blob_in_lock(db, settings.storage_dir, relpath)
                            except Exception:
                                pass
                        raise
        except _CancelledDuringPersistence:
            with session_factory() as cancel_db:
                done_event = _transition_queued_job_status(
                    cancel_db, job_id, from_statuses=("running",),
                    target_status="cancelled", error_message="Job cancelled by operator",
                )
            return
        except Exception as exc:
            commit_exc = exc

        if deleted_during_exec:
            return

        if commit_exc is not None:
            # Invoked strictly OUTSIDE blob_publish_lock & failed session (POST-R7-AUDIT-03, POST-R8-AUDIT-07).
            persisted_status = _recover_job_terminal_status(
                session_factory,
                job_id,
                from_statuses=("running",),
                error_message="Failed to persist job results",
            )
            done_event = {"type": "done", "status": persisted_status, "exit_code": None}
            logging.getLogger("ctfforge").error(
                "Failed to persist job %s results: %s", job_key, type(commit_exc).__name__
            )
            raise commit_exc

        if is_exiftool_job and exiftool_json_mode and redacted_stdout:
            event_bus.publish(
                job_key,
                {"type": "output", "stream": "stdout", "chunk": redacted_stdout},
            )
        done_event = {"type": "done", "status": final_status, "exit_code": res.exit_code}
    except Exception:
        if not job_missing and done_event is None:
            from_st = ("running",) if transitioned_to_running else ("queued", "running")
            rec_st = _recover_job_terminal_status(
                session_factory,
                job_id,
                from_statuses=from_st,
                error_message="Unexpected job execution failure",
            )
            done_event = {"type": "done", "status": rec_st, "exit_code": None}
        raise
    finally:
        # Always clean cancel_flags even on early returns (POST-R6-AUDIT-10, POST-R7-AUDIT-03).
        _pop_cancel_event(cancel_flags, job_key, cancel_lock)
        # Mark inactive AFTER committing DB state and BEFORE broadcasting 'done' to close live/replay race.
        event_bus.mark_inactive(job_key)
        if done_event is not None:
            try:
                event_bus.publish(job_key, done_event)
            except Exception:
                pass


class JobBackend(ABC):
    @abstractmethod
    def enqueue(self, job_id: uuid.UUID) -> None:
        raise NotImplementedError

    @abstractmethod
    def request_cancel(self, job_id: uuid.UUID) -> None:
        raise NotImplementedError

    def commit_cancellation(self, db: Session, job_id: uuid.UUID) -> None:
        """Publish the cancellation and its audit before notifying a worker."""
        db.commit()
        self.request_cancel(job_id)

    def ensure_started(self) -> None:
        """Ensure background worker pool is ready when entering application lifespan."""

    def shutdown(self, *, wait: bool = True) -> None:
        """Gracefully tear down backend resources on application shutdown."""
        _ = wait


_INLINE_MAX_WORKERS = 4
_MAX_CANCEL_FLAG_ENTRIES = 1_024


class InlineJobBackend(JobBackend):
    """Runs jobs inline synchronously (test) or via a bounded thread pool (dev-local)."""

    def __init__(
        self,
        *,
        session_factory: sessionmaker[Session],
        settings: Settings,
        event_bus: JobEventBus,
        sync_mode: bool,
        max_workers: int = _INLINE_MAX_WORKERS,
    ) -> None:
        self._session_factory = session_factory
        self._settings = settings
        self._event_bus = event_bus
        self._sync_mode = sync_mode
        self._cancel_flags: dict[str, threading.Event] = {}
        self._pending_futures: dict[Future[Any], uuid.UUID] = {}
        self._retiring_executors: list[ThreadPoolExecutor] = []
        self._cancel_lock = threading.Lock()
        # Never join a worker under _cancel_lock. The lifecycle lock serializes
        # retirement/restart but is not required by workers or future callbacks.
        self._lifecycle_lock = threading.Lock()
        self._sync_idle = threading.Condition(self._cancel_lock)
        self._sync_active = 0
        self._shutdown = False
        self._shutdown_event = threading.Event()
        self._max_workers = max(1, max_workers)
        self._executor: ThreadPoolExecutor | None = (
            None
            if sync_mode
            else ThreadPoolExecutor(
                max_workers=self._max_workers,
                thread_name_prefix="ctfforge-job",
            )
        )

    def _on_future_done(self, fut: Future[Any]) -> None:
        if not fut.cancelled():
            with self._cancel_lock:
                self._pending_futures.pop(fut, None)
        _log_future_exception(fut)

    def ensure_started(self) -> None:
        with self._lifecycle_lock:
            self._start_after_drain()

    def _start_after_drain(self) -> None:
        if self._sync_mode:
            with self._cancel_lock:
                if self._shutdown:
                    self._sync_idle.wait_for(lambda: not self._sync_active)
                    self._shutdown = False
                    self._shutdown_event = threading.Event()
            return
        while True:
            with self._cancel_lock:
                retiring = list(self._retiring_executors)
            if not retiring:
                break
            for ex in retiring:
                ex.shutdown(wait=True, cancel_futures=True)
            with self._cancel_lock:
                for ex in retiring:
                    if ex in self._retiring_executors:
                        self._retiring_executors.remove(ex)
        with self._cancel_lock:
            if self._shutdown or self._executor is None:
                self._shutdown = False
                self._shutdown_event = threading.Event()
                self._executor = ThreadPoolExecutor(
                    max_workers=self._max_workers,
                    thread_name_prefix="ctfforge-job",
                )

    def enqueue(self, job_id: uuid.UUID) -> None:
        if self._sync_mode:
            with self._cancel_lock:
                if self._shutdown:
                    raise JobBackendShutdownError("InlineJobBackend has been shut down")
                shutdown_ev = self._shutdown_event
                self._sync_active += 1
            try:
                execute_persisted_job(
                    job_id,
                    session_factory=self._session_factory,
                    settings=self._settings,
                    event_bus=self._event_bus,
                    cancel_flags=self._cancel_flags,
                    cancel_lock=self._cancel_lock,
                    shutdown_event=shutdown_ev,
                )
            finally:
                with self._sync_idle:
                    self._sync_active -= 1
                    self._sync_idle.notify_all()
            return

        # Hold _cancel_lock across shutdown check AND executor.submit() to prevent
        # enqueue/shutdown TOCTOU races (POST-R8-AUDIT-08).
        with self._cancel_lock:
            if self._shutdown or self._executor is None:
                raise JobBackendShutdownError("InlineJobBackend has been shut down")
            shutdown_ev = self._shutdown_event
            fut = self._executor.submit(
                execute_persisted_job,
                job_id,
                session_factory=self._session_factory,
                settings=self._settings,
                event_bus=self._event_bus,
                cancel_flags=self._cancel_flags,
                cancel_lock=self._cancel_lock,
                shutdown_event=shutdown_ev,
            )
            self._pending_futures[fut] = job_id
        fut.add_done_callback(self._on_future_done)

    def commit_cancellation(self, db: Session, job_id: uuid.UUID) -> None:
        # The route already owns the SQLite writer. Serialize this commit
        # with the worker's launch guard so a failed commit sends no signal
        # and a successful one leaves no gap for a new subprocess to start.
        with self._cancel_lock:
            db.commit()
            self._signal_cancel_locked(job_id)

    def request_cancel(self, job_id: uuid.UUID) -> None:
        with self._cancel_lock:
            self._signal_cancel_locked(job_id)

    def _signal_cancel_locked(self, job_id: uuid.UUID) -> None:
        key = str(job_id)
        if len(self._cancel_flags) >= _MAX_CANCEL_FLAG_ENTRIES and key not in self._cancel_flags:
            # Evict stale cancel flags for jobs no longer active on the event bus.
            for stale_key in list(self._cancel_flags):
                if not self._event_bus.is_active(stale_key):
                    self._cancel_flags.pop(stale_key, None)
                if len(self._cancel_flags) < _MAX_CANCEL_FLAG_ENTRIES:
                    break
        self._cancel_flags.setdefault(key, threading.Event()).set()

    def shutdown(self, *, wait: bool = True) -> None:
        with self._lifecycle_lock:
            self._shutdown_and_drain(wait=wait)

    def _shutdown_and_drain(self, *, wait: bool) -> None:
        with self._cancel_lock:
            for ev in self._cancel_flags.values():
                ev.set()
            self._shutdown_event.set()
            self._shutdown = True
            if self._sync_mode:
                if wait:
                    self._sync_idle.wait_for(lambda: not self._sync_active)
                return
            if self._executor is not None:
                self._retiring_executors.append(self._executor)
                self._executor = None
            executors_to_shutdown = list(self._retiring_executors)
        for ex in executors_to_shutdown:
            ex.shutdown(wait=wait, cancel_futures=True)
        if wait and executors_to_shutdown:
            with self._cancel_lock:
                for ex in executors_to_shutdown:
                    if ex in self._retiring_executors:
                        self._retiring_executors.remove(ex)
        with self._cancel_lock:
            cancelled_pairs = [
                (fut, self._pending_futures.pop(fut))
                for fut in list(self._pending_futures)
                if fut.cancelled()
            ]
        for _fut, jid in cancelled_pairs:
            recovered = _recover_job_terminal_status(
                self._session_factory,
                jid,
                from_statuses=("queued",),
                error_message=ORPHANED_JOB_RESTART_ERROR,
            )
            job_key = str(jid)
            _pop_cancel_event(self._cancel_flags, job_key, self._cancel_lock)
            self._event_bus.mark_inactive(job_key)
            try:
                self._event_bus.publish(
                    job_key,
                    {"type": "done", "status": recovered, "exit_code": None},
                )
            except Exception:
                pass


class RQJobBackend(JobBackend):
    """Redis/RQ distributed worker backend for dev-docker and production."""

    def __init__(self, redis_url: str) -> None:
        self._redis = Redis.from_url(redis_url)
        self._queue = Queue("offline", connection=self._redis)

    def enqueue(self, job_id: uuid.UUID) -> None:
        self._queue.enqueue("worker.main.run_job_task", str(job_id), job_id=str(job_id))

    def request_cancel(self, job_id: uuid.UUID) -> None:
        self._redis.setex(f"ctfforge:cancel:{job_id}", 3600, "1")


def create_job_backend(
    settings: Settings,
    session_factory: sessionmaker[Session],
    event_bus: JobEventBus,
) -> JobBackend:
    if settings.job_backend == JobBackendType.RQ:
        warn_msg = (
            "Unsupported runtime configuration: CTFFORGE_JOB_BACKEND=rq selected. "
            "External RQ workers do not share process-local custom flag regex registrations, "
            "per-user quotas, live SSE JobEventBus queues, or mid-flight job cancellation polling."
        )
        warnings.warn(warn_msg, RuntimeWarning, stacklevel=2)
        logging.getLogger("ctfforge").warning(warn_msg)
        return RQJobBackend(settings.redis_url)
    return InlineJobBackend(
        session_factory=session_factory,
        settings=settings,
        event_bus=event_bus,
        sync_mode=(settings.run_mode == RunMode.TEST),
    )
