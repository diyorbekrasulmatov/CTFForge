"""Tool status, job submission, cancellation, rerun, and SSE live stream endpoints."""

from __future__ import annotations

import asyncio
import json
import queue
import time
import uuid
from collections.abc import AsyncGenerator, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import FileResponse, StreamingResponse
from sqlalchemy import func, select, update
from sqlalchemy.orm import Session, selectinload

from app.api.v1.write_access import audited_challenge_read, authorize_challenge_write, revalidate_actor
from app.config import Settings
from app.db.base import utc_now
from app.db.models import Challenge, ChallengeFile, Job, JobArtifact, User
from app.deps import get_app_settings, get_auth_context, get_client_ip, get_current_user, get_db
from app.jobs.backend import JobBackend, JobBackendShutdownError, JobEventBus
from app.schemas.jobs import JobCreateRequest, JobResponse, ToolStatusResponse
from app.services.audit import log_audit
from app.services.challenges import get_challenge_or_404
from app.services.timeline import record_timeline
from app.uploads.storage import (
    build_safe_attachment_headers,
    get_challenge_quota_lock,
    redact_artifact_filename,
    resolve_blob_path,
)
from engines.file_analyzer.analyzer import sanitize_exiftool_stderr, sanitize_exiftool_stdout
from engines.flags import (
    compile_safe_flag_regex,
    extract_custom_literal_prefixes,
    redact_flags_in_structure,
    redact_flags_in_text,
)
from runner.executor import (
    describe_tool_state,
    is_full_confinement_available,
    probe_confinement,
    probe_tool_version,
)
from runner.validators import get_offline_tool, offline_tools, validate_and_build_command

router = APIRouter(tags=["jobs"])


def _get_job_backend(request: Request) -> JobBackend:
    return request.app.state.job_backend  # type: ignore[no-any-return]


def _get_event_bus(request: Request) -> JobEventBus:
    return request.app.state.job_event_bus  # type: ignore[no-any-return]


_TERMINAL_JOB_STATUSES = frozenset({"succeeded", "failed", "timed_out", "cancelled", "rejected"})
_ACTIVE_JOB_STATUSES = ("queued", "running")
_ALLOWED_JOB_STATUSES = _TERMINAL_JOB_STATUSES | frozenset(_ACTIVE_JOB_STATUSES)


def _serialize_jobs(db: Session, rows: Sequence[Job]) -> list[JobResponse]:
    """Serialize Job ORM rows with batched, flag-scrubbed challenge title and input filename."""
    if not rows:
        return []

    challenge_ids = {j.challenge_id for j in rows}
    file_ids = {j.file_id for j in rows if j.file_id is not None}

    ch_rows = db.execute(
        select(Challenge.id, Challenge.title, Challenge.flag_format_regex).where(
            Challenge.id.in_(challenge_ids)
        )
    ).all()
    ch_map: dict[uuid.UUID, tuple[str, str | None]] = {
        cid: (title, custom_rx) for cid, title, custom_rx in ch_rows
    }

    cf_map: dict[uuid.UUID, str] = {}
    if file_ids:
        cf_rows = db.execute(
            select(ChallengeFile.id, ChallengeFile.original_filename).where(
                ChallengeFile.id.in_(file_ids)
            )
        ).all()
        cf_map = {fid: fname for fid, fname in cf_rows}

    serialized: list[JobResponse] = []
    for job in rows:
        resp = JobResponse.model_validate(job)
        raw_title, custom_rx = ch_map.get(job.challenge_id, (None, None))
        resp.challenge_title = (
            redact_flags_in_text(raw_title, custom_regex=custom_rx)
            if raw_title is not None
            else None
        )
        raw_fname = cf_map.get(job.file_id) if job.file_id is not None else None
        resp.file_name = (
            redact_artifact_filename(raw_fname, custom_regex=custom_rx, display_only=True)
            if raw_fname is not None
            else None
        )
        resp.equivalent_cli = redact_flags_in_text(job.equivalent_cli, custom_regex=custom_rx)
        if job.params_json:
            resp.params_json = redact_flags_in_structure(job.params_json, custom_regex=custom_rx)
        for artifact in resp.artifacts:
            artifact.name = redact_artifact_filename(
                artifact.name, custom_regex=custom_rx, fallback="artifact.bin", display_only=True,
            )
        resp.stdout_preview = redact_flags_in_text(job.stdout_preview, custom_regex=custom_rx)
        resp.stderr_preview = redact_flags_in_text(job.stderr_preview, custom_regex=custom_rx)
        if job.error_message:
            resp.error_message = redact_flags_in_text(job.error_message, custom_regex=custom_rx)
        serialized.append(resp)
    return serialized


def _serialize_job(db: Session, job: Job) -> JobResponse:
    return _serialize_jobs(db, [job])[0]


def _last_succeeded_at_by_tool(db: Session, user: User) -> dict[str, datetime]:
    """Return the latest successful job time per tool, limited to jobs this user may see."""
    stmt = (
        select(Job.tool_id, func.max(Job.finished_at))
        .where(Job.status == "succeeded", Job.finished_at.is_not(None))
        .group_by(Job.tool_id)
    )
    if user.role != "admin":
        stmt = stmt.where(
            Job.challenge_id.in_(select(Challenge.id).where(Challenge.created_by == user.id))
        )
    return {tool_id: finished_at for tool_id, finished_at in db.execute(stmt)}


@router.get("/tools")
def list_tools(
    user: User = Depends(get_current_user),
    settings: Settings = Depends(get_app_settings),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    """Return the allowlisted tool registry with verified state, version, and parameter schema."""
    last_succeeded = _last_succeeded_at_by_tool(db, user)
    confinement = probe_confinement(settings.workdir_dir)
    confinement_ok = is_full_confinement_available(confinement)
    items: list[ToolStatusResponse] = []
    for spec in offline_tools():
        probe = probe_tool_version(spec, settings.workdir_dir)
        state, state_detail = describe_tool_state(spec, probe, confinement=confinement)
        items.append(
            ToolStatusResponse(
                tool_id=spec.tool_id,
                display_name=spec.display_name,
                description=spec.description,
                worker_profile=spec.worker_profile,
                requires_file=spec.requires_file,
                available=state == "ready",
                state=state,
                state_detail=state_detail,
                last_succeeded_at=last_succeeded.get(spec.tool_id),
                require_confinement=spec.require_confinement,
                confinement_active=confinement_ok,
                binary_path=probe["binary_path"],  # type: ignore[arg-type]
                version=probe["version"],  # type: ignore[arg-type]
                params_schema=spec.param_model.model_json_schema(),
            )
        )
    return {"items": items}


_ARCHIVED_CHALLENGE_JOB_CONFLICT_DETAIL = (
    "Cannot submit or rerun jobs on an archived challenge; unarchive the challenge first"
)


@router.post(
    "/challenges/{challenge_id}/jobs",
    response_model=JobResponse,
    status_code=status.HTTP_201_CREATED,
)
def submit_job(
    challenge_id: uuid.UUID,
    payload: JobCreateRequest,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    backend: JobBackend = Depends(_get_job_backend),
) -> JobResponse:
    """Validate tool_id + typed params and enqueue a sandboxed background job."""
    ch = get_challenge_or_404(db, challenge_id, user)
    if ch.status == "archived":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=_ARCHIVED_CHALLENGE_JOB_CONFLICT_DETAIL,
        )
    cf = db.scalar(
        select(ChallengeFile).where(
            ChallengeFile.id == payload.file_id, ChallengeFile.challenge_id == challenge_id
        )
    )
    if cf is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Target file not found in challenge"
        )

    try:
        validated = validate_and_build_command(payload.tool_id, payload.params)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except FileNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)) from exc

    if validated.spec.require_confinement:
        req_app = getattr(request, "app", None)
        req_state = getattr(req_app, "state", None)
        req_settings = getattr(req_state, "settings", None)
        workdir_dir = getattr(req_settings, "workdir_dir", None)
        confinement = probe_confinement(workdir_dir)
        if not is_full_confinement_available(confinement):
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Confinement (bwrap+seccomp) unavailable for this tool",
            )

    actor_id = user.id
    db.rollback()
    with get_challenge_quota_lock(challenge_id):
        user, ch_fresh = authorize_challenge_write(request, db, challenge_id, actor_id)
        if ch_fresh.status == "archived":
            db.rollback()
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=_ARCHIVED_CHALLENGE_JOB_CONFLICT_DETAIL,
            )
        cf_fresh = db.scalar(
            select(ChallengeFile)
            .where(ChallengeFile.id == payload.file_id, ChallengeFile.challenge_id == challenge_id)
            .execution_options(populate_existing=True)
        )
        if cf_fresh is None:
            db.rollback()
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="Target file not found in challenge"
            )

        job = Job(
            challenge_id=ch_fresh.id,
            file_id=cf_fresh.id,
            created_by=user.id,
            tool_id=validated.spec.tool_id,
            worker_profile=validated.spec.worker_profile,
            status="queued",
            params_json=validated.normalized_params,
            equivalent_cli=validated.equivalent_cli,
        )
        db.add(job)
        db.flush()

        record_timeline(
            db,
            challenge_id=ch_fresh.id,
            actor_user_id=user.id,
            event_type="job.queued",
            summary=f"Queued tool '{job.tool_id}' on '{cf_fresh.original_filename}'",
            details={"job_id": str(job.id), "tool_id": job.tool_id},
        )
        log_audit(
            db,
            action="job.queued",
            actor_user_id=user.id,
            target_type="job",
            target_id=str(job.id),
            metadata={"challenge_id": str(ch_fresh.id), "tool_id": job.tool_id},
            ip_address=get_client_ip(request),
        )
        job_id = job.id
        actor_id = user.id
        ch_id_for_tl = ch_fresh.id
        ch_flag_regex_for_tl = ch_fresh.flag_format_regex
        tool_id_for_tl = validated.spec.tool_id
        db.commit()

    try:
        backend.enqueue(job_id)
    except Exception as exc:
        is_shutdown = isinstance(exc, JobBackendShutdownError)
        err_msg = "Job runner is shutting down" if is_shutdown else "Failed to enqueue job"
        db.rollback()
        upd = db.execute(
            update(Job)
            .where(Job.id == job_id, Job.status == "queued")
            .values(
                status="failed",
                error_message=err_msg,
                finished_at=utc_now(),
            )
        )
        if upd.rowcount > 0:
            record_timeline(
                db,
                challenge_id=ch_id_for_tl,
                actor_user_id=actor_id,
                event_type="job.failed",
                summary=f"Tool '{tool_id_for_tl}' failed: {err_msg}",
                details={"job_id": str(job_id), "tool_id": tool_id_for_tl, "reason": "enqueue_error"},
                custom_regex=ch_flag_regex_for_tl,
            )
            db.commit()
        else:
            db.rollback()
        if is_shutdown:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail=err_msg,
            ) from exc
        raise
    db.expire_all()
    refreshed = db.scalar(
        select(Job).options(selectinload(Job.artifacts)).where(Job.id == job_id)
    )
    if refreshed is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Job not found")
    return _serialize_job(db, refreshed)


@router.get("/challenges/{challenge_id}/jobs")
def list_challenge_jobs(
    challenge_id: uuid.UUID,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    get_challenge_or_404(db, challenge_id, user)
    total = (
        db.scalar(select(func.count()).select_from(Job).where(Job.challenge_id == challenge_id))
        or 0
    )
    rows = db.scalars(
        select(Job)
        .options(selectinload(Job.artifacts))
        .where(Job.challenge_id == challenge_id)
        .order_by(Job.created_at.desc(), Job.id.desc())
        .offset(offset)
        .limit(limit)
    ).all()
    return {
        "items": _serialize_jobs(db, rows),
        "meta": {"total": total, "limit": limit, "offset": offset},
    }


@router.get("/jobs")
def list_all_jobs(
    status_filter: str | None = Query(default=None, alias="status", max_length=24),
    tool_id: str | None = Query(default=None, max_length=64),
    challenge_id: uuid.UUID | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    normalized_status: str | None = None
    if status_filter is not None and status_filter.strip():
        normalized_status = status_filter.strip().lower()
        if normalized_status not in _ALLOWED_JOB_STATUSES:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid job status filter",
            )

    normalized_tool: str | None = None
    if tool_id is not None and tool_id.strip():
        normalized_tool = tool_id.strip()
        if get_offline_tool(normalized_tool) is None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid tool_id filter",
            )

    count_stmt = select(func.count()).select_from(Job)
    stmt = select(Job).options(selectinload(Job.artifacts))
    if user.role != "admin":
        owned_ch_ids = select(Challenge.id).where(Challenge.created_by == user.id)
        count_stmt = count_stmt.where(Job.challenge_id.in_(owned_ch_ids))
        stmt = stmt.where(Job.challenge_id.in_(owned_ch_ids))

    if normalized_status is not None:
        count_stmt = count_stmt.where(Job.status == normalized_status)
        stmt = stmt.where(Job.status == normalized_status)
    if normalized_tool is not None:
        count_stmt = count_stmt.where(Job.tool_id == normalized_tool)
        stmt = stmt.where(Job.tool_id == normalized_tool)
    if challenge_id is not None:
        count_stmt = count_stmt.where(Job.challenge_id == challenge_id)
        stmt = stmt.where(Job.challenge_id == challenge_id)

    total = db.scalar(count_stmt) or 0
    rows = db.scalars(
        stmt.order_by(Job.created_at.desc(), Job.id.desc()).offset(offset).limit(limit)
    ).all()
    return {
        "items": _serialize_jobs(db, rows),
        "meta": {"total": total, "limit": limit, "offset": offset},
    }


@router.get("/jobs/{job_id}", response_model=JobResponse)
def get_job(
    job_id: uuid.UUID,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> JobResponse:
    job = db.scalar(select(Job).options(selectinload(Job.artifacts)).where(Job.id == job_id))
    if job is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Job not found")
    get_challenge_or_404(db, job.challenge_id, user)
    return _serialize_job(db, job)


@router.get("/jobs/{job_id}/artifacts/{artifact_id}/download")
def download_job_artifact(
    job_id: uuid.UUID,
    artifact_id: uuid.UUID,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> FileResponse:
    """Stream a persisted JobArtifact as a hardened binary attachment with ownership verification."""
    job = db.get(Job, job_id)
    if job is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Job not found")
    get_challenge_or_404(db, job.challenge_id, user)

    artifact = db.scalar(
        select(JobArtifact).where(
            JobArtifact.id == artifact_id,
            JobArtifact.job_id == job.id,
            JobArtifact.challenge_id == job.challenge_id,
        )
    )
    if artifact is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Artifact not found in job"
        )

    try:
        blob_path = resolve_blob_path(settings.storage_dir, artifact.storage_relpath)
    except (ValueError, OSError) as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Stored artifact unavailable",
        ) from exc

    actor_id, challenge_id = user.id, job.challenge_id
    identity = artifact.storage_relpath, artifact.sha256, artifact.size_bytes
    with audited_challenge_read(request, db, challenge_id, actor_id) as challenge:
        current_job = db.get(Job, job_id)
        current = db.get(JobArtifact, artifact_id)
        if (current_job is None or current_job.challenge_id != challenge_id
                or current is None or current.job_id != job_id or current.challenge_id != challenge_id):
            raise HTTPException(status_code=404, detail="Artifact not found in job")
        if (current.storage_relpath, current.sha256, current.size_bytes) != identity:
            raise HTTPException(status_code=409, detail="Artifact changed, retry the request")
        headers = build_safe_attachment_headers(
            current.name, fallback=f"{current_job.tool_id}-{current.artifact_type}.txt",
            custom_regex=challenge.flag_format_regex,
        )
        log_audit(
            db,
            action="job_artifact.downloaded",
            actor_user_id=actor_id,
            target_type="job_artifact",
            target_id=str(artifact_id),
            metadata={
                "challenge_id": str(challenge_id),
                "job_id": str(job_id),
                "artifact_type": current.artifact_type,
                "sha256": current.sha256,
                "size_bytes": current.size_bytes,
            },
            ip_address=get_client_ip(request),
            compiled_custom=compile_safe_flag_regex(challenge.flag_format_regex),
        )
    return FileResponse(
        path=blob_path,
        media_type="application/octet-stream",
        headers=headers,
    )


@router.post("/jobs/{job_id}/cancel", response_model=JobResponse)
def cancel_job(
    job_id: uuid.UUID,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    backend: JobBackend = Depends(_get_job_backend),
) -> JobResponse:
    job = db.scalar(select(Job).options(selectinload(Job.artifacts)).where(Job.id == job_id))
    if job is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Job not found")
    get_challenge_or_404(db, job.challenge_id, user)
    if job.status in _TERMINAL_JOB_STATUSES:
        return _serialize_job(db, job)

    actor_id, challenge_id = user.id, job.challenge_id
    client_ip = get_client_ip(request)
    # Recheck access even when the worker finishes while we wait. The
    # conditional UPDATE is the first statement in the new transaction.
    db.rollback()
    try:
        upd = db.execute(
            update(Job)
            .where(Job.id == job_id, Job.challenge_id == challenge_id, Job.status.in_(_ACTIVE_JOB_STATUSES))
            .values(
                status="cancelled",
                finished_at=utc_now(),
                error_message="Job cancelled by operator",
            )
        )
        actor = revalidate_actor(request, db).user
        if actor.id != actor_id:
            raise HTTPException(status_code=401, detail="Session changed")
        get_challenge_or_404(db, challenge_id, actor)
        refreshed = db.scalar(
            select(Job).options(selectinload(Job.artifacts))
            .where(Job.id == job_id, Job.challenge_id == challenge_id)
            .execution_options(populate_existing=True)
        )
        if refreshed is None:
            raise HTTPException(status_code=404, detail="Job not found")
        response = _serialize_job(db, refreshed)
        if upd.rowcount > 0:
            log_audit(
                db,
                action="job.cancelled",
                actor_user_id=actor.id,
                target_type="job",
                target_id=str(job_id),
                ip_address=client_ip,
            )
            backend.commit_cancellation(db, job_id)
        else:
            db.commit()
        return response
    except Exception:
        db.rollback()
        raise


@router.post("/jobs/{job_id}/rerun", response_model=JobResponse, status_code=status.HTTP_201_CREATED)
def rerun_job(
    job_id: uuid.UUID,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    backend: JobBackend = Depends(_get_job_backend),
) -> JobResponse:
    orig = db.get(Job, job_id)
    if orig is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Job not found")
    ch = get_challenge_or_404(db, orig.challenge_id, user)
    if ch.status == "archived":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=_ARCHIVED_CHALLENGE_JOB_CONFLICT_DETAIL,
        )
    if orig.status in _ACTIVE_JOB_STATUSES or orig.status not in _TERMINAL_JOB_STATUSES:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Cannot rerun a job while it is still queued or running",
        )
    if orig.file_id is None:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Original target file missing")
    if orig.worker_profile != "offline" or get_offline_tool(orig.tool_id) is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="Only approved offline jobs can be rerun"
        )

    return submit_job(
        orig.challenge_id,
        JobCreateRequest(
            tool_id=orig.tool_id,
            file_id=orig.file_id,
            params=dict(orig.params_json or {}),
        ),
        request=request,
        user=user,
        db=db,
        backend=backend,
    )


_SSE_POLL_SLEEP_SECONDS = 0.05
_SSE_DB_RECHECK_INTERVAL_SECONDS = 0.5
_SSE_INACTIVE_GRACE_SECONDS = 2.0
_SSE_HEARTBEAT_INTERVAL_SECONDS = 15.0
_SSE_MAX_IDLE_SECONDS = 120.0


def _format_sse(event_name: str, payload: dict[str, object]) -> str:
    return f"event: {event_name}\ndata: {json.dumps(payload)}\n\n"


@dataclass(frozen=True)
class _JobReplaySnapshot:
    """Detached scalar snapshot of a Job row so SSE generators never hold SQLAlchemy sessions."""

    status: str
    exit_code: int | None
    tool_id: str
    params_json: dict[str, Any]
    stdout_preview: str | None
    stderr_preview: str | None
    is_truncated: bool

    @classmethod
    def from_job(cls, row: Job) -> _JobReplaySnapshot:
        return cls(
            status=row.status,
            exit_code=row.exit_code,
            tool_id=row.tool_id,
            params_json=dict(row.params_json or {}),
            stdout_preview=row.stdout_preview,
            stderr_preview=row.stderr_preview,
            is_truncated=bool(row.is_truncated),
        )


@router.get("/jobs/{job_id}/stream")
async def stream_job_output(
    job_id: uuid.UUID,
    request: Request,
    settings: Settings = Depends(get_app_settings),
    bus: JobEventBus = Depends(_get_event_bus),
) -> StreamingResponse:
    """Server-Sent Events endpoint for job status and stdout/stderr output."""
    job_key = str(job_id)
    session_factory = request.app.state.session_factory
    # Authenticate and load scalar replay state in a short-lived session closed BEFORE
    # returning StreamingResponse so QueuePool connections & WAL snapshots are never pinned.
    with session_factory() as auth_db:
        auth_ctx = get_auth_context(request, db=auth_db, settings=settings)
        job = auth_db.get(Job, job_id)
        if job is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Job not found")
        ch = get_challenge_or_404(auth_db, job.challenge_id, auth_ctx.user)
        custom_rx = ch.flag_format_regex
        initial_snap = _JobReplaySnapshot.from_job(job)

    def _replay_output_and_done(row: _JobReplaySnapshot, *, include_output: bool) -> list[str]:
        out: list[str] = []
        if include_output:
            is_exiftool = row.tool_id == "exiftool"
            if is_exiftool:
                compiled_rx = compile_safe_flag_regex(custom_rx)
                custom_prefixes = extract_custom_literal_prefixes(custom_rx)
                json_mode = bool(row.params_json.get("json_output"))
            if row.stdout_preview:
                if is_exiftool:
                    safe_out_chunk = sanitize_exiftool_stdout(
                        row.stdout_preview,
                        json_output=json_mode,
                        was_truncated=row.is_truncated,
                        compiled_custom=compiled_rx,
                        custom_literal_prefixes=custom_prefixes,
                    )
                else:
                    safe_out_chunk = redact_flags_in_text(
                        row.stdout_preview, custom_regex=custom_rx
                    )
                out.append(
                    _format_sse(
                        "output",
                        {
                            "stream": "stdout",
                            "chunk": safe_out_chunk,
                        },
                    )
                )
            if row.stderr_preview:
                if is_exiftool:
                    safe_err_chunk = sanitize_exiftool_stderr(
                        row.stderr_preview,
                        compiled_custom=compiled_rx,
                        custom_literal_prefixes=custom_prefixes,
                    )
                else:
                    safe_err_chunk = redact_flags_in_text(
                        row.stderr_preview, custom_regex=custom_rx
                    )
                out.append(
                    _format_sse(
                        "output",
                        {
                            "stream": "stderr",
                            "chunk": safe_err_chunk,
                        },
                    )
                )
        out.append(_format_sse("done", {"status": row.status, "exit_code": row.exit_code}))
        return out

    def _replay_lines(row: _JobReplaySnapshot) -> list[str]:
        return [
            _format_sse("status", {"status": row.status}),
            *_replay_output_and_done(row, include_output=True),
        ]

    async def event_generator() -> AsyncGenerator[str, None]:
        if initial_snap.status in _TERMINAL_JOB_STATUSES and not bus.is_active(job_key):
            for chunk_sse in _replay_lines(initial_snap):
                yield chunk_sse
            return

        sub_q = bus.subscribe(job_key)
        try:
            if not bus.is_active(job_key):
                with session_factory() as check_db:
                    fresh = check_db.get(Job, job_id)
                    fresh_snap = _JobReplaySnapshot.from_job(fresh) if fresh is not None else None
                if fresh_snap is not None and fresh_snap.status in _TERMINAL_JOB_STATUSES:
                    for chunk_sse in _replay_lines(fresh_snap):
                        yield chunk_sse
                    return
                current_status = fresh_snap.status if fresh_snap is not None else initial_snap.status
            else:
                current_status = initial_snap.status

            yield _format_sse("status", {"status": current_status})
            now = time.monotonic()
            last_db_check = now
            last_heartbeat = now
            last_activity = now
            inactive_since: float | None = None if bus.is_active(job_key) else now
            emitted_output = False

            while True:
                if await request.is_disconnected():
                    break
                try:
                    ev = sub_q.get_nowait()
                    last_activity = time.monotonic()
                    inactive_since = None
                    ev_type = str(ev.get("type", "message"))
                    if ev_type == "output":
                        emitted_output = True
                    yield _format_sse(ev_type, ev)
                    if ev_type == "done":
                        break
                    continue
                except queue.Empty:
                    await asyncio.sleep(_SSE_POLL_SLEEP_SECONDS)

                now = time.monotonic()
                if bus.is_active(job_key):
                    inactive_since = None
                elif inactive_since is None:
                    inactive_since = now

                if (now - last_db_check) >= _SSE_DB_RECHECK_INTERVAL_SECONDS:
                    last_db_check = now
                    with session_factory() as check_db:
                        fresh = check_db.get(Job, job_id)
                        fresh_snap = _JobReplaySnapshot.from_job(fresh) if fresh is not None else None

                    saw_done = False
                    while True:
                        try:
                            ev = sub_q.get_nowait()
                        except queue.Empty:
                            break
                        last_activity = time.monotonic()
                        inactive_since = None
                        ev_type = str(ev.get("type", "message"))
                        if ev_type == "output":
                            emitted_output = True
                        yield _format_sse(ev_type, ev)
                        if ev_type == "done":
                            saw_done = True
                            break
                    if saw_done:
                        break

                    if fresh_snap is None:
                        yield _format_sse("done", {"status": "failed", "exit_code": None})
                        break
                    if fresh_snap.status in _TERMINAL_JOB_STATUSES and not bus.is_active(job_key):
                        for chunk_sse in _replay_output_and_done(
                            fresh_snap, include_output=not emitted_output
                        ):
                            yield chunk_sse
                        break
                    if (
                        inactive_since is not None
                        and not bus.is_active(job_key)
                        and (now - inactive_since) >= _SSE_INACTIVE_GRACE_SECONDS
                    ):
                        yield _format_sse(
                            "done",
                            {
                                "status": fresh_snap.status,
                                "exit_code": fresh_snap.exit_code,
                                "reason": "no_active_producer",
                            },
                        )
                        break

                if (now - last_activity) >= _SSE_MAX_IDLE_SECONDS:
                    with session_factory() as check_db:
                        fresh = check_db.get(Job, job_id)
                        fresh_snap = _JobReplaySnapshot.from_job(fresh) if fresh is not None else None
                    final_status = fresh_snap.status if fresh_snap is not None else "failed"
                    final_exit = fresh_snap.exit_code if fresh_snap is not None else None
                    yield _format_sse(
                        "done",
                        {
                            "status": final_status,
                            "exit_code": final_exit,
                            "reason": "stream_idle_timeout",
                        },
                    )
                    break

                if (now - last_heartbeat) >= _SSE_HEARTBEAT_INTERVAL_SECONDS:
                    last_heartbeat = now
                    yield ": heartbeat\n\n"
        finally:
            bus.unsubscribe(job_key, sub_q)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"},
    )
