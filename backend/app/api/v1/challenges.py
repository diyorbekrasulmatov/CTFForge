"""Challenge manager, hints, secure uploads, encrypted flags, and timeline endpoints."""

from __future__ import annotations

import re
import threading
import uuid

from fastapi import APIRouter, Depends, File, HTTPException, Query, Request, Response, UploadFile, status
from fastapi.responses import FileResponse
from sqlalchemy import func, or_, select, update
from sqlalchemy.orm import Session, sessionmaker
from starlette.concurrency import run_in_threadpool

from app.api.v1.write_access import (
    audited_challenge_read, audited_file_read, authorize_challenge_write, get_write_user,
)
from app.config import Settings
from app.core.crypto import VaultCipher
from app.core.logging import (
    CustomFlagPatternCapacityError,
    release_custom_flag_pattern_reservation,
    reserve_custom_flag_pattern_capacity,
)
from app.db.base import utc_now
from app.db.models import (
    AnalysisRun,
    Challenge,
    ChallengeFile,
    ChallengeHint,
    ChallengeTag,
    Finding,
    Flag,
    Job,
    JobArtifact,
    Tag,
    TimelineEvent,
    User,
)
from app.deps import (
    get_app_settings,
    get_client_ip,
    get_current_user,
    get_db,
    get_vault_cipher,
)
from app.schemas.challenges import (
    ChallengeCreateRequest,
    ChallengeFileResponse,
    ChallengeResponse,
    ChallengeUpdateRequest,
    FlagCreateRequest,
    FlagMaskedResponse,
    FlagRevealResponse,
    FlagUpdateRequest,
    HintCreateRequest,
    HintResponse,
    HintUpdateRequest,
    TimelineEventResponse,
)
from app.services.analyzer import (
    persist_post_commit_auto_analysis_locked,
    run_file_analysis,
)
from app.services.audit import log_audit
from app.services.challenges import (
    add_encrypted_flag,
    get_challenge_or_404,
    is_challenge_owner_admin,
    make_unique_slug,
    serialize_challenge,
    sync_challenge_tags,
)
from app.services.timeline import record_timeline
from app.uploads.storage import (
    StagedUpload,
    StoredBlob,
    blob_publish_lock,
    build_safe_attachment_headers,
    cleanup_unreferenced_blob_in_lock,
    get_challenge_quota_lock,
    publish_staged_blob_locked,
    redact_artifact_filename,
    resolve_blob_path,
    stream_upload_to_temp,
)
from engines.file_analyzer import analyze_file_blob
from engines.flags import (
    compile_safe_flag_regex,
    mask_flag_for_challenge, redact_flags_in_structure, redact_flags_in_text, validate_safe_flag_regex,
)
from engines.forensics.redaction import format_hex_lines, read_redacted_blob_slice

router = APIRouter(prefix="/challenges", tags=["challenges"])


def _get_challenge_upload_lock(challenge_id: uuid.UUID) -> threading.Lock:
    return get_challenge_quota_lock(challenge_id)


def _commit_upload_with_quota(
    *,
    request: Request,
    expected_regex: str | None,
    session_factory: sessionmaker[Session],
    settings: Settings,
    challenge_id: uuid.UUID,
    user_id: uuid.UUID,
    staged: StagedUpload,
    client_ip: str,
) -> tuple[uuid.UUID, StoredBlob]:
    """Atomically verify per-challenge quota BEFORE publishing staged temp file to shared storage."""
    lock = _get_challenge_upload_lock(challenge_id)
    with lock:
        with session_factory() as quota_db:
            _, ch_row = authorize_challenge_write(request, quota_db, challenge_id, user_id)
            if ch_row.flag_format_regex != expected_regex:
                raise HTTPException(status_code=409, detail="Challenge context changed, retry upload")
            ch_row.updated_at = utc_now()
            if ch_row.status == "archived":
                quota_db.rollback()
                staged.tmp_path.unlink(missing_ok=True)
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="Cannot upload artifacts to an archived challenge; unarchive the challenge first",
                )

            current_bytes = (
                quota_db.scalar(
                    select(func.coalesce(func.sum(ChallengeFile.size_bytes), 0)).where(
                        ChallengeFile.challenge_id == challenge_id
                    )
                )
                or 0
            )
            if int(current_bytes) + staged.size_bytes > settings.max_challenge_size_bytes:
                quota_db.rollback()
                staged.tmp_path.unlink(missing_ok=True)
                raise HTTPException(
                    status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                    detail=f"Challenge storage quota ({settings.max_challenge_size_bytes} bytes) exceeded",
                )

            if ch_row.status == "new":
                ch_row.status = "investigating"

            cf = ChallengeFile(
                challenge_id=challenge_id,
                original_filename=staged.original_filename,
                sha256=staged.sha256,
                md5=staged.md5,
                sha1=staged.sha1,
                size_bytes=staged.size_bytes,
                detected_mime=staged.detected_mime,
                magic_description=staged.magic_description,
                storage_relpath=staged.storage_relpath,
                uploaded_by=user_id,
            )
            quota_db.add(cf)
            quota_db.flush()

            record_timeline(
                quota_db,
                challenge_id=challenge_id,
                actor_user_id=user_id,
                event_type="file.uploaded",
                summary=f"Uploaded '{cf.original_filename}' ({cf.size_bytes} bytes, {cf.detected_mime})",
                details={"file_id": str(cf.id), "sha256": cf.sha256},
            )
            log_audit(
                quota_db,
                action="file.uploaded",
                actor_user_id=user_id,
                target_type="challenge_file",
                target_id=str(cf.id),
                metadata={
                    "challenge_id": str(challenge_id),
                    "sha256": cf.sha256,
                    "size_bytes": cf.size_bytes,
                },
                ip_address=client_ip,
            )

            with blob_publish_lock(settings.storage_dir):
                stored, created_new = publish_staged_blob_locked(staged, settings.storage_dir)
                try:
                    quota_db.commit()
                except Exception:
                    quota_db.rollback()
                    if created_new:
                        cleanup_unreferenced_blob_in_lock(
                            quota_db, settings.storage_dir, stored.storage_relpath
                        )
                    raise
            return cf.id, stored


def _validate_optional_regex(pattern: str | None) -> re.Pattern[str] | None:
    if pattern is None or not pattern.strip():
        return None
    try:
        return validate_safe_flag_regex(pattern)
    except (ValueError, re.error) as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid or unsafe flag_format_regex: {exc}",
        ) from exc


@router.get("")
def list_challenges(
    category: str | None = Query(default=None),
    status_filter: str | None = Query(default=None, alias="status"),
    difficulty: str | None = Query(default=None),
    tag: str | None = Query(default=None),
    q: str | None = Query(default=None),
    include_archived: bool = Query(default=False),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    """List challenges with filtering and pagination."""
    stmt = select(Challenge)
    count_stmt = select(func.count()).select_from(Challenge)

    filters = []
    if user.role != "admin":
        filters.append(Challenge.created_by == user.id)
    if not include_archived and status_filter != "archived":
        filters.append(Challenge.status != "archived")
    if category:
        filters.append(Challenge.category == category)
    if status_filter:
        filters.append(Challenge.status == status_filter)
    if difficulty:
        filters.append(Challenge.difficulty == difficulty)
    if q:
        like_pat = f"%{q.strip()}%"
        filters.append(
            or_(
                Challenge.title.ilike(like_pat),
                Challenge.description.ilike(like_pat),
                Challenge.event_name.ilike(like_pat),
            )
        )
    if tag:
        sub = (
            select(ChallengeTag.challenge_id)
            .join(Tag, Tag.id == ChallengeTag.tag_id)
            .where(Tag.name == tag.strip().lower())
        )
        filters.append(Challenge.id.in_(sub))

    if filters:
        stmt = stmt.where(*filters)
        count_stmt = count_stmt.where(*filters)

    total = db.scalar(count_stmt) or 0
    rows = db.scalars(
        stmt.order_by(Challenge.updated_at.desc(), Challenge.id.desc())
        .offset(offset)
        .limit(limit)
    ).all()
    return {
        "items": [serialize_challenge(db, ch) for ch in rows],
        "meta": {"total": total, "limit": limit, "offset": offset},
    }


@router.post("", response_model=ChallengeResponse, status_code=status.HTTP_201_CREATED)
def create_challenge(
    payload: ChallengeCreateRequest,
    request: Request,
    user: User = Depends(get_write_user),
    db: Session = Depends(get_db),
) -> ChallengeResponse:
    """Create a new CTF challenge."""
    clean_title = payload.title.strip()
    if not clean_title:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Challenge title cannot be blank",
        )
    clean_flag_rx = (
        payload.flag_format_regex.strip()
        if payload.flag_format_regex and payload.flag_format_regex.strip()
        else None
    )
    compiled_rx = _validate_optional_regex(clean_flag_rx)
    res_key = f"create-{uuid.uuid4()}"
    if compiled_rx is not None and clean_flag_rx is not None:
        try:
            reserve_custom_flag_pattern_capacity(
                res_key,
                clean_flag_rx,
                owner_id=user.id,
                is_admin=(user.role == "admin"),
            )
        except CustomFlagPatternCapacityError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        db.info["_flag_regex_reservation_key"] = res_key
        db.info.setdefault("_compiled_flag_regex_cache", {})[clean_flag_rx] = compiled_rx

    try:
        ch = Challenge(
            title=clean_title,
            slug=make_unique_slug(db, clean_title),
            category=payload.category,
            difficulty=payload.difficulty,
            points=payload.points,
            event_name=payload.event_name.strip() if payload.event_name and payload.event_name.strip() else None,
            description=payload.description,
            flag_format_regex=clean_flag_rx,
            remote_info=payload.remote_info.strip() if payload.remote_info and payload.remote_info.strip() else None,
            status="new",
            created_by=user.id,
        )
        db.add(ch)
        db.flush()

        if payload.tags:
            sync_challenge_tags(db, ch, payload.tags)

        record_timeline(
            db,
            challenge_id=ch.id,
            actor_user_id=user.id,
            event_type="challenge.created",
            summary=f"Created challenge '{ch.title}' ({ch.category})",
        )
        log_audit(
            db,
            action="challenge.created",
            actor_user_id=user.id,
            target_type="challenge",
            target_id=str(ch.id),
            metadata={"title": ch.title, "category": ch.category},
            ip_address=get_client_ip(request),
            compiled_custom=compiled_rx,
        )
        db.commit()
    except Exception:
        db.rollback()
        release_custom_flag_pattern_reservation(res_key)
        raise
    db.refresh(ch)
    return serialize_challenge(db, ch)


@router.get("/{challenge_id}", response_model=ChallengeResponse)
def get_challenge(
    challenge_id: uuid.UUID,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ChallengeResponse:
    ch = get_challenge_or_404(db, challenge_id, user)
    return serialize_challenge(db, ch)


@router.patch("/{challenge_id}", response_model=ChallengeResponse)
def update_challenge(
    challenge_id: uuid.UUID,
    payload: ChallengeUpdateRequest,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ChallengeResponse:
    # Validate existence/RBAC and input fields before releasing read snapshot and entering locked write.
    get_challenge_or_404(db, challenge_id, user)
    data = payload.model_dump(exclude_unset=True)
    if "title" in data:
        clean_title = (data["title"] or "").strip()
        if not clean_title:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Challenge title cannot be blank",
            )
        data["title"] = clean_title
    if "event_name" in data:
        raw_ev = data["event_name"]
        data["event_name"] = raw_ev.strip() if isinstance(raw_ev, str) and raw_ev.strip() else None
    if "remote_info" in data:
        raw_rem = data["remote_info"]
        data["remote_info"] = (
            raw_rem.strip() if isinstance(raw_rem, str) and raw_rem.strip() else None
        )
    compiled_rx_pair: tuple[str, Any] | None = None
    if "flag_format_regex" in data:
        raw_rx = data["flag_format_regex"]
        clean_rx = raw_rx.strip() if isinstance(raw_rx, str) and raw_rx.strip() else None
        data["flag_format_regex"] = clean_rx
        compiled_rx = _validate_optional_regex(clean_rx)
        if compiled_rx is not None and clean_rx is not None:
            compiled_rx_pair = (clean_rx, compiled_rx)
    tags = data.pop("tags", None)
    actor_id = user.id
    client_ip = get_client_ip(request)

    # Release initial SHARED read snapshot and acquire canonical quota_lock -> SQLite RESERVED order
    # to eliminate SQLite WAL SQLITE_BUSY_SNAPSHOT upgrade failures (POST-R6-AUDIT-06).
    db.rollback()
    res_key = f"update-{challenge_id}-{uuid.uuid4()}"
    with _get_challenge_upload_lock(challenge_id):
        actor_fresh, ch = authorize_challenge_write(request, db, challenge_id, actor_id)
        if compiled_rx_pair is not None:
            db.info.setdefault("_compiled_flag_regex_cache", {})[compiled_rx_pair[0]] = (
                compiled_rx_pair[1]
            )

        old_status = ch.status
        for key, val in data.items():
            setattr(ch, key, val)
        if payload.status == "archived" and ch.archived_at is None:
            ch.archived_at = utc_now()
        elif payload.status and payload.status != "archived":
            ch.archived_at = None
        ch.updated_at = utc_now()

        if ch.status != "archived" and ch.flag_format_regex and ch.flag_format_regex.strip():
            owner_is_admin = is_challenge_owner_admin(db, ch.created_by)
            try:
                reserve_custom_flag_pattern_capacity(
                    res_key,
                    ch.flag_format_regex,
                    challenge_id=ch.id,
                    owner_id=ch.created_by,
                    is_admin=owner_is_admin,
                )
            except CustomFlagPatternCapacityError as exc:
                db.rollback()
                raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
            db.info["_flag_regex_reservation_key"] = res_key

        try:
            if tags is not None:
                sync_challenge_tags(db, ch, tags)

            transitioned_to_archived = payload.status == "archived" and old_status != "archived"
            metadata_changed = bool(set(data.keys()) - {"status"}) or tags is not None
            if transitioned_to_archived:
                record_timeline(
                    db,
                    challenge_id=ch.id,
                    actor_user_id=actor_fresh.id,
                    event_type="challenge.archived",
                    summary="Archived challenge",
                )
                log_audit(
                    db,
                    action="challenge.archived",
                    actor_user_id=actor_fresh.id,
                    target_type="challenge",
                    target_id=str(ch.id),
                    ip_address=client_ip,
                )
                if metadata_changed:
                    log_audit(
                        db,
                        action="challenge.updated",
                        actor_user_id=actor_fresh.id,
                        target_type="challenge",
                        target_id=str(ch.id),
                        ip_address=client_ip,
                    )
            else:
                if payload.status and payload.status != old_status:
                    record_timeline(
                        db,
                        challenge_id=ch.id,
                        actor_user_id=actor_fresh.id,
                        event_type="challenge.status_changed",
                        summary=f"Status changed: {old_status} -> {payload.status}",
                    )
                else:
                    record_timeline(
                        db,
                        challenge_id=ch.id,
                        actor_user_id=actor_fresh.id,
                        event_type="challenge.updated",
                        summary="Updated challenge metadata",
                    )
                log_audit(
                    db,
                    action="challenge.updated",
                    actor_user_id=actor_fresh.id,
                    target_type="challenge",
                    target_id=str(ch.id),
                    ip_address=client_ip,
                )
            db.commit()
        except Exception:
            db.rollback()
            release_custom_flag_pattern_reservation(res_key)
            raise
    db.refresh(ch)
    return serialize_challenge(db, ch)


@router.post("/{challenge_id}/archive", response_model=ChallengeResponse)
def archive_challenge(
    challenge_id: uuid.UUID,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ChallengeResponse:
    get_challenge_or_404(db, challenge_id, user)
    actor_id = user.id
    client_ip = get_client_ip(request)
    # Release initial read snapshot and serialize archival under canonical quota_lock -> SQLite RESERVED
    # order to avoid SQLITE_BUSY_SNAPSHOT failures with concurrent uploads/analysis/jobs (POST-R6-AUDIT-06).
    db.rollback()
    with _get_challenge_upload_lock(challenge_id):
        actor_fresh, ch = authorize_challenge_write(request, db, challenge_id, actor_id)
        now = utc_now()
        ch.status = "archived"
        ch.archived_at = now
        ch.updated_at = now
        record_timeline(
            db,
            challenge_id=ch.id,
            actor_user_id=actor_fresh.id,
            event_type="challenge.archived",
            summary="Archived challenge",
        )
        log_audit(
            db,
            action="challenge.archived",
            actor_user_id=actor_fresh.id,
            target_type="challenge",
            target_id=str(ch.id),
            ip_address=client_ip,
        )
        db.commit()
    db.refresh(ch)
    return serialize_challenge(db, ch)


# ---------------- Hints ---------------- #


def _serialize_hint(
    hint: ChallengeHint,
    *,
    custom_regex: str | None,
    include_locked_submitted_content: bool = False,
) -> HintResponse:
    """Serialize a hint, concealing ``content`` whenever ``is_unlocked`` is False on reads."""
    return HintResponse(
        id=hint.id,
        challenge_id=hint.challenge_id,
        title=redact_flags_in_text(hint.title, custom_regex=custom_regex),
        content=(
            redact_flags_in_text(hint.content, custom_regex=custom_regex)
            if (hint.is_unlocked or include_locked_submitted_content)
            else None
        ),
        cost_points=hint.cost_points,
        is_unlocked=hint.is_unlocked,
        created_at=hint.created_at,  # type: ignore[arg-type]
    )


@router.get("/{challenge_id}/hints")
def list_hints(
    challenge_id: uuid.UUID,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    ch = get_challenge_or_404(db, challenge_id, user)
    rows = db.scalars(
        select(ChallengeHint)
        .where(ChallengeHint.challenge_id == challenge_id)
        .order_by(ChallengeHint.created_at.asc(), ChallengeHint.id.asc())
    ).all()
    return {"items": [_serialize_hint(h, custom_regex=ch.flag_format_regex) for h in rows]}


@router.post("/{challenge_id}/hints", response_model=HintResponse, status_code=status.HTTP_201_CREATED)
def add_hint(
    challenge_id: uuid.UUID,
    payload: HintCreateRequest,
    request: Request,
    user: User = Depends(get_write_user),
    db: Session = Depends(get_db),
) -> HintResponse:
    ch = get_challenge_or_404(db, challenge_id, user)
    clean_title = payload.title.strip()
    if not clean_title:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Hint title cannot be blank",
        )
    hint = ChallengeHint(
        challenge_id=ch.id,
        title=clean_title,
        content=payload.content,
        cost_points=payload.cost_points,
        is_unlocked=payload.is_unlocked,
    )
    db.add(hint)
    db.flush()
    record_timeline(
        db,
        challenge_id=ch.id,
        actor_user_id=user.id,
        event_type="hint.added",
        summary=f"Added hint: {hint.title}",
    )
    log_audit(
        db,
        action="hint.added",
        actor_user_id=user.id,
        target_type="hint",
        target_id=str(hint.id),
        metadata={
            "challenge_id": str(ch.id),
            "is_unlocked": bool(hint.is_unlocked),
            "cost_points": hint.cost_points,
        },
        ip_address=get_client_ip(request),
    )
    db.commit()
    db.refresh(hint)
    return _serialize_hint(hint, custom_regex=ch.flag_format_regex)


@router.patch("/{challenge_id}/hints/{hint_id}", response_model=HintResponse)
def update_hint(
    challenge_id: uuid.UUID,
    hint_id: uuid.UUID,
    payload: HintUpdateRequest,
    request: Request,
    user: User = Depends(get_write_user),
    db: Session = Depends(get_db),
) -> HintResponse:
    ch = get_challenge_or_404(db, challenge_id, user)
    hint = db.scalar(
        select(ChallengeHint).where(
            ChallengeHint.id == hint_id, ChallengeHint.challenge_id == challenge_id
        )
    )
    if hint is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Hint not found")
    updates = payload.model_dump(exclude_unset=True)
    if "title" in updates:
        clean_title = (updates["title"] or "").strip()
        if not clean_title:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Hint title cannot be blank",
            )
        updates["title"] = clean_title
    for k, v in updates.items():
        setattr(hint, k, v)
    record_timeline(
        db,
        challenge_id=ch.id,
        actor_user_id=user.id,
        event_type="hint.updated",
        summary=f"Updated hint: {hint.title}",
    )
    log_audit(
        db,
        action="hint.updated",
        actor_user_id=user.id,
        target_type="hint",
        target_id=str(hint.id),
        metadata={
            "challenge_id": str(ch.id),
            "updated_fields": sorted(updates.keys()),
            "is_unlocked": bool(hint.is_unlocked),
        },
        ip_address=get_client_ip(request),
    )
    db.commit()
    db.refresh(hint)
    return _serialize_hint(hint, custom_regex=ch.flag_format_regex, include_locked_submitted_content=("content" in updates))


# ---------------- Secure Uploads & File Exploration ---------------- #

@router.get("/{challenge_id}/files")
def list_challenge_files(
    challenge_id: uuid.UUID,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    ch = get_challenge_or_404(db, challenge_id, user)
    rows = db.scalars(
        select(ChallengeFile)
        .where(ChallengeFile.challenge_id == challenge_id)
        .order_by(ChallengeFile.created_at.desc(), ChallengeFile.id.desc())
    ).all()
    analyzed_ids = set(
        db.scalars(
            select(AnalysisRun.file_id).where(AnalysisRun.challenge_id == challenge_id).distinct()
        ).all()
    )
    return {
        "items": [
            ChallengeFileResponse.model_validate(f).model_copy(
                update={
                    "original_filename": redact_artifact_filename(
                        f.original_filename, custom_regex=ch.flag_format_regex
                    ),
                    "magic_description": redact_flags_in_text(
                        f.magic_description, custom_regex=ch.flag_format_regex
                    ),
                    "has_analysis": f.id in analyzed_ids,
                }
            )
            for f in rows
        ]
    }


@router.post(
    "/{challenge_id}/files",
    response_model=ChallengeFileResponse,
    status_code=status.HTTP_201_CREATED,
)
async def upload_challenge_file(
    challenge_id: uuid.UUID,
    request: Request,
    file: UploadFile = File(...),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
    cipher: VaultCipher = Depends(get_vault_cipher),
) -> ChallengeFileResponse:
    ch = get_challenge_or_404(db, challenge_id, user)
    if ch.status == "archived":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Cannot upload artifacts to an archived challenge; unarchive the challenge first",
        )
    challenge_uuid = ch.id
    initial_flag_regex = ch.flag_format_regex
    actor_user_id = user.id
    client_ip = get_client_ip(request)
    existing_bytes = (
        db.scalar(
            select(func.coalesce(func.sum(ChallengeFile.size_bytes), 0)).where(
                ChallengeFile.challenge_id == challenge_uuid
            )
        )
        or 0
    )
    # Release initial read snapshot before streaming, quota-locked commit, and off-lock analysis.
    db.rollback()

    staged = await stream_upload_to_temp(
        file,
        storage_dir=settings.storage_dir,
        max_file_bytes=settings.max_file_size_bytes,
        existing_challenge_bytes=int(existing_bytes),
        max_challenge_bytes=settings.max_challenge_size_bytes,
        custom_regex=initial_flag_regex,
    )
    try:
        cf_id, stored = await run_in_threadpool(
            _commit_upload_with_quota,
            request=request,
            expected_regex=initial_flag_regex,
            session_factory=request.app.state.session_factory,
            settings=settings,
            challenge_id=challenge_uuid,
            user_id=actor_user_id,
            staged=staged,
            client_ip=client_ip,
        )
    finally:
        staged.tmp_path.unlink(missing_ok=True)

    try:
        blob_path = resolve_blob_path(settings.storage_dir, stored.storage_relpath)
        precomputed_report: dict[str, object] | None = await run_in_threadpool(
            analyze_file_blob,
            blob_path,
            stored.original_filename,
            flag_regex=initial_flag_regex,
            workdir_base=settings.workdir_dir,
            run_external_tools=True,
        )
    except (ValueError, FileNotFoundError, OSError):
        precomputed_report = None

    outcome = await run_in_threadpool(
        persist_post_commit_auto_analysis_locked,
        request=request,
        expected_regex=initial_flag_regex,
        session_factory=request.app.state.session_factory,
        settings=settings,
        cipher=cipher,
        challenge_id=challenge_uuid,
        file_id=cf_id,
        actor_user_id=actor_user_id,
        precomputed_report=precomputed_report,
        analysis_runner=run_file_analysis,
    )
    if outcome.status == "deleted":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Artifact was removed before initial analysis completed",
        )
    if outcome.status == "conflict" or outcome.challenge_file is None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Concurrent artifact modification during initial analysis",
        )
    return outcome.challenge_file.model_copy(update={
        "magic_description": redact_flags_in_text(
            outcome.challenge_file.magic_description, custom_regex=outcome.flag_format_regex
        )
    })


@router.get("/{challenge_id}/files/{file_id}/hex")
def get_file_hex(
    challenge_id: uuid.UUID,
    file_id: uuid.UUID,
    response: Response,
    offset: int = Query(default=0, ge=0, le=52_428_800),
    limit: int = Query(default=512, ge=64, le=4096),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> dict[str, object]:
    response.headers["Cache-Control"] = "no-store"
    ch = get_challenge_or_404(db, challenge_id, user)
    cf = db.scalar(
        select(ChallengeFile).where(
            ChallengeFile.id == file_id, ChallengeFile.challenge_id == challenge_id
        )
    )
    if cf is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="File not found",
            headers={"Cache-Control": "no-store"},
        )
    try:
        blob_path = resolve_blob_path(settings.storage_dir, cf.storage_relpath)
    except (ValueError, FileNotFoundError) as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Stored artifact unavailable",
            headers={"Cache-Control": "no-store"},
        ) from exc

    try:
        chunk, total_size, _raw_cands, spans = read_redacted_blob_slice(
            blob_path,
            offset=offset,
            limit=limit,
            custom_regex=ch.flag_format_regex,
        )
    except (ValueError, re.error) as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid hex slice parameters",
            headers={"Cache-Control": "no-store"},
        ) from exc

    return {
        "offset": offset,
        "limit": limit,
        "total_size": total_size,
        "bytes_returned": len(chunk),
        "redacted": spans > 0,
        "redacted_spans_count": spans,
        "lines": format_hex_lines(chunk, base_offset=offset),
    }


@router.get("/{challenge_id}/files/{file_id}/download")
def download_challenge_file(
    challenge_id: uuid.UUID,
    file_id: uuid.UUID,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> FileResponse:
    """Stream a stored challenge artifact as a hardened binary attachment."""
    get_challenge_or_404(db, challenge_id, user)
    cf = db.scalar(
        select(ChallengeFile).where(
            ChallengeFile.id == file_id,
            ChallengeFile.challenge_id == challenge_id,
        )
    )
    if cf is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="File not found",
            headers={"Cache-Control": "no-store"},
        )

    try:
        blob_path = resolve_blob_path(settings.storage_dir, cf.storage_relpath)
    except (ValueError, FileNotFoundError, OSError) as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Stored artifact unavailable",
            headers={"Cache-Control": "no-store"},
        ) from exc

    actor_id = user.id
    with audited_file_read(request, db, cf, actor_id) as (ch, current):
        headers = build_safe_attachment_headers(
            current.original_filename,
            fallback="artifact.bin",
            custom_regex=ch.flag_format_regex,
        )
        log_audit(
            db,
            action="file.downloaded",
            actor_user_id=actor_id,
            target_type="challenge_file",
            target_id=str(file_id),
            metadata={
                "challenge_id": str(challenge_id),
                "sha256": current.sha256,
                "size_bytes": current.size_bytes,
            },
            ip_address=get_client_ip(request),
            compiled_custom=compile_safe_flag_regex(ch.flag_format_regex),
        )
    return FileResponse(
        path=blob_path,
        media_type="application/octet-stream",
        headers=headers,
    )


def _delete_challenge_file_locked(
    *,
    request: Request,
    session_factory: sessionmaker[Session],
    settings: Settings,
    challenge_id: uuid.UUID,
    file_id: uuid.UUID,
    user_id: uuid.UUID,
    client_ip: str,
) -> dict[str, object]:
    """Delete a ChallengeFile while preserving evidence, parent-child safety, quota, and shared blobs."""
    lock = _get_challenge_upload_lock(challenge_id)
    with lock:
        with session_factory() as del_db:
            _, ch_locked = authorize_challenge_write(request, del_db, challenge_id, user_id)
            if ch_locked.status == "archived":
                del_db.rollback()
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="Cannot delete artifacts from an archived challenge; unarchive the challenge first",
                )
            ch_locked.updated_at = utc_now()
            ch_row = ch_locked

            cf = del_db.scalar(
                select(ChallengeFile).where(
                    ChallengeFile.id == file_id,
                    ChallengeFile.challenge_id == challenge_id,
                )
            )
            if cf is None:
                del_db.rollback()
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="File not found",
                )

            child_count = int(
                del_db.scalar(
                    select(func.count())
                    .select_from(ChallengeFile)
                    .where(ChallengeFile.parent_file_id == cf.id)
                )
                or 0
            )
            if child_count > 0:
                del_db.rollback()
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail=(
                        f"Cannot delete artifact while {child_count} extracted child artifact(s) "
                        "depend on it; delete extracted child artifacts first"
                    ),
                )

            active_job_count = int(
                del_db.scalar(
                    select(func.count())
                    .select_from(Job)
                    .where(Job.file_id == cf.id, Job.status.in_(("queued", "running")))
                )
                or 0
            )
            if active_job_count > 0:
                del_db.rollback()
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="Cannot delete artifact while a tool job is queued or running against it",
                )

            target_relpath = cf.storage_relpath
            target_sha256 = cf.sha256
            target_size = int(cf.size_bytes)
            safe_filename = redact_flags_in_text(
                cf.original_filename,
                custom_regex=ch_row.flag_format_regex,
            )[:200]

            # Preserve all Findings and completed Jobs/JobArtifacts by explicitly detaching file_id.
            detached_findings = int(
                del_db.execute(
                    update(Finding).where(Finding.file_id == cf.id).values(file_id=None)
                ).rowcount
                or 0
            )
            detached_jobs = int(
                del_db.execute(
                    update(Job).where(Job.file_id == cf.id).values(file_id=None)
                ).rowcount
                or 0
            )

            del_db.delete(cf)
            del_db.flush()

            record_timeline(
                del_db,
                challenge_id=challenge_id,
                actor_user_id=user_id,
                event_type="file.deleted",
                summary=f"Deleted '{safe_filename}' ({target_size} bytes)",
                details={
                    "file_id": str(file_id),
                    "sha256": target_sha256,
                    "size_bytes": target_size,
                    "detached_findings": detached_findings,
                    "detached_jobs": detached_jobs,
                },
            )
            log_audit(
                del_db,
                action="file.deleted",
                actor_user_id=user_id,
                target_type="challenge_file",
                target_id=str(file_id),
                metadata={
                    "challenge_id": str(challenge_id),
                    "sha256": target_sha256,
                    "size_bytes": target_size,
                    "detached_findings": detached_findings,
                    "detached_jobs": detached_jobs,
                },
                ip_address=client_ip,
            )

            with blob_publish_lock(settings.storage_dir):
                del_db.commit()
                with session_factory() as ref_db:
                    blob_removed = cleanup_unreferenced_blob_in_lock(
                        ref_db,
                        settings.storage_dir,
                        target_relpath,
                        sha256_hex=target_sha256,
                    )
                    used_bytes = int(
                        ref_db.scalar(
                            select(func.coalesce(func.sum(ChallengeFile.size_bytes), 0)).where(
                                ChallengeFile.challenge_id == challenge_id
                            )
                        )
                        or 0
                    )

            remaining_quota = max(0, settings.max_challenge_size_bytes - used_bytes)
            return {
                "deleted": True,
                "file_id": str(file_id),
                "blob_removed": blob_removed,
                "detached_findings": detached_findings,
                "detached_jobs": detached_jobs,
                "used_challenge_bytes": used_bytes,
                "remaining_quota_bytes": remaining_quota,
            }


@router.delete("/{challenge_id}/files/{file_id}")
def delete_challenge_file(
    challenge_id: uuid.UUID,
    file_id: uuid.UUID,
    request: Request,
    response: Response,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> dict[str, object]:
    """Safely delete a ChallengeFile while preserving evidence and shared content-addressed blobs."""
    response.headers["Cache-Control"] = "no-store"
    ch = get_challenge_or_404(db, challenge_id, user)
    if ch.status == "archived":
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Cannot delete artifacts from an archived challenge; unarchive the challenge first",
        )
    actor_id = user.id
    db.rollback()
    return _delete_challenge_file_locked(
        request=request,
        session_factory=request.app.state.session_factory,
        settings=settings,
        challenge_id=challenge_id,
        file_id=file_id,
        user_id=actor_id,
        client_ip=get_client_ip(request),
    )


# ---------------- Encrypted Flags ---------------- #

@router.get("/{challenge_id}/flags")
def list_flags(
    challenge_id: uuid.UUID,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    """List challenge flags with masked values only (never plaintext)."""
    ch = get_challenge_or_404(db, challenge_id, user)
    rows = db.scalars(
        select(Flag).where(Flag.challenge_id == challenge_id).order_by(Flag.created_at.desc())
    ).all()
    return {"items": [
        FlagMaskedResponse.model_validate(f).model_copy(update={
            "value_masked": mask_flag_for_challenge(f.value_masked, custom_regex=ch.flag_format_regex)
        }) for f in rows
    ]}


@router.post("/{challenge_id}/flags", response_model=FlagMaskedResponse, status_code=status.HTTP_201_CREATED)
def create_flag(
    challenge_id: uuid.UUID,
    payload: FlagCreateRequest,
    request: Request,
    user: User = Depends(get_write_user),
    db: Session = Depends(get_db),
    cipher: VaultCipher = Depends(get_vault_cipher),
) -> FlagMaskedResponse:
    """Encrypt and store a flag or flag candidate."""
    ch = get_challenge_or_404(db, challenge_id, user)
    if not payload.value.strip():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Flag value cannot be blank",
        )
    if ch.status == "archived" and payload.status == "confirmed" and payload.mark_challenge_solved:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot mark an archived challenge as solved; unarchive the challenge first",
        )
    flag, created = add_encrypted_flag(
        db,
        cipher=cipher,
        challenge=ch,
        raw_value=payload.value,
        status_val=payload.status,
        source_type=payload.source_type,
        source_ref_id=payload.source_ref_id,
        actor_user_id=user.id,
    )
    if not created and payload.status == "confirmed" and flag.status == "candidate":
        flag.status = "confirmed"
        flag.confirmed_by = user.id
        flag.confirmed_at = utc_now()

    if flag.status == "confirmed" and payload.status == "confirmed" and payload.mark_challenge_solved:
        ch.status = "solved"

    record_timeline(
        db,
        challenge_id=ch.id,
        actor_user_id=user.id,
        event_type="flag.recorded",
        summary=f"Recorded {flag.status} flag ({flag.value_masked})",
        details={"flag_id": str(flag.id), "status": flag.status, "source": flag.source_type},
    )
    log_audit(
        db,
        action="flag.recorded",
        actor_user_id=user.id,
        target_type="flag",
        target_id=str(flag.id),
        metadata={"challenge_id": str(ch.id), "status": flag.status},
        ip_address=get_client_ip(request),
    )
    db.commit()
    db.refresh(flag)
    db.refresh(ch)
    remaining_confirmed = int(
        db.scalar(
            select(func.count())
            .select_from(Flag)
            .where(Flag.challenge_id == ch.id, Flag.status == "confirmed")
        )
        or 0
    )
    return FlagMaskedResponse.model_validate(flag).model_copy(
        update={
            "value_masked": mask_flag_for_challenge(flag.value_masked, custom_regex=ch.flag_format_regex),
            "remaining_confirmed_flags": remaining_confirmed,
            "challenge_status": ch.status,
        }
    )


@router.patch("/{challenge_id}/flags/{flag_id}", response_model=FlagMaskedResponse)
def update_flag_status(
    challenge_id: uuid.UUID,
    flag_id: uuid.UUID,
    payload: FlagUpdateRequest,
    request: Request,
    user: User = Depends(get_write_user),
    db: Session = Depends(get_db),
) -> FlagMaskedResponse:
    ch = get_challenge_or_404(db, challenge_id, user)
    flag = db.scalar(select(Flag).where(Flag.id == flag_id, Flag.challenge_id == challenge_id))
    if flag is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Flag not found")
    if ch.status == "archived" and payload.status == "confirmed" and payload.mark_challenge_solved:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot mark an archived challenge as solved; unarchive the challenge first",
        )

    flag.status = payload.status
    if payload.status == "confirmed":
        flag.confirmed_by = user.id
        flag.confirmed_at = utc_now()
        if payload.mark_challenge_solved:
            ch.status = "solved"
    else:
        flag.confirmed_by = None
        flag.confirmed_at = None

    record_timeline(
        db,
        challenge_id=ch.id,
        actor_user_id=user.id,
        event_type=f"flag.{payload.status}",
        summary=f"Flag marked {payload.status}: {flag.value_masked}",
        details={"flag_id": str(flag.id)},
    )
    log_audit(
        db,
        action=f"flag.{payload.status}",
        actor_user_id=user.id,
        target_type="flag",
        target_id=str(flag.id),
        metadata={"challenge_id": str(ch.id)},
        ip_address=get_client_ip(request),
    )
    db.commit()
    db.refresh(flag)
    db.refresh(ch)
    remaining_confirmed = int(
        db.scalar(
            select(func.count())
            .select_from(Flag)
            .where(Flag.challenge_id == ch.id, Flag.status == "confirmed")
        )
        or 0
    )
    return FlagMaskedResponse.model_validate(flag).model_copy(
        update={
            "value_masked": mask_flag_for_challenge(flag.value_masked, custom_regex=ch.flag_format_regex),
            "remaining_confirmed_flags": remaining_confirmed,
            "challenge_status": ch.status,
        }
    )


@router.get("/{challenge_id}/flags/{flag_id}/reveal", response_model=FlagRevealResponse)
def reveal_flag(
    challenge_id: uuid.UUID,
    flag_id: uuid.UUID,
    request: Request,
    response: Response,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    cipher: VaultCipher = Depends(get_vault_cipher),
) -> FlagRevealResponse:
    """Explicitly decrypt and reveal a single stored flag, logging timeline and audit events."""
    response.headers["Cache-Control"] = "no-store"
    actor_id = user.id
    get_challenge_or_404(db, challenge_id, user)
    flag = db.scalar(select(Flag).where(Flag.id == flag_id, Flag.challenge_id == challenge_id))
    if flag is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Flag not found")

    encrypted = flag.value_encrypted
    plaintext = cipher.decrypt(encrypted)
    with audited_challenge_read(request, db, challenge_id, actor_id) as ch:
        current = db.get(Flag, flag_id)
        if current is None or current.challenge_id != challenge_id:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Flag not found")
        if current.value_encrypted != encrypted:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT, detail="Flag changed, retry the request",
            )
        flag_status = current.status
        record_timeline(
            db,
            challenge_id=challenge_id,
            actor_user_id=actor_id,
            event_type="flag.revealed",
            summary=f"Revealed vaulted flag ({current.value_masked})",
            details={"flag_id": str(flag_id), "status": flag_status},
            custom_regex=ch.flag_format_regex,
        )
        log_audit(
            db,
            action="flag.revealed",
            actor_user_id=actor_id,
            target_type="flag",
            target_id=str(flag_id),
            metadata={"challenge_id": str(challenge_id)},
            ip_address=get_client_ip(request),
            compiled_custom=compile_safe_flag_regex(ch.flag_format_regex),
        )
    return FlagRevealResponse(
        id=flag_id,
        challenge_id=challenge_id,
        value=plaintext,
        status=flag_status,
    )


# ---------------- Timeline ---------------- #

@router.get("/{challenge_id}/timeline")
def list_timeline(
    challenge_id: uuid.UUID,
    limit: int = Query(default=100, ge=1, le=500),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    ch = get_challenge_or_404(db, challenge_id, user)
    rows = db.scalars(
        select(TimelineEvent)
        .where(TimelineEvent.challenge_id == challenge_id)
        .order_by(TimelineEvent.created_at.desc())
        .limit(limit)
    ).all()
    return {"items": [
        TimelineEventResponse.model_validate(r).model_copy(update={
            "summary": redact_flags_in_text(r.summary, custom_regex=ch.flag_format_regex),
            "details_json": redact_flags_in_structure(r.details_json, custom_regex=ch.flag_format_regex),
        }) for r in rows
    ]}
