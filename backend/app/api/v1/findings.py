"""Findings, notes, writeups, Markdown report exports, and dashboard summary endpoints."""

from __future__ import annotations

import re
import uuid

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.v1.write_access import get_write_context, get_write_user
from app.core.crypto import VaultCipher
from app.db.models import Challenge, ChallengeFile, Finding, Flag, Job, Note, User, Writeup
from app.deps import get_client_ip, get_current_user, get_db, get_vault_cipher
from app.reports.generator import ReportProtectionError, ReportRedactor, ReportScope, build_challenge_markdown
from app.schemas.findings import (
    FindingCreateRequest,
    FindingResponse,
    FindingUpdateRequest,
    NoteCreateRequest,
    NoteResponse,
    NoteUpdateRequest,
    ReportExportRequest,
    ReportExportResponse,
    WriteupResponse,
    WriteupUpsertRequest,
)
from app.services.audit import log_audit
from app.services.challenges import get_challenge_or_404, safe_challenge_slug
from app.services.timeline import record_timeline
from engines.flags import (
    build_flag_patterns,
    compile_safe_flag_regex,
    extract_custom_brace_prefixes,
    redact_flags_in_structure,
    with_legacy_masks,
)
from engines.forensics.redaction import redact_forensics_text
from runner.executor import can_launch_tool, is_full_confinement_available, probe_confinement
from runner.validators import offline_tools

router = APIRouter(tags=["findings-reports"])

def _resolve_challenge_redactor(
    ch: Challenge,
) -> tuple[str | None, re.Pattern[str] | None, bool]:
    raw_rx = (
        ch.flag_format_regex.strip()
        if ch.flag_format_regex and ch.flag_format_regex.strip()
        else None
    )
    if raw_rx is None:
        return None, None, False
    try:
        compiled_rx = compile_safe_flag_regex(raw_rx)
    except (ValueError, re.error) as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Challenge has an invalid flag_format_regex",
        ) from exc
    has_nonliteral_prebrace = (
        compiled_rx is not None and not extract_custom_brace_prefixes(raw_rx)
    )
    return raw_rx, compiled_rx, has_nonliteral_prebrace


def _scrub_challenge_text(
    text: str,
    *,
    custom_regex: str | None,
    compiled_rx: re.Pattern[str] | None,
    has_nonliteral_prebrace: bool,
    max_output_chars: int | None = None,
) -> str:
    if not text:
        return text
    working = text
    was_truncated_prefix = False
    if max_output_chars is not None and len(working) > max(65_536, max_output_chars * 4):
        win_end = min(len(working), max(65_536, max_output_chars * 4))
        nl_pos = working.find("\n", win_end, min(len(working), win_end + 4096))
        if nl_pos != -1:
            win_end = nl_pos + 1
        working = working[:win_end]
        was_truncated_prefix = True
    scrubbed = redact_forensics_text(
        working,
        custom_regex=custom_regex,
        compiled_custom=compiled_rx,
        trailing_truncated=was_truncated_prefix,
        max_output_chars=None if has_nonliteral_prebrace else max_output_chars,
    )
    if max_output_chars is not None and len(scrubbed) > max_output_chars:
        scrubbed = scrubbed[:max_output_chars]
    return scrubbed


def _scrub_title_for_dashboard(title: str, raw_rx: str | None) -> str:
    cleaned_rx = raw_rx.strip() if raw_rx and raw_rx.strip() else None
    comp_rx = compile_safe_flag_regex(cleaned_rx) if cleaned_rx else None
    if comp_rx is None:
        cleaned_rx = None
    has_nonlit = comp_rx is not None and not extract_custom_brace_prefixes(cleaned_rx)
    return _scrub_challenge_text(
        title,
        custom_regex=cleaned_rx,
        compiled_rx=comp_rx,
        has_nonliteral_prebrace=has_nonlit,
    )


def _scrub_required_short_text(
    raw: str,
    *,
    fallback: str,
    max_output_chars: int,
    custom_regex: str | None,
    compiled_rx: re.Pattern[str] | None,
    has_nonliteral_prebrace: bool,
) -> str:
    cleaned = _scrub_challenge_text(
        raw.strip(),
        custom_regex=custom_regex,
        compiled_rx=compiled_rx,
        has_nonliteral_prebrace=has_nonliteral_prebrace,
        max_output_chars=max_output_chars,
    ).strip()
    return cleaned if cleaned else fallback


def _scrub_evidence_structure(
    evidence: Any,
    *,
    custom_regex: str | None,
    compiled_rx: re.Pattern[str] | None,
    has_nonliteral_prebrace: bool,
) -> Any:
    if evidence is None:
        return None
    # One traversal applies sentinel rules and allocates collision-free keys.
    return redact_flags_in_structure(
        evidence, custom_regex=custom_regex, compiled_custom=compiled_rx,
    )


def _serialize_finding(
    fd: Finding,
    ch: Challenge,
    *,
    redactor: tuple[str | None, re.Pattern[str] | None, bool] | None = None,
) -> FindingResponse:
    """Serialize a Finding applying the challenge's active flag redactor without mutating DB."""
    raw_rx, compiled_rx, nonlit_prebrace = redactor or _resolve_challenge_redactor(ch)
    resp = FindingResponse.model_validate(fd)
    return resp.model_copy(
        update={
            "title": _scrub_required_short_text(
                resp.title,
                fallback="Redacted Finding",
                max_output_chars=200,
                custom_regex=raw_rx,
                compiled_rx=compiled_rx,
                has_nonliteral_prebrace=nonlit_prebrace,
            ),
            "category": _scrub_required_short_text(
                resp.category,
                fallback="forensics",
                max_output_chars=32,
                custom_regex=raw_rx,
                compiled_rx=compiled_rx,
                has_nonliteral_prebrace=nonlit_prebrace,
            ),
            "content": _scrub_challenge_text(
                resp.content,
                custom_regex=raw_rx,
                compiled_rx=compiled_rx,
                has_nonliteral_prebrace=nonlit_prebrace,
            ),
            "evidence_json": _scrub_evidence_structure(
                resp.evidence_json,
                custom_regex=raw_rx,
                compiled_rx=compiled_rx,
                has_nonliteral_prebrace=nonlit_prebrace,
            ),
        }
    )


def _serialize_note(
    note: Note,
    ch: Challenge,
    *,
    redactor: tuple[str | None, re.Pattern[str] | None, bool] | None = None,
) -> NoteResponse:
    """Serialize a Note applying the challenge's active flag redactor without mutating DB."""
    raw_rx, compiled_rx, nonlit_prebrace = redactor or _resolve_challenge_redactor(ch)
    resp = NoteResponse.model_validate(note)
    return resp.model_copy(
        update={
            "title": _scrub_required_short_text(
                resp.title,
                fallback="Redacted Note",
                max_output_chars=200,
                custom_regex=raw_rx,
                compiled_rx=compiled_rx,
                has_nonliteral_prebrace=nonlit_prebrace,
            ),
            "content_markdown": _scrub_challenge_text(
                resp.content_markdown,
                custom_regex=raw_rx,
                compiled_rx=compiled_rx,
                has_nonliteral_prebrace=nonlit_prebrace,
            ),
        }
    )


# ---------------- Findings ---------------- #

@router.get("/challenges/{challenge_id}/findings")
def list_findings(
    challenge_id: uuid.UUID,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    ch = get_challenge_or_404(db, challenge_id, user)
    redactor = _resolve_challenge_redactor(ch)
    rows = db.scalars(
        select(Finding)
        .where(Finding.challenge_id == challenge_id)
        .order_by(Finding.created_at.desc())
    ).all()
    return {"items": [_serialize_finding(f, ch, redactor=redactor) for f in rows]}


@router.post(
    "/challenges/{challenge_id}/findings",
    response_model=FindingResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_finding(
    challenge_id: uuid.UUID,
    payload: FindingCreateRequest,
    request: Request,
    user: User = Depends(get_write_user),
    db: Session = Depends(get_db),
) -> FindingResponse:
    ch = get_challenge_or_404(db, challenge_id, user)
    if not payload.title.strip():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Finding title cannot be blank",
        )
    if payload.file_id is not None:
        file_exists = db.scalar(
            select(ChallengeFile.id).where(
                ChallengeFile.id == payload.file_id,
                ChallengeFile.challenge_id == ch.id,
            )
        )
        if file_exists is None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="file_id does not belong to this challenge",
            )
    if payload.job_id is not None:
        job_exists = db.scalar(
            select(Job.id).where(
                Job.id == payload.job_id,
                Job.challenge_id == ch.id,
            )
        )
        if job_exists is None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="job_id does not belong to this challenge",
            )

    raw_rx, compiled_rx, nonlit_prebrace = _resolve_challenge_redactor(ch)
    safe_title = _scrub_required_short_text(
        payload.title,
        fallback="Redacted Finding",
        max_output_chars=200,
        custom_regex=raw_rx,
        compiled_rx=compiled_rx,
        has_nonliteral_prebrace=nonlit_prebrace,
    )
    safe_category = _scrub_required_short_text(
        payload.category,
        fallback="forensics",
        max_output_chars=32,
        custom_regex=raw_rx,
        compiled_rx=compiled_rx,
        has_nonliteral_prebrace=nonlit_prebrace,
    )
    safe_content = _scrub_challenge_text(
        payload.content,
        custom_regex=raw_rx,
        compiled_rx=compiled_rx,
        has_nonliteral_prebrace=nonlit_prebrace,
    )
    safe_evidence = _scrub_evidence_structure(
        payload.evidence_json,
        custom_regex=raw_rx,
        compiled_rx=compiled_rx,
        has_nonliteral_prebrace=nonlit_prebrace,
    )

    fd = Finding(
        challenge_id=ch.id,
        file_id=payload.file_id,
        job_id=payload.job_id,
        created_by=user.id,
        title=safe_title,
        category=safe_category,
        severity=payload.severity,
        confidence=payload.confidence,
        content=safe_content,
        evidence_json=safe_evidence,
    )
    db.add(fd)
    db.flush()
    record_timeline(
        db,
        challenge_id=ch.id,
        actor_user_id=user.id,
        event_type="finding.created",
        summary=f"Recorded finding: {fd.title} ({fd.severity})",
        details={"finding_id": str(fd.id)},
    )
    log_audit(
        db,
        action="finding.created",
        actor_user_id=user.id,
        target_type="finding",
        target_id=str(fd.id),
        metadata={"challenge_id": str(ch.id)},
        ip_address=get_client_ip(request),
    )
    db.commit()
    db.refresh(fd)
    return FindingResponse.model_validate(fd)


@router.patch("/challenges/{challenge_id}/findings/{finding_id}", response_model=FindingResponse)
def update_finding(
    challenge_id: uuid.UUID,
    finding_id: uuid.UUID,
    payload: FindingUpdateRequest,
    request: Request,
    user: User = Depends(get_write_user),
    db: Session = Depends(get_db),
) -> FindingResponse:
    ch = get_challenge_or_404(db, challenge_id, user)
    fd = db.scalar(
        select(Finding).where(Finding.id == finding_id, Finding.challenge_id == challenge_id)
    )
    if fd is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found")

    raw_rx, compiled_rx, nonlit_prebrace = _resolve_challenge_redactor(ch)
    updates = payload.model_dump(exclude_unset=True)
    if "title" in updates and updates["title"] is not None:
        if not str(updates["title"]).strip():
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Finding title cannot be blank",
            )
        updates["title"] = _scrub_required_short_text(
            updates["title"],
            fallback="Redacted Finding",
            max_output_chars=200,
            custom_regex=raw_rx,
            compiled_rx=compiled_rx,
            has_nonliteral_prebrace=nonlit_prebrace,
        )
    if "category" in updates and updates["category"] is not None:
        updates["category"] = _scrub_required_short_text(
            updates["category"],
            fallback="forensics",
            max_output_chars=32,
            custom_regex=raw_rx,
            compiled_rx=compiled_rx,
            has_nonliteral_prebrace=nonlit_prebrace,
        )
    if "content" in updates and updates["content"] is not None:
        updates["content"] = _scrub_challenge_text(
            updates["content"],
            custom_regex=raw_rx,
            compiled_rx=compiled_rx,
            has_nonliteral_prebrace=nonlit_prebrace,
        )
    if "file_id" in updates and updates["file_id"] is not None:
        file_exists = db.scalar(
            select(ChallengeFile.id).where(
                ChallengeFile.id == updates["file_id"],
                ChallengeFile.challenge_id == ch.id,
            )
        )
        if file_exists is None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="file_id does not belong to this challenge",
            )
    if "job_id" in updates and updates["job_id"] is not None:
        job_exists = db.scalar(
            select(Job.id).where(
                Job.id == updates["job_id"],
                Job.challenge_id == ch.id,
            )
        )
        if job_exists is None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="job_id does not belong to this challenge",
            )
    if "evidence_json" in updates:
        updates["evidence_json"] = _scrub_evidence_structure(
            updates["evidence_json"],
            custom_regex=raw_rx,
            compiled_rx=compiled_rx,
            has_nonliteral_prebrace=nonlit_prebrace,
        )

    for k, v in updates.items():
        setattr(fd, k, v)
    safe_summary_title = _scrub_required_short_text(
        fd.title,
        fallback="Redacted Finding",
        max_output_chars=200,
        custom_regex=raw_rx,
        compiled_rx=compiled_rx,
        has_nonliteral_prebrace=nonlit_prebrace,
    )
    fd.title = safe_summary_title
    fd.category = _scrub_required_short_text(
        fd.category,
        fallback="forensics",
        max_output_chars=32,
        custom_regex=raw_rx,
        compiled_rx=compiled_rx,
        has_nonliteral_prebrace=nonlit_prebrace,
    )
    fd.content = _scrub_challenge_text(
        fd.content,
        custom_regex=raw_rx,
        compiled_rx=compiled_rx,
        has_nonliteral_prebrace=nonlit_prebrace,
    )
    if fd.evidence_json is not None:
        fd.evidence_json = _scrub_evidence_structure(
            fd.evidence_json,
            custom_regex=raw_rx,
            compiled_rx=compiled_rx,
            has_nonliteral_prebrace=nonlit_prebrace,
        )
    db.flush()
    record_timeline(
        db,
        challenge_id=ch.id,
        actor_user_id=user.id,
        event_type="finding.updated",
        summary=f"Updated finding: {safe_summary_title} ({fd.severity})",
        details={"finding_id": str(fd.id)},
    )
    log_audit(
        db,
        action="finding.updated",
        actor_user_id=user.id,
        target_type="finding",
        target_id=str(fd.id),
        metadata={"challenge_id": str(ch.id)},
        ip_address=get_client_ip(request),
    )
    db.commit()
    db.refresh(fd)
    return FindingResponse.model_validate(fd)


@router.delete("/challenges/{challenge_id}/findings/{finding_id}")
def delete_finding(
    challenge_id: uuid.UUID,
    finding_id: uuid.UUID,
    request: Request,
    user: User = Depends(get_write_user),
    db: Session = Depends(get_db),
) -> dict[str, bool]:
    ch = get_challenge_or_404(db, challenge_id, user)
    fd = db.scalar(
        select(Finding).where(Finding.id == finding_id, Finding.challenge_id == challenge_id)
    )
    if fd is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found")
    raw_rx, compiled_rx, nonlit_prebrace = _resolve_challenge_redactor(ch)
    safe_title = _scrub_required_short_text(
        fd.title,
        fallback="Redacted Finding",
        max_output_chars=200,
        custom_regex=raw_rx,
        compiled_rx=compiled_rx,
        has_nonliteral_prebrace=nonlit_prebrace,
    )
    target_fid = str(fd.id)
    db.delete(fd)
    record_timeline(
        db,
        challenge_id=ch.id,
        actor_user_id=user.id,
        event_type="finding.deleted",
        summary=f"Deleted finding: {safe_title}",
        details={"finding_id": target_fid},
    )
    log_audit(
        db,
        action="finding.deleted",
        actor_user_id=user.id,
        target_type="finding",
        target_id=target_fid,
        metadata={"challenge_id": str(ch.id)},
        ip_address=get_client_ip(request),
    )
    db.commit()
    return {"deleted": True}


# ---------------- Notes ---------------- #

@router.get("/challenges/{challenge_id}/notes")
def list_notes(
    challenge_id: uuid.UUID,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    ch = get_challenge_or_404(db, challenge_id, user)
    redactor = _resolve_challenge_redactor(ch)
    rows = db.scalars(
        select(Note)
        .where(Note.challenge_id == challenge_id)
        .order_by(Note.pinned.desc(), Note.updated_at.desc())
    ).all()
    return {"items": [_serialize_note(n, ch, redactor=redactor) for n in rows]}


@router.post(
    "/challenges/{challenge_id}/notes",
    response_model=NoteResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_note(
    challenge_id: uuid.UUID,
    payload: NoteCreateRequest,
    request: Request,
    user: User = Depends(get_write_user),
    db: Session = Depends(get_db),
) -> NoteResponse:
    ch = get_challenge_or_404(db, challenge_id, user)
    if not payload.title.strip():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Note title cannot be blank",
        )
    raw_rx, compiled_rx, nonlit_prebrace = _resolve_challenge_redactor(ch)
    safe_title = _scrub_required_short_text(
        payload.title,
        fallback="Redacted Note",
        max_output_chars=200,
        custom_regex=raw_rx,
        compiled_rx=compiled_rx,
        has_nonliteral_prebrace=nonlit_prebrace,
    )
    safe_markdown = _scrub_challenge_text(
        payload.content_markdown,
        custom_regex=raw_rx,
        compiled_rx=compiled_rx,
        has_nonliteral_prebrace=nonlit_prebrace,
    )
    note = Note(
        challenge_id=ch.id,
        created_by=user.id,
        title=safe_title,
        content_markdown=safe_markdown,
        pinned=payload.pinned,
    )
    db.add(note)
    db.flush()
    record_timeline(
        db,
        challenge_id=ch.id,
        actor_user_id=user.id,
        event_type="note.created",
        summary=f"Added note: {note.title}",
        details={"note_id": str(note.id)},
    )
    log_audit(
        db,
        action="note.created",
        actor_user_id=user.id,
        target_type="note",
        target_id=str(note.id),
        metadata={"challenge_id": str(ch.id)},
        ip_address=get_client_ip(request),
    )
    db.commit()
    db.refresh(note)
    return NoteResponse.model_validate(note)


@router.patch("/challenges/{challenge_id}/notes/{note_id}", response_model=NoteResponse)
def update_note(
    challenge_id: uuid.UUID,
    note_id: uuid.UUID,
    payload: NoteUpdateRequest,
    request: Request,
    user: User = Depends(get_write_user),
    db: Session = Depends(get_db),
) -> NoteResponse:
    ch = get_challenge_or_404(db, challenge_id, user)
    note = db.scalar(select(Note).where(Note.id == note_id, Note.challenge_id == challenge_id))
    if note is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Note not found")

    raw_rx, compiled_rx, nonlit_prebrace = _resolve_challenge_redactor(ch)
    updates = payload.model_dump(exclude_unset=True)
    if "title" in updates and updates["title"] is not None:
        if not str(updates["title"]).strip():
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Note title cannot be blank",
            )
        updates["title"] = _scrub_required_short_text(
            updates["title"],
            fallback="Redacted Note",
            max_output_chars=200,
            custom_regex=raw_rx,
            compiled_rx=compiled_rx,
            has_nonliteral_prebrace=nonlit_prebrace,
        )
    if "content_markdown" in updates and updates["content_markdown"] is not None:
        updates["content_markdown"] = _scrub_challenge_text(
            updates["content_markdown"],
            custom_regex=raw_rx,
            compiled_rx=compiled_rx,
            has_nonliteral_prebrace=nonlit_prebrace,
        )

    for k, v in updates.items():
        setattr(note, k, v)
    safe_note_title = _scrub_required_short_text(
        note.title,
        fallback="Redacted Note",
        max_output_chars=200,
        custom_regex=raw_rx,
        compiled_rx=compiled_rx,
        has_nonliteral_prebrace=nonlit_prebrace,
    )
    note.title = safe_note_title
    note.content_markdown = _scrub_challenge_text(
        note.content_markdown,
        custom_regex=raw_rx,
        compiled_rx=compiled_rx,
        has_nonliteral_prebrace=nonlit_prebrace,
    )
    db.flush()
    record_timeline(
        db,
        challenge_id=ch.id,
        actor_user_id=user.id,
        event_type="note.updated",
        summary=f"Updated note: {safe_note_title}",
        details={"note_id": str(note.id)},
    )
    log_audit(
        db,
        action="note.updated",
        actor_user_id=user.id,
        target_type="note",
        target_id=str(note.id),
        metadata={"challenge_id": str(ch.id)},
        ip_address=get_client_ip(request),
    )
    db.commit()
    db.refresh(note)
    return NoteResponse.model_validate(note)


@router.delete("/challenges/{challenge_id}/notes/{note_id}")
def delete_note(
    challenge_id: uuid.UUID,
    note_id: uuid.UUID,
    request: Request,
    user: User = Depends(get_write_user),
    db: Session = Depends(get_db),
) -> dict[str, bool]:
    ch = get_challenge_or_404(db, challenge_id, user)
    note = db.scalar(select(Note).where(Note.id == note_id, Note.challenge_id == challenge_id))
    if note is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Note not found")
    raw_rx, compiled_rx, nonlit_prebrace = _resolve_challenge_redactor(ch)
    safe_title = _scrub_required_short_text(
        note.title,
        fallback="Redacted Note",
        max_output_chars=200,
        custom_regex=raw_rx,
        compiled_rx=compiled_rx,
        has_nonliteral_prebrace=nonlit_prebrace,
    )
    target_nid = str(note.id)
    db.delete(note)
    record_timeline(
        db,
        challenge_id=ch.id,
        actor_user_id=user.id,
        event_type="note.deleted",
        summary=f"Deleted note: {safe_title}",
        details={"note_id": target_nid},
    )
    log_audit(
        db,
        action="note.deleted",
        actor_user_id=user.id,
        target_type="note",
        target_id=target_nid,
        metadata={"challenge_id": str(ch.id)},
        ip_address=get_client_ip(request),
    )
    db.commit()
    return {"deleted": True}


# ---------------- Writeups & Markdown Reports ---------------- #

@router.get("/challenges/{challenge_id}/writeup")
def get_writeup(
    challenge_id: uuid.UUID,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    cipher: VaultCipher = Depends(get_vault_cipher),
) -> dict[str, object]:
    ch = get_challenge_or_404(db, challenge_id, user)
    wu = db.scalar(
        select(Writeup)
        .where(Writeup.challenge_id == challenge_id)
        .order_by(Writeup.version.desc())
    )
    if wu is None:
        try:
            title = ReportRedactor(db, ch, cipher).redact(ch.title)
        except ReportProtectionError:
            title = "Challenge"
        return {
            "writeup": None,
            "default_title": f"{title} — Writeup",
        }
    return {
        "writeup": WriteupResponse(
            id=wu.id,
            challenge_id=wu.challenge_id,
            version=wu.version,
            title=wu.title,
            content_markdown=wu.content_markdown,
            lessons_learned=wu.lessons_learned,
            include_flag_explicit=False,
            is_published_kb=wu.is_published_kb,
            created_at=wu.created_at,  # type: ignore[arg-type]
            updated_at=wu.updated_at,  # type: ignore[arg-type]
        )
    }


@router.put("/challenges/{challenge_id}/writeup", response_model=WriteupResponse)
def upsert_writeup(
    challenge_id: uuid.UUID,
    payload: WriteupUpsertRequest,
    request: Request,
    user: User = Depends(get_write_user),
    db: Session = Depends(get_db),
) -> WriteupResponse:
    ch = get_challenge_or_404(db, challenge_id, user)
    clean_title = payload.title.strip()
    if not clean_title:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Writeup title cannot be blank",
        )
    raw_rx, compiled_rx, nonlit_prebrace = _resolve_challenge_redactor(ch)
    safe_timeline_title = _scrub_required_short_text(
        clean_title,
        fallback="Redacted Writeup",
        max_output_chars=200,
        custom_regex=raw_rx,
        compiled_rx=compiled_rx,
        has_nonliteral_prebrace=nonlit_prebrace,
    )
    latest = db.scalar(
        select(Writeup)
        .where(Writeup.challenge_id == challenge_id)
        .order_by(Writeup.version.desc())
    )
    next_ver = (latest.version + 1) if latest is not None else 1
    wu = Writeup(
        challenge_id=ch.id,
        created_by=user.id,
        version=next_ver,
        title=clean_title,
        content_markdown=payload.content_markdown,
        lessons_learned=payload.lessons_learned,
        # Never persist a sticky flag-inclusion default across future exports (QA-K-02).
        include_flag_explicit=False,
        is_published_kb=payload.is_published_kb,
    )
    db.add(wu)
    db.flush()
    record_timeline(
        db,
        challenge_id=ch.id,
        actor_user_id=user.id,
        event_type="writeup.saved",
        summary=f"Saved writeup v{next_ver}: {safe_timeline_title}",
    )
    log_audit(
        db,
        action="writeup.saved",
        actor_user_id=user.id,
        target_type="writeup",
        target_id=str(wu.id),
        metadata={
            "challenge_id": str(ch.id),
            "version": next_ver,
            "title": safe_timeline_title,
        },
        ip_address=get_client_ip(request),
        compiled_custom=compiled_rx,
    )
    db.commit()
    db.refresh(wu)
    return WriteupResponse.model_validate(wu)


def _report_title_exposes_confirmation(
    title: str, custom_regex: str | None, confirmed: tuple[str, ...],
) -> bool:
    """Check the full source title and its slug spelling before any replacement or cut."""
    title = title.strip()
    hidden = [False] * len(title)
    for pattern in with_legacy_masks(title, build_flag_patterns(custom_regex)):
        for match in pattern.finditer(title):
            start, end = match.span()
            hidden[start:end] = [True] * (end - start)

    # Keep the display slug when its rules already hide the entire occurrence.
    # Lowercasing may expand a character and slug punctuation collapses to one dash.
    raw = title.lower()
    raw_hidden = [covered for char, covered in zip(title, hidden) for _ in char.lower()]
    normalized = re.sub(r"[^a-z0-9]+", "-", raw)
    normalized_hidden = [
        all(raw_hidden[part.start():part.end()])
        for part in re.finditer(r"[a-z0-9]|[^a-z0-9]+", raw)
    ]

    def exposed(text: str, needle: str, covered: list[bool]) -> bool:
        start = text.find(needle)
        while start >= 0:
            if not all(covered[start:start + len(needle)]):
                return True
            start = text.find(needle, start + 1)
        return False

    for value in confirmed:
        literal = value.lower()
        spelling = re.sub(r"[^a-z0-9]+", "-", literal).strip("-")
        if exposed(raw, literal, raw_hidden) or (
            spelling and exposed(normalized, spelling, normalized_hidden)
        ):
            return True
    return False


def _build_report_filename(
    ch: Challenge, *, include_flag: bool, confirmed: tuple[str, ...] = (),
) -> str:
    """Disclosure consent applies to the body only, never to filesystem metadata."""
    if confirmed and _report_title_exposes_confirmation(ch.title, ch.flag_format_regex, confirmed):
        return "challenge-report.md"
    slug = safe_challenge_slug(ch)
    # A stored uniqueness suffix or a replacement can create another match.
    for value in confirmed:
        normalized = re.sub(r"[^a-z0-9]+", "-", value.lower()).strip("-")
        if normalized and normalized in slug:
            slug = "challenge"
            break
    return f"{slug}-report.md"


def _export_redactor(db: Session, ch: Challenge, cipher: VaultCipher) -> ReportRedactor:
    try:
        return ReportRedactor(db, ch, cipher)
    except ReportProtectionError:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Report unavailable because confirmed values could not be checked",
        ) from None


def _authorize_rendered_report(
    request: Request, db: Session, user: User, scopes: dict[uuid.UUID, ReportScope],
) -> User:
    actor = user.id, user.role
    db.rollback()
    try:
        current = get_write_context(request, db).user
        if (current.id, current.role) != actor:
            raise HTTPException(status_code=403, detail="Export access changed")
        if not ReportScope.unchanged(db, scopes):
            raise HTTPException(status_code=409, detail="Report scope changed, retry export")
        return current
    except Exception:
        db.rollback()
        raise


@router.post("/challenges/{challenge_id}/report/export", response_model=ReportExportResponse)
def export_challenge_report(
    challenge_id: uuid.UUID,
    payload: ReportExportRequest,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    cipher: VaultCipher = Depends(get_vault_cipher),
) -> ReportExportResponse:
    ch = get_challenge_or_404(db, challenge_id, user)
    protection = _export_redactor(db, ch, cipher)
    md = build_challenge_markdown(
        db,
        challenge=ch,
        cipher=cipher,
        include_flag=payload.include_flag,
        lessons_learned_override=payload.lessons_learned,
        redactor=protection,
    )
    filename = _build_report_filename(
        ch, include_flag=payload.include_flag, confirmed=protection.confirmed,
    )
    if payload.include_flag:
        user = _authorize_rendered_report(request, db, user, {challenge_id: protection.scope})
        log_audit(
            db,
            action="report.exported_with_flag",
            actor_user_id=user.id,
            target_type="challenge",
            target_id=str(challenge_id),
            ip_address=get_client_ip(request),
        )
        db.commit()
    return ReportExportResponse(
        filename=filename,
        included_flag=payload.include_flag,
        markdown=md,
    )


@router.get("/reports/export-solved", response_model=ReportExportResponse)
def export_solved_reports(
    request: Request,
    include_flag: bool = Query(default=False),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    cipher: VaultCipher = Depends(get_vault_cipher),
) -> ReportExportResponse:
    solved_stmt = select(Challenge).where(Challenge.status == "solved")
    if user.role != "admin":
        solved_stmt = solved_stmt.where(Challenge.created_by == user.id)
    solved = list(
        db.scalars(solved_stmt.order_by(Challenge.updated_at.desc())).all()
    )
    scopes: dict[uuid.UUID, ReportScope] = {}
    if not solved:
        md = "# CTFForge Solved Challenges Report\n\n_No solved challenges yet._\n"
    else:
        sections = []
        for ch in solved:
            protection = _export_redactor(db, ch, cipher)
            if include_flag:
                scopes[ch.id] = protection.scope
            sections.append(build_challenge_markdown(
                db, challenge=ch, cipher=cipher, include_flag=include_flag,
                redactor=protection,
            ))
        md = "# CTFForge Combined Solved Writeups\n\n---\n\n" + "\n\n---\n\n".join(sections)

    if include_flag:
        user = _authorize_rendered_report(request, db, user, scopes)
        log_audit(
            db,
            action="report.exported_solved_with_flag",
            actor_user_id=user.id,
            target_type="report",
            target_id="solved",
            ip_address=get_client_ip(request),
        )
        db.commit()

    return ReportExportResponse(
        filename="ctfforge-solved-writeups.md",
        included_flag=include_flag,
        markdown=md,
    )


# ---------------- Dashboard Summary ---------------- #

@router.get("/dashboard/summary")
def dashboard_summary(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    is_admin = user.role == "admin"
    ch_scope = [Challenge.status != "archived"]
    archived_scope = [Challenge.status == "archived"]
    if not is_admin:
        ch_scope.append(Challenge.created_by == user.id)
        archived_scope.append(Challenge.created_by == user.id)
    non_archived_ch_ids = select(Challenge.id).where(*ch_scope)

    total_challenges = db.scalar(select(func.count()).select_from(Challenge).where(*ch_scope)) or 0
    archived_challenges = (
        db.scalar(select(func.count()).select_from(Challenge).where(*archived_scope)) or 0
    )
    active_filters = [Challenge.status.in_(["new", "investigating", "stuck"])]
    solved_filters = [Challenge.status == "solved"]
    if not is_admin:
        active_filters.append(Challenge.created_by == user.id)
        solved_filters.append(Challenge.created_by == user.id)

    active_challenges = db.scalar(select(func.count()).select_from(Challenge).where(*active_filters)) or 0
    solved_challenges = db.scalar(select(func.count()).select_from(Challenge).where(*solved_filters)) or 0

    job_count_stmt = select(func.count()).select_from(Job).where(Job.challenge_id.in_(non_archived_ch_ids))
    finding_count_stmt = (
        select(func.count()).select_from(Finding).where(Finding.challenge_id.in_(non_archived_ch_ids))
    )
    cand_flag_stmt = (
        select(func.count())
        .select_from(Flag)
        .where(Flag.status == "candidate", Flag.challenge_id.in_(non_archived_ch_ids))
    )
    conf_flag_stmt = (
        select(func.count())
        .select_from(Flag)
        .where(Flag.status == "confirmed", Flag.challenge_id.in_(non_archived_ch_ids))
    )
    recent_jobs_stmt = select(Job).where(Job.challenge_id.in_(non_archived_ch_ids))
    recent_findings_stmt = select(Finding).where(Finding.challenge_id.in_(non_archived_ch_ids))

    total_jobs = db.scalar(job_count_stmt) or 0
    total_findings = db.scalar(finding_count_stmt) or 0
    flag_candidates = db.scalar(cand_flag_stmt) or 0
    confirmed_flags = db.scalar(conf_flag_stmt) or 0

    recent_challenges = [
        {
            "id": str(c.id),
            "title": _scrub_title_for_dashboard(c.title, c.flag_format_regex),
            "category": c.category,
            "status": c.status,
        }
        for c in db.scalars(
            select(Challenge)
            .where(*ch_scope)
            .order_by(Challenge.updated_at.desc(), Challenge.id.desc())
            .limit(5)
        ).all()
    ]
    recent_jobs = [
        {
            "id": str(j.id),
            "challenge_id": str(j.challenge_id),
            "tool_id": j.tool_id,
            "status": j.status,
            "exit_code": j.exit_code,
        }
        for j in db.scalars(
            recent_jobs_stmt.order_by(Job.created_at.desc(), Job.id.desc()).limit(5)
        ).all()
    ]
    recent_finding_rows = db.scalars(
        recent_findings_stmt.order_by(Finding.created_at.desc(), Finding.id.desc()).limit(5)
    ).all()
    rf_ch_ids = {f.challenge_id for f in recent_finding_rows}
    rf_ch_rx: dict[uuid.UUID, str | None] = {}
    if rf_ch_ids:
        rf_ch_rx = {
            cid: rx
            for cid, rx in db.execute(
                select(Challenge.id, Challenge.flag_format_regex).where(Challenge.id.in_(rf_ch_ids))
            ).all()
        }
    recent_findings = [
        {
            "id": str(f.id),
            "challenge_id": str(f.challenge_id),
            "title": _scrub_title_for_dashboard(f.title, rf_ch_rx.get(f.challenge_id)),
            "severity": f.severity,
            "confidence": f.confidence,
        }
        for f in recent_finding_rows
    ]
    specs = offline_tools()
    installed_tools = [spec for spec in specs if spec.resolve_binary() is not None]
    # Uses the cached sandbox probe. Per-tool version checks stay on GET /tools because they launch processes.
    sandbox_active = is_full_confinement_available(probe_confinement())
    runnable_tools = sum(
        1 for spec in installed_tools if can_launch_tool(spec, confinement_ok=sandbox_active)
    )

    return {
        "counts": {
            "total_challenges": total_challenges,
            "active_challenges": active_challenges,
            "solved_challenges": solved_challenges,
            "archived_challenges": archived_challenges,
            "total_jobs": total_jobs,
            "total_findings": total_findings,
            "flag_candidates": flag_candidates,
            "confirmed_flags": confirmed_flags,
            "tools_available": len(installed_tools),
            "tools_runnable": runnable_tools,
            "tools_total": len(specs),
        },
        "sandbox_active": sandbox_active,
        "recent_challenges": recent_challenges,
        "recent_jobs": recent_jobs,
        "recent_findings": recent_findings,
    }
