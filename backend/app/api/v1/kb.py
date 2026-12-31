"""Phase 9 Knowledge Base, Investigation Graph, and Hash-Bound Safe Script Runner API."""

from __future__ import annotations

import collections
import re
import threading
import time
import uuid
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.v1.write_access import authorize_challenge_write, get_write_context, get_write_user
from app.config import Settings
from app.core.crypto import VaultCipher
from app.db.base import utc_now
from app.db.models import (
    AnalysisRun,
    Challenge,
    ChallengeFile,
    ChallengeTechnique,
    Finding,
    Flag,
    Job,
    Note,
    SavedCommand,
    Script,
    Technique,
    User,
    Writeup,
)
from app.deps import AuthContext, get_app_settings, get_client_ip, get_current_user, get_db, get_vault_cipher
from app.reports.generator import ReportProtectionError, ReportRedactor
from app.schemas.kb import (
    GraphEdge,
    GraphNode,
    InvestigationGraphResponse,
    InvestigationImportRequest,
    InvestigationImportResponse,
    KBSearchResponse,
    KBStatsResponse,
    KBWriteupItem,
    SavedCommandCreateRequest,
    SavedCommandResponse,
    ScriptApproveRequest,
    ScriptCreateRequest,
    ScriptResponse,
    ScriptRunRequest,
    ScriptRunResponse,
    ScriptUpdateRequest,
    TechniqueCreateRequest,
    TechniqueResponse,
)
from app.services.audit import log_audit
from app.services.challenges import get_challenge_or_404
from app.services.investigation_import import (
    InvestigationImportError,
    apply_investigation_import,
    parse_investigation_bundle_json,
)
from app.services.kb_search import search_knowledge_base
from app.services.timeline import record_timeline
from app.uploads.storage import redact_artifact_filename, resolve_blob_path
from engines.flags import compile_safe_flag_regex
from engines.forensics.redaction import redact_forensics_text
from engines.scripts.validator import (
    MAX_SCRIPT_INPUT_BYTES,
    ScriptPolicyError,
    validate_safe_python_script,
)
from runner.executor import execute_safe_script
from runner.validators import get_offline_tool, validate_and_build_command

router = APIRouter(tags=["knowledge-base"])

_MAX_GRAPH_NODES = 250
_MAX_GRAPH_EDGES = 500
_MAX_SCRIPTS_PER_CHALLENGE = 50
_MAX_TECHNIQUES_PER_USER = 100
_MAX_COMMANDS_PER_USER = 100

_SCRIPT_EXEC_SEMAPHORE = threading.BoundedSemaphore(2)
_RATE_LOCK = threading.Lock()
_USER_RATE_BUCKETS: dict[tuple[str, uuid.UUID], collections.deque[float]] = {}


def _enforce_rate_limit(bucket: str, user_id: uuid.UUID, *, max_calls: int, window_seconds: float) -> None:
    now = time.monotonic()
    key = (bucket, user_id)
    with _RATE_LOCK:
        dq = _USER_RATE_BUCKETS.get(key)
        if dq is None:
            dq = collections.deque()
            _USER_RATE_BUCKETS[key] = dq
        cutoff = now - window_seconds
        while dq and dq[0] <= cutoff:
            dq.popleft()
        if len(dq) >= max_calls:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Rate limit exceeded; retry shortly",
            )
        dq.append(now)


def _ensure_challenge_mutable(ch: Challenge) -> None:
    if ch.status == "archived" or ch.archived_at is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Challenge is archived and read-only",
        )


def _clean_short_list(values: list[str], *, max_item_len: int = 240) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for raw in values:
        item = redact_forensics_text(str(raw).strip())[:max_item_len]
        if item and item not in seen:
            seen.add(item)
            out.append(item)
    return out


def _scrub_for_challenge_strict(
    text: str,
    *,
    redactor: ReportRedactor,
    fallback: str = "[REDACTED]",
    max_len: int = 160,
) -> str:
    if not text:
        return fallback
    cleaned = redactor.redact(text)
    return cleaned[:max_len] if cleaned.strip() else fallback


def _scrub_with_challenge_regex(text: str, ch: Challenge, *, max_len: int) -> str:
    raw_rx = ch.flag_format_regex.strip() if ch.flag_format_regex else None
    comp_rx = None
    if raw_rx:
        try:
            comp_rx = compile_safe_flag_regex(raw_rx)
        except (ValueError, re.error):
            raw_rx = None
    return redact_forensics_text(text.strip(), custom_regex=raw_rx, compiled_custom=comp_rx)[:max_len]


def _serialize_script(script: Script) -> ScriptResponse:
    imports_used: list[str] = []
    try:
        imports_used = list(validate_safe_python_script(script.code).imports_used)
    except ScriptPolicyError:
        imports_used = []
    return ScriptResponse(
        id=script.id,
        challenge_id=script.challenge_id,
        created_by=script.created_by,
        name=script.name,
        description=script.description,
        language=script.language,
        code=script.code,
        code_sha256=script.code_sha256,
        imports_used=imports_used,
        is_approved=script.is_approved,
        approved_by=script.approved_by,
        approved_at=script.approved_at,
        created_at=script.created_at,
        updated_at=script.updated_at,
    )


def _authorized_challenge_ids_subq(user: User):
    stmt = select(Challenge.id)
    if user.role != "admin":
        stmt = stmt.where(Challenge.created_by == user.id)
    return stmt


# ---------------- KB Search, Stats & Published Writeups ---------------- #


@router.get("/kb/search", response_model=KBSearchResponse)
def kb_search(
    q: str = Query(default="", max_length=200),
    scope: Literal["all", "challenges", "writeups", "findings", "notes", "techniques", "commands"] = "all",
    limit: int = Query(default=25, ge=1, le=50),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    cipher: VaultCipher = Depends(get_vault_cipher),
) -> KBSearchResponse:
    _enforce_rate_limit("kb_search", user.id, max_calls=60, window_seconds=60.0)
    return search_knowledge_base(db, user=user, cipher=cipher, query=q, scope=scope, limit=limit)


@router.get("/kb/stats", response_model=KBStatsResponse)
def kb_stats(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> KBStatsResponse:
    ch_subq = _authorized_challenge_ids_subq(user)
    ch_rows = db.execute(
        select(Challenge.category, Challenge.difficulty, Challenge.status, Challenge.points)
        .where(Challenge.id.in_(ch_subq))
    ).all()

    by_category: dict[str, dict[str, int]] = {}
    by_difficulty: dict[str, dict[str, int]] = {}
    solved = 0
    total_points_solved = 0
    for cat, diff, st, pts in ch_rows:
        cat_bucket = by_category.setdefault(cat, {"total": 0, "solved": 0})
        cat_bucket["total"] += 1
        diff_bucket = by_difficulty.setdefault(diff, {"total": 0, "solved": 0})
        diff_bucket["total"] += 1
        if st == "solved":
            solved += 1
            cat_bucket["solved"] += 1
            diff_bucket["solved"] += 1
            if pts:
                total_points_solved += int(pts)

    latest_subq = (
        select(Writeup.challenge_id, func.max(Writeup.version).label("max_ver"))
        .where(Writeup.challenge_id.in_(ch_subq))
        .group_by(Writeup.challenge_id)
        .subquery()
    )
    published_writeups = int(
        db.scalar(
            select(func.count())
            .select_from(Writeup)
            .join(
                latest_subq,
                (Writeup.challenge_id == latest_subq.c.challenge_id)
                & (Writeup.version == latest_subq.c.max_ver),
            )
            .where(Writeup.is_published_kb.is_(True))
        )
        or 0
    )
    scripts_count = int(
        db.scalar(select(func.count()).select_from(Script).where(Script.challenge_id.in_(ch_subq))) or 0
    )
    tech_top_stmt = (
        select(
            Technique.id,
            Technique.name,
            Technique.category,
            func.count(ChallengeTechnique.challenge_id).label("cnt"),
        )
        .join(ChallengeTechnique, ChallengeTechnique.technique_id == Technique.id)
        .where(ChallengeTechnique.challenge_id.in_(ch_subq))
        .group_by(Technique.id, Technique.name, Technique.category)
        .order_by(func.count(ChallengeTechnique.challenge_id).desc(), Technique.name.asc())
        .limit(10)
    )
    if user.role != "admin":
        tech_top_stmt = tech_top_stmt.where(Technique.created_by == user.id)
    top_techniques = [
        {"id": str(row.id), "name": row.name, "category": row.category, "count": int(row.cnt)}
        for row in db.execute(tech_top_stmt).all()
    ]

    tech_count_stmt = select(func.count()).select_from(Technique)
    cmd_count_stmt = select(func.count()).select_from(SavedCommand)
    if user.role != "admin":
        tech_count_stmt = tech_count_stmt.where(Technique.created_by == user.id)
        cmd_count_stmt = cmd_count_stmt.where(SavedCommand.created_by == user.id)

    return KBStatsResponse(
        total_challenges=len(ch_rows),
        solved_challenges=solved,
        total_points_solved=total_points_solved,
        by_category=by_category,
        by_difficulty=by_difficulty,
        published_writeups=published_writeups,
        techniques_count=int(db.scalar(tech_count_stmt) or 0),
        saved_commands_count=int(db.scalar(cmd_count_stmt) or 0),
        scripts_count=scripts_count,
        top_techniques=top_techniques,
    )


@router.get("/kb/writeups")
def list_kb_writeups(
    category: str | None = None,
    limit: int = Query(default=50, ge=1, le=100),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    cipher: VaultCipher = Depends(get_vault_cipher),
) -> dict[str, object]:
    ch_subq = _authorized_challenge_ids_subq(user)
    if category:
        ch_subq = ch_subq.where(Challenge.category == category)
    latest_subq = (
        select(Writeup.challenge_id, func.max(Writeup.version).label("max_ver"))
        .where(Writeup.challenge_id.in_(ch_subq))
        .group_by(Writeup.challenge_id)
        .subquery()
    )
    rows = db.execute(
        select(Writeup, Challenge)
        .join(Challenge, Challenge.id == Writeup.challenge_id)
        .join(
            latest_subq,
            (Writeup.challenge_id == latest_subq.c.challenge_id)
            & (Writeup.version == latest_subq.c.max_ver),
        )
        .where(Writeup.is_published_kb.is_(True))
        .order_by(Writeup.updated_at.desc())
        .limit(limit)
    ).all()

    items: list[KBWriteupItem] = []
    for wu, ch in rows:
        try:
            redactor = ReportRedactor(db, ch, cipher)
            safe_ch_title = _scrub_for_challenge_strict(ch.title, redactor=redactor, fallback="Challenge")
            safe_title = _scrub_for_challenge_strict(wu.title, redactor=redactor, fallback="Writeup")
            safe_excerpt = _scrub_for_challenge_strict(
                wu.content_markdown, redactor=redactor, fallback="", max_len=400
            )
            safe_lessons = _scrub_for_challenge_strict(
                wu.lessons_learned, redactor=redactor, fallback="", max_len=400
            )
        except ReportProtectionError:
            # Fail closed: omit writeups whose confirmed flags cannot be verified for redaction.
            continue
        items.append(
            KBWriteupItem(
                writeup_id=str(wu.id),
                challenge_id=str(ch.id),
                challenge_title=safe_ch_title,
                category=ch.category,
                difficulty=ch.difficulty,
                points=ch.points,
                version=wu.version,
                title=safe_title,
                excerpt=safe_excerpt,
                lessons_learned=safe_lessons,
                updated_at=wu.updated_at,  # type: ignore[arg-type]
            )
        )
    return {"items": items}


# ---------------- Techniques & Challenge Linking ---------------- #


@router.get("/kb/techniques")
def list_techniques(
    category: str | None = None,
    q: str | None = Query(default=None, max_length=100),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    stmt = select(Technique).order_by(Technique.category.asc(), Technique.name.asc())
    if user.role != "admin":
        stmt = stmt.where(Technique.created_by == user.id)
    if category:
        stmt = stmt.where(Technique.category == category)
    if q and q.strip():
        pattern = f"%{q.strip()}%"
        stmt = stmt.where(
            or_(
                Technique.name.ilike(pattern),
                Technique.description.ilike(pattern),
                Technique.category.ilike(pattern),
            )
        )
    rows = db.scalars(stmt.limit(200)).all()

    ch_subq = _authorized_challenge_ids_subq(user)
    counts = dict(
        db.execute(
            select(ChallengeTechnique.technique_id, func.count(ChallengeTechnique.challenge_id))
            .where(ChallengeTechnique.challenge_id.in_(ch_subq))
            .group_by(ChallengeTechnique.technique_id)
        ).all()
    )
    items = [
        TechniqueResponse(
            id=r.id,
            name=r.name,
            category=r.category,
            description=r.description,
            indicators=list(r.indicators_json or []),
            references=list(r.references_json or []),
            created_by=r.created_by,
            linked_challenges_count=int(counts.get(r.id, 0)),
            created_at=r.created_at,
            updated_at=r.updated_at,
        )
        for r in rows
    ]
    return {"items": items}


@router.post("/kb/techniques", response_model=TechniqueResponse, status_code=status.HTTP_201_CREATED)
def create_technique(
    payload: TechniqueCreateRequest,
    request: Request,
    user: User = Depends(get_write_user),
    db: Session = Depends(get_db),
) -> TechniqueResponse:
    if user.role != "admin":
        count = int(
            db.scalar(select(func.count()).select_from(Technique).where(Technique.created_by == user.id)) or 0
        )
        if count >= _MAX_TECHNIQUES_PER_USER:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Technique catalog limit reached",
            )
    clean_name = redact_forensics_text(payload.name.strip())[:120]
    if len(clean_name) < 2:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Technique name is required")
    tech = Technique(
        name=clean_name,
        category=payload.category,
        description=redact_forensics_text(payload.description.strip())[:4000],
        indicators_json=_clean_short_list(payload.indicators, max_item_len=160),
        references_json=_clean_short_list(payload.references, max_item_len=300),
        created_by=user.id,
    )
    db.add(tech)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Technique name already exists") from None
    log_audit(
        db,
        action="kb.technique.created",
        actor_user_id=user.id,
        target_type="technique",
        target_id=str(tech.id),
        metadata={"category": tech.category},
        ip_address=get_client_ip(request),
    )
    db.commit()
    db.refresh(tech)
    return TechniqueResponse(
        id=tech.id,
        name=tech.name,
        category=tech.category,
        description=tech.description,
        indicators=list(tech.indicators_json or []),
        references=list(tech.references_json or []),
        created_by=tech.created_by,
        linked_challenges_count=0,
        created_at=tech.created_at,
        updated_at=tech.updated_at,
    )


@router.delete("/kb/techniques/{technique_id}")
def delete_technique(
    technique_id: uuid.UUID,
    request: Request,
    user: User = Depends(get_write_user),
    db: Session = Depends(get_db),
) -> dict[str, bool]:
    tech = db.get(Technique, technique_id)
    if tech is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Technique not found")
    if user.role != "admin" and tech.created_by != user.id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not authorized to delete this technique")
    # Prevent silent cascade unlinking of archived or foreign-owned challenges.
    blocked_link = db.scalar(
        select(Challenge.id)
        .join(ChallengeTechnique, ChallengeTechnique.challenge_id == Challenge.id)
        .where(
            ChallengeTechnique.technique_id == tech.id,
            or_(
                Challenge.status == "archived",
                Challenge.archived_at.is_not(None),
                or_(Challenge.created_by.is_(None), Challenge.created_by != user.id)
                if user.role != "admin"
                else False,
            ),
        )
        .limit(1)
    )
    if blocked_link is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Technique is linked to an archived or protected challenge",
        )
    tid = str(tech.id)
    db.delete(tech)
    log_audit(
        db,
        action="kb.technique.deleted",
        actor_user_id=user.id,
        target_type="technique",
        target_id=tid,
        ip_address=get_client_ip(request),
    )
    db.commit()
    return {"deleted": True}


@router.get("/challenges/{challenge_id}/techniques")
def list_challenge_techniques(
    challenge_id: uuid.UUID,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    get_challenge_or_404(db, challenge_id, user)
    rows = db.scalars(
        select(Technique)
        .join(ChallengeTechnique, ChallengeTechnique.technique_id == Technique.id)
        .where(ChallengeTechnique.challenge_id == challenge_id)
        .order_by(Technique.name.asc())
    ).all()
    ch_subq = _authorized_challenge_ids_subq(user)
    counts = dict(
        db.execute(
            select(ChallengeTechnique.technique_id, func.count(ChallengeTechnique.challenge_id))
            .where(ChallengeTechnique.challenge_id.in_(ch_subq))
            .group_by(ChallengeTechnique.technique_id)
        ).all()
    )
    return {
        "items": [
            TechniqueResponse(
                id=r.id,
                name=r.name,
                category=r.category,
                description=r.description,
                indicators=list(r.indicators_json or []),
                references=list(r.references_json or []),
                created_by=r.created_by,
                linked_challenges_count=int(counts.get(r.id, 0)),
                created_at=r.created_at,
                updated_at=r.updated_at,
            )
            for r in rows
        ]
    }


@router.post("/challenges/{challenge_id}/techniques/{technique_id}", status_code=status.HTTP_201_CREATED)
def link_challenge_technique(
    challenge_id: uuid.UUID,
    technique_id: uuid.UUID,
    request: Request,
    user: User = Depends(get_write_user),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    ch = get_challenge_or_404(db, challenge_id, user)
    _ensure_challenge_mutable(ch)
    tech = db.get(Technique, technique_id)
    if tech is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Technique not found")
    if user.role != "admin" and tech.created_by != user.id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not authorized to link this technique")
    existing = db.get(ChallengeTechnique, (challenge_id, technique_id))
    if existing is None:
        db.add(ChallengeTechnique(challenge_id=challenge_id, technique_id=technique_id))
        safe_tname = _scrub_with_challenge_regex(tech.name, ch, max_len=120)
        record_timeline(
            db,
            challenge_id=ch.id,
            actor_user_id=user.id,
            event_type="technique.linked",
            summary=f"Linked technique: {safe_tname}",
            details={"technique_id": str(tech.id)},
        )
        log_audit(
            db,
            action="challenge.technique.linked",
            actor_user_id=user.id,
            target_type="challenge",
            target_id=str(ch.id),
            metadata={"technique_id": str(tech.id)},
            ip_address=get_client_ip(request),
        )
        db.commit()
    return {"linked": True, "challenge_id": str(challenge_id), "technique_id": str(technique_id)}


@router.delete("/challenges/{challenge_id}/techniques/{technique_id}")
def unlink_challenge_technique(
    challenge_id: uuid.UUID,
    technique_id: uuid.UUID,
    request: Request,
    user: User = Depends(get_write_user),
    db: Session = Depends(get_db),
) -> dict[str, bool]:
    ch = get_challenge_or_404(db, challenge_id, user)
    _ensure_challenge_mutable(ch)
    link = db.get(ChallengeTechnique, (challenge_id, technique_id))
    if link is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Technique link not found")
    db.delete(link)
    log_audit(
        db,
        action="challenge.technique.unlinked",
        actor_user_id=user.id,
        target_type="challenge",
        target_id=str(ch.id),
        metadata={"technique_id": str(technique_id)},
        ip_address=get_client_ip(request),
    )
    db.commit()
    return {"deleted": True}


# ---------------- Saved Typed Tool Presets (Zero Shell Execution) ---------------- #


def _serialize_saved_command(cmd: SavedCommand) -> SavedCommandResponse:
    try:
        validated = validate_and_build_command(
            cmd.tool_id,
            dict(cmd.params_json or {}),
            target_relpath="./target_artifact",
        )
        eq_cli = validated.equivalent_cli
        norm_params = validated.normalized_params
    except ValueError:
        eq_cli = f"{cmd.tool_id} (unavailable on this host)"
        norm_params = dict(cmd.params_json or {})
    return SavedCommandResponse(
        id=cmd.id,
        tool_id=cmd.tool_id,
        name=cmd.name,
        description=cmd.description,
        params=norm_params,
        equivalent_cli=eq_cli,
        tags=list(cmd.tags_json or []),
        created_by=cmd.created_by,
        created_at=cmd.created_at,
    )


@router.get("/kb/commands")
def list_saved_commands(
    tool_id: str | None = None,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    stmt = select(SavedCommand).order_by(SavedCommand.created_at.desc())
    if user.role != "admin":
        stmt = stmt.where(SavedCommand.created_by == user.id)
    if tool_id:
        stmt = stmt.where(SavedCommand.tool_id == tool_id)
    rows = db.scalars(stmt.limit(200)).all()
    return {"items": [_serialize_saved_command(r) for r in rows]}


@router.post("/kb/commands", response_model=SavedCommandResponse, status_code=status.HTTP_201_CREATED)
def create_saved_command(
    payload: SavedCommandCreateRequest,
    request: Request,
    user: User = Depends(get_write_user),
    db: Session = Depends(get_db),
) -> SavedCommandResponse:
    if user.role != "admin":
        count = int(
            db.scalar(select(func.count()).select_from(SavedCommand).where(SavedCommand.created_by == user.id)) or 0
        )
        if count >= _MAX_COMMANDS_PER_USER:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Saved tool preset limit reached",
            )
    clean_name = redact_forensics_text(payload.name.strip())[:120]
    if len(clean_name) < 2:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Preset name is required")
    spec = get_offline_tool(payload.tool_id)
    if spec is None:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Unknown or disabled offline tool_id",
        )
    try:
        validated_params = spec.param_model.model_validate(payload.params or {}).model_dump()
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Invalid tool preset parameters",
        ) from None

    cmd = SavedCommand(
        tool_id=spec.tool_id,
        name=clean_name,
        description=redact_forensics_text(payload.description.strip())[:2000],
        params_json=validated_params,
        tags_json=_clean_short_list(payload.tags, max_item_len=40),
        created_by=user.id,
    )
    db.add(cmd)
    db.flush()
    log_audit(
        db,
        action="kb.command.created",
        actor_user_id=user.id,
        target_type="saved_command",
        target_id=str(cmd.id),
        metadata={"tool_id": cmd.tool_id},
        ip_address=get_client_ip(request),
    )
    db.commit()
    db.refresh(cmd)
    return _serialize_saved_command(cmd)


@router.delete("/kb/commands/{command_id}")
def delete_saved_command(
    command_id: uuid.UUID,
    request: Request,
    user: User = Depends(get_write_user),
    db: Session = Depends(get_db),
) -> dict[str, bool]:
    cmd = db.get(SavedCommand, command_id)
    if cmd is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Saved command not found")
    if user.role != "admin" and cmd.created_by != user.id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not authorized to delete this saved command")
    cid = str(cmd.id)
    db.delete(cmd)
    log_audit(
        db,
        action="kb.command.deleted",
        actor_user_id=user.id,
        target_type="saved_command",
        target_id=cid,
        ip_address=get_client_ip(request),
    )
    db.commit()
    return {"deleted": True}


# ---------------- Challenge Investigation DAG Graph ---------------- #


@router.get("/challenges/{challenge_id}/graph", response_model=InvestigationGraphResponse)
def get_investigation_graph(
    challenge_id: uuid.UUID,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    cipher: VaultCipher = Depends(get_vault_cipher),
) -> InvestigationGraphResponse:
    ch = get_challenge_or_404(db, challenge_id, user)
    try:
        redactor = ReportRedactor(db, ch, cipher)
    except ReportProtectionError:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Challenge flag redaction protection unavailable",
        ) from None

    raw_rx = ch.flag_format_regex.strip() if ch.flag_format_regex else None
    nodes: list[GraphNode] = []
    edges: list[GraphEdge] = []
    node_ids: set[str] = set()
    truncated = False
    counts: dict[str, int] = {}

    def add_node(node: GraphNode) -> bool:
        nonlocal truncated
        if node.id in node_ids:
            return True
        if len(nodes) >= _MAX_GRAPH_NODES:
            truncated = True
            return False
        node_ids.add(node.id)
        nodes.append(node)
        counts[node.kind] = counts.get(node.kind, 0) + 1
        return True

    def add_edge(source: str, target: str, relation: str) -> None:
        nonlocal truncated
        if source not in node_ids or target not in node_ids:
            return
        if len(edges) >= _MAX_GRAPH_EDGES:
            truncated = True
            return
        edges.append(GraphEdge(id=f"{source}->{target}:{relation}", source=source, target=target, relation=relation))

    try:
        root_id = f"challenge:{ch.id}"
        add_node(
            GraphNode(
                id=root_id,
                kind="challenge",
                label=_scrub_for_challenge_strict(ch.title, redactor=redactor, fallback="Challenge"),
                subtitle=f"{ch.category} · {ch.difficulty}",
                status=ch.status,
                entity_id=str(ch.id),
            )
        )

        files = db.scalars(
            select(ChallengeFile)
            .where(ChallengeFile.challenge_id == ch.id)
            .order_by(ChallengeFile.created_at.asc())
            .limit(80)
        ).all()
        # Add all file nodes first, then wire edges so out-of-order children never get duplicate root+parent edges.
        for f in files:
            redacted_raw_name = _scrub_for_challenge_strict(
                f.original_filename,
                redactor=redactor,
                fallback="artifact",
            )
            safe_fname = redact_artifact_filename(
                redacted_raw_name, custom_regex=raw_rx, display_only=True
            )
            add_node(
                GraphNode(
                    id=f"file:{f.id}",
                    kind="file",
                    label=safe_fname,
                    subtitle=f"{f.detected_mime} · {f.size_bytes} B",
                    status="notable" if f.is_notable else "file",
                    entity_id=str(f.id),
                )
            )
        for f in files:
            fid = f"file:{f.id}"
            if fid not in node_ids:
                continue
            if f.parent_file_id and f"file:{f.parent_file_id}" in node_ids:
                add_edge(f"file:{f.parent_file_id}", fid, "derived_from")
            else:
                add_edge(root_id, fid, "has_file")

        runs = db.scalars(
            select(AnalysisRun)
            .where(AnalysisRun.challenge_id == ch.id)
            .order_by(AnalysisRun.created_at.desc())
            .limit(40)
        ).all()
        for run in runs:
            rid = f"analysis:{run.id}"
            if add_node(
                GraphNode(
                    id=rid,
                    kind="analysis",
                    label=f"Analysis ({run.notable_count} notable)",
                    subtitle=run.status,
                    status=run.status,
                    entity_id=str(run.id),
                )
            ):
                parent = f"file:{run.file_id}" if f"file:{run.file_id}" in node_ids else root_id
                add_edge(parent, rid, "analyzed_by")

        jobs = db.scalars(
            select(Job)
            .where(Job.challenge_id == ch.id)
            .order_by(Job.created_at.desc())
            .limit(50)
        ).all()
        for job in jobs:
            jid = f"job:{job.id}"
            if add_node(
                GraphNode(
                    id=jid,
                    kind="job",
                    label=f"Tool: {job.tool_id}",
                    subtitle=f"exit={job.exit_code}" if job.exit_code is not None else job.status,
                    status=job.status,
                    entity_id=str(job.id),
                )
            ):
                parent = f"file:{job.file_id}" if job.file_id and f"file:{job.file_id}" in node_ids else root_id
                add_edge(parent, jid, "executed_on")

        scripts = db.scalars(
            select(Script)
            .where(Script.challenge_id == ch.id)
            .order_by(Script.updated_at.desc())
            .limit(30)
        ).all()
        for sc in scripts:
            sid = f"script:{sc.id}"
            if add_node(
                GraphNode(
                    id=sid,
                    kind="script",
                    label=_scrub_for_challenge_strict(sc.name, redactor=redactor, fallback="Script"),
                    subtitle=f"sha256:{sc.code_sha256[:12]}",
                    status="approved" if sc.is_approved else "draft",
                    entity_id=str(sc.id),
                )
            ):
                add_edge(root_id, sid, "script_for")

        findings = db.scalars(
            select(Finding)
            .where(Finding.challenge_id == ch.id)
            .order_by(Finding.created_at.desc())
            .limit(60)
        ).all()
        for fnd in findings:
            nid = f"finding:{fnd.id}"
            if add_node(
                GraphNode(
                    id=nid,
                    kind="finding",
                    label=_scrub_for_challenge_strict(fnd.title, redactor=redactor, fallback="Finding"),
                    subtitle=f"{fnd.category} · {fnd.severity}",
                    status=fnd.confidence,
                    entity_id=str(fnd.id),
                )
            ):
                linked = False
                if fnd.job_id and f"job:{fnd.job_id}" in node_ids:
                    add_edge(f"job:{fnd.job_id}", nid, "produced_finding")
                    linked = True
                if fnd.file_id and f"file:{fnd.file_id}" in node_ids:
                    add_edge(f"file:{fnd.file_id}", nid, "evidenced_by")
                    linked = True
                if not linked:
                    add_edge(root_id, nid, "has_finding")

        notes = db.scalars(
            select(Note)
            .where(Note.challenge_id == ch.id)
            .order_by(Note.pinned.desc(), Note.updated_at.desc())
            .limit(30)
        ).all()
        for nt in notes:
            ntid = f"note:{nt.id}"
            if add_node(
                GraphNode(
                    id=ntid,
                    kind="note",
                    label=_scrub_for_challenge_strict(nt.title, redactor=redactor, fallback="Note"),
                    subtitle="pinned" if nt.pinned else "note",
                    status="pinned" if nt.pinned else "note",
                    entity_id=str(nt.id),
                )
            ):
                add_edge(root_id, ntid, "has_note")

        flags = db.scalars(
            select(Flag)
            .where(Flag.challenge_id == ch.id)
            .order_by(Flag.created_at.desc())
            .limit(30)
        ).all()
        for fl in flags:
            flid = f"flag:{fl.id}"
            safe_mask = _scrub_for_challenge_strict(fl.value_masked, redactor=redactor, fallback="[MASKED]")
            if add_node(
                GraphNode(
                    id=flid,
                    kind="flag",
                    label=safe_mask,
                    subtitle=f"source:{fl.source_type}",
                    status=fl.status,
                    entity_id=str(fl.id),
                )
            ):
                linked = False
                if fl.source_ref_id:
                    for prefix in ("file:", "job:", "finding:", "analysis:"):
                        cand = f"{prefix}{fl.source_ref_id}"
                        if cand in node_ids:
                            add_edge(cand, flid, "yielded_flag")
                            linked = True
                            break
                if not linked:
                    add_edge(root_id, flid, "yielded_flag")

        techniques = db.scalars(
            select(Technique)
            .join(ChallengeTechnique, ChallengeTechnique.technique_id == Technique.id)
            .where(ChallengeTechnique.challenge_id == ch.id)
            .order_by(Technique.name.asc())
            .limit(30)
        ).all()
        for tech in techniques:
            tid = f"technique:{tech.id}"
            if add_node(
                GraphNode(
                    id=tid,
                    kind="technique",
                    label=_scrub_for_challenge_strict(tech.name, redactor=redactor, fallback="Technique"),
                    subtitle=tech.category,
                    status="linked",
                    entity_id=str(tech.id),
                )
            ):
                add_edge(root_id, tid, "uses_technique")

        latest_wu = db.scalar(
            select(Writeup).where(Writeup.challenge_id == ch.id).order_by(Writeup.version.desc())
        )
        if latest_wu is not None:
            wid = f"writeup:{latest_wu.id}"
            if add_node(
                GraphNode(
                    id=wid,
                    kind="writeup",
                    label=_scrub_for_challenge_strict(latest_wu.title, redactor=redactor, fallback="Writeup"),
                    subtitle=f"v{latest_wu.version}" + (" · KB" if latest_wu.is_published_kb else ""),
                    status="published" if latest_wu.is_published_kb else "draft",
                    entity_id=str(latest_wu.id),
                )
            ):
                add_edge(root_id, wid, "documented_in")
    except ReportProtectionError:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Challenge flag redaction protection unavailable",
        ) from None

    return InvestigationGraphResponse(
        challenge_id=ch.id,
        nodes=nodes,
        edges=edges,
        truncated=truncated,
        counts=counts,
    )


# ---------------- Hash-Bound Offline Safe Script Runner ---------------- #


@router.get("/challenges/{challenge_id}/scripts")
def list_scripts(
    challenge_id: uuid.UUID,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    get_challenge_or_404(db, challenge_id, user)
    rows = db.scalars(
        select(Script)
        .where(Script.challenge_id == challenge_id)
        .order_by(Script.updated_at.desc(), Script.id.desc())
    ).all()
    return {"items": [_serialize_script(s) for s in rows]}


@router.post(
    "/challenges/{challenge_id}/scripts",
    response_model=ScriptResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_script(
    challenge_id: uuid.UUID,
    payload: ScriptCreateRequest,
    request: Request,
    user: User = Depends(get_write_user),
    db: Session = Depends(get_db),
) -> ScriptResponse:
    ch = get_challenge_or_404(db, challenge_id, user)
    _ensure_challenge_mutable(ch)
    existing_count = int(
        db.scalar(select(func.count()).select_from(Script).where(Script.challenge_id == ch.id)) or 0
    )
    if existing_count >= _MAX_SCRIPTS_PER_CHALLENGE:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Challenge script limit reached",
        )
    try:
        validation = validate_safe_python_script(payload.code)
    except ScriptPolicyError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from None

    clean_name = _scrub_with_challenge_regex(payload.name, ch, max_len=120)
    if len(clean_name) < 2:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Script name is required")

    script = Script(
        challenge_id=ch.id,
        created_by=user.id,
        name=clean_name,
        description=_scrub_with_challenge_regex(payload.description, ch, max_len=2000),
        language=payload.language,
        code=payload.code,
        code_sha256=validation.code_sha256,
        is_approved=False,
    )
    db.add(script)
    db.flush()
    log_audit(
        db,
        action="script.created",
        actor_user_id=user.id,
        target_type="script",
        target_id=str(script.id),
        metadata={"challenge_id": str(ch.id), "code_sha256": script.code_sha256},
        ip_address=get_client_ip(request),
    )
    db.commit()
    db.refresh(script)
    return _serialize_script(script)


@router.patch("/challenges/{challenge_id}/scripts/{script_id}", response_model=ScriptResponse)
def update_script(
    challenge_id: uuid.UUID,
    script_id: uuid.UUID,
    payload: ScriptUpdateRequest,
    request: Request,
    user: User = Depends(get_write_user),
    db: Session = Depends(get_db),
) -> ScriptResponse:
    ch = get_challenge_or_404(db, challenge_id, user)
    _ensure_challenge_mutable(ch)
    script = db.scalar(select(Script).where(Script.id == script_id, Script.challenge_id == ch.id))
    if script is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Script not found")

    if payload.name is not None:
        clean_name = _scrub_with_challenge_regex(payload.name, ch, max_len=120)
        if len(clean_name) < 2:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Script name is required")
        script.name = clean_name
    if payload.description is not None:
        script.description = _scrub_with_challenge_regex(payload.description, ch, max_len=2000)
    if payload.code is not None:
        try:
            validation = validate_safe_python_script(payload.code)
        except ScriptPolicyError as exc:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from None
        if validation.code_sha256 != script.code_sha256:
            script.code = payload.code
            script.code_sha256 = validation.code_sha256
            script.is_approved = False
            script.approved_by = None
            script.approved_at = None

    log_audit(
        db,
        action="script.updated",
        actor_user_id=user.id,
        target_type="script",
        target_id=str(script.id),
        metadata={"challenge_id": str(ch.id), "code_sha256": script.code_sha256, "is_approved": script.is_approved},
        ip_address=get_client_ip(request),
    )
    db.commit()
    db.refresh(script)
    return _serialize_script(script)


@router.delete("/challenges/{challenge_id}/scripts/{script_id}")
def delete_script(
    challenge_id: uuid.UUID,
    script_id: uuid.UUID,
    request: Request,
    user: User = Depends(get_write_user),
    db: Session = Depends(get_db),
) -> dict[str, bool]:
    ch = get_challenge_or_404(db, challenge_id, user)
    _ensure_challenge_mutable(ch)
    script = db.scalar(select(Script).where(Script.id == script_id, Script.challenge_id == ch.id))
    if script is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Script not found")
    sid = str(script.id)
    db.delete(script)
    log_audit(
        db,
        action="script.deleted",
        actor_user_id=user.id,
        target_type="script",
        target_id=sid,
        metadata={"challenge_id": str(ch.id)},
        ip_address=get_client_ip(request),
    )
    db.commit()
    return {"deleted": True}


@router.post("/challenges/{challenge_id}/scripts/{script_id}/approve", response_model=ScriptResponse)
def approve_script(
    challenge_id: uuid.UUID,
    script_id: uuid.UUID,
    payload: ScriptApproveRequest,
    request: Request,
    user: User = Depends(get_write_user),
    db: Session = Depends(get_db),
) -> ScriptResponse:
    ch = get_challenge_or_404(db, challenge_id, user)
    _ensure_challenge_mutable(ch)
    script = db.scalar(select(Script).where(Script.id == script_id, Script.challenge_id == ch.id))
    if script is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Script not found")
    try:
        validation = validate_safe_python_script(script.code)
    except ScriptPolicyError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from None
    if payload.expected_sha256 != validation.code_sha256 or script.code_sha256 != validation.code_sha256:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Script hash changed; review and approve the latest revision",
        )
    script.is_approved = True
    script.approved_by = user.id
    script.approved_at = utc_now()
    log_audit(
        db,
        action="script.approved",
        actor_user_id=user.id,
        target_type="script",
        target_id=str(script.id),
        metadata={"challenge_id": str(ch.id), "code_sha256": script.code_sha256},
        ip_address=get_client_ip(request),
    )
    db.commit()
    db.refresh(script)
    return _serialize_script(script)


@router.post("/challenges/{challenge_id}/scripts/{script_id}/run", response_model=ScriptRunResponse)
def run_script(
    challenge_id: uuid.UUID,
    script_id: uuid.UUID,
    payload: ScriptRunRequest,
    request: Request,
    ctx: AuthContext = Depends(get_write_context),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
    cipher: VaultCipher = Depends(get_vault_cipher),
) -> ScriptRunResponse:
    _enforce_rate_limit("script_run", ctx.user.id, max_calls=20, window_seconds=60.0)
    ch = get_challenge_or_404(db, challenge_id, ctx.user)
    _ensure_challenge_mutable(ch)
    script = db.scalar(select(Script).where(Script.id == script_id, Script.challenge_id == ch.id))
    if script is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Script not found")
    if not script.is_approved:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Script must be explicitly approved before execution",
        )
    if payload.expected_sha256 != script.code_sha256:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Script SHA-256 mismatch; reload and re-approve before execution",
        )

    input_bytes = payload.input_text.encode("utf-8")
    if payload.file_id is not None:
        cf = db.scalar(
            select(ChallengeFile).where(ChallengeFile.id == payload.file_id, ChallengeFile.challenge_id == ch.id)
        )
        if cf is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="File not found")
        if cf.size_bytes > MAX_SCRIPT_INPUT_BYTES:
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail=f"Selected file exceeds {MAX_SCRIPT_INPUT_BYTES} byte offline script input limit",
            )
        blob_path = resolve_blob_path(settings.storage_dir, cf.storage_relpath)
        if not blob_path.is_file():
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Artifact blob missing")
        with blob_path.open("rb") as fh:
            input_bytes = fh.read(MAX_SCRIPT_INPUT_BYTES + 1)
        if len(input_bytes) > MAX_SCRIPT_INPUT_BYTES:
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail=f"Selected file exceeds {MAX_SCRIPT_INPUT_BYTES} byte offline script input limit",
            )

    code = script.code
    code_sha = script.code_sha256
    script_name = script.name
    identity = (ctx.user.id, ctx.session.id)

    log_audit(
        db,
        action="script.run_requested",
        actor_user_id=ctx.user.id,
        target_type="script",
        target_id=str(script.id),
        metadata={"challenge_id": str(ch.id), "code_sha256": code_sha, "input_bytes": len(input_bytes)},
        ip_address=get_client_ip(request),
    )
    db.commit()

    if not _SCRIPT_EXEC_SEMAPHORE.acquire(timeout=0.5):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Safe script runner is busy; retry shortly",
        )
    try:
        try:
            res = execute_safe_script(
                code=code,
                expected_sha256=code_sha,
                workdir_base=settings.workdir_dir,
                input_bytes=input_bytes,
            )
        except ScriptPolicyError as exc:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from None
    finally:
        _SCRIPT_EXEC_SEMAPHORE.release()

    # Re-authorize and fail closed if confirmed-flag redaction cannot be constructed.
    db.expire_all()
    current = get_write_context(request, db)
    if (current.user.id, current.session.id) != identity:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session changed")
    ch_now = get_challenge_or_404(db, challenge_id, current.user)
    _ensure_challenge_mutable(ch_now)

    try:
        redactor = ReportRedactor(db, ch_now, cipher)
    except ReportProtectionError:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Challenge flag redaction protection unavailable",
        ) from None

    raw_rx = ch_now.flag_format_regex.strip() if ch_now.flag_format_regex else None
    comp_rx = None
    if raw_rx:
        try:
            comp_rx = compile_safe_flag_regex(raw_rx)
        except (ValueError, re.error):
            raw_rx = None

    def _scrub_output(text: str, *, truncated_flag: bool) -> str:
        if not text:
            return ""
        # Apply confirmed-flag ReportRedactor BEFORE regex-based redaction to prevent partial-match overlap leaks.
        protected = redactor.redact(text)
        return redact_forensics_text(
            protected,
            custom_regex=raw_rx,
            compiled_custom=comp_rx,
            trailing_truncated=truncated_flag,
        )

    try:
        safe_stdout = _scrub_output(res.stdout, truncated_flag=res.stdout_truncated or res.terminated_by_signal)
        safe_stderr = _scrub_output(res.stderr, truncated_flag=res.stderr_truncated or res.terminated_by_signal)
        safe_err = _scrub_output(res.error_message, truncated_flag=False) if res.error_message else None
        safe_summary_name = _scrub_for_challenge_strict(script_name, redactor=redactor, fallback="Script", max_len=120)
    except ReportProtectionError:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Challenge flag redaction protection unavailable",
        ) from None

    record_timeline(
        db,
        challenge_id=ch_now.id,
        actor_user_id=current.user.id,
        event_type="script.executed",
        summary=f"Executed approved script '{safe_summary_name}' ({res.status})",
        details={"script_id": str(script_id), "code_sha256": code_sha, "status": res.status},
    )
    db.commit()

    return ScriptRunResponse(
        script_id=script_id,
        code_sha256=code_sha,
        status=res.status,
        exit_code=res.exit_code,
        stdout=safe_stdout,
        stderr=safe_stderr,
        is_truncated=res.is_truncated,
        error_message=safe_err,
        equivalent_cli=res.equivalent_cli,
        input_bytes=len(input_bytes),
    )


@router.post(
    "/challenges/{challenge_id}/import-investigation",
    response_model=InvestigationImportResponse,
)
def import_investigation_bundle(
    challenge_id: uuid.UUID,
    payload: InvestigationImportRequest,
    request: Request,
    user: User = Depends(get_write_user),
    db: Session = Depends(get_db),
    cipher: VaultCipher = Depends(get_vault_cipher),
) -> InvestigationImportResponse:
    """Validate, preview, or atomically import a <= 2 MiB Cyber-Workbench investigation bundle."""
    _enforce_rate_limit("investigation_import", user.id, max_calls=15, window_seconds=60.0)
    try:
        parsed = parse_investigation_bundle_json(payload.bundle_json)
    except InvestigationImportError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)
        ) from None
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Invalid investigation bundle",
        ) from None

    ch = get_challenge_or_404(db, challenge_id, user)
    _ensure_challenge_mutable(ch)

    if payload.dry_run:
        try:
            summary = apply_investigation_import(
                db,
                challenge=ch,
                actor_id=user.id,
                parsed=parsed,
                cipher=cipher,
                dry_run=True,
            )
        except ReportProtectionError:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Challenge flag redaction protection unavailable",
            ) from None
        return InvestigationImportResponse(**summary)

    actor_id = user.id
    db.rollback()
    fresh_user, ch_fresh = authorize_challenge_write(request, db, challenge_id, actor_id)
    _ensure_challenge_mutable(ch_fresh)
    try:
        summary = apply_investigation_import(
            db,
            challenge=ch_fresh,
            actor_id=fresh_user.id,
            parsed=parsed,
            cipher=cipher,
            dry_run=False,
        )
    except ReportProtectionError:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Challenge flag redaction protection unavailable",
        ) from None

    record_timeline(
        db,
        challenge_id=ch_fresh.id,
        actor_user_id=fresh_user.id,
        event_type="challenge.investigation_imported",
        summary=(
            f"Imported investigation bundle ({summary['notes_imported']} notes, "
            f"{summary['findings_imported']} findings, {summary['flags_vaulted']} flags vaulted, "
            f"{summary['techniques_linked']} techniques)"
        ),
        details={
            "nodes_validated": summary["nodes_validated"],
            "edges_validated": summary["edges_validated"],
            "notes_imported": summary["notes_imported"],
            "findings_imported": summary["findings_imported"],
            "flags_vaulted": summary["flags_vaulted"],
            "flags_deduplicated": summary["flags_deduplicated"],
            "techniques_linked": summary["techniques_linked"],
        },
    )
    log_audit(
        db,
        action="challenge.investigation.imported",
        actor_user_id=fresh_user.id,
        target_type="challenge",
        target_id=str(ch_fresh.id),
        metadata={
            "notes_imported": summary["notes_imported"],
            "findings_imported": summary["findings_imported"],
            "flags_vaulted": summary["flags_vaulted"],
            "techniques_linked": summary["techniques_linked"],
        },
        ip_address=get_client_ip(request),
    )
    db.commit()
    return InvestigationImportResponse(**summary)
