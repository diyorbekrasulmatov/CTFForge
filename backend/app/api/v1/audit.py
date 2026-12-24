"""Audit log query endpoint."""

from __future__ import annotations

from datetime import datetime, timezone
import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.logging import _scrub_sensitive_data_with_patterns, _snapshot_redaction_state
from app.db.models import AuditLog, Challenge, User
from app.deps import get_db, require_admin
from app.schemas.auth import AuditLogResponse
from engines.flags import compile_safe_flag_regex

router = APIRouter(prefix="/audit", tags=["audit"])


def _to_utc_datetime(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _audit_challenge_id(row: AuditLog) -> uuid.UUID | None:
    if not row.metadata_json:
        return None
    raw = row.target_id if row.target_type == "challenge" else row.metadata_json.get("challenge_id")
    if isinstance(raw, str) and len(raw) <= 128:
        try:
            return uuid.UUID(raw)
        except ValueError:
            pass
    return None


@router.get("")
def list_audit_events(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    action: str | None = Query(default=None, max_length=64),
    actor_user_id: uuid.UUID | None = Query(default=None),
    target_type: str | None = Query(default=None, max_length=64),
    created_after: datetime | None = Query(default=None),
    created_before: datetime | None = Query(default=None),
    _: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    """List recent audit events (admin only)."""
    after_utc = _to_utc_datetime(created_after)
    before_utc = _to_utc_datetime(created_before)
    if after_utc is not None and before_utc is not None and after_utc > before_utc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="created_after must be earlier than or equal to created_before",
        )

    filters = []
    clean_action = action.strip() if action else ""
    if clean_action:
        filters.append(AuditLog.action == clean_action)
    if actor_user_id is not None:
        filters.append(AuditLog.actor_user_id == actor_user_id)
    clean_target_type = target_type.strip() if target_type else ""
    if clean_target_type:
        filters.append(AuditLog.target_type == clean_target_type)
    if after_utc is not None:
        filters.append(AuditLog.created_at >= after_utc)
    if before_utc is not None:
        filters.append(AuditLog.created_at <= before_utc)

    stmt = select(AuditLog)
    count_stmt = select(func.count()).select_from(AuditLog)
    if filters:
        stmt = stmt.where(*filters)
        count_stmt = count_stmt.where(*filters)

    total = db.scalar(count_stmt) or 0
    rows = db.scalars(
        stmt.order_by(AuditLog.created_at.desc(), AuditLog.id.desc()).offset(offset).limit(limit)
    ).all()

    actor_ids = {r.actor_user_id for r in rows if r.actor_user_id is not None}
    username_map: dict[uuid.UUID, str] = {}
    if actor_ids:
        for uid, uname in db.execute(
            select(User.id, User.username).where(User.id.in_(actor_ids))
        ).all():
            username_map[uid] = uname

    # Archived challenges leave the logging registry. Read only the rules
    # referenced by this page, without publishing them to unrelated events.
    scoped_rows = [(row, _audit_challenge_id(row)) for row in rows]
    challenge_ids = {cid for _, cid in scoped_rows if cid is not None}
    rules: dict[uuid.UUID, str | None] = {}
    if challenge_ids:
        for cid, rule in db.execute(
            select(Challenge.id, Challenge.flag_format_regex).where(Challenge.id.in_(challenge_ids))
        ):
            rules[cid] = rule

    active, degraded = _snapshot_redaction_state()
    items = []
    for row, cid in scoped_rows:
        metadata = row.metadata_json
        if metadata:
            scoped = row.target_type in {"challenge", "writeup", "challenge_file"} or any(
                key in metadata for key in ("challenge_id", "title", "filename")
            )
            rule = rules.get(cid) if cid is not None else None
            custom = compile_safe_flag_regex(rule)
            if scoped and (cid not in rules or (rule and custom is None)):
                # A damaged reference or unsupported legacy rule cannot be safely interpreted.
                metadata = None
            else:
                # Merge overlapping active and archived matches against the original strings.
                patterns = (*active, custom) if custom is not None and custom not in active else active
                metadata = _scrub_sensitive_data_with_patterns(metadata, patterns, degraded=degraded)
        items.append(
            AuditLogResponse.model_validate(row).model_copy(
                update={
                    "metadata_json": metadata,
                    "actor_username": (
                        username_map.get(row.actor_user_id) if row.actor_user_id is not None else None
                    ),
                }
            )
        )
    return {
        "items": items,
        "meta": {"total": total, "limit": limit, "offset": offset},
    }
