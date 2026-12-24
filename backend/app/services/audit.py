"""Audit logging service with automatic secret/flag scrubbing."""

from __future__ import annotations

import re
import uuid
from typing import Any

from sqlalchemy.orm import Session

from app.core.logging import _redact_string, scrub_sensitive_data
from app.db.models import AuditLog
from engines.flags import redact_flags_in_structure, redact_flags_in_text


def log_audit(
    db: Session,
    *,
    action: str,
    actor_user_id: uuid.UUID | None = None,
    target_type: str | None = None,
    target_id: str | None = None,
    metadata: dict[str, Any] | None = None,
    ip_address: str | None = None,
    compiled_custom: re.Pattern[str] | None = None,
) -> AuditLog:
    """Persist a sanitized audit event."""
    clean_meta = metadata
    clean_action = _redact_string(action)
    clean_target_type = _redact_string(target_type) if target_type is not None else None
    clean_target_id = _redact_string(target_id) if target_id is not None else None
    if compiled_custom is not None:
        if clean_meta is not None:
            clean_meta = redact_flags_in_structure(clean_meta, compiled_custom=compiled_custom)
        clean_action = redact_flags_in_text(clean_action, compiled_custom=compiled_custom)
        if clean_target_type is not None:
            clean_target_type = redact_flags_in_text(clean_target_type, compiled_custom=compiled_custom)
        if clean_target_id is not None:
            clean_target_id = redact_flags_in_text(clean_target_id, compiled_custom=compiled_custom)
    entry = AuditLog(
        actor_user_id=actor_user_id,
        action=clean_action,
        target_type=clean_target_type,
        target_id=clean_target_id,
        metadata_json=scrub_sensitive_data(clean_meta) if clean_meta is not None else None,
        ip_address=ip_address,
    )
    db.add(entry)
    db.flush()
    return entry
