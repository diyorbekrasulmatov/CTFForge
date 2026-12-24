"""Challenge timeline recording service."""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy.orm import Session

from app.core.logging import _redact_string, scrub_sensitive_data
from app.db.models import Challenge, TimelineEvent
from engines.flags import compile_safe_flag_regex, redact_flags_in_structure, redact_flags_in_text


_UNSET: Any = object()


def record_timeline(
    db: Session,
    *,
    challenge_id: uuid.UUID,
    event_type: str,
    summary: str,
    actor_user_id: uuid.UUID | None = None,
    details: dict[str, Any] | None = None,
    custom_regex: Any = _UNSET,
) -> TimelineEvent:
    """Persist a secret-scrubbed timeline event for a challenge."""
    if custom_regex is _UNSET:
        ch = db.get(Challenge, challenge_id)
        resolved_rx = ch.flag_format_regex if ch is not None else None
    else:
        resolved_rx = custom_regex
    compiled_rx = compile_safe_flag_regex(resolved_rx)

    clean_summary = _redact_string(redact_flags_in_text(summary, compiled_custom=compiled_rx))[:255]
    clean_details = (
        scrub_sensitive_data(redact_flags_in_structure(details, compiled_custom=compiled_rx))
        if details is not None
        else None
    )
    ev = TimelineEvent(
        challenge_id=challenge_id,
        actor_user_id=actor_user_id,
        event_type=event_type,
        summary=clean_summary,
        details_json=clean_details,
    )
    db.add(ev)
    db.flush()
    return ev
