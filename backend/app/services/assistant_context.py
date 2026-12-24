"""Deterministic, bounded, redacted challenge context builder for structured AI triage."""

from __future__ import annotations

import json
import re

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.crypto import VaultCipher
from app.core.logging import scrub_sensitive_data
from app.db.models import AnalysisRun, Challenge, ChallengeFile, ChallengeHint, Finding, Flag, Note
from app.reports.generator import ReportProtectionError, ReportRedactor
from engines.flags import redact_flags_in_text

MAX_STRUCTURED_CONTEXT_BYTES = 4096
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_API_KEY_LIKE_RE = re.compile(
    r"\b(?:sk-(?:ant|proj|or-v1|live|test)?-?[A-Za-z0-9_-]{12,}|AIza[A-Za-z0-9_-]{16,}|gsk_[A-Za-z0-9_-]{16,}|gh[ps]_[A-Za-z0-9_-]{16,})\b"
)


def _sanitize_text(
    raw: str,
    *,
    max_len: int,
    redactor: ReportRedactor | None,
    custom_regex: str | None,
) -> tuple[str, int]:
    if not raw:
        return "", 0
    cleaned = _CONTROL_CHARS_RE.sub(" ", raw)
    if redactor is not None:
        after_flag = redactor.redact(cleaned)
    else:
        after_flag = redact_flags_in_text(cleaned, custom_regex=custom_regex)
    after_scrub = scrub_sensitive_data(after_flag)
    after_keys = _API_KEY_LIKE_RE.sub("[REDACTED_KEY]", str(after_scrub))
    text = after_keys.strip()
    hits = 1 if text != cleaned.strip() else 0
    if len(text) > max_len:
        text = text[:max_len].rstrip()
    return text, hits


def _safe_str_list(raw: object, *, limit: int, item_len: int, redactor: ReportRedactor | None, custom_regex: str | None) -> list[str]:
    if not isinstance(raw, list):
        return []
    out: list[str] = []
    for item in raw[:limit]:
        if isinstance(item, str) and item.strip():
            cleaned, _ = _sanitize_text(
                item, max_len=item_len, redactor=redactor, custom_regex=custom_regex
            )
            if cleaned:
                out.append(cleaned)
    return out


def build_structured_context(
    db: Session,
    challenge: Challenge,
    *,
    mode: str,
    question: str = "",
    cipher: VaultCipher | None = None,
) -> tuple[bytes, dict[str, int]]:
    """Build deterministic canonical JSON context with flags, secrets, and locked hints withheld."""
    redactor: ReportRedactor | None = None
    if cipher is not None:
        redactor = ReportRedactor(db, challenge, cipher)

    redacted_fields = 0
    custom_regex = challenge.flag_format_regex

    title_safe, hit = _sanitize_text(
        challenge.title or "", max_len=120, redactor=redactor, custom_regex=custom_regex
    )
    redacted_fields += hit

    desc_safe, hit = _sanitize_text(
        challenge.description or "", max_len=600, redactor=redactor, custom_regex=custom_regex
    )
    redacted_fields += hit

    question_safe, hit = _sanitize_text(
        question.strip(), max_len=400, redactor=redactor, custom_regex=custom_regex
    )
    redacted_fields += hit

    file_count = int(
        db.scalar(
            select(func.count()).select_from(ChallengeFile).where(
                ChallengeFile.challenge_id == challenge.id
            )
        )
        or 0
    )
    finding_count = int(
        db.scalar(
            select(func.count()).select_from(Finding).where(Finding.challenge_id == challenge.id)
        )
        or 0
    )
    # Count ONLY unlocked hints; never access locked hint titles or contents.
    unlocked_hint_count = int(
        db.scalar(
            select(func.count())
            .select_from(ChallengeHint)
            .where(
                ChallengeHint.challenge_id == challenge.id,
                ChallengeHint.is_unlocked.is_(True),
            )
        )
        or 0
    )
    note_count = int(
        db.scalar(select(func.count()).select_from(Note).where(Note.challenge_id == challenge.id))
        or 0
    )
    flag_count = int(
        db.scalar(select(func.count()).select_from(Flag).where(Flag.challenge_id == challenge.id))
        or 0
    )

    latest_files = db.scalars(
        select(ChallengeFile)
        .where(ChallengeFile.challenge_id == challenge.id)
        .order_by(ChallengeFile.created_at.desc(), ChallengeFile.id.desc())
        .limit(5)
    ).all()

    file_summaries: list[dict[str, object]] = []
    for f in latest_files:
        latest_run = db.scalar(
            select(AnalysisRun)
            .where(AnalysisRun.file_id == f.id)
            .order_by(AnalysisRun.created_at.desc(), AnalysisRun.id.desc())
            .limit(1)
        )
        entropy_max: float | None = None
        badges: list[str] = []
        categories: list[str] = []
        if latest_run is not None:
            summary = latest_run.summary_json if isinstance(latest_run.summary_json, dict) else {}
            raw_ent = summary.get("max_entropy")
            if isinstance(raw_ent, (int, float)):
                entropy_max = round(float(raw_ent), 3)
            badges = _safe_str_list(
                summary.get("notable_badges"),
                limit=6,
                item_len=48,
                redactor=redactor,
                custom_regex=custom_regex,
            )
            categories = _safe_str_list(
                latest_run.suggested_categories_json,
                limit=3,
                item_len=32,
                redactor=redactor,
                custom_regex=custom_regex,
            )
        mime_safe, _ = _sanitize_text(
            f.detected_mime or "application/octet-stream",
            max_len=64,
            redactor=redactor,
            custom_regex=custom_regex,
        )
        file_summaries.append(
            {
                "mime": mime_safe,
                "size_bytes": int(f.size_bytes),
                "entropy_max": entropy_max,
                "notable_badges": badges,
                "suggested_categories": categories,
            }
        )

    latest_findings = db.scalars(
        select(Finding)
        .where(Finding.challenge_id == challenge.id)
        .order_by(Finding.created_at.desc(), Finding.id.desc())
        .limit(5)
    ).all()
    finding_summaries: list[dict[str, str]] = []
    for item in latest_findings:
        f_title, hit = _sanitize_text(
            item.title or "", max_len=100, redactor=redactor, custom_regex=custom_regex
        )
        redacted_fields += hit
        finding_summaries.append(
            {
                "severity": str(item.severity or "info")[:16],
                "title": f_title,
            }
        )

    payload: dict[str, object] = {
        "schema_version": 2,
        "mode": mode,
        "category": str(challenge.category or "other")[:32],
        "difficulty": str(challenge.difficulty or "medium")[:32],
        "status": str(challenge.status or "new")[:32],
        "title": title_safe,
        "description_excerpt": desc_safe,
        "has_files": file_count > 0,
        "file_count": file_count,
        "file_summaries": file_summaries,
        "has_findings": finding_count > 0,
        "finding_count": finding_count,
        "finding_summaries": finding_summaries,
        "unlocked_hint_count": unlocked_hint_count,
        "note_count": note_count,
        "flag_count": flag_count,
        "question": question_safe,
    }

    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode(
        "ascii"
    )
    if len(encoded) > MAX_STRUCTURED_CONTEXT_BYTES:
        payload["description_excerpt"] = desc_safe[:200]
        encoded = json.dumps(
            payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode("ascii")
    while len(encoded) > MAX_STRUCTURED_CONTEXT_BYTES and file_summaries:
        file_summaries.pop()
        encoded = json.dumps(
            payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode("ascii")
    while len(encoded) > MAX_STRUCTURED_CONTEXT_BYTES and finding_summaries:
        finding_summaries.pop()
        encoded = json.dumps(
            payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode("ascii")
    if len(encoded) > MAX_STRUCTURED_CONTEXT_BYTES:
        payload["description_excerpt"] = ""
        payload["question"] = question_safe[:120]
        encoded = json.dumps(
            payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode("ascii")

    return encoded, {"redacted_fields": redacted_fields, "bytes": len(encoded)}
