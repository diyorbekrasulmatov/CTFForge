"""Challenge domain helpers (slugs, tags, flag encryption, serialization)."""

from __future__ import annotations

import re
from functools import lru_cache
import secrets
import uuid

from fastapi import HTTPException, status
from sqlalchemy import func, inspect, select
from sqlalchemy.orm import Session

from app.core.crypto import VaultCipher, mask_flag
from app.db.session import refresh_readonly_regex
from app.db.base import utc_now
from app.db.models import Challenge, ChallengeFile, ChallengeTag, Flag, Tag, User
from app.schemas.challenges import ChallengeResponse
from engines.flags import build_flag_patterns, compile_safe_flag_regex, redact_flags_in_text, redact_matching_spans

_SLUG_RE = re.compile(r"[^a-z0-9]+")


def make_unique_slug(db: Session, title: str) -> str:
    base = _SLUG_RE.sub("-", title.lower()).strip("-")[:180] or "challenge"
    slug = base
    while db.scalar(select(Challenge.id).where(Challenge.slug == slug)) is not None:
        slug = f"{base[:160]}-{secrets.token_hex(4)}"
    return slug


def sync_challenge_tags(db: Session, challenge: Challenge, raw_tags: list[str]) -> None:
    cleaned: list[str] = []
    seen: set[str] = set()
    for raw in raw_tags:
        name = raw.strip().lower()[:64]
        if name and name not in seen:
            seen.add(name)
            cleaned.append(name)

    db.query(ChallengeTag).filter(ChallengeTag.challenge_id == challenge.id).delete()
    db.flush()

    for name in cleaned:
        tag = db.scalar(select(Tag).where(Tag.name == name))
        if tag is None:
            tag = Tag(name=name, color="cyan")
            db.add(tag)
            db.flush()
        db.add(ChallengeTag(challenge_id=challenge.id, tag_id=tag.id))


def is_challenge_owner_admin(db: Session, owner_id: uuid.UUID | None) -> bool:
    """Return True only when the challenge owner exists in current transactional state with role == 'admin'."""
    if owner_id is None:
        return False
    if not db.info.get("_dml_executed_in_tx"):
        with db.no_autoflush:
            owner = db.get(User, owner_id)
        return bool(owner is not None and owner not in db.deleted and owner.role == "admin")

    identity_owner = db.identity_map.get(db.identity_key(User, owner_id))
    if isinstance(identity_owner, User):
        state = inspect(identity_owner)
        if state.deleted:
            return False
        if not state.expired and state.attrs.role.history.has_changes():
            return bool(identity_owner.role == "admin")
    with db.no_autoflush:
        role_val = db.scalar(select(User.role).where(User.id == owner_id))
    if role_val is not None:
        return bool(role_val == "admin")
    if isinstance(identity_owner, User) and identity_owner in db.new:
        return bool(identity_owner.role == "admin")
    return False


def _is_caller_admin_in_session(db: Session, user: User) -> bool:
    """Resolve caller admin authorization against current transactional session state."""
    user_id = getattr(user, "id", None)
    if user_id is None:
        return bool(user.role == "admin")
    if user not in db:
        user_state = inspect(user)
        if user_state.transient:
            return bool(user.role == "admin")
    return is_challenge_owner_admin(db, user_id)


def get_challenge_or_404(
    db: Session,
    challenge_id: uuid.UUID,
    user: User,
) -> Challenge:
    """Resolve an authorized challenge, enforcing the explicit-403 vs 404 UUIDv4 RBAC policy (QA-C-06 / QA-J-03)."""
    ch = db.get(Challenge, challenge_id)
    if ch is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Challenge not found")
    if not _is_caller_admin_in_session(db, user) and ch.created_by != user.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Not authorized to access this challenge",
        )
    if ch.flag_format_regex:
        refresh_readonly_regex(db, challenge_id)
    return ch


@lru_cache(maxsize=128)
def _display_pattern(raw: str | None) -> re.Pattern[str] | None:
    return compile_safe_flag_regex(raw)


def safe_challenge_slug(ch: Challenge) -> str:
    """Only reuse a slug derived from the current safe title, never an earlier title."""
    patterns = build_flag_patterns(compiled_custom=_display_pattern(ch.flag_format_regex))

    def scrub(text: str) -> str:
        return redact_matching_spans(text, patterns, replacement=" redacted ")

    title = (ch.title or "").strip()
    clean = scrub(title)
    base = _SLUG_RE.sub("-", clean.lower()).strip("-")[:180] or "challenge"
    slug = ch.slug or ""
    if (clean == title and scrub(slug) == slug and
            (slug == base or re.fullmatch(re.escape(base[:160]) + "-[0-9a-f]{8}", slug))):
        return slug
    return _SLUG_RE.sub("-", scrub(base)).strip("-")[:80].strip("-") or "challenge"


def serialize_challenge(db: Session, ch: Challenge) -> ChallengeResponse:
    tags = [
        name
        for name in db.scalars(
            select(Tag.name)
            .join(ChallengeTag, ChallengeTag.tag_id == Tag.id)
            .where(ChallengeTag.challenge_id == ch.id)
            .order_by(Tag.name.asc())
        ).all()
    ]
    file_count = (
        db.scalar(
            select(func.count())
            .select_from(ChallengeFile)
            .where(ChallengeFile.challenge_id == ch.id)
        )
        or 0
    )
    flag_count = (
        db.scalar(
            select(func.count()).select_from(Flag).where(Flag.challenge_id == ch.id)
        )
        or 0
    )
    confirmed_flag_count = (
        db.scalar(
            select(func.count())
            .select_from(Flag)
            .where(Flag.challenge_id == ch.id, Flag.status == "confirmed")
        )
        or 0
    )

    def safe(value: str) -> str:
        return redact_flags_in_text(value, compiled_custom=_display_pattern(ch.flag_format_regex))

    return ChallengeResponse(
        id=ch.id,
        title=safe(ch.title),
        slug=safe_challenge_slug(ch),
        category=ch.category,
        difficulty=ch.difficulty,
        points=ch.points,
        event_name=safe(ch.event_name) if ch.event_name else ch.event_name,
        description=safe(ch.description),
        flag_format_regex=ch.flag_format_regex,
        remote_info=safe(ch.remote_info) if ch.remote_info else ch.remote_info,
        status=ch.status,
        time_spent_seconds=ch.time_spent_seconds,
        tags=[safe(tag) for tag in tags],
        file_count=file_count,
        flag_count=flag_count,
        confirmed_flag_count=confirmed_flag_count,
        archived_at=ch.archived_at,  # type: ignore[arg-type]
        created_at=ch.created_at,  # type: ignore[arg-type]
        updated_at=ch.updated_at,  # type: ignore[arg-type]
    )


def add_encrypted_flag(
    db: Session,
    *,
    cipher: VaultCipher,
    challenge: Challenge,
    raw_value: str,
    status_val: str,
    source_type: str,
    source_ref_id: str | None = None,
    actor_user_id: uuid.UUID | None = None,
) -> tuple[Flag, bool]:
    """Store an encrypted flag, returning (flag_row, created_new)."""
    cleaned = raw_value.strip()
    hmac_digest = cipher.compute_hmac(cleaned)
    existing = db.scalar(
        select(Flag).where(Flag.challenge_id == challenge.id, Flag.value_hmac == hmac_digest)
    )
    if existing is not None:
        return existing, False

    now = utc_now()
    flag = Flag(
        challenge_id=challenge.id,
        value_encrypted=cipher.encrypt(cleaned),
        value_hmac=hmac_digest,
        value_masked=mask_flag(cleaned),
        status=status_val,
        source_type=source_type,
        source_ref_id=source_ref_id,
        confirmed_by=actor_user_id if status_val == "confirmed" else None,
        confirmed_at=now if status_val == "confirmed" else None,
    )
    db.add(flag)
    db.flush()
    return flag, True
