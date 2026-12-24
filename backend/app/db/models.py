"""SQLAlchemy ORM models (built incrementally per phase)."""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import Boolean, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, PortableJSON, UTCDateTime, UUIDPrimaryKey, new_uuid, utc_now


class User(Base):
    __tablename__ = "users"

    id: Mapped[uuid.UUID] = mapped_column(UUIDPrimaryKey, primary_key=True, default=new_uuid)
    username: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    email: Mapped[str | None] = mapped_column(String(255), unique=True, nullable=True)
    password_hash: Mapped[str] = mapped_column(Text, nullable=False)
    role: Mapped[str] = mapped_column(String(16), default="member", nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    failed_login_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    locked_until: Mapped[object | None] = mapped_column(UTCDateTime, nullable=True)
    last_login_at: Mapped[object | None] = mapped_column(UTCDateTime, nullable=True)
    created_at: Mapped[object] = mapped_column(UTCDateTime, default=utc_now, nullable=False)
    updated_at: Mapped[object] = mapped_column(
        UTCDateTime, default=utc_now, onupdate=utc_now, nullable=False
    )

    sessions: Mapped[list[SessionRecord]] = relationship(
        back_populates="user", cascade="all, delete-orphan"
    )


class SessionRecord(Base):
    __tablename__ = "sessions"

    id: Mapped[uuid.UUID] = mapped_column(UUIDPrimaryKey, primary_key=True, default=new_uuid)
    user_id: Mapped[uuid.UUID] = mapped_column(
        UUIDPrimaryKey, ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False
    )
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    csrf_salt: Mapped[str] = mapped_column(String(64), nullable=False)
    ip_address: Mapped[str | None] = mapped_column(String(64), nullable=True)
    user_agent: Mapped[str | None] = mapped_column(String(512), nullable=True)
    expires_at: Mapped[object] = mapped_column(UTCDateTime, index=True, nullable=False)
    revoked_at: Mapped[object | None] = mapped_column(UTCDateTime, nullable=True)
    created_at: Mapped[object] = mapped_column(UTCDateTime, default=utc_now, nullable=False)

    user: Mapped[User] = relationship(back_populates="sessions")


class ReviewScope(Base):
    """An administrator's offline review record. Never grants network access."""

    __tablename__ = "scopes"

    id: Mapped[uuid.UUID] = mapped_column(UUIDPrimaryKey, primary_key=True, default=new_uuid)
    confirmed_by: Mapped[uuid.UUID] = mapped_column(UUIDPrimaryKey, ForeignKey("users.id"))
    target_encrypted: Mapped[str] = mapped_column(Text)
    tools: Mapped[list[str]] = mapped_column(PortableJSON)
    confirmed_at: Mapped[datetime] = mapped_column(UTCDateTime, index=True)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime)
    revoked_at: Mapped[datetime | None] = mapped_column(UTCDateTime)


class Setting(Base):
    __tablename__ = "settings"

    id: Mapped[uuid.UUID] = mapped_column(UUIDPrimaryKey, primary_key=True, default=new_uuid)
    key: Mapped[str] = mapped_column(String(128), unique=True, index=True, nullable=False)
    value_json: Mapped[dict | list | str | int | float | bool | None] = mapped_column(
        PortableJSON, nullable=True
    )
    value_encrypted: Mapped[str | None] = mapped_column(Text, nullable=True)
    is_secret: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    updated_by: Mapped[uuid.UUID | None] = mapped_column(
        UUIDPrimaryKey, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    updated_at: Mapped[object] = mapped_column(
        UTCDateTime, default=utc_now, onupdate=utc_now, nullable=False
    )


class AuditLog(Base):
    __tablename__ = "audit_log"

    id: Mapped[uuid.UUID] = mapped_column(UUIDPrimaryKey, primary_key=True, default=new_uuid)
    actor_user_id: Mapped[uuid.UUID | None] = mapped_column(
        UUIDPrimaryKey, ForeignKey("users.id", ondelete="SET NULL"), index=True, nullable=True
    )
    action: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    target_type: Mapped[str | None] = mapped_column(String(64), nullable=True)
    target_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    metadata_json: Mapped[dict | None] = mapped_column(PortableJSON, nullable=True)
    ip_address: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[object] = mapped_column(
        UTCDateTime, default=utc_now, index=True, nullable=False
    )


class Challenge(Base):
    __tablename__ = "challenges"

    id: Mapped[uuid.UUID] = mapped_column(UUIDPrimaryKey, primary_key=True, default=new_uuid)
    title: Mapped[str] = mapped_column(String(200), index=True, nullable=False)
    slug: Mapped[str] = mapped_column(String(220), unique=True, index=True, nullable=False)
    category: Mapped[str] = mapped_column(String(32), index=True, default="other", nullable=False)
    difficulty: Mapped[str] = mapped_column(String(32), default="medium", nullable=False)
    points: Mapped[int | None] = mapped_column(Integer, nullable=True)
    event_name: Mapped[str | None] = mapped_column(String(128), index=True, nullable=True)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    flag_format_regex: Mapped[str | None] = mapped_column(String(256), nullable=True)
    remote_info: Mapped[str | None] = mapped_column(Text, nullable=True)
    status: Mapped[str] = mapped_column(String(32), index=True, default="new", nullable=False)
    time_spent_seconds: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        UUIDPrimaryKey, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    archived_at: Mapped[object | None] = mapped_column(UTCDateTime, nullable=True)
    created_at: Mapped[object] = mapped_column(
        UTCDateTime, default=utc_now, index=True, nullable=False
    )
    updated_at: Mapped[object] = mapped_column(
        UTCDateTime, default=utc_now, onupdate=utc_now, nullable=False
    )

    hints: Mapped[list[ChallengeHint]] = relationship(
        back_populates="challenge", cascade="all, delete-orphan"
    )
    challenge_tags: Mapped[list[ChallengeTag]] = relationship(
        back_populates="challenge", cascade="all, delete-orphan"
    )
    files: Mapped[list[ChallengeFile]] = relationship(
        back_populates="challenge", cascade="all, delete-orphan"
    )
    flags: Mapped[list[Flag]] = relationship(
        back_populates="challenge", cascade="all, delete-orphan"
    )
    timeline_events: Mapped[list[TimelineEvent]] = relationship(
        back_populates="challenge", cascade="all, delete-orphan"
    )


class ChallengeHint(Base):
    __tablename__ = "challenge_hints"

    id: Mapped[uuid.UUID] = mapped_column(UUIDPrimaryKey, primary_key=True, default=new_uuid)
    challenge_id: Mapped[uuid.UUID] = mapped_column(
        UUIDPrimaryKey, ForeignKey("challenges.id", ondelete="CASCADE"), index=True, nullable=False
    )
    title: Mapped[str] = mapped_column(String(160), nullable=False)
    content: Mapped[str] = mapped_column(Text, default="", nullable=False)
    cost_points: Mapped[int | None] = mapped_column(Integer, nullable=True)
    is_unlocked: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[object] = mapped_column(UTCDateTime, default=utc_now, nullable=False)

    challenge: Mapped[Challenge] = relationship(back_populates="hints")


class Tag(Base):
    __tablename__ = "tags"

    id: Mapped[uuid.UUID] = mapped_column(UUIDPrimaryKey, primary_key=True, default=new_uuid)
    name: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    color: Mapped[str] = mapped_column(String(32), default="cyan", nullable=False)


class ChallengeTag(Base):
    __tablename__ = "challenge_tags"

    challenge_id: Mapped[uuid.UUID] = mapped_column(
        UUIDPrimaryKey, ForeignKey("challenges.id", ondelete="CASCADE"), primary_key=True
    )
    tag_id: Mapped[uuid.UUID] = mapped_column(
        UUIDPrimaryKey, ForeignKey("tags.id", ondelete="CASCADE"), primary_key=True
    )

    challenge: Mapped[Challenge] = relationship(back_populates="challenge_tags")
    tag: Mapped[Tag] = relationship()


class ChallengeFile(Base):
    __tablename__ = "challenge_files"

    id: Mapped[uuid.UUID] = mapped_column(UUIDPrimaryKey, primary_key=True, default=new_uuid)
    challenge_id: Mapped[uuid.UUID] = mapped_column(
        UUIDPrimaryKey, ForeignKey("challenges.id", ondelete="CASCADE"), index=True, nullable=False
    )
    parent_file_id: Mapped[uuid.UUID | None] = mapped_column(
        UUIDPrimaryKey, ForeignKey("challenge_files.id", ondelete="SET NULL"), nullable=True
    )
    original_filename: Mapped[str] = mapped_column(String(255), nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    md5: Mapped[str] = mapped_column(String(32), nullable=False)
    sha1: Mapped[str] = mapped_column(String(40), nullable=False)
    size_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    detected_mime: Mapped[str] = mapped_column(String(128), nullable=False)
    magic_description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    storage_relpath: Mapped[str] = mapped_column(String(255), nullable=False)
    is_extracted_child: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_notable: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    uploaded_by: Mapped[uuid.UUID | None] = mapped_column(
        UUIDPrimaryKey, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[object] = mapped_column(UTCDateTime, default=utc_now, nullable=False)

    challenge: Mapped[Challenge] = relationship(back_populates="files")


class Flag(Base):
    __tablename__ = "flags"
    __table_args__ = (
        UniqueConstraint("challenge_id", "value_hmac", name="uq_flags_challenge_hmac"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUIDPrimaryKey, primary_key=True, default=new_uuid)
    challenge_id: Mapped[uuid.UUID] = mapped_column(
        UUIDPrimaryKey, ForeignKey("challenges.id", ondelete="CASCADE"), index=True, nullable=False
    )
    value_encrypted: Mapped[str] = mapped_column(Text, nullable=False)
    value_hmac: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    value_masked: Mapped[str] = mapped_column(String(128), nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="candidate", nullable=False)
    source_type: Mapped[str] = mapped_column(String(32), default="manual", nullable=False)
    source_ref_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    confirmed_by: Mapped[uuid.UUID | None] = mapped_column(
        UUIDPrimaryKey, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    confirmed_at: Mapped[object | None] = mapped_column(UTCDateTime, nullable=True)
    created_at: Mapped[object] = mapped_column(UTCDateTime, default=utc_now, nullable=False)

    challenge: Mapped[Challenge] = relationship(back_populates="flags")


class TimelineEvent(Base):
    __tablename__ = "timeline_events"

    id: Mapped[uuid.UUID] = mapped_column(UUIDPrimaryKey, primary_key=True, default=new_uuid)
    challenge_id: Mapped[uuid.UUID] = mapped_column(
        UUIDPrimaryKey, ForeignKey("challenges.id", ondelete="CASCADE"), index=True, nullable=False
    )
    actor_user_id: Mapped[uuid.UUID | None] = mapped_column(
        UUIDPrimaryKey, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    event_type: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    summary: Mapped[str] = mapped_column(String(255), nullable=False)
    details_json: Mapped[dict | None] = mapped_column(PortableJSON, nullable=True)
    created_at: Mapped[object] = mapped_column(
        UTCDateTime, default=utc_now, index=True, nullable=False
    )

    challenge: Mapped[Challenge] = relationship(back_populates="timeline_events")


class Job(Base):
    __tablename__ = "jobs"

    id: Mapped[uuid.UUID] = mapped_column(UUIDPrimaryKey, primary_key=True, default=new_uuid)
    challenge_id: Mapped[uuid.UUID] = mapped_column(
        UUIDPrimaryKey, ForeignKey("challenges.id", ondelete="CASCADE"), index=True, nullable=False
    )
    file_id: Mapped[uuid.UUID | None] = mapped_column(
        UUIDPrimaryKey, ForeignKey("challenge_files.id", ondelete="SET NULL"), nullable=True
    )
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        UUIDPrimaryKey, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    tool_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    worker_profile: Mapped[str] = mapped_column(String(16), default="offline", nullable=False)
    status: Mapped[str] = mapped_column(String(24), index=True, default="queued", nullable=False)
    params_json: Mapped[dict | None] = mapped_column(PortableJSON, nullable=True)
    equivalent_cli: Mapped[str] = mapped_column(Text, default="", nullable=False)
    exit_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    stdout_preview: Mapped[str] = mapped_column(Text, default="", nullable=False)
    stderr_preview: Mapped[str] = mapped_column(Text, default="", nullable=False)
    is_truncated: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    started_at: Mapped[object | None] = mapped_column(UTCDateTime, nullable=True)
    finished_at: Mapped[object | None] = mapped_column(UTCDateTime, nullable=True)
    created_at: Mapped[object] = mapped_column(
        UTCDateTime, default=utc_now, index=True, nullable=False
    )

    artifacts: Mapped[list[JobArtifact]] = relationship(
        back_populates="job", cascade="all, delete-orphan"
    )


class JobArtifact(Base):
    __tablename__ = "job_artifacts"

    id: Mapped[uuid.UUID] = mapped_column(UUIDPrimaryKey, primary_key=True, default=new_uuid)
    job_id: Mapped[uuid.UUID] = mapped_column(
        UUIDPrimaryKey, ForeignKey("jobs.id", ondelete="CASCADE"), index=True, nullable=False
    )
    challenge_id: Mapped[uuid.UUID] = mapped_column(
        UUIDPrimaryKey, ForeignKey("challenges.id", ondelete="CASCADE"), index=True, nullable=False
    )
    artifact_type: Mapped[str] = mapped_column(String(32), nullable=False)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    size_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    storage_relpath: Mapped[str] = mapped_column(String(255), nullable=False)
    created_at: Mapped[object] = mapped_column(UTCDateTime, default=utc_now, nullable=False)

    job: Mapped[Job] = relationship(back_populates="artifacts")


class AnalysisRun(Base):
    __tablename__ = "analysis_runs"

    id: Mapped[uuid.UUID] = mapped_column(UUIDPrimaryKey, primary_key=True, default=new_uuid)
    challenge_id: Mapped[uuid.UUID] = mapped_column(
        UUIDPrimaryKey, ForeignKey("challenges.id", ondelete="CASCADE"), index=True, nullable=False
    )
    file_id: Mapped[uuid.UUID] = mapped_column(
        UUIDPrimaryKey, ForeignKey("challenge_files.id", ondelete="CASCADE"), index=True, nullable=False
    )
    job_id: Mapped[uuid.UUID | None] = mapped_column(
        UUIDPrimaryKey, ForeignKey("jobs.id", ondelete="SET NULL"), nullable=True
    )
    status: Mapped[str] = mapped_column(String(24), index=True, default="completed", nullable=False)
    summary_json: Mapped[dict | None] = mapped_column(PortableJSON, nullable=True)
    suggested_categories_json: Mapped[list | None] = mapped_column(PortableJSON, nullable=True)
    notable_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    started_at: Mapped[object | None] = mapped_column(UTCDateTime, nullable=True)
    finished_at: Mapped[object | None] = mapped_column(UTCDateTime, nullable=True)
    created_at: Mapped[object] = mapped_column(
        UTCDateTime, default=utc_now, index=True, nullable=False
    )

    results: Mapped[list[AnalysisResult]] = relationship(
        back_populates="run", cascade="all, delete-orphan"
    )


class AnalysisResult(Base):
    __tablename__ = "analysis_results"

    id: Mapped[uuid.UUID] = mapped_column(UUIDPrimaryKey, primary_key=True, default=new_uuid)
    run_id: Mapped[uuid.UUID] = mapped_column(
        UUIDPrimaryKey, ForeignKey("analysis_runs.id", ondelete="CASCADE"), index=True, nullable=False
    )
    section: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    severity: Mapped[str] = mapped_column(String(16), default="info", nullable=False)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    payload_json: Mapped[dict | list | None] = mapped_column(PortableJSON, nullable=True)
    created_at: Mapped[object] = mapped_column(UTCDateTime, default=utc_now, nullable=False)

    run: Mapped[AnalysisRun] = relationship(back_populates="results")


class Finding(Base):
    __tablename__ = "findings"

    id: Mapped[uuid.UUID] = mapped_column(UUIDPrimaryKey, primary_key=True, default=new_uuid)
    challenge_id: Mapped[uuid.UUID] = mapped_column(
        UUIDPrimaryKey, ForeignKey("challenges.id", ondelete="CASCADE"), index=True, nullable=False
    )
    file_id: Mapped[uuid.UUID | None] = mapped_column(
        UUIDPrimaryKey, ForeignKey("challenge_files.id", ondelete="SET NULL"), nullable=True
    )
    job_id: Mapped[uuid.UUID | None] = mapped_column(
        UUIDPrimaryKey, ForeignKey("jobs.id", ondelete="SET NULL"), nullable=True
    )
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        UUIDPrimaryKey, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    category: Mapped[str] = mapped_column(String(32), default="forensics", nullable=False)
    severity: Mapped[str] = mapped_column(String(16), default="medium", nullable=False)
    confidence: Mapped[str] = mapped_column(String(24), default="confirmed", nullable=False)
    content: Mapped[str] = mapped_column(Text, default="", nullable=False)
    evidence_json: Mapped[dict | list | None] = mapped_column(PortableJSON, nullable=True)
    created_at: Mapped[object] = mapped_column(
        UTCDateTime, default=utc_now, index=True, nullable=False
    )
    updated_at: Mapped[object] = mapped_column(
        UTCDateTime, default=utc_now, onupdate=utc_now, nullable=False
    )


class Note(Base):
    __tablename__ = "notes"

    id: Mapped[uuid.UUID] = mapped_column(UUIDPrimaryKey, primary_key=True, default=new_uuid)
    challenge_id: Mapped[uuid.UUID] = mapped_column(
        UUIDPrimaryKey, ForeignKey("challenges.id", ondelete="CASCADE"), index=True, nullable=False
    )
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        UUIDPrimaryKey, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    content_markdown: Mapped[str] = mapped_column(Text, default="", nullable=False)
    pinned: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[object] = mapped_column(UTCDateTime, default=utc_now, nullable=False)
    updated_at: Mapped[object] = mapped_column(
        UTCDateTime, default=utc_now, onupdate=utc_now, nullable=False
    )


class Writeup(Base):
    __tablename__ = "writeups"
    __table_args__ = (
        UniqueConstraint("challenge_id", "version", name="uq_writeups_challenge_version"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUIDPrimaryKey, primary_key=True, default=new_uuid)
    challenge_id: Mapped[uuid.UUID] = mapped_column(
        UUIDPrimaryKey, ForeignKey("challenges.id", ondelete="CASCADE"), index=True, nullable=False
    )
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        UUIDPrimaryKey, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    content_markdown: Mapped[str] = mapped_column(Text, default="", nullable=False)
    lessons_learned: Mapped[str] = mapped_column(Text, default="", nullable=False)
    include_flag_explicit: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_published_kb: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[object] = mapped_column(UTCDateTime, default=utc_now, nullable=False)
    updated_at: Mapped[object] = mapped_column(
        UTCDateTime, default=utc_now, onupdate=utc_now, nullable=False
    )


class AIProvider(Base):
    __tablename__ = "ai_providers"

    id: Mapped[uuid.UUID] = mapped_column(UUIDPrimaryKey, primary_key=True, default=new_uuid)
    name: Mapped[str] = mapped_column(String(100), unique=True)
    provider_type: Mapped[str] = mapped_column(String(32), default="local_demo", index=True)
    base_url: Mapped[str | None] = mapped_column(String(512))
    model_name: Mapped[str] = mapped_column(String(128), default="local_demo")
    api_key_encrypted: Mapped[str | None] = mapped_column(Text)
    is_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    timeout_seconds: Mapped[int] = mapped_column(Integer, default=15)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utc_now, onupdate=utc_now)


class AIConversation(Base):
    __tablename__ = "ai_conversations"

    id: Mapped[uuid.UUID] = mapped_column(UUIDPrimaryKey, primary_key=True, default=new_uuid)
    challenge_id: Mapped[uuid.UUID | None] = mapped_column(
        UUIDPrimaryKey, ForeignKey("challenges.id", ondelete="CASCADE"), index=True
    )
    provider_id: Mapped[uuid.UUID] = mapped_column(UUIDPrimaryKey, ForeignKey("ai_providers.id"))
    user_id: Mapped[uuid.UUID] = mapped_column(
        UUIDPrimaryKey, ForeignKey("users.id", ondelete="CASCADE"), index=True
    )
    mode: Mapped[str] = mapped_column(String(24), default="explain")
    title: Mapped[str] = mapped_column(String(100), default="Assistant")
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utc_now, onupdate=utc_now)


class AIMessage(Base):
    """Store only application-generated summaries of assistant interactions."""

    __tablename__ = "ai_messages"

    id: Mapped[uuid.UUID] = mapped_column(UUIDPrimaryKey, primary_key=True, default=new_uuid)
    conversation_id: Mapped[uuid.UUID] = mapped_column(
        UUIDPrimaryKey, ForeignKey("ai_conversations.id", ondelete="CASCADE"), index=True
    )
    role: Mapped[str] = mapped_column(String(16))
    content: Mapped[str] = mapped_column(String(256))
    redaction_summary_json: Mapped[dict | None] = mapped_column(PortableJSON)
    token_estimate: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utc_now)


class AIProposal(Base):
    __tablename__ = "ai_proposals"

    id: Mapped[uuid.UUID] = mapped_column(UUIDPrimaryKey, primary_key=True, default=new_uuid)
    message_id: Mapped[uuid.UUID] = mapped_column(
        UUIDPrimaryKey, ForeignKey("ai_messages.id", ondelete="CASCADE"), index=True
    )
    challenge_id: Mapped[uuid.UUID] = mapped_column(
        UUIDPrimaryKey, ForeignKey("challenges.id", ondelete="CASCADE"), index=True
    )
    proposal_type: Mapped[str] = mapped_column(String(24))
    payload_json: Mapped[dict] = mapped_column(PortableJSON)
    payload_sha256: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(24), default="pending")
    reviewed_by: Mapped[uuid.UUID | None] = mapped_column(
        UUIDPrimaryKey, ForeignKey("users.id", ondelete="SET NULL")
    )
    reviewed_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utc_now)


class AIConsent(Base):
    __tablename__ = "ai_consent_log"

    id: Mapped[uuid.UUID] = mapped_column(UUIDPrimaryKey, primary_key=True, default=new_uuid)
    conversation_id: Mapped[uuid.UUID] = mapped_column(
        UUIDPrimaryKey, ForeignKey("ai_conversations.id", ondelete="CASCADE"), index=True
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        UUIDPrimaryKey, ForeignKey("users.id", ondelete="CASCADE"), index=True
    )
    session_id: Mapped[uuid.UUID | None] = mapped_column(
        UUIDPrimaryKey, ForeignKey("sessions.id", ondelete="SET NULL"), index=True
    )
    provider_id: Mapped[uuid.UUID] = mapped_column(UUIDPrimaryKey, ForeignKey("ai_providers.id"))
    manifest_json: Mapped[dict] = mapped_column(PortableJSON)
    payload_sha256: Mapped[str] = mapped_column(String(64), index=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime)
    consumed_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utc_now)


class Technique(Base):
    __tablename__ = "techniques"
    __table_args__ = (UniqueConstraint("created_by", "name", name="uq_techniques_owner_name"),)

    id: Mapped[uuid.UUID] = mapped_column(UUIDPrimaryKey, primary_key=True, default=new_uuid)
    name: Mapped[str] = mapped_column(String(120), index=True, nullable=False)
    category: Mapped[str] = mapped_column(String(40), default="misc", index=True, nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    indicators_json: Mapped[list[str]] = mapped_column(PortableJSON, default=list, nullable=False)
    references_json: Mapped[list[str]] = mapped_column(PortableJSON, default=list, nullable=False)
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        UUIDPrimaryKey, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utc_now, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        UTCDateTime, default=utc_now, onupdate=utc_now, nullable=False
    )


class ChallengeTechnique(Base):
    __tablename__ = "challenge_techniques"

    challenge_id: Mapped[uuid.UUID] = mapped_column(
        UUIDPrimaryKey, ForeignKey("challenges.id", ondelete="CASCADE"), primary_key=True
    )
    technique_id: Mapped[uuid.UUID] = mapped_column(
        UUIDPrimaryKey, ForeignKey("techniques.id", ondelete="CASCADE"), primary_key=True
    )
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utc_now, nullable=False)


class SavedCommand(Base):
    __tablename__ = "saved_commands"

    id: Mapped[uuid.UUID] = mapped_column(UUIDPrimaryKey, primary_key=True, default=new_uuid)
    tool_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    params_json: Mapped[dict[str, object]] = mapped_column(PortableJSON, default=dict, nullable=False)
    tags_json: Mapped[list[str]] = mapped_column(PortableJSON, default=list, nullable=False)
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        UUIDPrimaryKey, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utc_now, nullable=False)


class Script(Base):
    __tablename__ = "scripts"

    id: Mapped[uuid.UUID] = mapped_column(UUIDPrimaryKey, primary_key=True, default=new_uuid)
    challenge_id: Mapped[uuid.UUID] = mapped_column(
        UUIDPrimaryKey, ForeignKey("challenges.id", ondelete="CASCADE"), index=True, nullable=False
    )
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        UUIDPrimaryKey, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    language: Mapped[str] = mapped_column(String(24), default="python", nullable=False)
    code: Mapped[str] = mapped_column(Text, nullable=False)
    code_sha256: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    is_approved: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    approved_by: Mapped[uuid.UUID | None] = mapped_column(
        UUIDPrimaryKey, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    approved_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utc_now, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        UTCDateTime, default=utc_now, onupdate=utc_now, nullable=False
    )
