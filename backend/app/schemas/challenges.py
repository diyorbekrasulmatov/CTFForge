"""Pydantic schemas for challenges, hints, tags, files, flags, and timelines."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field, model_validator

ChallengeCategory = Literal[
    "crypto",
    "forensics",
    "web",
    "pwn",
    "reversing",
    "misc",
    "osint",
    "stego",
    "network",
    "other",
]
ChallengeStatus = Literal["new", "investigating", "stuck", "solved", "archived"]
ChallengeDifficulty = Literal["easy", "medium", "hard", "insane"]
FlagStatus = Literal["candidate", "confirmed", "rejected"]
FlagSourceType = Literal["manual", "analyzer", "job", "lab"]


class ChallengeCreateRequest(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    category: ChallengeCategory = "other"
    difficulty: ChallengeDifficulty = "medium"
    points: int | None = Field(default=None, ge=0, le=100000)
    event_name: str | None = Field(default=None, max_length=128)
    description: str = Field(default="", max_length=50000)
    flag_format_regex: str | None = Field(default=None, max_length=256)
    remote_info: str | None = Field(default=None, max_length=2000)
    tags: list[str] = Field(default_factory=list, max_length=20)


class ChallengeUpdateRequest(BaseModel):
    title: str | None = Field(default=None, min_length=1, max_length=200)
    category: ChallengeCategory | None = None
    difficulty: ChallengeDifficulty | None = None
    points: int | None = Field(default=None, ge=0, le=100000)
    event_name: str | None = Field(default=None, max_length=128)
    description: str | None = Field(default=None, max_length=50000)
    flag_format_regex: str | None = Field(default=None, max_length=256)
    remote_info: str | None = Field(default=None, max_length=2000)
    status: ChallengeStatus | None = None
    time_spent_seconds: int | None = Field(default=None, ge=0)
    tags: list[str] | None = Field(default=None, max_length=20)

    @model_validator(mode="after")
    def _reject_explicit_null_non_nullable(self) -> ChallengeUpdateRequest:
        for field_name in (
            "title",
            "category",
            "difficulty",
            "description",
            "status",
            "time_spent_seconds",
            "tags",
        ):
            if field_name in self.model_fields_set and getattr(self, field_name) is None:
                raise ValueError(f"Field '{field_name}' cannot be null")
        return self


class HintCreateRequest(BaseModel):
    title: str = Field(min_length=1, max_length=160)
    content: str = Field(default="", max_length=10000)
    cost_points: int | None = Field(default=None, ge=0, le=10000)
    is_unlocked: bool = True


class HintUpdateRequest(BaseModel):
    title: str | None = Field(default=None, min_length=1, max_length=160)
    content: str | None = Field(default=None, max_length=10000)
    cost_points: int | None = Field(default=None, ge=0, le=10000)
    is_unlocked: bool | None = None

    @model_validator(mode="after")
    def _reject_explicit_null_non_nullable(self) -> HintUpdateRequest:
        for field_name in ("title", "content", "is_unlocked"):
            if field_name in self.model_fields_set and getattr(self, field_name) is None:
                raise ValueError(f"Field '{field_name}' cannot be null")
        return self


class HintResponse(BaseModel):
    id: uuid.UUID
    challenge_id: uuid.UUID
    title: str
    content: str | None = None
    cost_points: int | None = None
    is_unlocked: bool
    created_at: datetime

    model_config = {"from_attributes": True}


class TagResponse(BaseModel):
    id: uuid.UUID
    name: str
    color: str

    model_config = {"from_attributes": True}


class ChallengeResponse(BaseModel):
    id: uuid.UUID
    title: str
    slug: str
    category: str
    difficulty: str
    points: int | None = None
    event_name: str | None = None
    description: str
    flag_format_regex: str | None = None
    remote_info: str | None = None
    status: str
    time_spent_seconds: int
    tags: list[str] = Field(default_factory=list)
    file_count: int = 0
    flag_count: int = 0
    confirmed_flag_count: int = 0
    archived_at: datetime | None = None
    created_at: datetime
    updated_at: datetime


class ChallengeFileResponse(BaseModel):
    id: uuid.UUID
    challenge_id: uuid.UUID
    parent_file_id: uuid.UUID | None = None
    original_filename: str
    sha256: str
    md5: str
    sha1: str
    size_bytes: int
    detected_mime: str
    magic_description: str
    is_extracted_child: bool
    is_notable: bool
    has_analysis: bool = False
    created_at: datetime

    model_config = {"from_attributes": True}


class FlagCreateRequest(BaseModel):
    value: str = Field(min_length=1, max_length=512)
    status: FlagStatus = "confirmed"
    source_type: FlagSourceType = "manual"
    source_ref_id: str | None = Field(default=None, max_length=128)
    mark_challenge_solved: bool = True


class FlagUpdateRequest(BaseModel):
    status: FlagStatus
    mark_challenge_solved: bool = True


class FlagMaskedResponse(BaseModel):
    id: uuid.UUID
    challenge_id: uuid.UUID
    value_masked: str
    status: str
    source_type: str
    source_ref_id: str | None = None
    confirmed_at: datetime | None = None
    created_at: datetime
    remaining_confirmed_flags: int | None = None
    challenge_status: str | None = None

    model_config = {"from_attributes": True}


class FlagRevealResponse(BaseModel):
    id: uuid.UUID
    challenge_id: uuid.UUID
    value: str
    status: str


class TimelineEventResponse(BaseModel):
    id: uuid.UUID
    challenge_id: uuid.UUID
    actor_user_id: uuid.UUID | None = None
    event_type: str
    summary: str
    details_json: dict[str, Any] | None = None
    created_at: datetime

    model_config = {"from_attributes": True}
