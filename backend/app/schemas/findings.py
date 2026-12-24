"""Pydantic schemas for findings, notes, writeups, Markdown reports, and dashboard summary."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

SeverityLevel = Literal["info", "low", "medium", "high", "critical"]
ConfidenceLevel = Literal["confirmed", "hypothesis", "info"]


class FindingCreateRequest(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    category: str = Field(default="forensics", max_length=32)
    severity: SeverityLevel = "medium"
    confidence: ConfidenceLevel = "confirmed"
    content: str = Field(default="", max_length=30000)
    file_id: uuid.UUID | None = None
    job_id: uuid.UUID | None = None
    evidence_json: dict[str, Any] | list[Any] | None = None


class FindingUpdateRequest(BaseModel):
    title: str | None = Field(default=None, min_length=1, max_length=200)
    category: str | None = Field(default=None, max_length=32)
    severity: SeverityLevel | None = None
    confidence: ConfidenceLevel | None = None
    content: str | None = Field(default=None, max_length=30000)
    file_id: uuid.UUID | None = None
    job_id: uuid.UUID | None = None
    evidence_json: dict[str, Any] | list[Any] | None = None

    @model_validator(mode="after")
    def _reject_explicit_null_non_nullable(self) -> FindingUpdateRequest:
        for field_name in ("title", "category", "severity", "confidence", "content"):
            if field_name in self.model_fields_set and getattr(self, field_name) is None:
                raise ValueError(f"Field '{field_name}' cannot be null")
        return self


class FindingResponse(BaseModel):
    id: uuid.UUID
    challenge_id: uuid.UUID
    file_id: uuid.UUID | None = None
    job_id: uuid.UUID | None = None
    title: str
    category: str
    severity: str
    confidence: str
    content: str
    evidence_json: dict[str, Any] | list[Any] | None = None
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


class NoteCreateRequest(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    content_markdown: str = Field(default="", max_length=50000)
    pinned: bool = False


class NoteUpdateRequest(BaseModel):
    title: str | None = Field(default=None, min_length=1, max_length=200)
    content_markdown: str | None = Field(default=None, max_length=50000)
    pinned: bool | None = None

    @model_validator(mode="after")
    def _reject_explicit_null_non_nullable(self) -> NoteUpdateRequest:
        for field_name in ("title", "content_markdown", "pinned"):
            if field_name in self.model_fields_set and getattr(self, field_name) is None:
                raise ValueError(f"Field '{field_name}' cannot be null")
        return self


class NoteResponse(BaseModel):
    id: uuid.UUID
    challenge_id: uuid.UUID
    title: str
    content_markdown: str
    pinned: bool
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


class WriteupUpsertRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str = Field(min_length=1, max_length=200)
    content_markdown: str = Field(default="", max_length=100000)
    lessons_learned: str = Field(default="", max_length=30000)
    include_flag_explicit: bool = False
    is_published_kb: bool = False


class WriteupResponse(BaseModel):
    id: uuid.UUID
    challenge_id: uuid.UUID
    version: int
    title: str
    content_markdown: str
    lessons_learned: str
    include_flag_explicit: bool
    is_published_kb: bool
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


class ReportExportRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    include_flag: bool = False
    lessons_learned: str | None = Field(default=None, max_length=30000)


class ReportExportResponse(BaseModel):
    filename: str
    included_flag: bool
    markdown: str
