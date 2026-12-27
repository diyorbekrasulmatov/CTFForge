"""Pydantic schemas for allowlisted tools and background jobs."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class ToolStatusResponse(BaseModel):
    tool_id: str
    display_name: str
    description: str
    worker_profile: str
    requires_file: bool
    available: bool
    state: Literal["ready", "sandbox_unavailable", "probe_failed", "not_installed"]
    state_detail: str | None = None
    last_succeeded_at: datetime | None = None
    require_confinement: bool = False
    confinement_active: bool = False
    binary_path: str | None = None
    version: str | None = None
    params_schema: dict[str, Any]


class JobCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tool_id: str = Field(min_length=1, max_length=64)
    file_id: uuid.UUID
    params: dict[str, Any] = Field(default_factory=dict)


class JobArtifactResponse(BaseModel):
    id: uuid.UUID
    job_id: uuid.UUID
    artifact_type: str
    name: str
    sha256: str
    size_bytes: int
    created_at: datetime

    model_config = {"from_attributes": True}


class JobResponse(BaseModel):
    id: uuid.UUID
    challenge_id: uuid.UUID
    challenge_title: str | None = None
    file_id: uuid.UUID | None = None
    file_name: str | None = None
    tool_id: str
    worker_profile: str
    status: str
    params_json: dict[str, Any] | None = None
    equivalent_cli: str
    exit_code: int | None = None
    stdout_preview: str
    stderr_preview: str
    is_truncated: bool
    error_message: str | None = None
    started_at: datetime | None = None
    finished_at: datetime | None = None
    created_at: datetime
    artifacts: list[JobArtifactResponse] = Field(default_factory=list)

    model_config = {"from_attributes": True}
