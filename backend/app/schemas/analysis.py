"""Pydantic schemas for file analysis runs and structured sections."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field


class AnalysisResultResponse(BaseModel):
    id: uuid.UUID
    section: str
    severity: str
    title: str
    payload_json: dict[str, Any] | list[Any] | None = None
    created_at: datetime

    model_config = {"from_attributes": True}


class AnalysisRunResponse(BaseModel):
    id: uuid.UUID
    challenge_id: uuid.UUID
    file_id: uuid.UUID
    status: str
    summary_json: dict[str, Any] | None = None
    suggested_categories_json: list[dict[str, Any]] | None = None
    notable_count: int
    started_at: datetime | None = None
    finished_at: datetime | None = None
    created_at: datetime
    results: list[AnalysisResultResponse] = Field(default_factory=list)

    model_config = {"from_attributes": True}
