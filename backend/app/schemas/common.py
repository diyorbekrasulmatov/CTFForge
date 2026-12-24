"""Common API envelope and pagination schemas."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel


class ErrorDetail(BaseModel):
    code: str
    message: str
    details: Any = None


class ErrorEnvelope(BaseModel):
    error: ErrorDetail


class PaginatedMeta(BaseModel):
    total: int
    limit: int
    offset: int
