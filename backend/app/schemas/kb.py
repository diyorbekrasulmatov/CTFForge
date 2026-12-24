"""Strict Pydantic schemas for Phase 9 Knowledge Base, Investigation Graph, and Safe Scripts."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class TechniqueCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=2, max_length=120)
    category: Literal[
        "crypto", "forensics", "web", "pwn", "rev", "osint", "misc", "network", "stego"
    ] = "misc"
    description: str = Field(default="", max_length=4000)
    indicators: list[str] = Field(default_factory=list, max_length=25)
    references: list[str] = Field(default_factory=list, max_length=20)


class TechniqueResponse(BaseModel):
    id: uuid.UUID
    name: str
    category: str
    description: str
    indicators: list[str]
    references: list[str]
    created_by: uuid.UUID | None
    linked_challenges_count: int = 0
    created_at: datetime
    updated_at: datetime


class SavedCommandCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tool_id: str = Field(min_length=1, max_length=64)
    name: str = Field(min_length=2, max_length=120)
    description: str = Field(default="", max_length=2000)
    params: dict[str, Any] = Field(default_factory=dict)
    tags: list[str] = Field(default_factory=list, max_length=15)


class SavedCommandResponse(BaseModel):
    id: uuid.UUID
    tool_id: str
    name: str
    description: str
    params: dict[str, Any]
    equivalent_cli: str
    tags: list[str]
    created_by: uuid.UUID | None
    created_at: datetime


class ScriptCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=2, max_length=120)
    description: str = Field(default="", max_length=2000)
    language: Literal["python"] = "python"
    code: str = Field(min_length=1, max_length=16_384)


class ScriptUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=2, max_length=120)
    description: str | None = Field(default=None, max_length=2000)
    code: str | None = Field(default=None, min_length=1, max_length=16_384)


class ScriptApproveRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    expected_sha256: str = Field(min_length=64, max_length=64, pattern=r"^[0-9a-f]{64}$")


class ScriptRunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    expected_sha256: str = Field(min_length=64, max_length=64, pattern=r"^[0-9a-f]{64}$")
    file_id: uuid.UUID | None = None
    input_text: str = Field(default="", max_length=65_536)


class ScriptResponse(BaseModel):
    id: uuid.UUID
    challenge_id: uuid.UUID
    created_by: uuid.UUID | None
    name: str
    description: str
    language: str
    code: str
    code_sha256: str
    imports_used: list[str]
    is_approved: bool
    approved_by: uuid.UUID | None
    approved_at: datetime | None
    created_at: datetime
    updated_at: datetime


class ScriptRunResponse(BaseModel):
    script_id: uuid.UUID
    code_sha256: str
    status: str
    exit_code: int | None
    stdout: str
    stderr: str
    is_truncated: bool
    error_message: str | None
    equivalent_cli: str
    input_bytes: int


class KBSearchHit(BaseModel):
    entity_type: Literal["challenge", "writeup", "finding", "note", "technique", "command"]
    entity_id: str
    challenge_id: str | None = None
    title: str
    snippet: str
    category: str | None = None
    score: float = 1.0


class KBSearchResponse(BaseModel):
    query: str
    engine: Literal["sqlite_fts5", "sql_like", "postgres_fts"]
    total: int
    truncated: bool
    items: list[KBSearchHit]


class KBWriteupItem(BaseModel):
    writeup_id: str
    challenge_id: str
    challenge_title: str
    category: str
    difficulty: str
    points: int | None
    version: int
    title: str
    excerpt: str
    lessons_learned: str
    updated_at: datetime


class KBStatsResponse(BaseModel):
    total_challenges: int
    solved_challenges: int
    total_points_solved: int
    by_category: dict[str, dict[str, int]]
    by_difficulty: dict[str, dict[str, int]]
    published_writeups: int
    techniques_count: int
    saved_commands_count: int
    scripts_count: int
    top_techniques: list[dict[str, object]]


class GraphNode(BaseModel):
    id: str
    kind: Literal["challenge", "file", "analysis", "job", "finding", "flag", "technique", "script", "note", "writeup"]
    label: str
    subtitle: str = ""
    status: str | None = None
    entity_id: str


class GraphEdge(BaseModel):
    id: str
    source: str
    target: str
    relation: str


class InvestigationGraphResponse(BaseModel):
    challenge_id: uuid.UUID
    nodes: list[GraphNode]
    edges: list[GraphEdge]
    truncated: bool
    counts: dict[str, int]


class InvestigationImportRequest(BaseModel):
    bundle_json: str = Field(min_length=2, max_length=2_097_152)
    dry_run: bool = False


class InvestigationImportResponse(BaseModel):
    dry_run: bool
    nodes_validated: int
    edges_validated: int
    notes_imported: int
    findings_imported: int
    flags_vaulted: int
    flags_deduplicated: int
    techniques_linked: int
    warnings: list[str] = Field(default_factory=list)
