"""Authentication, user, settings, and audit schemas."""

from __future__ import annotations

import json
import math
import re
import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

_EMAIL_RE = re.compile(
    r"^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)

MAX_SETTING_SERIALIZED_BYTES = 16_384
MAX_SETTING_NESTING_DEPTH = 8
MAX_SETTING_STRING_CHARS = 4_096
MAX_SETTING_CONTAINER_ITEMS = 128
MAX_SETTING_TOTAL_NODES = 512
_MAX_SETTING_INT_BITS = 256


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class UserResponse(BaseModel):
    id: uuid.UUID
    username: str
    email: str | None = None
    role: str
    is_active: bool
    last_login_at: datetime | None = None
    created_at: datetime

    model_config = {"from_attributes": True}


class LoginResponse(BaseModel):
    user: UserResponse
    csrf_token: str


class CsrfResponse(BaseModel):
    csrf_token: str


class UserCreateRequest(BaseModel):
    username: str = Field(min_length=3, max_length=64, pattern=r"^[A-Za-z0-9_.\-]+$")
    email: str | None = Field(default=None, max_length=255)
    password: str = Field(min_length=8, max_length=256)
    role: Literal["admin", "member"] = "member"

    @field_validator("email", mode="before")
    @classmethod
    def _normalize_and_validate_email(cls, value: Any) -> str | None:
        if value is None:
            return None
        if not isinstance(value, str):
            raise ValueError("Email must be a string")
        cleaned = value.strip().lower()
        if not cleaned:
            return None
        if len(cleaned) > 255 or "@" not in cleaned:
            raise ValueError("Invalid email address")
        local_part, domain = cleaned.split("@", 1)
        if (
            not local_part
            or len(local_part) > 64
            or local_part.startswith(".")
            or local_part.endswith(".")
            or ".." in local_part
            or len(domain) < 3
            or len(domain) > 253
            or _EMAIL_RE.fullmatch(cleaned) is None
        ):
            raise ValueError("Invalid email address")
        return cleaned


class SettingItemResponse(BaseModel):
    key: str
    value: Any
    is_secret: bool
    updated_at: datetime


def _validate_setting_json_structure(value: Any) -> None:
    """Validate JSON-compatible types, depth, container breadth, and byte size before persistence."""
    node_count = 0

    def _walk(node: Any, depth: int) -> None:
        nonlocal node_count
        node_count += 1
        if node_count > MAX_SETTING_TOTAL_NODES:
            raise ValueError(
                f"Setting value exceeds maximum structure complexity ({MAX_SETTING_TOTAL_NODES} nodes)"
            )
        if depth > MAX_SETTING_NESTING_DEPTH:
            raise ValueError(
                f"Setting value exceeds maximum nesting depth ({MAX_SETTING_NESTING_DEPTH})"
            )

        if node is None or isinstance(node, bool):
            return
        if isinstance(node, int):
            if node.bit_length() > _MAX_SETTING_INT_BITS:
                raise ValueError("Setting integer value exceeds safe range")
            return
        if isinstance(node, float):
            if not math.isfinite(node):
                raise ValueError("Setting float value must be finite")
            return
        if isinstance(node, str):
            if len(node) > MAX_SETTING_STRING_CHARS:
                raise ValueError(
                    f"Setting string value exceeds {MAX_SETTING_STRING_CHARS} characters"
                )
            return
        if isinstance(node, list):
            if depth + 1 > MAX_SETTING_NESTING_DEPTH:
                raise ValueError(
                    f"Setting value exceeds maximum nesting depth ({MAX_SETTING_NESTING_DEPTH})"
                )
            if len(node) > MAX_SETTING_CONTAINER_ITEMS:
                raise ValueError(
                    f"Setting list exceeds maximum length ({MAX_SETTING_CONTAINER_ITEMS} items)"
                )
            for item in node:
                _walk(item, depth + 1)
            return
        if isinstance(node, dict):
            if depth + 1 > MAX_SETTING_NESTING_DEPTH:
                raise ValueError(
                    f"Setting value exceeds maximum nesting depth ({MAX_SETTING_NESTING_DEPTH})"
                )
            if len(node) > MAX_SETTING_CONTAINER_ITEMS:
                raise ValueError(
                    f"Setting object exceeds maximum size ({MAX_SETTING_CONTAINER_ITEMS} keys)"
                )
            for k, v in node.items():
                if not isinstance(k, str) or not k or len(k) > 128:
                    raise ValueError("Setting object keys must be non-empty strings up to 128 chars")
                _walk(v, depth + 1)
            return
        raise ValueError("Setting value must be a JSON-compatible string, number, boolean, null, list, or object")

    _walk(value, 0)
    serialized_bytes = len(
        json.dumps(value, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")
    )
    if serialized_bytes > MAX_SETTING_SERIALIZED_BYTES:
        raise ValueError(
            f"Serialized setting value exceeds {MAX_SETTING_SERIALIZED_BYTES} bytes"
        )


class SettingUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    key: str = Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9_][A-Za-z0-9_.\-]*$")
    value: Any = Field(...)
    is_secret: bool = Field(default=False, strict=True)

    @model_validator(mode="after")
    def _validate_setting_payload(self) -> SettingUpdateRequest:
        if ".." in self.key:
            raise ValueError("Setting key cannot contain consecutive dots")
        if self.is_secret:
            if self.value is None:
                raise ValueError("Secret setting value cannot be null")
            if not isinstance(self.value, str):
                raise ValueError("Secret setting value must be a string")
            if not self.value.strip():
                raise ValueError("Secret setting value cannot be empty or whitespace")
            if (
                len(self.value) > MAX_SETTING_STRING_CHARS
                or len(self.value.encode("utf-8")) > MAX_SETTING_SERIALIZED_BYTES
            ):
                raise ValueError(
                    f"Secret setting value exceeds {MAX_SETTING_STRING_CHARS} characters"
                )
        else:
            _validate_setting_json_structure(self.value)
        return self


class AuditLogResponse(BaseModel):
    id: uuid.UUID
    actor_user_id: uuid.UUID | None = None
    actor_username: str | None = None
    action: str
    target_type: str | None = None
    target_id: str | None = None
    metadata_json: dict[str, Any] | None = None
    ip_address: str | None = None
    created_at: datetime

    model_config = {"from_attributes": True}
