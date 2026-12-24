"""Literal, single-address records. No resolution or outbound action."""

import ipaddress
import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, StrictBool, field_validator

ReviewTool = Literal["http_headers", "pcap_summary"]
_DOCUMENTATION = tuple(ipaddress.ip_network(net) for net in (
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32", "3fff::/20",
))


def normalize_target(value: str) -> str:
    if not 1 <= len(value) <= 45 or "%" in value or not value.isascii():
        raise ValueError("Expected one literal address")
    address = ipaddress.ip_address(value)
    example = any(address in net for net in _DOCUMENTATION)
    if (address.is_multicast or address.is_loopback or address.is_link_local
            or address.is_unspecified or (not example and not address.is_global)):
        raise ValueError("Unsupported address range")
    if isinstance(address, ipaddress.IPv6Address) and (
        address.ipv4_mapped or address.sixtofour or address.teredo or address.is_reserved
        or address.is_site_local
    ):
        raise ValueError("Unsupported address family")
    return str(address)


class ScopeCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    target: str = Field(min_length=1, max_length=45)
    tools: list[ReviewTool] = Field(min_length=1, max_length=2)
    duration_minutes: int = Field(ge=1, le=1440)
    confirmed: StrictBool

    @field_validator("confirmed")
    @classmethod
    def require_confirmation(cls, value: bool) -> bool:
        if not value:
            raise ValueError("Confirmation required")
        return value

    @field_validator("target")
    @classmethod
    def validate_target(cls, value: str) -> str:
        return normalize_target(value)

    @field_validator("tools")
    @classmethod
    def unique_tools(cls, value: list[ReviewTool]) -> list[ReviewTool]:
        if len(value) != len(set(value)):
            raise ValueError("Duplicate review tool")
        return value


class ScopeResponse(BaseModel):
    id: uuid.UUID
    target: str | None
    tools: list[ReviewTool]
    confirmed_at: datetime
    expires_at: datetime
    revoked_at: datetime | None
    status: Literal["active", "expired", "revoked", "unavailable"]


class ScopePage(BaseModel):
    items: list[ScopeResponse]
    total: int
