"""Settings endpoints (never expose secret settings on read APIs)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, ConfigDict, SecretStr, field_validator
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.v1.write_access import require_write_admin
from app.core.crypto import VaultCipher
from app.db.base import utc_now
from app.db.models import AIProvider, Setting, User
from app.deps import get_client_ip, get_current_user, get_db, get_vault_cipher, require_admin
from app.schemas.auth import SettingItemResponse, SettingUpdateRequest
from app.services.audit import log_audit
from app.services.assistant_provider import mock_provider_ids
from app.services.assistant_providers_registry import (
    CONFIGURABLE_PROFILES,
    PROVIDER_CATALOG,
    validate_model_name,
    validate_provider_base_url,
)

router = APIRouter(prefix="/settings", tags=["settings"])


class ProviderCredentialUpdate(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    profile: str
    credential: SecretStr | None

    @field_validator("profile")
    @classmethod
    def known_profile(cls, value: str) -> str:
        if value not in mock_provider_ids:
            raise ValueError("Unknown mock provider")
        return value

    @field_validator("credential")
    @classmethod
    def bounded_credential(cls, value: SecretStr | None) -> SecretStr | None:
        if value is not None:
            raw = value.get_secret_value()
            if not (1 <= len(raw) <= 1024 and raw.isascii() and raw.isprintable() and " " not in raw):
                raise ValueError("Invalid credential")
        return value


class ProviderCredentialStatus(BaseModel):
    profile: str
    has_credential: bool


class ProviderProfileUpdate(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")

    profile: str
    is_enabled: bool
    model_name: str | None = None
    base_url: str | None = None
    api_key: SecretStr | None = None
    clear_api_key: bool = False
    acknowledge_retention_policy: bool = False

    @field_validator("profile")
    @classmethod
    def valid_profile(cls, value: str) -> str:
        if value not in CONFIGURABLE_PROFILES:
            raise ValueError("Unknown configurable provider profile")
        return value

    @field_validator("model_name")
    @classmethod
    def valid_model(cls, value: str | None) -> str | None:
        if value is not None:
            cleaned = value.strip()
            if not (1 <= len(cleaned) <= 128) or not all(
                ch.isalnum() or ch in "._:/-" for ch in cleaned
            ):
                raise ValueError("Invalid model name")
            return cleaned
        return None

    @field_validator("base_url")
    @classmethod
    def bounded_base_url(cls, value: str | None) -> str | None:
        if value is not None:
            cleaned = value.strip()
            if len(cleaned) > 256:
                raise ValueError("Base URL too long")
            return cleaned or None
        return None

    @field_validator("api_key")
    @classmethod
    def bounded_api_key(cls, value: SecretStr | None) -> SecretStr | None:
        if value is not None:
            raw = value.get_secret_value()
            if not (1 <= len(raw) <= 1024 and raw.isascii() and raw.isprintable() and " " not in raw):
                raise ValueError("Invalid API key")
        return value


class ProviderProfileStatus(BaseModel):
    profile: str
    label: str
    tier: str
    cost: str
    protocol: str
    requires_api_key: bool
    blocked_by_default: bool
    external_egress: bool
    privacy_disclosure: str
    is_enabled: bool
    model_name: str
    base_url: str | None
    has_api_key: bool
    retention_acknowledged: bool


def _check_credential_actor(request: Request, admin: User) -> None:
    if request.headers.get("X-Expected-Actor") != str(admin.id):
        raise HTTPException(409, "Assistant session changed")


@router.get("/assistant/providers")
def list_provider_credentials(
    request: Request, admin: User = Depends(require_admin), db: Session = Depends(get_db),
) -> list[ProviderCredentialStatus]:
    _check_credential_actor(request, admin)
    names = {f"Mock {profile}": profile for profile in mock_provider_ids}
    rows = db.scalars(select(AIProvider).where(AIProvider.name.in_(names))).all()
    configured = {
        row.name
        for row in rows
        if (
            row.api_key_encrypted is not None
            and row.provider_type == names.get(row.name)
            and not row.is_enabled
            and row.base_url is None
        )
    }
    return [ProviderCredentialStatus(profile=profile, has_credential=name in configured)
            for name, profile in names.items()]


@router.put("/assistant/providers")
def set_provider_credential(
    payload: ProviderCredentialUpdate, request: Request, admin: User = Depends(require_write_admin),
    db: Session = Depends(get_db), cipher: VaultCipher = Depends(get_vault_cipher),
) -> ProviderCredentialStatus:
    _check_credential_actor(request, admin)
    name = f"Mock {payload.profile}"
    now = utc_now()
    row = db.scalar(select(AIProvider).where(AIProvider.name == name).with_for_update())
    if row is not None and (
        row.provider_type != payload.profile or row.is_enabled or row.base_url is not None
    ):
        raise HTTPException(409, "Mock provider unavailable")
    if row is None and payload.credential is not None:
        row = AIProvider(
            name=name,
            provider_type=payload.profile,
            model_name="demo",
            api_key_encrypted=cipher.encrypt(payload.credential.get_secret_value()),
            is_enabled=False,
            updated_at=now,
        )
        db.add(row)
    elif row is not None:
        row.api_key_encrypted = (
            cipher.encrypt(payload.credential.get_secret_value()) if payload.credential is not None else None
        )
        row.updated_at = _next_monotonic_timestamp(row.updated_at, now)
    result = ProviderCredentialStatus(profile=payload.profile, has_credential=payload.credential is not None)
    log_audit(db, action="assistant.credential.updated", actor_user_id=admin.id,
              target_type="mock_provider", target_id=payload.profile,
              metadata={"has_credential": result.has_credential}, ip_address=get_client_ip(request))
    db.commit()
    return result


def _policy_key(profile: str) -> str:
    return f"assistant.profile_policy.{profile}"


def _as_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _next_monotonic_timestamp(prev: datetime | None, now: datetime) -> datetime:
    """Guarantee a strictly increasing UTC timestamp across equal/backward clock reads."""
    now_utc = _as_utc(now)
    if prev is None:
        return now_utc
    prev_utc = _as_utc(prev)
    if now_utc <= prev_utc:
        return prev_utc + timedelta(microseconds=1)
    return now_utc


def _next_policy_revision(policy_row: Setting | None) -> int:
    if policy_row is None or not isinstance(policy_row.value_json, dict):
        return 1
    raw_rev = policy_row.value_json.get("revision")
    if isinstance(raw_rev, int) and not isinstance(raw_rev, bool) and raw_rev >= 0:
        return raw_rev + 1
    return 1


def _build_profile_status(
    profile: str,
    row: AIProvider | None,
    policy_row: Setting | None,
) -> ProviderProfileStatus:
    spec = PROVIDER_CATALOG[profile]
    policy_json = policy_row.value_json if policy_row and isinstance(policy_row.value_json, dict) else {}
    retention_ack = bool(policy_json.get("retention_acknowledged", False))
    has_key = row is not None and row.api_key_encrypted is not None
    return ProviderProfileStatus(
        profile=profile,
        label=spec.label,
        tier=spec.tier,
        cost=spec.cost,
        protocol=spec.protocol,
        requires_api_key=spec.requires_api_key,
        blocked_by_default=spec.blocked_by_default,
        external_egress=spec.external_egress,
        privacy_disclosure=spec.privacy_disclosure,
        is_enabled=bool(row.is_enabled) if row is not None else False,
        model_name=row.model_name if row is not None else spec.default_model,
        base_url=row.base_url if row is not None else spec.default_base_url,
        has_api_key=has_key,
        retention_acknowledged=retention_ack,
    )


@router.get("/assistant/profiles")
def list_provider_profiles(
    request: Request,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> list[ProviderProfileStatus]:
    _check_credential_actor(request, admin)
    provider_names = [f"Profile {p}" for p in CONFIGURABLE_PROFILES]
    policy_keys = [_policy_key(p) for p in CONFIGURABLE_PROFILES]
    rows = {
        r.name: r
        for r in db.scalars(select(AIProvider).where(AIProvider.name.in_(provider_names))).all()
    }
    policies = {
        s.key: s
        for s in db.scalars(select(Setting).where(Setting.key.in_(policy_keys))).all()
    }
    return [
        _build_profile_status(
            profile,
            rows.get(f"Profile {profile}"),
            policies.get(_policy_key(profile)),
        )
        for profile in CONFIGURABLE_PROFILES
    ]


@router.put("/assistant/profiles", response_model=ProviderProfileStatus)
def configure_provider_profile(
    payload: ProviderProfileUpdate,
    request: Request,
    admin: User = Depends(require_write_admin),
    db: Session = Depends(get_db),
    cipher: VaultCipher = Depends(get_vault_cipher),
) -> ProviderProfileStatus:
    _check_credential_actor(request, admin)
    spec = PROVIDER_CATALOG[payload.profile]
    try:
        validated_base_url = validate_provider_base_url(payload.profile, payload.base_url)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=str(exc),
        ) from None

    if spec.blocked_by_default and payload.is_enabled and not payload.acknowledge_retention_policy:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Retention policy acknowledgment is required before enabling this provider",
        )

    name = f"Profile {payload.profile}"
    row = db.scalar(select(AIProvider).where(AIProvider.name == name).with_for_update())
    existing_enc = row.api_key_encrypted if row is not None else None
    if payload.clear_api_key:
        new_enc = None
    elif payload.api_key is not None:
        new_enc = cipher.encrypt(payload.api_key.get_secret_value())
    else:
        new_enc = existing_enc

    if spec.requires_api_key and payload.is_enabled and new_enc is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="An API key is required before enabling this provider",
        )

    model_name = payload.model_name or (
        row.model_name if row is not None else spec.default_model
    )
    try:
        model_name = validate_model_name(payload.profile, model_name)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=str(exc),
        ) from None
    now = utc_now()
    if row is None:
        row = AIProvider(
            name=name,
            provider_type=payload.profile,
            model_name=model_name,
            base_url=validated_base_url,
            api_key_encrypted=new_enc,
            is_enabled=payload.is_enabled,
            updated_at=now,
        )
        db.add(row)
    else:
        row.provider_type = payload.profile
        row.model_name = model_name
        row.base_url = validated_base_url
        row.api_key_encrypted = new_enc
        row.is_enabled = payload.is_enabled
        row.updated_at = _next_monotonic_timestamp(row.updated_at, now)

    pkey = _policy_key(payload.profile)
    policy_row = db.scalar(select(Setting).where(Setting.key == pkey).with_for_update())
    new_revision = _next_policy_revision(policy_row)
    policy_json = {
        "retention_acknowledged": bool(payload.acknowledge_retention_policy),
        "revision": new_revision,
    }
    if policy_row is None:
        policy_row = Setting(
            key=pkey,
            value_json=policy_json,
            is_secret=False,
            updated_by=admin.id,
            updated_at=now,
        )
        db.add(policy_row)
    else:
        policy_row.is_secret = False
        policy_row.value_encrypted = None
        policy_row.value_json = policy_json
        policy_row.updated_by = admin.id
        policy_row.updated_at = _next_monotonic_timestamp(policy_row.updated_at, now)

    db.flush()
    log_audit(
        db,
        action="assistant.profile.updated",
        actor_user_id=admin.id,
        target_type="ai_provider",
        target_id=payload.profile,
        metadata={
            "is_enabled": payload.is_enabled,
            "has_api_key": new_enc is not None,
            "retention_acknowledged": bool(payload.acknowledge_retention_policy),
        },
        ip_address=get_client_ip(request),
    )
    db.commit()
    db.refresh(row)
    db.refresh(policy_row)
    return _build_profile_status(payload.profile, row, policy_row)


_INTERNAL_SETTING_PREFIXES: tuple[str, ...] = ("crypto_recipe:", "assistant.")


@router.get("")
def list_settings(
    _: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    """Return non-secret application settings. Secret and internal-prefixed settings are omitted."""
    rows = db.scalars(
        select(Setting).where(Setting.is_secret.is_(False)).order_by(Setting.key.asc())
    ).all()
    items = [
        SettingItemResponse(
            key=row.key,
            value=row.value_json,
            is_secret=False,
            updated_at=row.updated_at,  # type: ignore[arg-type]
        )
        for row in rows
        if not row.key.startswith(_INTERNAL_SETTING_PREFIXES)
    ]
    return {"items": items}


@router.put("", response_model=SettingItemResponse)
def upsert_setting(
    payload: SettingUpdateRequest,
    request: Request,
    admin: User = Depends(require_write_admin),
    db: Session = Depends(get_db),
    cipher: VaultCipher = Depends(get_vault_cipher),
) -> SettingItemResponse:
    """Create or update a setting (secret values are encrypted via MultiFernet and never returned)."""
    if payload.key.startswith(_INTERNAL_SETTING_PREFIXES):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Reserved internal setting prefix cannot be modified via generic settings",
        )
    row = db.scalar(select(Setting).where(Setting.key == payload.key))
    if row is None:
        row = Setting(key=payload.key)
        db.add(row)

    row.is_secret = payload.is_secret
    row.updated_by = admin.id
    if payload.is_secret:
        if not isinstance(payload.value, str) or not payload.value.strip():
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="Secret setting value must be a non-empty string",
            )
        row.value_json = None
        row.value_encrypted = cipher.encrypt(payload.value)
    else:
        row.value_encrypted = None
        row.value_json = payload.value

    db.flush()
    log_audit(
        db,
        action="settings.updated",
        actor_user_id=admin.id,
        target_type="setting",
        target_id=payload.key,
        metadata={"key": payload.key, "is_secret": payload.is_secret},
        ip_address=get_client_ip(request),
    )
    db.commit()
    db.refresh(row)

    return SettingItemResponse(
        key=row.key,
        value="[REDACTED]" if row.is_secret else row.value_json,
        is_secret=row.is_secret,
        updated_at=row.updated_at,  # type: ignore[arg-type]
    )
