"""Consent-bound, local assistant recommendations for human review."""

import hashlib
import json
import secrets
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.api.v1.write_access import get_write_context
from app.config import RunMode, Settings
from app.core.crypto import VaultCipher
from app.core.logging import scrub_sensitive_data
from app.db.base import utc_now
from app.db.models import (
    AIConsent, AIConversation, AIMessage, AIProposal, AIProvider, Challenge, ChallengeFile,
    Finding, Setting,
)
from app.deps import AuthContext, get_app_settings, get_auth_context, get_db, get_vault_cipher
from app.reports.generator import ReportProtectionError, ReportRedactor
from app.services import assistant_context, assistant_provider
from app.services.assistant_providers_registry import (
    CONFIGURABLE_PROFILES,
    PROVIDER_CATALOG,
    build_provider_dispatch_url,
    compute_effective_external_egress,
    validate_model_name,
    validate_provider_base_url,
)
from app.services.audit import log_audit
from app.services.challenges import get_challenge_or_404
from engines.flags import redact_flags_in_text

router = APIRouter(prefix="/challenges/{challenge_id}/assistant", tags=["assistant"])
_DEMO_ID = uuid.UUID("857ff449-92eb-48d1-9af5-6a602530a549")
Mode = Literal["explain", "investigate", "assist"]
Recommendation = Literal["review_headers", "review_metadata", "review_notes"]
MAX_USER_CONSENTS = 2048


class _StrictRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class PreviewRequest(_StrictRequest):
    mode: Mode


class SubmitRequest(_StrictRequest):
    token: str = Field(min_length=43, max_length=43, pattern=r"^[A-Za-z0-9_-]+$")
    digest: str = Field(min_length=64, max_length=64, pattern=r"^[0-9a-f]+$")
    confirmed: bool

    @field_validator("confirmed")
    @classmethod
    def require_confirmation(cls, value: bool) -> bool:
        if not value:
            raise ValueError("Confirmation required")
        return value


class ReviewRequest(_StrictRequest):
    approve: bool


class Preview(BaseModel):
    provider: Literal["demo"] = "demo"
    payload: str
    digest: str
    token: str
    expires_at: datetime


class Proposal(BaseModel):
    id: uuid.UUID
    recommendation: Recommendation
    status: Literal["pending", "approved", "rejected"]


class StructuredPreviewRequest(_StrictRequest):
    mode: Mode
    provider: str = Field(default="demo", min_length=1, max_length=32)
    question: str = Field(default="", max_length=400)

    @field_validator("provider")
    @classmethod
    def valid_provider(cls, value: str) -> str:
        if value not in PROVIDER_CATALOG:
            raise ValueError("Unknown assistant provider")
        return value


class StructuredReviewRequest(_StrictRequest):
    approve: bool
    create_finding: bool = False


class AssistantProviderOption(BaseModel):
    profile: str
    label: str
    tier: str
    cost: str
    model_name: str
    external_egress: bool
    privacy_disclosure: str


class StructuredPreview(BaseModel):
    provider: str
    provider_label: str
    model_name: str
    destination_endpoint: str
    destination_digest: str
    privacy_tier: str
    external_egress: bool
    privacy_disclosure: str
    payload: str
    digest: str
    token: str
    expires_at: datetime
    redacted_fields: int


class StructuredProposal(BaseModel):
    id: uuid.UUID
    provider: str
    recommendation: str
    summary: str
    explanation: str
    next_steps: list[str]
    evidence_refs: list[str]
    suggested_action: assistant_provider.StructuredSuggestedAction | None = None
    status: Literal["pending", "approved", "rejected"]
    created_finding_id: uuid.UUID | None = None


def _check_access(request: Request, db: Session, challenge_id: uuid.UUID, ctx: AuthContext) -> None:
    challenge = get_challenge_or_404(db, challenge_id, ctx.user)
    if request.headers.get("X-Expected-Actor") != str(ctx.user.id):
        raise HTTPException(409, "Assistant session changed")
    if challenge.archived_at is not None or challenge.status == "archived":
        raise HTTPException(409, "Challenge is archived")


def _canonical(fields: dict) -> bytes:
    return json.dumps(fields, sort_keys=True, separators=(",", ":")).encode("ascii")


def _digest(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _context(db: Session, challenge_id: uuid.UUID, mode: str) -> bytes:
    has_files, has_findings = db.execute(select(
        select(ChallengeFile.id).where(ChallengeFile.challenge_id == challenge_id).exists(),
        select(Finding.id).where(Finding.challenge_id == challenge_id).exists(),
    )).one()
    return _canonical({"mode": mode, "has_files": has_files, "has_findings": has_findings})


def _demo(db: Session, *, create: bool = False) -> None:
    demo = db.get(AIProvider, _DEMO_ID)
    if demo is None and create:
        db.add(AIProvider(id=_DEMO_ID, name="Local demo", provider_type="local_demo",
                          model_name="local_demo", is_enabled=True))
        db.flush()
        return
    if (demo is None or not demo.is_enabled or demo.provider_type != "local_demo"
            or demo.model_name != "local_demo" or demo.base_url is not None
            or demo.api_key_encrypted is not None):
        raise HTTPException(409, "Local demo unavailable")


@router.post("/preview")
def preview(
    request: Request, challenge_id: uuid.UUID, payload: PreviewRequest,
    ctx: AuthContext = Depends(get_write_context), db: Session = Depends(get_db),
) -> Preview:
    _check_access(request, db, challenge_id, ctx)
    _demo(db, create=True)
    body = _context(db, challenge_id, payload.mode)
    # Rotate an unused preview in place. Each consumed preview retains its own audit trail.
    consent = db.scalar(select(AIConsent).join(AIConversation).where(
        AIConsent.session_id == ctx.session.id, AIConsent.user_id == ctx.user.id,
        AIConsent.provider_id == _DEMO_ID, AIConversation.challenge_id == challenge_id,
        AIConversation.mode == payload.mode, AIConversation.title == "Assistant",
        AIConsent.consumed_at.is_(None),
    ))
    now = utc_now()
    if consent is None:
        at_limit = db.scalar(select(AIConsent.id).where(AIConsent.user_id == ctx.user.id)
                             .offset(MAX_USER_CONSENTS - 1).limit(1))
        if at_limit is not None:
            # Prune expired unconsumed previews (and their empty conversations) before enforcing the cap.
            expired_rows = db.execute(select(AIConsent.id, AIConsent.conversation_id).where(
                AIConsent.user_id == ctx.user.id,
                AIConsent.consumed_at.is_(None),
                AIConsent.expires_at <= now,
            )).all()
            if expired_rows:
                expired_ids = [row.id for row in expired_rows]
                expired_conv_ids = {row.conversation_id for row in expired_rows}
                db.execute(delete(AIConsent).where(AIConsent.id.in_(expired_ids)))
                db.execute(delete(AIConversation).where(
                    AIConversation.id.in_(expired_conv_ids),
                    ~select(AIMessage.id).where(AIMessage.conversation_id == AIConversation.id).exists(),
                    ~select(AIConsent.id).where(AIConsent.conversation_id == AIConversation.id).exists(),
                ))
                db.flush()
                at_limit = db.scalar(select(AIConsent.id).where(AIConsent.user_id == ctx.user.id)
                                     .offset(MAX_USER_CONSENTS - 1).limit(1))
        if at_limit is not None:
            raise HTTPException(429, "Assistant record limit reached")
        conversation = AIConversation(challenge_id=challenge_id, provider_id=_DEMO_ID,
                                      user_id=ctx.user.id, mode=payload.mode)
        db.add(conversation)
        db.flush()
        consent = AIConsent(conversation_id=conversation.id, session_id=ctx.session.id,
                            user_id=ctx.user.id, provider_id=_DEMO_ID)
        db.add(consent)
    token = secrets.token_urlsafe(32)
    consent.token_hash = _digest(token.encode("ascii"))
    consent.payload_sha256 = _digest(body)
    consent.manifest_json = {"bytes": len(body)}
    consent.created_at = now
    consent.expires_at = now + timedelta(minutes=5)
    response = Preview(payload=body.decode("ascii"), digest=consent.payload_sha256,
                       token=token, expires_at=consent.expires_at)
    db.commit()
    return response


@router.post("/submit")
def submit(
    request: Request, challenge_id: uuid.UUID, payload: SubmitRequest,
    ctx: AuthContext = Depends(get_write_context), db: Session = Depends(get_db),
) -> Proposal:
    _check_access(request, db, challenge_id, ctx)
    _demo(db)
    now = utc_now()
    row = db.execute(select(AIConsent, AIConversation).join(AIConversation).where(
        AIConsent.token_hash == _digest(payload.token.encode("ascii")),
        AIConsent.session_id == ctx.session.id, AIConsent.user_id == ctx.user.id,
        AIConsent.payload_sha256 == payload.digest, AIConsent.provider_id == _DEMO_ID,
        AIConsent.expires_at > now, AIConsent.consumed_at.is_(None),
        AIConversation.challenge_id == challenge_id, AIConversation.user_id == ctx.user.id,
        AIConversation.provider_id == _DEMO_ID,
    ).with_for_update()).one_or_none()
    if row is None:
        raise HTTPException(409, "Consent unavailable")
    consent, conversation = row
    body = _context(db, challenge_id, conversation.mode)
    if _digest(body) != payload.digest:
        raise HTTPException(409, "Context changed, preview again")
    # Make this authorization single-use even if the provider or result storage fails.
    identity = ctx.user.id, ctx.session.id
    conversation_id, mode = conversation.id, conversation.mode
    consent.consumed_at = now
    log_audit(db, action="assistant.consent_granted", actor_user_id=ctx.user.id,
              target_type="assistant_consent", target_id=str(consent.id))
    db.commit()
    try:
        action = assistant_provider.propose("demo", body)
        response = Proposal(id=uuid.uuid4(), recommendation=action, status="pending")
    except Exception:
        raise HTTPException(503, "Assistant recommendation unavailable") from None
    db.expire_all()
    current = get_write_context(request, db)
    if (current.user.id, current.session.id) != identity:
        raise HTTPException(401, "Assistant session changed")
    _check_access(request, db, challenge_id, current)
    _demo(db)
    if _context(db, challenge_id, mode) != body:
        raise HTTPException(409, "Context changed, preview again")
    message = AIMessage(conversation_id=conversation_id, role="assistant", content=action)
    db.add(message)
    db.flush()
    fields = {"recommendation": action}
    db.add(AIProposal(id=response.id, message_id=message.id, challenge_id=challenge_id,
                      proposal_type="recommendation", payload_json=fields,
                      payload_sha256=_digest(_canonical(fields)), status="pending"))
    db.commit()
    return response


def _proposals(challenge_id: uuid.UUID, ctx: AuthContext):
    return select(AIProposal).join(AIMessage).join(AIConversation).join(AIConsent).where(
        AIProposal.challenge_id == challenge_id,
        AIProposal.proposal_type == "recommendation",
        AIConversation.challenge_id == challenge_id, AIConversation.user_id == ctx.user.id,
        AIConversation.provider_id == _DEMO_ID, AIConsent.session_id == ctx.session.id,
        AIConsent.user_id == ctx.user.id, AIConsent.provider_id == _DEMO_ID,
        AIConsent.consumed_at.is_not(None),
    )


def _present(proposal: AIProposal) -> Proposal:
    fields = proposal.payload_json
    if (proposal.proposal_type != "recommendation" or not isinstance(fields, dict)
            or fields.keys() != {"recommendation"}
            or fields["recommendation"] not in ("review_headers", "review_metadata", "review_notes")
            or _digest(_canonical(fields)) != proposal.payload_sha256):
        raise HTTPException(409, "Proposal unavailable")
    return Proposal(id=proposal.id, recommendation=fields["recommendation"], status=proposal.status)


@router.get("/proposals")
def list_proposals(
    request: Request, challenge_id: uuid.UUID, offset: int = Query(0, ge=0, le=MAX_USER_CONSENTS),
    ctx: AuthContext = Depends(get_auth_context), db: Session = Depends(get_db),
) -> list[Proposal]:
    _check_access(request, db, challenge_id, ctx)
    rows = db.scalars(_proposals(challenge_id, ctx).order_by(
        AIProposal.created_at.desc(), AIProposal.id.desc()).offset(offset).limit(20))
    return [_present(row) for row in rows]


@router.post("/proposals/{proposal_id}/review")
def review(
    request: Request, challenge_id: uuid.UUID, proposal_id: uuid.UUID, payload: ReviewRequest,
    ctx: AuthContext = Depends(get_write_context), db: Session = Depends(get_db),
) -> Proposal:
    _check_access(request, db, challenge_id, ctx)
    proposal = db.scalar(_proposals(challenge_id, ctx).where(AIProposal.id == proposal_id).with_for_update())
    if proposal is None:
        raise HTTPException(404, "Proposal unavailable")
    if proposal.status != "pending":
        raise HTTPException(409, "Proposal already reviewed")
    previous = _present(proposal)
    response = Proposal(id=proposal.id, recommendation=previous.recommendation,
                        status="approved" if payload.approve else "rejected")
    proposal.status = response.status
    proposal.reviewed_at = utc_now()
    proposal.reviewed_by = ctx.user.id
    db.commit()
    return response


@dataclass(frozen=True)
class _ApprovedProviderSnapshot:
    provider_id: uuid.UUID
    provider_name: str
    protocol: str
    normalized_base_url: str | None
    dispatch_endpoint: str
    model_name: str
    timeout_seconds: int
    effective_privacy: dict[str, Any]
    profile_revision: str
    destination_digest: str


def _build_provider_snapshot(
    db: Session,
    row: AIProvider,
    provider_name: str,
) -> _ApprovedProviderSnapshot:
    spec = PROVIDER_CATALOG.get(provider_name)
    if spec is None:
        raise HTTPException(409, "Assistant provider unavailable")

    if provider_name == "demo":
        normalized_base_url: str | None = None
        validated_model = spec.default_model
        retention_acknowledged = False
        policy_updated_at: str | None = None
        policy_revision = 0
    else:
        try:
            normalized_base_url = validate_provider_base_url(provider_name, row.base_url)
            validated_model = validate_model_name(provider_name, row.model_name)
        except ValueError:
            raise HTTPException(409, "Assistant provider unavailable") from None
        policy_row = db.scalar(
            select(Setting).where(Setting.key == f"assistant.profile_policy.{provider_name}")
        )
        retention_acknowledged = (
            bool(policy_row.value_json.get("retention_acknowledged", False))
            if policy_row is not None and isinstance(policy_row.value_json, dict)
            else False
        )
        if spec.blocked_by_default and not retention_acknowledged:
            raise HTTPException(409, "Assistant provider unavailable")
        policy_updated_at = (
            policy_row.updated_at.isoformat()
            if policy_row is not None and policy_row.updated_at is not None
            else None
        )
        raw_pol_rev = (
            policy_row.value_json.get("revision")
            if policy_row is not None and isinstance(policy_row.value_json, dict)
            else None
        )
        policy_revision = (
            raw_pol_rev
            if isinstance(raw_rev := raw_pol_rev, int) and not isinstance(raw_rev, bool) and raw_rev >= 0
            else 0
        )

    dispatch_endpoint = build_provider_dispatch_url(
        provider_name, normalized_base_url, validated_model
    )
    effective_egress = compute_effective_external_egress(provider_name, normalized_base_url)
    effective_privacy: dict[str, Any] = {
        "tier": spec.tier,
        "external_egress": effective_egress,
        "blocked_by_default": spec.blocked_by_default,
        "retention_acknowledged": retention_acknowledged,
        "openai_store": False if provider_name == "openai" else None,
        "openrouter_zdr": True if provider_name == "openrouter" else None,
        "openrouter_data_collection": "deny" if provider_name == "openrouter" else None,
        "privacy_disclosure": spec.privacy_disclosure,
    }
    profile_revision = _digest(
        _canonical(
            {
                "provider_id": str(row.id),
                "updated_at": row.updated_at.isoformat() if row.updated_at is not None else None,
                "policy_updated_at": policy_updated_at,
                "policy_revision": policy_revision,
                "api_key_sha256": _digest(row.api_key_encrypted.encode("utf-8"))
                if row.api_key_encrypted
                else None,
                "timeout_seconds": int(row.timeout_seconds),
                "is_enabled": bool(row.is_enabled),
            }
        )
    )
    destination_digest = _digest(
        _canonical(
            {
                "provider_id": str(row.id),
                "provider_name": provider_name,
                "protocol": spec.protocol,
                "normalized_base_url": normalized_base_url,
                "dispatch_endpoint": dispatch_endpoint,
                "model_name": validated_model,
                "effective_privacy": effective_privacy,
                "profile_revision": profile_revision,
            }
        )
    )
    return _ApprovedProviderSnapshot(
        provider_id=row.id,
        provider_name=provider_name,
        protocol=spec.protocol,
        normalized_base_url=normalized_base_url,
        dispatch_endpoint=dispatch_endpoint,
        model_name=validated_model,
        timeout_seconds=int(row.timeout_seconds),
        effective_privacy=effective_privacy,
        profile_revision=profile_revision,
        destination_digest=destination_digest,
    )


def _is_profile_usable(
    db: Session,
    profile: str,
    row: AIProvider | None,
) -> bool:
    if profile == "demo":
        return True
    spec = PROVIDER_CATALOG.get(profile)
    if spec is None or row is None or not row.is_enabled or row.provider_type != profile:
        return False
    if spec.requires_api_key and not row.api_key_encrypted:
        return False
    if spec.blocked_by_default:
        policy = db.scalar(
            select(Setting).where(Setting.key == f"assistant.profile_policy.{profile}")
        )
        ack = (
            bool(policy.value_json.get("retention_acknowledged", False))
            if policy is not None and isinstance(policy.value_json, dict)
            else False
        )
        if not ack:
            return False
    try:
        validate_provider_base_url(profile, row.base_url)
    except ValueError:
        return False
    return True


def _resolve_structured_provider(
    db: Session,
    provider_id: str,
    *,
    create_demo: bool = False,
) -> tuple[AIProvider, str]:
    if provider_id == "demo":
        _demo(db, create=create_demo)
        demo = db.get(AIProvider, _DEMO_ID)
        assert demo is not None
        return demo, "demo"
    if provider_id not in CONFIGURABLE_PROFILES:
        raise HTTPException(409, "Assistant provider unavailable")
    row = db.scalar(select(AIProvider).where(AIProvider.name == f"Profile {provider_id}"))
    if not _is_profile_usable(db, provider_id, row):
        raise HTTPException(409, "Assistant provider unavailable")
    assert row is not None
    return row, provider_id


def _structured_present(proposal: AIProposal) -> StructuredProposal:
    fields = proposal.payload_json
    if proposal.proposal_type != "structured_advice" or not isinstance(fields, dict):
        raise HTTPException(409, "Proposal unavailable")
    advice_dict = fields.get("advice")
    prov = fields.get("provider")
    if not isinstance(advice_dict, dict) or not isinstance(prov, str):
        raise HTTPException(409, "Proposal unavailable")
    if _digest(_canonical(fields)) != proposal.payload_sha256:
        raise HTTPException(409, "Proposal unavailable")
    advice = assistant_provider.StructuredAdvice.model_validate(advice_dict)
    raw_finding_id = fields.get("created_finding_id")
    finding_uuid = uuid.UUID(raw_finding_id) if isinstance(raw_finding_id, str) else None
    return StructuredProposal(
        id=proposal.id,
        provider=prov,
        recommendation=advice.recommendation,
        summary=advice.summary,
        explanation=advice.explanation,
        next_steps=advice.next_steps,
        evidence_refs=advice.evidence_refs,
        suggested_action=advice.suggested_action,
        status=proposal.status,  # type: ignore[arg-type]
        created_finding_id=finding_uuid,
    )


@router.get("/providers")
def list_challenge_providers(
    request: Request,
    challenge_id: uuid.UUID,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> list[AssistantProviderOption]:
    _check_access(request, db, challenge_id, ctx)
    demo_spec = PROVIDER_CATALOG["demo"]
    options: list[AssistantProviderOption] = [
        AssistantProviderOption(
            profile="demo",
            label=demo_spec.label,
            tier=demo_spec.tier,
            cost=demo_spec.cost,
            model_name=demo_spec.default_model,
            external_egress=demo_spec.external_egress,
            privacy_disclosure=demo_spec.privacy_disclosure,
        )
    ]
    names = [f"Profile {p}" for p in CONFIGURABLE_PROFILES]
    rows = {
        r.name: r
        for r in db.scalars(select(AIProvider).where(AIProvider.name.in_(names))).all()
    }
    for profile in CONFIGURABLE_PROFILES:
        row = rows.get(f"Profile {profile}")
        if _is_profile_usable(db, profile, row):
            assert row is not None
            spec = PROVIDER_CATALOG[profile]
            options.append(
                AssistantProviderOption(
                    profile=profile,
                    label=spec.label,
                    tier=spec.tier,
                    cost=spec.cost,
                    model_name=row.model_name,
                    external_egress=spec.external_egress,
                    privacy_disclosure=spec.privacy_disclosure,
                )
            )
    return options


@router.post("/structured/preview", response_model=StructuredPreview)
def structured_preview(
    request: Request,
    challenge_id: uuid.UUID,
    payload: StructuredPreviewRequest,
    ctx: AuthContext = Depends(get_write_context),
    db: Session = Depends(get_db),
    cipher: VaultCipher = Depends(get_vault_cipher),
) -> StructuredPreview:
    _check_access(request, db, challenge_id, ctx)
    challenge = db.get(Challenge, challenge_id)
    assert challenge is not None
    provider_row, provider_name = _resolve_structured_provider(
        db, payload.provider, create_demo=True
    )
    spec = PROVIDER_CATALOG[provider_name]
    snap = _build_provider_snapshot(db, provider_row, provider_name)
    try:
        body, meta = assistant_context.build_structured_context(
            db, challenge, mode=payload.mode, question=payload.question, cipher=cipher
        )
    except ReportProtectionError:
        raise HTTPException(409, "Challenge context protection unavailable") from None

    decoded_ctx = json.loads(body.decode("ascii"))
    question_safe = str(decoded_ctx.get("question") or "")

    consent = db.scalar(
        select(AIConsent)
        .join(AIConversation)
        .where(
            AIConsent.session_id == ctx.session.id,
            AIConsent.user_id == ctx.user.id,
            AIConsent.provider_id == provider_row.id,
            AIConversation.challenge_id == challenge_id,
            AIConversation.mode == payload.mode,
            AIConversation.title == "Structured Assistant",
            AIConsent.consumed_at.is_(None),
        )
    )
    now = utc_now()
    if consent is None:
        at_limit = db.scalar(
            select(AIConsent.id)
            .where(AIConsent.user_id == ctx.user.id)
            .offset(MAX_USER_CONSENTS - 1)
            .limit(1)
        )
        if at_limit is not None:
            expired_rows = db.execute(
                select(AIConsent.id, AIConsent.conversation_id).where(
                    AIConsent.user_id == ctx.user.id,
                    AIConsent.consumed_at.is_(None),
                    AIConsent.expires_at <= now,
                )
            ).all()
            if expired_rows:
                expired_ids = [r.id for r in expired_rows]
                expired_conv_ids = {r.conversation_id for r in expired_rows}
                db.execute(delete(AIConsent).where(AIConsent.id.in_(expired_ids)))
                db.execute(
                    delete(AIConversation).where(
                        AIConversation.id.in_(expired_conv_ids),
                        ~select(AIMessage.id)
                        .where(AIMessage.conversation_id == AIConversation.id)
                        .exists(),
                        ~select(AIConsent.id)
                        .where(AIConsent.conversation_id == AIConversation.id)
                        .exists(),
                    )
                )
                db.flush()
                at_limit = db.scalar(
                    select(AIConsent.id)
                    .where(AIConsent.user_id == ctx.user.id)
                    .offset(MAX_USER_CONSENTS - 1)
                    .limit(1)
                )
        if at_limit is not None:
            raise HTTPException(429, "Assistant record limit reached")
        conversation = AIConversation(
            challenge_id=challenge_id,
            provider_id=provider_row.id,
            user_id=ctx.user.id,
            mode=payload.mode,
            title="Structured Assistant",
        )
        db.add(conversation)
        db.flush()
        consent = AIConsent(
            conversation_id=conversation.id,
            session_id=ctx.session.id,
            user_id=ctx.user.id,
            provider_id=provider_row.id,
        )
        db.add(consent)

    token = secrets.token_urlsafe(32)
    consent.token_hash = _digest(token.encode("ascii"))
    consent.payload_sha256 = _digest(body)
    consent.manifest_json = {
        "schema_version": 2,
        "provider": provider_name,
        "provider_id": str(snap.provider_id),
        "protocol": snap.protocol,
        "normalized_base_url": snap.normalized_base_url,
        "destination_endpoint": snap.dispatch_endpoint,
        "model_name": snap.model_name,
        "effective_privacy": snap.effective_privacy,
        "profile_revision": snap.profile_revision,
        "destination_digest": snap.destination_digest,
        "privacy_tier": spec.tier,
        "external_egress": snap.effective_privacy["external_egress"],
        "question": question_safe,
        "redacted_fields": meta["redacted_fields"],
        "bytes": len(body),
    }
    consent.created_at = now
    consent.expires_at = now + timedelta(minutes=5)
    response = StructuredPreview(
        provider=provider_name,
        provider_label=spec.label,
        model_name=snap.model_name,
        destination_endpoint=snap.dispatch_endpoint,
        destination_digest=snap.destination_digest,
        privacy_tier=spec.tier,
        external_egress=bool(snap.effective_privacy["external_egress"]),
        privacy_disclosure=spec.privacy_disclosure,
        payload=body.decode("ascii"),
        digest=consent.payload_sha256,
        token=token,
        expires_at=consent.expires_at,
        redacted_fields=meta["redacted_fields"],
    )
    db.commit()
    return response


@router.post("/structured/submit", response_model=StructuredProposal)
def structured_submit(
    request: Request,
    challenge_id: uuid.UUID,
    payload: SubmitRequest,
    ctx: AuthContext = Depends(get_write_context),
    db: Session = Depends(get_db),
    cipher: VaultCipher = Depends(get_vault_cipher),
    settings: Settings = Depends(get_app_settings),
) -> StructuredProposal:
    """Validate actor/session/consent in one writer tx, release lock before I/O, then reauthorize.

    Authorization linearization point: the single writer transaction opened by
    ``Depends(get_write_context)`` (``reserve_writer`` -> ``revalidate_actor`` -> explicit session
    liveness check -> ``_check_access`` -> consent/snapshot check -> ``consumed_at`` & audit commit).
    Per ADR-0002, the writer lock is released at ``db.commit()`` before external network I/O; any
    session revocation committed after that commit while the HTTP call is in flight cannot abort the
    already-sent request, so post-call ``get_write_context`` blocks persistence and returns 401/409.
    """
    now = utc_now()
    if (
        ctx.session.revoked_at is not None
        or ctx.session.expires_at <= now
        or not ctx.user.is_active
    ):
        raise HTTPException(401, "Invalid or expired session")
    _check_access(request, db, challenge_id, ctx)
    challenge = db.get(Challenge, challenge_id)
    assert challenge is not None
    row = db.execute(
        select(AIConsent, AIConversation, AIProvider)
        .join(AIConversation, AIConsent.conversation_id == AIConversation.id)
        .join(AIProvider, AIConsent.provider_id == AIProvider.id)
        .where(
            AIConsent.token_hash == _digest(payload.token.encode("ascii")),
            AIConsent.session_id == ctx.session.id,
            AIConsent.user_id == ctx.user.id,
            AIConsent.payload_sha256 == payload.digest,
            AIConsent.expires_at > now,
            AIConsent.consumed_at.is_(None),
            AIConversation.challenge_id == challenge_id,
            AIConversation.user_id == ctx.user.id,
        )
        .with_for_update()
    ).one_or_none()
    if row is None:
        raise HTTPException(409, "Consent unavailable")
    consent, conversation, provider_row = row
    manifest = consent.manifest_json if isinstance(consent.manifest_json, dict) else {}
    if manifest.get("schema_version") != 2 or not manifest.get("destination_digest"):
        raise HTTPException(409, "Consent unavailable")

    provider_name = str(manifest.get("provider") or "")
    resolved_row, resolved_name = _resolve_structured_provider(db, provider_name)
    if resolved_row.id != provider_row.id:
        raise HTTPException(409, "Assistant provider unavailable")

    live_snap = _build_provider_snapshot(db, resolved_row, resolved_name)
    if (
        manifest.get("destination_digest") != live_snap.destination_digest
        or manifest.get("destination_endpoint") != live_snap.dispatch_endpoint
        or manifest.get("normalized_base_url") != live_snap.normalized_base_url
        or manifest.get("model_name") != live_snap.model_name
        or manifest.get("effective_privacy") != live_snap.effective_privacy
        or manifest.get("profile_revision") != live_snap.profile_revision
    ):
        db.rollback()
        raise HTTPException(409, "Assistant provider configuration changed, preview again")

    question_safe = str(manifest.get("question") or "")
    try:
        body, meta = assistant_context.build_structured_context(
            db, challenge, mode=conversation.mode, question=question_safe, cipher=cipher
        )
    except ReportProtectionError:
        raise HTTPException(409, "Challenge context protection unavailable") from None
    if _digest(body) != payload.digest:
        raise HTTPException(409, "Context changed, preview again")

    decrypted_key: str | None = None
    if resolved_name != "demo" and resolved_row.api_key_encrypted:
        decrypted_key = cipher.decrypt(resolved_row.api_key_encrypted)
    frozen_model = live_snap.model_name
    frozen_base_url = live_snap.normalized_base_url
    frozen_endpoint = live_snap.dispatch_endpoint
    frozen_timeout = live_snap.timeout_seconds
    frozen_digest = live_snap.destination_digest
    custom_regex = challenge.flag_format_regex

    # ADR-0002: Commit single-use consent consumption and release writer lock before external call.
    identity = (ctx.user.id, ctx.session.id)
    conversation_id, mode = conversation.id, conversation.mode
    provider_uuid = resolved_row.id
    consent.consumed_at = now
    log_audit(
        db,
        action="assistant.consent_granted",
        actor_user_id=ctx.user.id,
        target_type="assistant_consent",
        target_id=str(consent.id),
        metadata={
            "provider": resolved_name,
            "model_name": frozen_model,
            "destination_endpoint": frozen_endpoint,
            "destination_digest": frozen_digest,
            "schema_version": 2,
        },
    )
    db.commit()

    transport = getattr(request.app.state, "assistant_mock_transport", None)
    try:
        advice = assistant_provider.generate_structured_advice(
            resolved_name,
            body,
            model_name=frozen_model,
            base_url=frozen_base_url,
            expected_endpoint=frozen_endpoint,
            api_key=decrypted_key,
            timeout_seconds=frozen_timeout,
            allow_live_http=(settings.run_mode != RunMode.TEST),
            transport=transport,
            custom_regex=custom_regex,
        )
    except Exception:
        raise HTTPException(503, "Assistant recommendation unavailable") from None
    finally:
        decrypted_key = None

    db.expire_all()
    current = get_write_context(request, db)
    if (current.user.id, current.session.id) != identity:
        raise HTTPException(401, "Assistant session changed")
    _check_access(request, db, challenge_id, current)
    post_row, _ = _resolve_structured_provider(db, resolved_name)
    post_snap = _build_provider_snapshot(db, post_row, resolved_name)
    if post_row.id != provider_uuid or post_snap.destination_digest != frozen_digest:
        raise HTTPException(409, "Assistant provider configuration changed, preview again")
    fresh_challenge = db.get(Challenge, challenge_id)
    assert fresh_challenge is not None
    try:
        fresh_body, _ = assistant_context.build_structured_context(
            db, fresh_challenge, mode=mode, question=question_safe, cipher=cipher
        )
    except ReportProtectionError:
        raise HTTPException(409, "Challenge context protection unavailable") from None
    if fresh_body != body:
        raise HTTPException(409, "Context changed, preview again")

    message = AIMessage(
        conversation_id=conversation_id,
        role="assistant",
        content=f"structured:{advice.recommendation}"[:256],
        redaction_summary_json=meta,
    )
    db.add(message)
    db.flush()
    proposal_id = uuid.uuid4()
    fields: dict[str, object] = {
        "provider": resolved_name,
        "advice": advice.model_dump(mode="json"),
    }
    db.add(
        AIProposal(
            id=proposal_id,
            message_id=message.id,
            challenge_id=challenge_id,
            proposal_type="structured_advice",
            payload_json=fields,
            payload_sha256=_digest(_canonical(fields)),
            status="pending",
        )
    )
    db.commit()
    return StructuredProposal(
        id=proposal_id,
        provider=resolved_name,
        recommendation=advice.recommendation,
        summary=advice.summary,
        explanation=advice.explanation,
        next_steps=advice.next_steps,
        evidence_refs=advice.evidence_refs,
        suggested_action=advice.suggested_action,
        status="pending",
        created_finding_id=None,
    )


def _structured_proposals_query(challenge_id: uuid.UUID, ctx: AuthContext):
    return (
        select(AIProposal)
        .join(AIMessage)
        .join(AIConversation)
        .join(AIConsent)
        .where(
            AIProposal.challenge_id == challenge_id,
            AIProposal.proposal_type == "structured_advice",
            AIConversation.challenge_id == challenge_id,
            AIConversation.user_id == ctx.user.id,
            AIConsent.session_id == ctx.session.id,
            AIConsent.user_id == ctx.user.id,
            AIConsent.consumed_at.is_not(None),
        )
    )


@router.get("/structured/proposals", response_model=list[StructuredProposal])
def list_structured_proposals(
    request: Request,
    challenge_id: uuid.UUID,
    offset: int = Query(0, ge=0, le=MAX_USER_CONSENTS),
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> list[StructuredProposal]:
    _check_access(request, db, challenge_id, ctx)
    rows = db.scalars(
        _structured_proposals_query(challenge_id, ctx)
        .order_by(AIProposal.created_at.desc(), AIProposal.id.desc())
        .offset(offset)
        .limit(20)
    )
    return [_structured_present(row) for row in rows]


@router.post("/structured/proposals/{proposal_id}/review", response_model=StructuredProposal)
def review_structured_proposal(
    request: Request,
    challenge_id: uuid.UUID,
    proposal_id: uuid.UUID,
    payload: StructuredReviewRequest,
    ctx: AuthContext = Depends(get_write_context),
    db: Session = Depends(get_db),
    cipher: VaultCipher = Depends(get_vault_cipher),
) -> StructuredProposal:
    _check_access(request, db, challenge_id, ctx)
    if payload.create_finding and not payload.approve:
        raise HTTPException(400, "Cannot create finding when rejecting proposal")
    proposal = db.scalar(
        _structured_proposals_query(challenge_id, ctx)
        .where(AIProposal.id == proposal_id)
        .with_for_update()
    )
    if proposal is None:
        raise HTTPException(404, "Proposal unavailable")
    if proposal.status != "pending":
        raise HTTPException(409, "Proposal already reviewed")
    previous = _structured_present(proposal)

    created_finding_id: uuid.UUID | None = None
    if payload.approve and payload.create_finding:
        challenge = db.get(Challenge, challenge_id)
        assert challenge is not None
        try:
            redactor = ReportRedactor(db, challenge, cipher)
        except ReportProtectionError:
            raise HTTPException(409, "Challenge context protection unavailable") from None

        raw_title = (
            previous.suggested_action.title
            if previous.suggested_action and previous.suggested_action.title
            else previous.summary
        )
        safe_title = str(scrub_sensitive_data(redactor.redact(raw_title))).strip()[:190] or "AI Triage Finding"
        body_parts = [previous.explanation]
        if previous.next_steps:
            body_parts.append("Next steps:\n" + "\n".join(f"- {s}" for s in previous.next_steps))
        raw_content = "\n\n".join(body_parts)
        safe_content = str(scrub_sensitive_data(redactor.redact(raw_content))).strip()[:8000]
        severity = (
            previous.suggested_action.severity
            if previous.suggested_action and previous.suggested_action.severity
            else "info"
        )
        finding = Finding(
            challenge_id=challenge_id,
            created_by=ctx.user.id,
            title=safe_title,
            category=challenge.category or "other",
            severity=severity,
            confidence="hypothesis",
            content=safe_content,
            evidence_json={"source": "structured_assistant", "proposal_id": str(proposal.id)},
        )
        db.add(finding)
        db.flush()
        created_finding_id = finding.id
        log_audit(
            db,
            action="finding.created",
            actor_user_id=ctx.user.id,
            target_type="finding",
            target_id=str(finding.id),
            metadata={"challenge_id": str(challenge_id), "source": "structured_assistant"},
        )
        updated_fields = dict(proposal.payload_json)
        updated_fields["created_finding_id"] = str(created_finding_id)
        proposal.payload_json = updated_fields
        proposal.payload_sha256 = _digest(_canonical(updated_fields))

    next_status: Literal["approved", "rejected"] = "approved" if payload.approve else "rejected"
    proposal.status = next_status
    proposal.reviewed_at = utc_now()
    proposal.reviewed_by = ctx.user.id
    log_audit(
        db,
        action="assistant.proposal.reviewed",
        actor_user_id=ctx.user.id,
        target_type="assistant_proposal",
        target_id=str(proposal.id),
        metadata={"status": next_status, "created_finding_id": str(created_finding_id) if created_finding_id else None},
    )
    db.commit()
    return StructuredProposal(
        id=previous.id,
        provider=previous.provider,
        recommendation=previous.recommendation,
        summary=previous.summary,
        explanation=previous.explanation,
        next_steps=previous.next_steps,
        evidence_refs=previous.evidence_refs,
        suggested_action=previous.suggested_action,
        status=next_status,
        created_finding_id=created_finding_id,
    )
