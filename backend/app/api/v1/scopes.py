"""Admin records for offline review. No network job may consume these records."""

import uuid
from datetime import datetime, timedelta

from cryptography.fernet import InvalidToken
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.v1.write_access import require_write_admin
from app.core.crypto import VaultCipher
from app.db.base import utc_now
from app.db.models import ReviewScope, User
from app.deps import get_db, get_vault_cipher, require_admin
from app.schemas.scopes import ScopeCreateRequest, ScopePage, ScopeResponse, normalize_target
from app.services.audit import log_audit

router = APIRouter(prefix="/scopes", tags=["scopes"])


def _check_actor(request: Request, admin: User) -> None:
    # A CSRF refresh can cross a login in another tab. Keep the original UI actor.
    if request.headers.get("X-Expected-Actor") != str(admin.id):
        raise HTTPException(401, "Scope session changed")


def _present(row: ReviewScope, cipher: VaultCipher, now: datetime) -> ScopeResponse:
    # Bind ciphertext to this row and never pass arbitrary decrypted text to a client.
    prefix = f"scope/{row.id}/"
    target = None
    try:
        decoded = cipher.decrypt(row.target_encrypted)
        if decoded.startswith(prefix):
            target = normalize_target(decoded[len(prefix):])
    except (InvalidToken, ValueError):
        pass
    return ScopeResponse(
        id=row.id, target=target, tools=row.tools, confirmed_at=row.confirmed_at,
        expires_at=row.expires_at, revoked_at=row.revoked_at,
        status=("revoked" if row.revoked_at else "unavailable" if target is None
                else "expired" if row.expires_at <= now else "active"),
    )


@router.get("")
def list_scopes(
    request: Request,
    offset: int = Query(0, ge=0, le=2_147_483_647),
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
    cipher: VaultCipher = Depends(get_vault_cipher),
) -> ScopePage:
    _check_actor(request, admin)
    total = db.scalar(select(func.count()).select_from(ReviewScope)) or 0
    rows = db.scalars(select(ReviewScope).order_by(
        ReviewScope.confirmed_at.desc(), ReviewScope.id.desc(),
    ).offset(offset).limit(20))
    now = utc_now()
    return ScopePage(total=total, items=[_present(row, cipher, now) for row in rows])


@router.post("", status_code=201)
def create_scope(
    request: Request,
    payload: ScopeCreateRequest,
    admin: User = Depends(require_write_admin),
    db: Session = Depends(get_db),
    cipher: VaultCipher = Depends(get_vault_cipher),
) -> ScopeResponse:
    now = utc_now()
    _check_actor(request, admin)
    scope_id = uuid.uuid4()
    row = ReviewScope(
        id=scope_id, confirmed_by=admin.id, confirmed_at=now,
        expires_at=now + timedelta(minutes=payload.duration_minutes),
        target_encrypted=cipher.encrypt(f"scope/{scope_id}/{payload.target}"),
        tools=payload.tools,
    )
    db.add(row)
    log_audit(db, action="scope.confirmed", actor_user_id=admin.id,
              target_type="scope", target_id=str(scope_id))
    response = _present(row, cipher, now)
    db.commit()
    return response


@router.post("/{scope_id}/revoke")
def revoke_scope(
    request: Request,
    scope_id: uuid.UUID,
    admin: User = Depends(require_write_admin),
    db: Session = Depends(get_db),
    cipher: VaultCipher = Depends(get_vault_cipher),
) -> ScopeResponse:
    _check_actor(request, admin)
    row = db.get(ReviewScope, scope_id)
    if row is None:
        raise HTTPException(404, "Scope not found")
    now = utc_now()
    if row.revoked_at is None:
        row.revoked_at = now
        log_audit(db, action="scope.revoked", actor_user_id=admin.id,
                  target_type="scope", target_id=str(row.id))
    response = _present(row, cipher, now)
    db.commit()
    return response
