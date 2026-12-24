"""Admin-only user management endpoints (no public registration)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.v1.write_access import get_write_context
from app.config import Settings
from app.core.crypto import hash_password
from app.db.models import User
from app.deps import get_app_settings, get_client_ip, get_db, require_admin
from app.schemas.auth import UserCreateRequest, UserResponse
from app.services.audit import log_audit

router = APIRouter(prefix="/users", tags=["users"])


@router.get("")
def list_users(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    _: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    """List users (admin only)."""
    total = db.scalar(select(func.count()).select_from(User)) or 0
    rows = db.scalars(
        select(User).order_by(User.created_at.desc(), User.id.desc()).offset(offset).limit(limit)
    ).all()
    return {
        "items": [UserResponse.model_validate(u) for u in rows],
        "meta": {"total": total, "limit": limit, "offset": offset},
    }


@router.post("", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
def create_user(
    payload: UserCreateRequest,
    request: Request,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> UserResponse:
    """Provision a new user account (admin only)."""
    if not settings.auth_enabled:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Multi-user management is disabled in single-user local passwordless mode",
        )
    norm_username = payload.username.strip().lower()
    db.rollback()
    hashed = hash_password(payload.password)
    admin = require_admin(get_write_context(request, db).user)
    if db.scalar(select(User).where(func.lower(User.username) == norm_username)) is not None:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Username already exists")
    if (
        payload.email is not None
        and db.scalar(select(User).where(func.lower(User.email) == payload.email)) is not None
    ):
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Email already exists")

    user = User(
        username=payload.username.strip(),
        email=payload.email,
        password_hash=hashed,
        role=payload.role,
        is_active=True,
    )
    try:
        db.add(user)
        db.flush()
        log_audit(
            db,
            action="user.created",
            actor_user_id=admin.id,
            target_type="user",
            target_id=str(user.id),
            metadata={"username": user.username, "role": user.role},
            ip_address=get_client_ip(request),
        )
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Username or email already exists",
        ) from exc
    db.refresh(user)
    return UserResponse.model_validate(user)
