"""Authentication endpoints (login, logout, session info, CSRF token)."""

from __future__ import annotations

import secrets
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.v1.write_access import get_write_context
from app.config import Settings
from app.core.crypto import (
    hash_password,
    needs_password_rehash,
    verify_password_constant_time,
)
from app.core.security import (
    LoginRateLimiter,
    derive_csrf_token,
    generate_session_token,
    hash_session_token,
)
from app.db.base import utc_now
from app.db.models import SessionRecord, User
from app.db.write import reserve_writer
from app.deps import (
    AuthContext,
    get_app_settings,
    get_auth_context,
    get_client_ip,
    get_db,
    get_login_rate_limiter,
)
from app.schemas.auth import CsrfResponse, LoginRequest, LoginResponse, UserResponse
from app.services.audit import log_audit

router = APIRouter(prefix="/auth", tags=["auth"])


@router.post("/login", response_model=LoginResponse)
def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
    rate_limiter: LoginRateLimiter = Depends(get_login_rate_limiter),
) -> LoginResponse:
    """Authenticate user with Argon2id and issue HttpOnly session cookie + CSRF token."""
    if not settings.auth_enabled:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Password login is disabled in local passwordless mode",
        )
    client_ip = get_client_ip(request)
    norm_username = payload.username.strip().lower()
    if rate_limiter.is_limited(client_ip, norm_username):
        log_audit(
            db,
            action="auth.login.rate_limited",
            target_type="user",
            target_id=norm_username,
            ip_address=client_ip,
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many failed login attempts; try again later",
        )

    by_name = func.lower(User.username) == norm_username
    credentials = db.execute(select(User.id, User.password_hash).where(by_name)).first()
    db.rollback()
    # QA-A-05: Execute equivalent Argon2id verification work unconditionally across nonexistent,
    # locked, inactive, and active accounts before branching so response timing cannot enumerate users.
    stored_hash = credentials.password_hash if credentials is not None else None
    password_verified = verify_password_constant_time(payload.password, stored_hash)
    replacement = None
    if password_verified and stored_hash is not None and needs_password_rehash(stored_hash):
        replacement = hash_password(payload.password)

    reserve_writer(db)
    user = db.scalar(select(User).where(by_name))
    if user is None or credentials is None or (
        user.id != credentials.id or user.password_hash != stored_hash
    ):
        # Do not authenticate or charge a failure to an account that changed
        # while the CPU work ran. Preserve the public invalid-login response.
        user = None
    now = utc_now()
    is_locked = bool(
        user is not None and user.locked_until is not None and user.locked_until > now
    )

    if is_locked:
        assert user is not None
        # Do not extend DB locked_until or failed_login_count while already locked.
        # Record the attempt in the in-memory limiter and return the same public 401 response
        # as an invalid/nonexistent account so persistent lockout cannot enumerate usernames.
        rate_limiter.record_failure(client_ip, norm_username)
        log_audit(
            db,
            action="auth.login.account_locked",
            actor_user_id=user.id,
            target_type="user",
            target_id=norm_username,
            ip_address=client_ip,
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
        )

    if user is not None:
        if user.locked_until is not None and user.locked_until <= now:
            user.failed_login_count = 0
            user.locked_until = None
        elif (
            user.failed_login_count > 0
            and user.updated_at is not None
            and (now - user.updated_at).total_seconds() >= settings.login_rate_limit_window_seconds
        ):
            user.failed_login_count = 0

    if user is None or not user.is_active or not password_verified:
        rate_limiter.record_failure(client_ip, norm_username)
        if user is not None:
            user.failed_login_count += 1
            if user.failed_login_count >= settings.login_rate_limit_attempts:
                user.locked_until = now + timedelta(seconds=settings.login_rate_limit_window_seconds)
        log_audit(
            db,
            action="auth.login.failed",
            actor_user_id=user.id if user else None,
            target_type="user",
            target_id=norm_username,
            ip_address=client_ip,
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
        )

    if replacement is not None:
        user.password_hash = replacement

    user.failed_login_count = 0
    user.locked_until = None
    user.last_login_at = now

    raw_token = generate_session_token()
    csrf_salt = secrets.token_hex(16)
    raw_ua = (request.headers.get("user-agent") or "").strip()
    if raw_ua.lower().startswith("[local-passwordless]"):
        raw_ua = f"client: {raw_ua}"
    sess = SessionRecord(
        user_id=user.id,
        token_hash=hash_session_token(raw_token),
        csrf_salt=csrf_salt,
        ip_address=client_ip,
        user_agent=raw_ua[:512],
        expires_at=now + timedelta(hours=settings.session_ttl_hours),
    )
    db.add(sess)
    db.flush()

    log_audit(
        db,
        action="auth.login.succeeded",
        actor_user_id=user.id,
        target_type="session",
        target_id=str(sess.id),
        ip_address=client_ip,
    )
    db.commit()
    rate_limiter.reset_for_user(client_ip, norm_username)

    response.set_cookie(
        key=settings.session_cookie_name,
        value=raw_token,
        httponly=True,
        samesite="strict",
        secure=settings.cookie_secure,
        path="/",
        max_age=settings.session_ttl_hours * 3600,
    )

    csrf_token = derive_csrf_token(str(sess.id), sess.csrf_salt, settings.secret_key)
    return LoginResponse(user=UserResponse.model_validate(user), csrf_token=csrf_token)


@router.post("/logout")
def logout(
    request: Request,
    response: Response,
    ctx: AuthContext = Depends(get_write_context),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> dict[str, object]:
    """Revoke current session and clear session cookie."""
    ctx.session.revoked_at = utc_now()
    log_audit(
        db,
        action="auth.logout",
        actor_user_id=ctx.user.id,
        target_type="session",
        target_id=str(ctx.session.id),
        ip_address=get_client_ip(request),
    )
    db.commit()
    response.delete_cookie(
        key=settings.session_cookie_name,
        httponly=True,
        samesite="strict",
        secure=settings.cookie_secure,
        path="/",
    )
    if not settings.auth_enabled:
        manager = getattr(request.app.state, "local_bootstrap_manager", None)
        if manager is not None:
            reconnect_cap = manager.issue_reconnect_capability(
                ttl_seconds=settings.local_reconnect_ttl_seconds
            )
            response.headers["Cache-Control"] = "no-store"
            return {"ok": True, "reconnect_capability": reconnect_cap}
    return {"ok": True}


@router.get("/me", response_model=UserResponse)
def me(ctx: AuthContext = Depends(get_auth_context)) -> UserResponse:
    """Return authenticated user profile."""
    return UserResponse.model_validate(ctx.user)


@router.get("/csrf", response_model=CsrfResponse)
def csrf(
    ctx: AuthContext = Depends(get_auth_context),
    settings: Settings = Depends(get_app_settings),
) -> CsrfResponse:
    """Return session-bound Synchronizer CSRF token."""
    token = derive_csrf_token(str(ctx.session.id), ctx.session.csrf_salt, settings.secret_key)
    return CsrfResponse(csrf_token=token)
