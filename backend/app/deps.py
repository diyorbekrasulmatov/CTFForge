"""FastAPI dependencies for database sessions, auth context, and security services."""

from __future__ import annotations

import hmac
from collections.abc import Generator
from dataclasses import dataclass

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import Settings
from app.core.crypto import VaultCipher
from app.core.security import LoginRateLimiter, hash_session_token
from app.db.base import utc_now
from app.db.models import SessionRecord, User


@dataclass(frozen=True)
class AuthContext:
    user: User
    session: SessionRecord


def get_app_settings(request: Request) -> Settings:
    return request.app.state.settings  # type: ignore[no-any-return]


def get_db(request: Request) -> Generator[Session, None, None]:
    session_factory = request.app.state.session_factory
    db = session_factory()
    try:
        yield db
    finally:
        db.close()


def get_vault_cipher(request: Request) -> VaultCipher:
    return request.app.state.vault_cipher  # type: ignore[no-any-return]


def get_login_rate_limiter(request: Request) -> LoginRateLimiter:
    return request.app.state.login_rate_limiter  # type: ignore[no-any-return]


def get_client_ip(request: Request) -> str:
    if request.client and request.client.host:
        return request.client.host
    return "127.0.0.1"


def session_lookup_hash(request: Request, raw_token: str) -> str:
    if request.app.state.settings.auth_enabled:
        return hash_session_token(raw_token)
    # A disjoint namespace also prevents replay into a normal password runtime.
    digest = hmac.digest(request.app.state.local_session_key, raw_token.encode(), "sha256").hex()
    return "L" + digest[1:]


def get_auth_context(
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> AuthContext:
    if not settings.auth_enabled:
        from app.local_operator import sole_operator
        sole_operator(db)
    cached: AuthContext | None = getattr(request.state, "auth_context", None)
    if cached is not None:
        if cached.session in db and cached.user in db:
            return cached
        sess = db.get(SessionRecord, cached.session.id)
        if (sess is None or sess.revoked_at is not None or sess.expires_at <= utc_now()
                or sess.user_id != cached.user.id):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or expired session",
            )
        user = db.get(User, sess.user_id)
        if user is None or not user.is_active:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Account is inactive or unavailable",
            )
        rebound = AuthContext(user=user, session=sess)
        request.state.auth_context = rebound
        return rebound

    raw_token = request.cookies.get(settings.session_cookie_name)
    if not raw_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
        )

    token_hash = session_lookup_hash(request, raw_token)
    sess = db.scalar(select(SessionRecord).where(SessionRecord.token_hash == token_hash))
    if sess is None or sess.revoked_at is not None or sess.expires_at <= utc_now():
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired session",
        )

    user = db.get(User, sess.user_id)
    if user is None or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Account is inactive or unavailable",
        )

    ctx = AuthContext(user=user, session=sess)
    request.state.auth_context = ctx
    return ctx


def get_current_user(ctx: AuthContext = Depends(get_auth_context)) -> User:
    return ctx.user


def require_admin(user: User = Depends(get_current_user)) -> User:
    if user.role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin role required",
        )
    return user
