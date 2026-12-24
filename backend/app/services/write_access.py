"""Request reauthorization for both route handlers and deferred service writes."""

from __future__ import annotations

import uuid

from fastapi import HTTPException, Request, status
from sqlalchemy import update
from sqlalchemy.orm import Session

from app.db.models import Challenge, User
from app.deps import AuthContext, get_auth_context
from app.services.challenges import get_challenge_or_404


def revalidate_actor(request: Request, db: Session) -> AuthContext:
    """Use only after acquiring a writer and expiring the earlier read state."""
    # The request may retain an expired identity from an earlier read transaction.
    # Resolve the cookie again to recheck revocation, expiry and current role.
    request.state.auth_context = None
    return get_auth_context(request, db, request.app.state.settings)


def authorize_challenge_write(
    request: Request, db: Session, challenge_id: uuid.UUID, actor_id: uuid.UUID,
) -> tuple[User, Challenge]:
    """Reserve a writer under the challenge quota lock and recheck the entire session.

    Use a new session or end the preliminary read before waiting for the lock.
    No account, session or challenge read may precede the UPDATE in this transaction.
    """
    if db.in_transaction():
        raise RuntimeError("Challenge authorization requires a fresh writer transaction")
    try:
        db.execute(
            update(Challenge)
            .where(Challenge.id == challenge_id)
            .values(updated_at=Challenge.updated_at)
        )
        actor = revalidate_actor(request, db).user
        if actor.id != actor_id:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session changed")
        return actor, get_challenge_or_404(db, challenge_id, actor)
    except Exception:
        db.rollback()
        raise
