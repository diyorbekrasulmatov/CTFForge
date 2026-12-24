"""Recheck credentials and permissions within a short mutation transaction."""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from contextlib import contextmanager

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.db.models import Challenge, ChallengeFile, User
from app.db.write import reserve_writer
from app.deps import AuthContext, get_db, require_admin
from app.services.challenges import get_challenge_or_404
from app.services.write_access import (
    authorize_challenge_write as authorize_challenge_write,
    revalidate_actor as revalidate_actor,
)


def get_write_context(request: Request, db: Session = Depends(get_db)) -> AuthContext:
    reserve_writer(db)
    return revalidate_actor(request, db)


def get_write_user(ctx: AuthContext = Depends(get_write_context)) -> User:
    return ctx.user


def require_write_admin(user: User = Depends(get_write_user)) -> User:
    return require_admin(user)


@contextmanager
def audited_challenge_read(
    request: Request, db: Session, challenge_id: uuid.UUID, actor_id: uuid.UUID,
) -> Iterator[Challenge]:
    """End the preliminary read, then authorize and commit the disclosure audit together."""
    db.rollback()
    try:
        actor = get_write_context(request, db).user
        if actor.id != actor_id:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session changed")
        yield get_challenge_or_404(db, challenge_id, actor)
        db.commit()
    except Exception:
        db.rollback()
        raise


@contextmanager
def audited_file_read(
    request: Request, db: Session, file: ChallengeFile, actor_id: uuid.UUID,
) -> Iterator[tuple[Challenge, ChallengeFile]]:
    """Bind previously read bytes or a resolved path to the current file and masking policy."""
    challenge_id, file_id = file.challenge_id, file.id
    identity = file.storage_relpath, file.sha256, file.size_bytes
    with audited_challenge_read(request, db, challenge_id, actor_id) as challenge:
        current = db.get(ChallengeFile, file_id)
        if current is None or current.challenge_id != challenge_id:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="File not found",
                headers={"Cache-Control": "no-store"},
            )
        if (current.storage_relpath, current.sha256, current.size_bytes) != identity:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT, detail="File changed, retry the request",
                headers={"Cache-Control": "no-store"},
            )
        yield challenge, current
