"""Start short read-modify-write transactions without SQLite WAL snapshot upgrades."""

from __future__ import annotations

from sqlalchemy import false, update
from sqlalchemy.orm import Session

from app.db.models import User


def reserve_writer(db: Session) -> None:
    """Require a fresh transaction, then take the SQLite writer before the first read.

    A zero-row Core UPDATE reserves the writer without touching rows, timestamps
    or ORM synchronization hooks. Callers own commit/rollback and must explicitly
    end any read transaction before entry. Never discard pending work here.
    """
    if db.in_transaction():
        raise RuntimeError("A fresh session transaction is required for a writer reservation")
    if db.get_bind().dialect.name == "sqlite":
        db.connection().execute(
            update(User.__table__).where(false()).values(updated_at=User.updated_at)
        )
