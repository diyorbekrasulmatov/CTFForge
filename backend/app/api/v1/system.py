"""System and health endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.config import Settings
from app.deps import get_app_settings, get_db

router = APIRouter(tags=["system"])


@router.get("/health")
def health(
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> dict[str, object]:
    """Liveness and database connectivity check."""
    db.execute(text("SELECT 1"))
    return {
        "status": "ok",
        "auth_enabled": settings.auth_enabled,
        "local_operator": not settings.auth_enabled,
        "service": "ctfforge",
        "run_mode": settings.run_mode.value,
        "job_backend": settings.job_backend.value,
    }
