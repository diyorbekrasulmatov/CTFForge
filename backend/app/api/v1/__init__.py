"""API v1 router aggregation."""

from __future__ import annotations

from fastapi import APIRouter

from app.api.v1 import (
    analysis,
    assistant,
    audit,
    auth,
    challenges,
    crypto,
    findings,
    forensics,
    jobs,
    kb,
    scopes,
    settings,
    system,
    users,
)

api_router = APIRouter(prefix="/api/v1")
api_router.include_router(system.router)
api_router.include_router(auth.router)
api_router.include_router(users.router)
api_router.include_router(settings.router)
api_router.include_router(scopes.router)
api_router.include_router(audit.router)
api_router.include_router(challenges.router)
api_router.include_router(jobs.router)
api_router.include_router(analysis.router)
api_router.include_router(assistant.router)
api_router.include_router(findings.router)
api_router.include_router(crypto.router)
api_router.include_router(forensics.router)
api_router.include_router(kb.router)
