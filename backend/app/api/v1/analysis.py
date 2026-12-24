"""File analysis trigger and retrieval endpoints."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, selectinload

from app.api.v1.write_access import authorize_challenge_write
from app.config import Settings
from app.core.crypto import VaultCipher
from app.db.base import utc_now
from app.db.models import AnalysisRun, ChallengeFile, User
from app.deps import get_app_settings, get_current_user, get_db, get_vault_cipher
from app.schemas.analysis import AnalysisRunResponse
from app.services import analyzer as analyzer_service
from app.services.challenges import get_challenge_or_404
from app.uploads.storage import get_challenge_quota_lock, resolve_blob_path
from engines.flags import compile_safe_flag_regex, redact_flags_in_structure, redact_flags_in_text

router = APIRouter(prefix="/challenges/{challenge_id}/files/{file_id}", tags=["analysis"])


def _analysis_response(run: AnalysisRun, custom_regex: str | None) -> AnalysisRunResponse:
    """Recheck old results against the current rule without updating their stored evidence."""
    compiled = compile_safe_flag_regex(custom_regex)
    response = AnalysisRunResponse.model_validate(run)
    response.summary_json = redact_flags_in_structure(response.summary_json, compiled_custom=compiled)
    response.suggested_categories_json = redact_flags_in_structure(
        response.suggested_categories_json, compiled_custom=compiled,
    )
    for result in response.results:
        result.title = redact_flags_in_text(result.title, compiled_custom=compiled)
        result.payload_json = redact_flags_in_structure(result.payload_json, compiled_custom=compiled)
    return response


@router.post("/analyze", response_model=AnalysisRunResponse, status_code=status.HTTP_201_CREATED)
def trigger_analysis(
    request: Request,
    challenge_id: uuid.UUID,
    file_id: uuid.UUID,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
    cipher: VaultCipher = Depends(get_vault_cipher),
) -> AnalysisRunResponse:
    """Run deterministic file analysis on a challenge artifact."""
    ch = get_challenge_or_404(db, challenge_id, user)
    if ch.status == "archived":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Cannot analyze artifacts in an archived challenge; unarchive the challenge first",
        )
    cf = db.scalar(
        select(ChallengeFile).where(
            ChallengeFile.id == file_id, ChallengeFile.challenge_id == challenge_id
        )
    )
    if cf is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="File not found")

    actor_id = user.id
    storage_relpath = cf.storage_relpath
    original_filename = cf.original_filename
    flag_format_regex = ch.flag_format_regex

    try:
        blob_path = resolve_blob_path(settings.storage_dir, storage_relpath)
    except (ValueError, FileNotFoundError, OSError) as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Stored artifact unavailable",
        ) from exc

    # Release the initial read snapshot before heavy off-lock analysis.
    db.rollback()

    try:
        precomputed_report = analyzer_service.analyze_file_blob(
            blob_path,
            original_filename,
            flag_regex=flag_format_regex,
            workdir_base=settings.workdir_dir,
            run_external_tools=True,
        )
    except (ValueError, FileNotFoundError, OSError) as exc:
        cf_still = db.scalar(
            select(ChallengeFile.id).where(
                ChallengeFile.id == file_id, ChallengeFile.challenge_id == challenge_id
            )
        )
        db.rollback()
        if cf_still is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="File not found",
            ) from exc
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Stored artifact unavailable",
        ) from exc

    lock = get_challenge_quota_lock(challenge_id)
    with lock:
        user, ch_fresh = authorize_challenge_write(request, db, challenge_id, actor_id)
        if ch_fresh.flag_format_regex != flag_format_regex:
            db.rollback()
            raise HTTPException(status_code=409, detail="Challenge context changed, retry analysis")
        ch_fresh.updated_at = utc_now()
        cf_fresh = db.scalar(
            select(ChallengeFile).where(
                ChallengeFile.id == file_id, ChallengeFile.challenge_id == challenge_id
            )
        )
        if ch_fresh.status == "archived":
            db.rollback()
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Cannot analyze artifacts in an archived challenge; unarchive the challenge first",
            )
        if cf_fresh is None:
            db.rollback()
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="File not found")

        try:
            run = analyzer_service.run_file_analysis(
                db,
                settings=settings,
                cipher=cipher,
                challenge=ch_fresh,
                cf=cf_fresh,
                actor_user_id=user.id,
                precomputed_report=precomputed_report,
            )
            db.commit()
        except IntegrityError as exc:
            db.rollback()
            cf_after = db.scalar(
                select(ChallengeFile.id).where(
                    ChallengeFile.id == file_id, ChallengeFile.challenge_id == challenge_id
                )
            )
            db.rollback()
            if cf_after is None:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND, detail="File not found"
                ) from exc
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Concurrent artifact modification; retry analysis",
            ) from exc

        loaded = db.scalar(
            select(AnalysisRun)
            .options(selectinload(AnalysisRun.results))
            .where(AnalysisRun.id == run.id)
        )
        if loaded is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="File not found")
        return _analysis_response(loaded, ch_fresh.flag_format_regex)


@router.get("/analysis", response_model=AnalysisRunResponse)
def get_latest_analysis(
    challenge_id: uuid.UUID,
    file_id: uuid.UUID,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> AnalysisRunResponse:
    """Return latest analysis run and structured sections for a challenge file."""
    ch = get_challenge_or_404(db, challenge_id, user)
    run = db.scalar(
        select(AnalysisRun)
        .options(selectinload(AnalysisRun.results))
        .where(AnalysisRun.challenge_id == challenge_id, AnalysisRun.file_id == file_id)
        .order_by(AnalysisRun.created_at.desc(), AnalysisRun.id.desc())
    )
    if run is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="No analysis found for file")
    return _analysis_response(run, ch.flag_format_regex)
