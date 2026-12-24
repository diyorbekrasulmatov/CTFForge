"""File analysis orchestration service persisting AnalysisRun, AnalysisResult, and candidate flags."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
import uuid

from typing import Any, Literal

from fastapi import HTTPException, Request
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from app.config import Settings
from app.core.crypto import VaultCipher, mask_flag
from app.db.session import queue_regex_refresh
from app.db.base import utc_now
from app.db.models import AnalysisResult, AnalysisRun, Challenge, ChallengeFile
from app.schemas.challenges import ChallengeFileResponse
from app.services.challenges import add_encrypted_flag
from app.services.timeline import record_timeline
from app.services.write_access import authorize_challenge_write
from app.uploads.storage import (
    get_challenge_quota_lock,
    redact_artifact_filename,
    resolve_blob_path,
)
from engines.file_analyzer import analyze_file_blob
from engines.flags import compile_safe_flag_regex, redact_flags_in_structure


def run_file_analysis(
    db: Session,
    *,
    settings: Settings,
    cipher: VaultCipher,
    challenge: Challenge,
    cf: ChallengeFile,
    actor_user_id: uuid.UUID | None = None,
    precomputed_report: dict[str, Any] | None = None,
) -> AnalysisRun:
    """Execute deterministic file analysis and persist redacted sections + encrypted flag candidates."""
    started = utc_now()
    queue_regex_refresh(db, challenge.id)
    compiled_custom = compile_safe_flag_regex(challenge.flag_format_regex)
    if precomputed_report is not None:
        report = precomputed_report
    else:
        blob_path = resolve_blob_path(settings.storage_dir, cf.storage_relpath)
        report = analyze_file_blob(
            blob_path,
            cf.original_filename,
            flag_regex=challenge.flag_format_regex,
            workdir_base=settings.workdir_dir,
            run_external_tools=True,
        )
    finished = utc_now()

    raw_flag_candidates = list(report["strings"]["iocs"]["flag_candidates"])
    redacted_report = redact_flags_in_structure(
        report, custom_regex=challenge.flag_format_regex, compiled_custom=compiled_custom
    )
    redacted_report["strings"]["iocs"]["flag_candidates"] = [
        mask_flag(cand) for cand in raw_flag_candidates
    ]

    notables: list[dict[str, str]] = redacted_report["notables"]
    suggestions: list[dict[str, object]] = redacted_report["suggestions"]

    summary = {
        "detected_kind": redacted_report["type_info"]["detected_kind"],
        "libmagic_mime": redacted_report["type_info"]["libmagic_mime"],
        "extension_mismatch": redacted_report["type_info"]["extension_mismatch"],
        "entropy_overall": redacted_report["entropy"]["overall"],
        "high_entropy": redacted_report["entropy"]["high_entropy"],
        "strings_extracted": redacted_report["strings"]["total_extracted"],
        "flag_candidate_count": len(raw_flag_candidates),
        "has_trailing_data": redacted_report["embedded"]["trailing_data"] is not None,
        "embedded_count": len(redacted_report["embedded"]["embedded_signatures"]),
        "archive_warnings": len(redacted_report["archive"]["warnings"]) if redacted_report["archive"] else 0,
    }

    run = AnalysisRun(
        challenge_id=challenge.id,
        file_id=cf.id,
        status="completed",
        summary_json=summary,
        suggested_categories_json=suggestions,
        notable_count=len(notables),
        started_at=started,
        finished_at=finished,
    )
    db.add(run)
    db.flush()

    sections: list[tuple[str, str, str, dict | list]] = [
        ("hashes", "info", "Cryptographic Hashes", redacted_report["hashes"]),
        (
            "magic",
            "warning" if redacted_report["type_info"]["extension_mismatch"] else "info",
            "File Type & Signature Inspection",
            redacted_report["type_info"],
        ),
        (
            "entropy",
            "notable" if redacted_report["entropy"]["high_entropy"] else "info",
            f"Shannon Entropy ({redacted_report['entropy']['overall']} bits/byte)",
            redacted_report["entropy"],
        ),
        ("strings", "info", "Extracted Strings & IOCs", redacted_report["strings"]),
        ("metadata", "info", "Metadata & Tool Headers", redacted_report["metadata"]),
        (
            "embedded",
            "notable"
            if (redacted_report["embedded"]["embedded_signatures"] or redacted_report["embedded"]["trailing_data"])
            else "info",
            "Embedded Signatures & Appended Data",
            redacted_report["embedded"],
        ),
    ]
    if redacted_report["archive"] is not None:
        arch = redacted_report["archive"]
        sections.append(
            (
                "archive",
                "warning" if arch.get("warnings") else "info",
                f"Archive Safety Report ({arch.get('entry_count', 0)} entries)",
                arch,
            )
        )
    if notables:
        has_warn = any(n.get("severity") == "warning" for n in notables)
        sections.append(
            (
                "notable",
                "warning" if has_warn else "notable",
                f"Notable Artifacts ({len(notables)})",
                notables,
            )
        )
    sections.append(
        (
            "suggestions",
            "info",
            "Deterministic Category Suggestions",
            suggestions,
        )
    )

    for section_name, severity, title, payload in sections:
        db.add(
            AnalysisResult(
                run_id=run.id,
                section=section_name,
                severity=severity,
                title=title,
                payload_json=payload,
            )
        )

    if notables:
        cf.is_notable = True

    new_candidates = 0
    for candidate_val in raw_flag_candidates:
        flag_row, created = add_encrypted_flag(
            db,
            cipher=cipher,
            challenge=challenge,
            raw_value=candidate_val,
            status_val="candidate",
            source_type="analyzer",
            source_ref_id=str(run.id),
            actor_user_id=actor_user_id,
        )
        if created:
            new_candidates += 1
            record_timeline(
                db,
                challenge_id=challenge.id,
                actor_user_id=actor_user_id,
                event_type="flag.candidate_detected",
                summary=f"Analyzer detected flag candidate ({flag_row.value_masked})",
                details={"flag_id": str(flag_row.id), "file_id": str(cf.id)},
            )

    record_timeline(
        db,
        challenge_id=challenge.id,
        actor_user_id=actor_user_id,
        event_type="analysis.completed",
        summary=f"Analyzed '{cf.original_filename}' ({summary['detected_kind']}, entropy={summary['entropy_overall']}, notables={len(notables)})",
        details={"run_id": str(run.id), "file_id": str(cf.id), "new_flag_candidates": new_candidates},
    )
    db.flush()
    return run


@dataclass(frozen=True)
class PostCommitAutoAnalysisOutcome:
    status: Literal[
        "analyzed",
        "skipped_archived",
        "skipped_no_report",
        "deleted",
        "conflict",
    ]
    challenge_file: ChallengeFileResponse | None = None
    flag_format_regex: str | None = None
    run_id: uuid.UUID | None = None


def persist_post_commit_auto_analysis_locked(
    *,
    request: Request,
    expected_regex: str | None,
    session_factory: sessionmaker[Session],
    settings: Settings,
    cipher: VaultCipher,
    challenge_id: uuid.UUID,
    file_id: uuid.UUID,
    actor_user_id: uuid.UUID,
    precomputed_report: dict[str, Any] | None,
    analysis_runner: Callable[..., AnalysisRun] = run_file_analysis,
) -> PostCommitAutoAnalysisOutcome:
    """Persist post-commit auto-analysis safely under challenge quota + SQLite RESERVED locks.

    Serializes against concurrent artifact deletion and challenge archiving so post-upload
    and post-promotion auto-analysis never trigger unhandled FK IntegrityError 500s,
    orphan AnalysisRuns, or post-archive challenge mutations (QA-D-02 / NEW-AUDIT-01).
    """
    lock = get_challenge_quota_lock(challenge_id)
    with lock:
        with session_factory() as an_db:
            # Publication has committed. Off-lock analysis cannot extend the
            # earlier authorization or reuse a superseded detection policy.
            try:
                _, ch_fresh = authorize_challenge_write(request, an_db, challenge_id, actor_user_id)
            except HTTPException as exc:
                if exc.status_code == 404:
                    return PostCommitAutoAnalysisOutcome(status="deleted")
                raise
            if ch_fresh.flag_format_regex != expected_regex:
                raise HTTPException(
                    status_code=409,
                    detail="Challenge settings changed after storage. Reload files and retry analysis.",
                )
            cf_fresh = an_db.scalar(
                select(ChallengeFile)
                .where(
                    ChallengeFile.id == file_id,
                    ChallengeFile.challenge_id == challenge_id,
                )
                .execution_options(populate_existing=True)
            )
            if cf_fresh is None:
                an_db.rollback()
                return PostCommitAutoAnalysisOutcome(status="deleted")

            existing_run_id = an_db.scalar(
                select(AnalysisRun.id)
                .where(
                    AnalysisRun.challenge_id == challenge_id,
                    AnalysisRun.file_id == file_id,
                )
                .limit(1)
            )

            if ch_fresh.status == "archived":
                cf_resp = ChallengeFileResponse.model_validate(cf_fresh).model_copy(
                    update={
                        "original_filename": redact_artifact_filename(
                            cf_fresh.original_filename,
                            custom_regex=ch_fresh.flag_format_regex,
                        ),
                        "has_analysis": existing_run_id is not None,
                    }
                )
                custom_rx = ch_fresh.flag_format_regex
                an_db.rollback()
                return PostCommitAutoAnalysisOutcome(
                    status="skipped_archived",
                    challenge_file=cf_resp,
                    flag_format_regex=custom_rx,
                )

            if precomputed_report is None:
                cf_resp = ChallengeFileResponse.model_validate(cf_fresh).model_copy(
                    update={
                        "original_filename": redact_artifact_filename(
                            cf_fresh.original_filename,
                            custom_regex=ch_fresh.flag_format_regex,
                        ),
                        "has_analysis": existing_run_id is not None,
                    }
                )
                custom_rx = ch_fresh.flag_format_regex
                an_db.rollback()
                return PostCommitAutoAnalysisOutcome(
                    status="skipped_no_report",
                    challenge_file=cf_resp,
                    flag_format_regex=custom_rx,
                )

            try:
                ch_fresh.updated_at = utc_now()
                run = analysis_runner(
                    an_db,
                    settings=settings,
                    cipher=cipher,
                    challenge=ch_fresh,
                    cf=cf_fresh,
                    actor_user_id=actor_user_id,
                    precomputed_report=precomputed_report,
                )
                an_db.commit()
                an_db.refresh(cf_fresh)
            except IntegrityError:
                an_db.rollback()
                cf_after = an_db.scalar(
                    select(ChallengeFile.id).where(
                        ChallengeFile.id == file_id,
                        ChallengeFile.challenge_id == challenge_id,
                    )
                )
                ch_after = an_db.scalar(
                    select(Challenge.id).where(Challenge.id == challenge_id)
                )
                an_db.rollback()
                if cf_after is None or ch_after is None:
                    return PostCommitAutoAnalysisOutcome(status="deleted")
                return PostCommitAutoAnalysisOutcome(status="conflict")

            cf_resp = ChallengeFileResponse.model_validate(cf_fresh).model_copy(
                update={
                    "original_filename": redact_artifact_filename(
                        cf_fresh.original_filename,
                        custom_regex=ch_fresh.flag_format_regex,
                    ),
                    "has_analysis": True,
                }
            )
            return PostCommitAutoAnalysisOutcome(
                status="analyzed",
                challenge_file=cf_resp,
                flag_format_regex=ch_fresh.flag_format_regex,
                run_id=run.id,
            )
