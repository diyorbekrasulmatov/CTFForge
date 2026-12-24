"""Short-lived DB session orchestration, audit/timeline logging, flag vaulting, and child blob promotion."""

from __future__ import annotations

import os
import secrets
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from fastapi import HTTPException, Request, status
from sqlalchemy import func, select, update
from sqlalchemy.orm import Session, sessionmaker

from app.config import Settings
from app.core.crypto import VaultCipher
from app.db.base import utc_now
from app.db.models import Challenge, ChallengeFile
from app.db.write import reserve_writer
from app.deps import get_auth_context, get_client_ip
from app.services import analyzer as analyzer_service
from app.services.audit import log_audit
from app.services.challenges import add_encrypted_flag, get_challenge_or_404
from app.services.timeline import record_timeline
from app.uploads.storage import (
    StagedUpload,
    _ensure_owner_dir,
    blob_publish_lock,
    cleanup_unreferenced_blob_in_lock,
    get_challenge_quota_lock,
    publish_staged_blob_locked,
    redact_artifact_filename,
    resolve_blob_path,
)
from engines.file_analyzer import analyze_file_blob
from engines.flags import mask_flag_for_challenge

# Aggregate cooperative budget for eager post-promotion child analysis (per HTTP request). Children beyond the
# budget stay persisted and can be analyzed on demand via the existing explicit analyze endpoint.
CHILD_ANALYSIS_BUDGET_SECONDS = 2.0
CHILD_ANALYSIS_MAX_CHILDREN = 8
CHILD_ANALYSIS_MAX_AGGREGATE_BYTES = 16 * 1024 * 1024
CHILD_ANALYSIS_MAX_CHILD_BYTES = 4 * 1024 * 1024


@dataclass(frozen=True)
class ForensicsTargetContext:
    actor_user_id: uuid.UUID
    client_ip: str
    challenge_id: uuid.UUID
    challenge_status: str
    flag_format_regex: str | None
    file_id: uuid.UUID
    parent_file_id: uuid.UUID | None
    is_extracted_child: bool
    original_filename: str
    file_size_bytes: int
    blob_path: Path


@dataclass(frozen=True)
class PendingChildBlob:
    archive_entry: str
    sanitized_filename: str
    scrubbed_bytes: bytes
    sha256: str
    md5: str
    sha1: str
    detected_mime: str
    magic_description: str
    redacted_flag_spans: int
    is_nested_archive: bool = False


def resolve_forensics_target(
    request: Request,
    *,
    challenge_id: uuid.UUID,
    file_id: uuid.UUID,
    require_unarchived_for_mutation: bool = False,
) -> ForensicsTargetContext:
    """Authenticate, enforce RBAC + cross-challenge IDOR checks, and close the DB session immediately."""
    settings: Settings = request.app.state.settings
    session_factory: sessionmaker[Session] = request.app.state.session_factory
    client_ip = get_client_ip(request)

    with session_factory() as db:
        ctx = get_auth_context(request, db, settings)
        ch = get_challenge_or_404(db, challenge_id, ctx.user)
        if require_unarchived_for_mutation and ch.status == "archived":
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Cannot extract or promote child artifacts into an archived challenge; unarchive the challenge first",
            )
        cf = db.scalar(
            select(ChallengeFile).where(
                ChallengeFile.id == file_id,
                ChallengeFile.challenge_id == ch.id,
            )
        )
        if cf is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Target file not found in challenge",
                headers={"Cache-Control": "no-store"},
            )
        if require_unarchived_for_mutation and (
            cf.is_extracted_child or cf.parent_file_id is not None
        ):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=(
                    "Maximum child artifact promotion depth (1) reached; inspecting this extracted "
                    "child artifact is allowed, but extracting or carving grandchildren is prohibited"
                ),
                headers={"Cache-Control": "no-store"},
            )
        try:
            blob_path = resolve_blob_path(settings.storage_dir, cf.storage_relpath)
        except (ValueError, FileNotFoundError) as exc:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Stored artifact unavailable",
                headers={"Cache-Control": "no-store"},
            ) from exc

        return ForensicsTargetContext(
            actor_user_id=ctx.user.id,
            client_ip=client_ip,
            challenge_id=ch.id,
            challenge_status=ch.status,
            flag_format_regex=ch.flag_format_regex,
            file_id=cf.id,
            parent_file_id=cf.parent_file_id,
            is_extracted_child=bool(cf.is_extracted_child),
            original_filename=redact_artifact_filename(
                cf.original_filename, custom_regex=ch.flag_format_regex
            ),
            file_size_bytes=cf.size_bytes,
            blob_path=blob_path,
        )


def _recheck_forensics_target(
    request: Request, db: Session, target: ForensicsTargetContext
) -> Challenge:
    """Reauthorize in the new writer session before persisting inspection results."""
    actor = get_auth_context(request, db, request.app.state.settings).user
    challenge = get_challenge_or_404(db, target.challenge_id, actor)
    if actor.id != target.actor_user_id or challenge.flag_format_regex != target.flag_format_regex:
        raise HTTPException(status_code=409, detail="Challenge context changed, retry inspection")
    return challenge


def record_forensics_inspection(
    request: Request,
    *,
    target: ForensicsTargetContext,
    action: str,
    summary: str,
    metadata: dict[str, Any] | None = None,
    raw_flag_candidates: list[str] | None = None,
) -> list[str]:
    """Persist timeline + audit events (even when 0 flags/files are found) and vault any discovered flags."""
    settings: Settings = request.app.state.settings
    session_factory: sessionmaker[Session] = request.app.state.session_factory
    cipher: VaultCipher = request.app.state.vault_cipher

    candidates = [c.strip() for c in (raw_flag_candidates or []) if c and c.strip()]
    masked_list: list[str] = []
    seen_masked: set[str] = set()

    with session_factory() as db:
        reserve_writer(db)
        ch = _recheck_forensics_target(request, db, target)
        source = db.get(ChallengeFile, target.file_id)
        if source is None or source.challenge_id != ch.id:
            raise HTTPException(status_code=404, detail="Target file not found in challenge")

        new_flags = 0
        for raw_val in candidates[:50]:
            flag_row, created = add_encrypted_flag(
                db,
                cipher=cipher,
                challenge=ch,
                raw_value=raw_val,
                status_val="candidate",
                source_type="lab",
                source_ref_id=str(target.file_id),
                actor_user_id=target.actor_user_id,
            )
            # Deduplication can return a mask created under an older rule.
            masked = mask_flag_for_challenge(raw_val, custom_regex=ch.flag_format_regex)
            if masked not in seen_masked:
                seen_masked.add(masked)
                masked_list.append(masked)
            if created:
                new_flags += 1
                record_timeline(
                    db,
                    challenge_id=ch.id,
                    actor_user_id=target.actor_user_id,
                    event_type="flag.candidate_detected",
                    summary=f"Forensics Lab ({action}) detected flag candidate ({masked})",
                    details={"flag_id": str(flag_row.id), "file_id": str(target.file_id), "action": action},
                )

        merged_meta = dict(metadata or {})
        merged_meta["file_id"] = str(target.file_id)
        merged_meta["detected_flag_candidates"] = len(masked_list)
        merged_meta["newly_vaulted_flags"] = new_flags

        record_timeline(
            db,
            challenge_id=ch.id,
            actor_user_id=target.actor_user_id,
            event_type=action,
            summary=summary,
            details=merged_meta,
        )
        log_audit(
            db,
            action=action,
            actor_user_id=target.actor_user_id,
            target_type="challenge_file",
            target_id=str(target.file_id),
            metadata={"challenge_id": str(ch.id), **merged_meta},
            ip_address=target.client_ip,
        )
        db.commit()

    return masked_list


def promote_scrubbed_children_to_challenge(
    request: Request,
    *,
    target: ForensicsTargetContext,
    children: list[PendingChildBlob],
    action: str,
    summary_prefix: str,
    raw_flag_candidates: list[str] | None = None,
) -> tuple[list[dict[str, Any]], int, list[str]]:
    """Atomically promote already flag-scrubbed child buffers into ChallengeFile rows under the 200 MB quota."""
    settings: Settings = request.app.state.settings
    session_factory: sessionmaker[Session] = request.app.state.session_factory
    cipher: VaultCipher = request.app.state.vault_cipher

    if target.is_extracted_child or target.parent_file_id is not None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                "Maximum child artifact promotion depth (1) reached; inspecting this extracted "
                "child artifact is allowed, but promoting grandchildren is prohibited"
            ),
            headers={"Cache-Control": "no-store"},
        )

    if not children:
        masked = record_forensics_inspection(
            request,
            target=target,
            action=action,
            summary=f"{summary_prefix}: 0 child files promoted",
            metadata={"promoted_count": 0},
            raw_flag_candidates=raw_flag_candidates,
        )
        with session_factory() as db:
            used = (
                db.scalar(
                    select(func.coalesce(func.sum(ChallengeFile.size_bytes), 0)).where(
                        ChallengeFile.challenge_id == target.challenge_id
                    )
                )
                or 0
            )
        return [], max(0, settings.max_challenge_size_bytes - int(used)), masked

    if len(children) > 32:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot promote more than 32 child artifacts in one operation",
        )

    batch_bytes = sum(len(c.scrubbed_bytes) for c in children)
    if batch_bytes > 64 * 1024 * 1024:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail="Aggregate child extraction exceeds 64 MiB limit",
        )

    tmp_dir = settings.storage_dir / ".tmp"
    _ensure_owner_dir(tmp_dir)
    staged_items: list[tuple[PendingChildBlob, StagedUpload]] = []

    try:
        for child in children:
            if len(child.scrubbed_bytes) == 0 or len(child.scrubbed_bytes) > min(16 * 1024 * 1024, settings.max_file_size_bytes):
                raise HTTPException(
                    status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                    detail="Child artifact size is empty or exceeds 16 MiB per-entry limit",
                )
            tmp_path = tmp_dir / f"f6b_{secrets.token_hex(16)}.part"
            fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                try:
                    os.fchmod(fd, 0o600)
                except OSError:
                    pass
                with os.fdopen(fd, "wb") as out:
                    out.write(child.scrubbed_bytes)
            except Exception:
                tmp_path.unlink(missing_ok=True)
                raise

            staged_items.append(
                (
                    child,
                    StagedUpload(
                        original_filename=child.sanitized_filename,
                        sha256=child.sha256,
                        md5=child.md5,
                        sha1=child.sha1,
                        size_bytes=len(child.scrubbed_bytes),
                        detected_mime=child.detected_mime,
                        magic_description=child.magic_description,
                        storage_relpath=f"{child.sha256[:2]}/{child.sha256}",
                        tmp_path=tmp_path,
                    ),
                )
            )

        promoted_records: list[dict[str, Any]] = []
        created_cf_ids: list[tuple[uuid.UUID, str, str]] = []
        masked_flags: list[str] = []
        seen_masked: set[str] = set()

        lock = get_challenge_quota_lock(target.challenge_id)
        with lock:
            with session_factory() as quota_db:
                # Acquire SQLite RESERVED write lock BEFORE reading Challenge/ChallengeFile state
                # (canonical quota_lock -> SQLite RESERVED order: FINAL-AUDIT-05).
                updated = quota_db.execute(
                    update(Challenge)
                    .where(Challenge.id == target.challenge_id)
                    .values(updated_at=Challenge.updated_at)
                )
                if updated.rowcount == 0:
                    quota_db.rollback()
                    raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Challenge not found")
                ch_row = _recheck_forensics_target(request, quota_db, target)
                if ch_row.status == "archived":
                    quota_db.rollback()
                    raise HTTPException(
                        status_code=status.HTTP_409_CONFLICT,
                        detail="Cannot extract or promote child artifacts into an archived challenge; unarchive the challenge first",
                        headers={"Cache-Control": "no-store"},
                    )
                parent_cf = quota_db.scalar(
                    select(ChallengeFile)
                    .where(
                        ChallengeFile.id == target.file_id,
                        ChallengeFile.challenge_id == target.challenge_id,
                    )
                    .execution_options(populate_existing=True)
                )
                if parent_cf is None:
                    quota_db.rollback()
                    raise HTTPException(
                        status_code=status.HTTP_404_NOT_FOUND,
                        detail="Target file not found in challenge",
                        headers={"Cache-Control": "no-store"},
                    )
                if parent_cf.is_extracted_child or parent_cf.parent_file_id is not None:
                    quota_db.rollback()
                    raise HTTPException(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        detail="Maximum child artifact promotion depth (1) reached; promoting grandchildren is prohibited",
                        headers={"Cache-Control": "no-store"},
                    )
                ch_row.updated_at = utc_now()
                # QA-H-01: idempotent promotion keyed on (challenge_id, parent_file_id, sha256, original_filename).
                # Already-promoted children are reused (no new ChallengeFile row, no extra quota consumption).
                existing_children: dict[tuple[str, str], ChallengeFile] = {
                    (row.sha256, row.original_filename): row
                    for row in quota_db.scalars(
                        select(ChallengeFile)
                        .where(
                            ChallengeFile.challenge_id == target.challenge_id,
                            ChallengeFile.parent_file_id == target.file_id,
                            ChallengeFile.is_extracted_child.is_(True),
                        )
                        .order_by(ChallengeFile.created_at.asc(), ChallengeFile.id.asc())
                    ).all()
                }
                seen_batch_keys: set[tuple[str, str]] = set()
                new_batch_bytes = 0
                for _child, _staged in staged_items:
                    _key = (_staged.sha256, _staged.original_filename)
                    if _key in existing_children or _key in seen_batch_keys:
                        continue
                    seen_batch_keys.add(_key)
                    new_batch_bytes += _staged.size_bytes
                current_bytes = (
                    quota_db.scalar(
                        select(func.coalesce(func.sum(ChallengeFile.size_bytes), 0)).where(
                            ChallengeFile.challenge_id == target.challenge_id
                        )
                    )
                    or 0
                )
                if int(current_bytes) + new_batch_bytes > settings.max_challenge_size_bytes:
                    quota_db.rollback()
                    raise HTTPException(
                        status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                        detail=f"Challenge storage quota ({settings.max_challenge_size_bytes} bytes) exceeded",
                    )

                if ch_row.status == "new":
                    ch_row.status = "investigating"

                for raw_val in [c.strip() for c in (raw_flag_candidates or []) if c and c.strip()][:50]:
                    fl_row, fl_created = add_encrypted_flag(
                        quota_db,
                        cipher=cipher,
                        challenge=ch_row,
                        raw_value=raw_val,
                        status_val="candidate",
                        source_type="lab",
                        source_ref_id=str(target.file_id),
                        actor_user_id=target.actor_user_id,
                    )
                    m_str = mask_flag_for_challenge(raw_val, custom_regex=ch_row.flag_format_regex)
                    if m_str not in seen_masked:
                        seen_masked.add(m_str)
                        masked_flags.append(m_str)
                    if fl_created:
                        record_timeline(
                            quota_db,
                            challenge_id=ch_row.id,
                            actor_user_id=target.actor_user_id,
                            event_type="flag.candidate_detected",
                            summary=f"Forensics Lab ({action}) detected flag candidate ({m_str})",
                            details={"flag_id": str(fl_row.id), "parent_file_id": str(target.file_id)},
                        )

                newly_created_relpaths: list[str] = []
                promoted_by_key: dict[tuple[str, str], uuid.UUID] = {
                    key: row.id for key, row in existing_children.items()
                }
                reused_count = 0
                with blob_publish_lock(settings.storage_dir):
                    try:
                        for child, staged in staged_items:
                            dup_key = (staged.sha256, staged.original_filename)
                            if dup_key in promoted_by_key:
                                reused_count += 1
                                promoted_records.append(
                                    {
                                        "source_entry": child.archive_entry,
                                        "challenge_file_id": str(promoted_by_key[dup_key]),
                                        "parent_file_id": str(target.file_id),
                                        "sanitized_filename": staged.original_filename,
                                        "size_bytes": staged.size_bytes,
                                        "sha256": staged.sha256,
                                        "detected_mime": staged.detected_mime,
                                        "redacted_flag_spans": child.redacted_flag_spans,
                                        "is_nested_archive": child.is_nested_archive,
                                        "already_promoted": True,
                                    }
                                )
                                continue
                            stored, created_new = publish_staged_blob_locked(staged, settings.storage_dir)
                            if created_new:
                                newly_created_relpaths.append(stored.storage_relpath)
                            cf = ChallengeFile(
                                challenge_id=target.challenge_id,
                                parent_file_id=target.file_id,
                                original_filename=stored.original_filename,
                                sha256=stored.sha256,
                                md5=stored.md5,
                                sha1=stored.sha1,
                                size_bytes=stored.size_bytes,
                                detected_mime=stored.detected_mime,
                                magic_description=stored.magic_description,
                                storage_relpath=stored.storage_relpath,
                                is_extracted_child=True,
                                uploaded_by=target.actor_user_id,
                            )
                            quota_db.add(cf)
                            quota_db.flush()
                            promoted_by_key[dup_key] = cf.id
                            created_cf_ids.append((cf.id, stored.storage_relpath, stored.original_filename))
                            promoted_records.append(
                                {
                                    "source_entry": child.archive_entry,
                                    "challenge_file_id": str(cf.id),
                                    "parent_file_id": str(target.file_id),
                                    "sanitized_filename": stored.original_filename,
                                    "size_bytes": stored.size_bytes,
                                    "sha256": stored.sha256,
                                    "detected_mime": stored.detected_mime,
                                    "redacted_flag_spans": child.redacted_flag_spans,
                                    "is_nested_archive": child.is_nested_archive,
                                }
                            )

                        remaining_quota = max(
                            0, settings.max_challenge_size_bytes - (int(current_bytes) + new_batch_bytes)
                        )
                        record_timeline(
                            quota_db,
                            challenge_id=target.challenge_id,
                            actor_user_id=target.actor_user_id,
                            event_type=action,
                            summary=f"{summary_prefix}: promoted {len(created_cf_ids)} child artifact(s) ({new_batch_bytes} B)",
                            details={
                                "parent_file_id": str(target.file_id),
                                "promoted_count": len(created_cf_ids),
                                "reused_count": reused_count,
                                "total_bytes": new_batch_bytes,
                            },
                        )
                        log_audit(
                            quota_db,
                            action=action,
                            actor_user_id=target.actor_user_id,
                            target_type="challenge_file",
                            target_id=str(target.file_id),
                            metadata={
                                "challenge_id": str(target.challenge_id),
                                "promoted_count": len(created_cf_ids),
                                "reused_count": reused_count,
                                "total_bytes": new_batch_bytes,
                            },
                            ip_address=target.client_ip,
                        )
                        quota_db.commit()
                    except Exception:
                        quota_db.rollback()
                        for relp in newly_created_relpaths:
                            cleanup_unreferenced_blob_in_lock(quota_db, settings.storage_dir, relp)
                        raise
    finally:
        for _child, staged in staged_items:
            staged.tmp_path.unlink(missing_ok=True)

    # Bounded, cooperative post-promotion auto-analysis (P6B-AUDIT-08). Every promoted child stays persisted
    # and available for explicit on-demand ``POST .../files/{id}/analyze``; only the *eager* analysis is capped.
    analysis_deadline = time.monotonic() + CHILD_ANALYSIS_BUDGET_SECONDS
    attempted_count = 0
    analyzed_count = 0
    analyzed_bytes = 0
    analysis_budget_spent = False
    analyzed_ids: set[str] = set()
    child_size_by_id = {rec["challenge_file_id"]: int(rec["size_bytes"]) for rec in promoted_records}

    for cf_id, relp, orig_name in created_cf_ids:
        child_size = child_size_by_id.get(str(cf_id), 0)
        if analysis_budget_spent:
            break
        if time.monotonic() >= analysis_deadline:
            analysis_budget_spent = True
            break
        if (
            attempted_count >= CHILD_ANALYSIS_MAX_CHILDREN
            or analyzed_bytes >= CHILD_ANALYSIS_MAX_AGGREGATE_BYTES
        ):
            analysis_budget_spent = True
            break
        if child_size > CHILD_ANALYSIS_MAX_CHILD_BYTES:
            continue  # too costly for eager analysis; remains available on demand
        if analyzed_bytes + child_size > CHILD_ANALYSIS_MAX_AGGREGATE_BYTES:
            analysis_budget_spent = True
            break

        # Charge workload before starting analysis so failing/corrupt blobs also consume the aggregate budget.
        attempted_count += 1
        analyzed_bytes += child_size
        try:
            child_blob = resolve_blob_path(settings.storage_dir, relp)
            precomputed = analyze_file_blob(
                child_blob,
                orig_name,
                flag_regex=target.flag_format_regex,
                workdir_base=settings.workdir_dir,
                run_external_tools=False,
            )
            # Cooperative checkpoint between the two heavy calls: never persist (or start further
            # work) once the aggregate request budget has been spent.
            if time.monotonic() >= analysis_deadline:
                analysis_budget_spent = True
                break
            outcome = analyzer_service.persist_post_commit_auto_analysis_locked(
                request=request,
                expected_regex=target.flag_format_regex,
                session_factory=session_factory,
                settings=settings,
                cipher=cipher,
                challenge_id=target.challenge_id,
                file_id=cf_id,
                actor_user_id=target.actor_user_id,
                precomputed_report=precomputed,
            )
            if outcome.status == "analyzed":
                analyzed_count += 1
                analyzed_ids.add(str(cf_id))
            elif outcome.status == "skipped_archived":
                break
        except HTTPException:
            # Revocation or a policy change must stop the whole request.
            raise
        except Exception:
            continue

    for rec in promoted_records:
        rec["auto_analyzed"] = rec["challenge_file_id"] in analyzed_ids

    return promoted_records, remaining_quota, masked_flags
