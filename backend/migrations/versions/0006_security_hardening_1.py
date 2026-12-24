"""Pre-Phase-6a security hardening: unique constraints on flags/writeups and flag scrubbing.

Revision ID: 0006_security_hardening_1
Revises: 0005_phase5_findings_writeups
Create Date: 2026-11-19
"""

from __future__ import annotations

import hashlib
import json
import os
import uuid

import sqlalchemy as sa
from alembic import op

from app.config import get_settings
from app.db.base import PortableJSON
from app.uploads.storage import resolve_blob_path
from engines.flags import redact_flags_in_structure, redact_flags_in_text

revision = "0006_security_hardening_1"
down_revision = "0005_phase5_findings_writeups"
branch_labels = None
depends_on = None


def _scrub_existing_flag_leaks(bind: sa.Connection) -> None:
    """Scrub plaintext flags from existing analysis_results, jobs, and text artifacts in-place."""
    ch_rows = bind.execute(sa.text("SELECT id, flag_format_regex FROM challenges")).fetchall()
    regex_by_challenge: dict[object, str | None] = {row[0]: row[1] for row in ch_rows}

    analysis_results_tbl = sa.table(
        "analysis_results",
        sa.column("id", sa.Uuid(as_uuid=True)),
        sa.column("payload_json", PortableJSON),
    )

    ar_rows = bind.execute(
        sa.text(
            "SELECT ar.id, run.challenge_id, ar.payload_json "
            "FROM analysis_results ar "
            "JOIN analysis_runs run ON ar.run_id = run.id"
        )
    ).fetchall()
    for ar_id, ch_id, raw_payload in ar_rows:
        if raw_payload is None:
            continue
        was_str = isinstance(raw_payload, str)
        try:
            parsed = json.loads(raw_payload) if was_str else raw_payload
        except Exception:
            continue
        custom_rx = regex_by_challenge.get(ch_id)
        cleaned = redact_flags_in_structure(parsed, custom_regex=custom_rx)
        if cleaned != parsed:
            ar_uuid = ar_id if isinstance(ar_id, uuid.UUID) else uuid.UUID(str(ar_id))
            bind.execute(
                sa.update(analysis_results_tbl)
                .where(analysis_results_tbl.c.id == ar_uuid)
                .values(payload_json=cleaned)
            )

    job_rows = bind.execute(
        sa.text("SELECT id, challenge_id, stdout_preview, stderr_preview, error_message FROM jobs")
    ).fetchall()
    for job_id, ch_id, stdout_prev, stderr_prev, err_msg in job_rows:
        custom_rx = regex_by_challenge.get(ch_id)
        new_out = redact_flags_in_text(stdout_prev or "", custom_regex=custom_rx)
        new_err = redact_flags_in_text(stderr_prev or "", custom_regex=custom_rx)
        new_msg = (
            redact_flags_in_text(err_msg, custom_regex=custom_rx)
            if err_msg is not None
            else None
        )
        if (
            new_out != (stdout_prev or "")
            or new_err != (stderr_prev or "")
            or new_msg != err_msg
        ):
            bind.execute(
                sa.text(
                    "UPDATE jobs SET stdout_preview = :out, stderr_preview = :err, error_message = :msg "
                    "WHERE id = :id"
                ),
                {"out": new_out, "err": new_err, "msg": new_msg, "id": job_id},
            )

    try:
        storage_dir = get_settings().storage_dir
    except Exception:
        return
    if not storage_dir.is_dir():
        return

    art_rows = bind.execute(
        sa.text(
            "SELECT id, challenge_id, artifact_type, storage_relpath "
            "FROM job_artifacts WHERE artifact_type IN ('stdout', 'stderr')"
        )
    ).fetchall()
    for art_id, ch_id, _art_type, relpath in art_rows:
        if not relpath:
            continue
        try:
            blob_path = resolve_blob_path(storage_dir, relpath)
            raw_text = blob_path.read_text(encoding="utf-8", errors="replace")
        except Exception:
            continue
        custom_rx = regex_by_challenge.get(ch_id)
        cleaned_text = redact_flags_in_text(raw_text, custom_regex=custom_rx)
        if cleaned_text != raw_text:
            encoded = cleaned_text.encode("utf-8", errors="replace")
            new_sha = hashlib.sha256(encoded).hexdigest()
            new_rel = f"{new_sha[:2]}/{new_sha}"
            dest_dir = storage_dir / new_sha[:2]
            dest_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
            dest_path = dest_dir / new_sha
            if not dest_path.exists():
                dest_path.write_bytes(encoded)
                os.chmod(dest_path, 0o600)
            bind.execute(
                sa.text(
                    "UPDATE job_artifacts SET sha256 = :sha, size_bytes = :sz, storage_relpath = :rel "
                    "WHERE id = :id"
                ),
                {"sha": new_sha, "sz": len(encoded), "rel": new_rel, "id": art_id},
            )
            cf_refs = (
                bind.execute(
                    sa.text("SELECT COUNT(*) FROM challenge_files WHERE storage_relpath = :rel"),
                    {"rel": relpath},
                ).scalar()
                or 0
            )
            art_refs = (
                bind.execute(
                    sa.text("SELECT COUNT(*) FROM job_artifacts WHERE storage_relpath = :rel"),
                    {"rel": relpath},
                ).scalar()
                or 0
            )
            if cf_refs == 0 and art_refs == 0 and relpath != new_rel:
                blob_path.unlink(missing_ok=True)


def upgrade() -> None:
    with op.batch_alter_table("flags") as batch_op:
        batch_op.create_unique_constraint(
            "uq_flags_challenge_hmac", ["challenge_id", "value_hmac"]
        )

    with op.batch_alter_table("writeups") as batch_op:
        batch_op.create_unique_constraint(
            "uq_writeups_challenge_version", ["challenge_id", "version"]
        )

    _scrub_existing_flag_leaks(op.get_bind())


def downgrade() -> None:
    with op.batch_alter_table("writeups") as batch_op:
        batch_op.drop_constraint("uq_writeups_challenge_version", type_="unique")

    with op.batch_alter_table("flags") as batch_op:
        batch_op.drop_constraint("uq_flags_challenge_hmac", type_="unique")
