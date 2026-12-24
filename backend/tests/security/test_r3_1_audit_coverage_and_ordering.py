"""Phase 8 Batch R3.1 regression tests: Complete AuditLog coverage & deterministic hint ordering.

Covers:
- QA-C-05: AuditLog entries (`hint.added`, `hint.updated`) for owner and admin actors with
  secret-free metadata, plus deterministic `.order_by(ChallengeHint.created_at.asc(), ChallengeHint.id.asc())`.
- QA-D-04: AuditLog entry (`file.downloaded`) committed before FileResponse on challenge file downloads
  for owner and admin actors (and no audit row on failed 404 downloads).
- QA-J-04: AuditLog entry (`job_artifact.downloaded`) committed before FileResponse on job artifact
  downloads for owner and admin actors (and no audit row on failed 404 downloads).
- QA-K-03: AuditLog entry (`writeup.saved`) recorded on PUT /writeup for owner and admin actors with
  custom/default flag scrubbing and zero raw content_markdown/lessons_learned leakage.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import uuid

from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.db.models import AuditLog, ChallengeHint, Job, JobArtifact, User


def _create_challenge(
    cli: TestClient,
    csrf: str,
    title: str,
    *,
    flag_format_regex: str | None = None,
) -> str:
    payload: dict[str, object] = {"title": title, "category": "misc"}
    if flag_format_regex:
        payload["flag_format_regex"] = flag_format_regex
    resp = cli.post(
        "/api/v1/challenges",
        json=payload,
        headers={"X-CSRF-Token": csrf},
    )
    assert resp.status_code == 201, resp.text
    return str(resp.json()["id"])


def test_r31_qa_c_05_hint_audit_coverage_and_tiebreaker_ordering(
    app: FastAPI,
    member_client: tuple[TestClient, str],
    admin_client: tuple[TestClient, str],
) -> None:
    """Hint creation/editing logs hint.added/hint.updated AuditLog rows; list_hints breaks equal timestamps by id.asc."""
    mem_cli, mem_csrf = member_client
    adm_cli, adm_csrf = admin_client
    mem_hdr = {"X-CSRF-Token": mem_csrf}
    adm_hdr = {"X-CSRF-Token": adm_csrf}

    ch_id = _create_challenge(mem_cli, mem_csrf, "R31HintAudit")
    locked_secret = "LOCKED_HINT_SECRET_DO_NOT_AUDIT"

    # Owner adds locked hint
    r_add = mem_cli.post(
        f"/api/v1/challenges/{ch_id}/hints",
        json={
            "title": "First Hint",
            "content": locked_secret,
            "cost_points": 25,
            "is_unlocked": False,
        },
        headers=mem_hdr,
    )
    assert r_add.status_code == 201, r_add.text
    hint_id = str(r_add.json()["id"])

    # Admin updates/unlocks member's hint -> attributed to admin actor
    r_upd = adm_cli.patch(
        f"/api/v1/challenges/{ch_id}/hints/{hint_id}",
        json={"is_unlocked": True},
        headers=adm_hdr,
    )
    assert r_upd.status_code == 200, r_upd.text

    with app.state.session_factory() as db:
        member_id = db.scalar(select(User.id).where(User.username == "member"))
        admin_id = db.scalar(select(User.id).where(User.username == "admin"))
        assert member_id is not None and admin_id is not None

        add_aud = db.scalar(
            select(AuditLog).where(
                AuditLog.action == "hint.added",
                AuditLog.target_id == hint_id,
            )
        )
        upd_aud = db.scalar(
            select(AuditLog).where(
                AuditLog.action == "hint.updated",
                AuditLog.target_id == hint_id,
            )
        )
        assert add_aud is not None
        assert add_aud.actor_user_id == member_id
        assert add_aud.target_type == "hint"
        assert add_aud.metadata_json is not None
        assert add_aud.metadata_json["challenge_id"] == ch_id
        assert locked_secret not in str(add_aud.metadata_json)

        assert upd_aud is not None
        assert upd_aud.actor_user_id == admin_id
        assert upd_aud.target_type == "hint"
        assert upd_aud.metadata_json is not None
        assert upd_aud.metadata_json["is_unlocked"] is True
        assert locked_secret not in str(upd_aud.metadata_json)

    # Seed two hints with IDENTICAL created_at timestamps and verify ascending UUID tie-breaker
    same_ts = datetime(2026, 12, 6, 10, 0, 0, tzinfo=timezone.utc)
    id_low = uuid.UUID("00000000-0000-4000-8000-000000000001")
    id_high = uuid.UUID("ffffffff-ffff-4fff-8fff-ffffffffffff")
    with app.state.session_factory() as db:
        ch_uuid = uuid.UUID(ch_id)
        # Insert high UUID first, then low UUID
        db.add(
            ChallengeHint(
                id=id_high,
                challenge_id=ch_uuid,
                title="Hint Z High UUID",
                content="z",
                is_unlocked=True,
                created_at=same_ts,
            )
        )
        db.add(
            ChallengeHint(
                id=id_low,
                challenge_id=ch_uuid,
                title="Hint A Low UUID",
                content="a",
                is_unlocked=True,
                created_at=same_ts,
            )
        )
        db.commit()

    listed_ids = [item["id"] for item in mem_cli.get(f"/api/v1/challenges/{ch_id}/hints").json()["items"]]
    assert listed_ids.index(str(id_low)) < listed_ids.index(str(id_high))


def test_r31_qa_d_04_and_qa_j_04_download_audit_coverage_owner_and_admin(
    app: FastAPI,
    member_client: tuple[TestClient, str],
    admin_client: tuple[TestClient, str],
) -> None:
    """ChallengeFile and JobArtifact downloads generate AuditLog events for owner & admin (and never on 404)."""
    mem_cli, mem_csrf = member_client
    adm_cli, _adm_csrf = admin_client
    mem_hdr = {"X-CSRF-Token": mem_csrf}

    ch_id = _create_challenge(mem_cli, mem_csrf, "R31DownloadAudit")
    r_up = mem_cli.post(
        f"/api/v1/challenges/{ch_id}/files",
        files={"file": ("sample.bin", b"DOWNLOAD_AUDIT_BYTES", "application/octet-stream")},
        headers=mem_hdr,
    )
    assert r_up.status_code == 201
    file_id = str(r_up.json()["id"])

    # Failed 404 challenge file download must NOT log file.downloaded
    missing_file_id = str(uuid.uuid4())
    assert mem_cli.get(f"/api/v1/challenges/{ch_id}/files/{missing_file_id}/download").status_code == 404

    # Owner & Admin download ChallengeFile
    assert mem_cli.get(f"/api/v1/challenges/{ch_id}/files/{file_id}/download").status_code == 200
    assert adm_cli.get(f"/api/v1/challenges/{ch_id}/files/{file_id}/download").status_code == 200

    # Create persisted Job + JobArtifact backed by real blob on disk
    art_bytes = b"JOB_ARTIFACT_AUDIT_STDOUT"
    art_sha = hashlib.sha256(art_bytes).hexdigest()
    art_rel = f"{art_sha[:2]}/{art_sha}"
    art_disk = app.state.settings.storage_dir / art_rel
    art_disk.parent.mkdir(parents=True, exist_ok=True)
    art_disk.write_bytes(art_bytes)

    with app.state.session_factory() as db:
        member_id = db.scalar(select(User.id).where(User.username == "member"))
        assert member_id is not None
        job = Job(
            challenge_id=uuid.UUID(ch_id),
            created_by=member_id,
            tool_id="strings",
            worker_profile="offline",
            status="succeeded",
            exit_code=0,
        )
        db.add(job)
        db.flush()
        art = JobArtifact(
            job_id=job.id,
            challenge_id=uuid.UUID(ch_id),
            artifact_type="stdout",
            name="strings.stdout.txt",
            sha256=art_sha,
            size_bytes=len(art_bytes),
            storage_relpath=art_rel,
        )
        db.add(art)
        db.commit()
        job_id = str(job.id)
        art_id = str(art.id)

    # Failed 404 JobArtifact download must NOT log job_artifact.downloaded
    assert mem_cli.get(f"/api/v1/jobs/{job_id}/artifacts/{uuid.uuid4()}/download").status_code == 404

    # Owner & Admin download JobArtifact
    assert mem_cli.get(f"/api/v1/jobs/{job_id}/artifacts/{art_id}/download").status_code == 200
    assert adm_cli.get(f"/api/v1/jobs/{job_id}/artifacts/{art_id}/download").status_code == 200

    with app.state.session_factory() as db:
        member_id = db.scalar(select(User.id).where(User.username == "member"))
        admin_id = db.scalar(select(User.id).where(User.username == "admin"))
        assert member_id is not None and admin_id is not None

        file_audits = list(
            db.scalars(
                select(AuditLog)
                .where(AuditLog.action == "file.downloaded")
                .order_by(AuditLog.created_at.asc())
            ).all()
        )
        assert [a.target_id for a in file_audits] == [file_id, file_id]
        assert {a.actor_user_id for a in file_audits} == {member_id, admin_id}
        assert all(a.target_type == "challenge_file" for a in file_audits)

        art_audits = list(
            db.scalars(
                select(AuditLog)
                .where(AuditLog.action == "job_artifact.downloaded")
                .order_by(AuditLog.created_at.asc())
            ).all()
        )
        assert [a.target_id for a in art_audits] == [art_id, art_id]
        assert {a.actor_user_id for a in art_audits} == {member_id, admin_id}
        assert all(a.target_type == "job_artifact" for a in art_audits)
        assert all((a.metadata_json or {}).get("job_id") == job_id for a in art_audits)


def test_r31_qa_k_03_writeup_save_audit_coverage_and_redaction(
    app: FastAPI,
    member_client: tuple[TestClient, str],
    admin_client: tuple[TestClient, str],
) -> None:
    """PUT /writeup logs writeup.saved AuditLog for owner & admin without raw body/lessons or flag leaks."""
    mem_cli, mem_csrf = member_client
    adm_cli, adm_csrf = admin_client
    mem_hdr = {"X-CSRF-Token": mem_csrf}
    adm_hdr = {"X-CSRF-Token": adm_csrf}

    ch_id = _create_challenge(
        mem_cli,
        mem_csrf,
        "R31WriteupAudit",
        flag_format_regex=r"R31FLAG\{[A-Za-z0-9_]+\}",
    )
    body_marker = "WRITEUP_RAW_BODY_DO_NOT_LEAK"
    lessons_marker = "LESSONS_LEARNED_DO_NOT_LEAK"
    secret_title_flag = "R31FLAG{title_secret_123}"

    r_w1 = mem_cli.put(
        f"/api/v1/challenges/{ch_id}/writeup",
        json={
            "title": f"Solve {secret_title_flag}",
            "content_markdown": f"Body {body_marker}",
            "lessons_learned": lessons_marker,
            "include_flag_explicit": False,
        },
        headers=mem_hdr,
    )
    assert r_w1.status_code == 200, r_w1.text
    wu1_id = str(r_w1.json()["id"])

    r_w2 = adm_cli.put(
        f"/api/v1/challenges/{ch_id}/writeup",
        json={
            "title": "Admin Clean Revision",
            "content_markdown": "Admin revised steps",
            "lessons_learned": "Double check bounds",
            "include_flag_explicit": False,
        },
        headers=adm_hdr,
    )
    assert r_w2.status_code == 200, r_w2.text
    wu2_id = str(r_w2.json()["id"])

    with app.state.session_factory() as db:
        member_id = db.scalar(select(User.id).where(User.username == "member"))
        admin_id = db.scalar(select(User.id).where(User.username == "admin"))
        assert member_id is not None and admin_id is not None

        wu_audits = list(
            db.scalars(
                select(AuditLog)
                .where(AuditLog.action == "writeup.saved")
                .order_by(AuditLog.created_at.asc())
            ).all()
        )
        assert len(wu_audits) == 2
        assert {a.target_id for a in wu_audits} == {wu1_id, wu2_id}
        assert {a.actor_user_id for a in wu_audits} == {member_id, admin_id}
        for aud in wu_audits:
            assert aud.target_type == "writeup"
            meta_str = str(aud.metadata_json)
            assert secret_title_flag not in meta_str
            assert body_marker not in meta_str
            assert lessons_marker not in meta_str
            assert "content_markdown" not in meta_str
            assert "lessons_learned" not in meta_str
