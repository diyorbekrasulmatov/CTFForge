"""Phase 8 Batch R2.3 regression tests: Archived-challenge consistency, Dashboard scope, Flag demotion UX & Status transitions.

Covers:
- QA-D-03: Uniform HTTP 409 Conflict policy on archived challenge artifact upload, delete,
  reanalysis, and Forensics extract/promote (while preserving read-only download), plus UI disabling.
- QA-B-01: Consistent archived-challenge exclusion and explicit archived_challenges metric across
  GET /api/v1/dashboard/summary counters and recent_* lists for both member and admin users.
- QA-F-01: Flag demotion/rejection returns remaining_confirmed_flags and challenge_status so a solved
  challenge with 0 confirmed flags offers a 1-click revert-to-investigating UX.
- QA-C-04: Consistent challenge.archived timeline & audit events from PATCH /challenges/{id} and
  POST /challenges/{id}/archive, plus workspace status selector single-flight busy guard.
"""

from __future__ import annotations

import io
from pathlib import Path
import uuid
import zipfile

from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from app.core.crypto import hash_password
from app.db.models import AnalysisRun, AuditLog, ChallengeFile, Job, TimelineEvent, User


def _create_challenge(cli: TestClient, csrf: str, title: str) -> str:
    resp = cli.post(
        "/api/v1/challenges",
        json={"title": title, "category": "forensics"},
        headers={"X-CSRF-Token": csrf},
    )
    assert resp.status_code == 201, resp.text
    return str(resp.json()["id"])


def _upload_sample(
    cli: TestClient,
    csrf: str,
    challenge_id: str,
    filename: str,
    payload: bytes,
) -> str:
    resp = cli.post(
        f"/api/v1/challenges/{challenge_id}/files",
        files={"file": (filename, payload, "application/octet-stream")},
        headers={"X-CSRF-Token": csrf},
    )
    assert resp.status_code == 201, resp.text
    return str(resp.json()["id"])


def _archive_zip_bytes() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("inside.txt", b"archived_zip_sample_payload")
    return buf.getvalue()


# ==============================================================================
# QA-D-03 — Uniform Archived-Challenge 409 Write Guard
# ==============================================================================


def test_r23_qa_d_03_archived_challenge_uniform_409_write_policy(
    app: FastAPI,
    member_client: tuple[TestClient, str],
) -> None:
    """Archived challenges block upload, delete, reanalysis, and forensics promotion with HTTP 409."""
    cli, csrf = member_client
    hdr = {"X-CSRF-Token": csrf}

    ch_id = _create_challenge(cli, csrf, "R23D03ArchivePolicy")
    zip_fid = _upload_sample(cli, csrf, ch_id, "bundle.zip", _archive_zip_bytes())

    # Active baseline works
    r_an = cli.post(f"/api/v1/challenges/{ch_id}/files/{zip_fid}/analyze", headers=hdr)
    assert r_an.status_code == 201, r_an.text

    # Snapshot initial DB counts
    with app.state.session_factory() as db:
        ch_uuid = uuid.UUID(ch_id)
        files_before = int(
            db.scalar(
                select(func.count())
                .select_from(ChallengeFile)
                .where(ChallengeFile.challenge_id == ch_uuid)
            )
            or 0
        )
        runs_before = int(
            db.scalar(
                select(func.count())
                .select_from(AnalysisRun)
                .where(AnalysisRun.challenge_id == ch_uuid)
            )
            or 0
        )

    # Archive challenge via dedicated endpoint
    r_arch = cli.post(f"/api/v1/challenges/{ch_id}/archive", headers=hdr)
    assert r_arch.status_code == 200
    assert r_arch.json()["status"] == "archived"

    # 1) Upload -> 409 Conflict
    r_up = cli.post(
        f"/api/v1/challenges/{ch_id}/files",
        files={"file": ("extra.bin", b"EXTRA_DATA", "application/octet-stream")},
        headers=hdr,
    )
    assert r_up.status_code == 409, r_up.text
    assert "archived" in r_up.json()["error"]["message"].lower()

    # 2) Delete -> 409 Conflict
    r_del = cli.delete(f"/api/v1/challenges/{ch_id}/files/{zip_fid}", headers=hdr)
    assert r_del.status_code == 409, r_del.text
    assert "archived" in r_del.json()["error"]["message"].lower()

    # 3) Reanalysis -> 409 Conflict
    r_rean = cli.post(f"/api/v1/challenges/{ch_id}/files/{zip_fid}/analyze", headers=hdr)
    assert r_rean.status_code == 409, r_rean.text
    assert "archived" in r_rean.json()["error"]["message"].lower()

    # 4) Forensics extract / carve promotion -> 409 Conflict
    r_fext = cli.post(
        f"/api/v1/forensics/challenges/{ch_id}/files/{zip_fid}/archive",
        json={"mode": "extract"},
        headers=hdr,
    )
    assert r_fext.status_code == 409, r_fext.text

    r_fcarve = cli.post(
        f"/api/v1/forensics/challenges/{ch_id}/files/{zip_fid}/carve",
        json={
            "mode": "extract_slice",
            "offset": 0,
            "length": 16,
            "promote_to_challenge_file": True,
        },
        headers=hdr,
    )
    assert r_fcarve.status_code == 409, r_fcarve.text

    # Read-only artifact inspection (download & list & analysis GET) remains accessible
    r_dl = cli.get(f"/api/v1/challenges/{ch_id}/files/{zip_fid}/download")
    assert r_dl.status_code == 200
    r_list = cli.get(f"/api/v1/challenges/{ch_id}/files")
    assert r_list.status_code == 200
    assert len(r_list.json()["items"]) == 1

    # Confirm zero extra ChallengeFile or AnalysisRun rows created while archived
    with app.state.session_factory() as db:
        ch_uuid = uuid.UUID(ch_id)
        files_arch = int(
            db.scalar(
                select(func.count())
                .select_from(ChallengeFile)
                .where(ChallengeFile.challenge_id == ch_uuid)
            )
            or 0
        )
        runs_arch = int(
            db.scalar(
                select(func.count())
                .select_from(AnalysisRun)
                .where(AnalysisRun.challenge_id == ch_uuid)
            )
            or 0
        )
        assert files_arch == files_before
        assert runs_arch == runs_before

    # Unarchive -> mutations succeed again
    r_unarch = cli.patch(
        f"/api/v1/challenges/{ch_id}",
        json={"status": "investigating"},
        headers=hdr,
    )
    assert r_unarch.status_code == 200
    assert r_unarch.json()["status"] == "investigating"

    new_fid = _upload_sample(cli, csrf, ch_id, "after_unarchive.bin", b"AFTER_UNARCHIVE_01")
    r_an2 = cli.post(f"/api/v1/challenges/{ch_id}/files/{new_fid}/analyze", headers=hdr)
    assert r_an2.status_code == 201, r_an2.text
    r_del2 = cli.delete(f"/api/v1/challenges/{ch_id}/files/{new_fid}", headers=hdr)
    assert r_del2.status_code == 200, r_del2.text

    # Static frontend UI guardrails verified
    repo_root = Path(__file__).resolve().parents[3]
    ws_src = (
        repo_root / "frontend" / "src" / "features" / "challenges" / "ChallengeWorkspaceView.tsx"
    ).read_text(encoding="utf-8")
    ap_src = (
        repo_root / "frontend" / "src" / "features" / "challenges" / "AnalysisPanel.tsx"
    ).read_text(encoding="utf-8")
    assert "deriveArchivedArtifactControls" in ws_src
    assert "readOnlyArchived" in ap_src
    assert "artifactControls.canUpload" in ws_src
    assert "artifactControls.canDelete" in ws_src
    assert "artifactControls.canAnalyze" in ws_src


# ==============================================================================
# QA-B-01 — Consistent Dashboard Archived-Challenge Scope
# ==============================================================================


def test_r23_qa_b_01_dashboard_archived_only_and_admin_scope_consistency(
    app: FastAPI,
    admin_client: tuple[TestClient, str],
) -> None:
    """Dashboard excludes archived challenges consistently from counts and recent_* while exposing archived_challenges."""
    with app.state.session_factory() as db:
        solo_user = User(
            username="r23_archived_solo",
            email="r23_solo@ctfforge.local",
            password_hash=hash_password("SoloPass123!"),
            role="member",
            is_active=True,
        )
        db.add(solo_user)
        db.commit()
        solo_id = solo_user.id

    with TestClient(app) as solo_cli:
        login = solo_cli.post(
            "/api/v1/auth/login",
            json={"username": "r23_archived_solo", "password": "SoloPass123!"},
        )
        assert login.status_code == 200
        solo_hdr = {"X-CSRF-Token": str(login.json()["csrf_token"])}

        # Create a populated challenge with finding, candidate & confirmed flags, and a job
        ch_id = _create_challenge(solo_cli, str(login.json()["csrf_token"]), "SoloArchivedChallenge")
        assert (
            solo_cli.post(
                f"/api/v1/challenges/{ch_id}/findings",
                json={"title": "Key clue", "category": "crypto", "content": "exponent=3"},
                headers=solo_hdr,
            ).status_code
            == 201
        )
        assert (
            solo_cli.post(
                f"/api/v1/challenges/{ch_id}/flags",
                json={"value": "CTF{r23_cand}", "status": "candidate", "mark_challenge_solved": False},
                headers=solo_hdr,
            ).status_code
            == 201
        )
        assert (
            solo_cli.post(
                f"/api/v1/challenges/{ch_id}/flags",
                json={"value": "CTF{r23_conf}", "status": "confirmed", "mark_challenge_solved": True},
                headers=solo_hdr,
            ).status_code
            == 201
        )

    # Seed a Job linked to the challenge directly to avoid host binary dependency in offline test
    with app.state.session_factory() as db:
        db.add(
            Job(
                challenge_id=uuid.UUID(ch_id),
                created_by=solo_id,
                tool_id="strings",
                worker_profile="offline",
                status="succeeded",
                exit_code=0,
            )
        )
        db.commit()

    with TestClient(app) as solo_cli:
        login = solo_cli.post(
            "/api/v1/auth/login",
            json={"username": "r23_archived_solo", "password": "SoloPass123!"},
        )
        solo_hdr = {"X-CSRF-Token": str(login.json()["csrf_token"])}

        # Before archive: active populated metrics
        before = solo_cli.get("/api/v1/dashboard/summary").json()
        assert before["counts"]["total_challenges"] == 1
        assert before["counts"]["solved_challenges"] == 1
        assert before["counts"]["archived_challenges"] == 0
        assert before["counts"]["total_findings"] == 1
        assert before["counts"]["total_jobs"] == 1
        assert before["counts"]["flag_candidates"] == 1
        assert before["counts"]["confirmed_flags"] == 1
        assert len(before["recent_challenges"]) == 1
        assert len(before["recent_findings"]) == 1
        assert len(before["recent_jobs"]) == 1

        # Archive the solo user's only challenge
        assert solo_cli.post(f"/api/v1/challenges/{ch_id}/archive", headers=solo_hdr).status_code == 200

        # After archive: ZERO active counts AND ZERO active recent_* items, while archived_challenges == 1
        after = solo_cli.get("/api/v1/dashboard/summary").json()
        assert after["counts"]["total_challenges"] == 0
        assert after["counts"]["active_challenges"] == 0
        assert after["counts"]["solved_challenges"] == 0
        assert after["counts"]["archived_challenges"] == 1
        assert after["counts"]["total_findings"] == 0
        assert after["counts"]["total_jobs"] == 0
        assert after["counts"]["flag_candidates"] == 0
        assert after["counts"]["confirmed_flags"] == 0
        assert after["recent_challenges"] == []
        assert after["recent_findings"] == []
        assert after["recent_jobs"] == []

        # Admin also sees archived challenge excluded from global counts & recent lists
        adm_cli, adm_csrf = admin_client
        adm_hdr = {"X-CSRF-Token": adm_csrf}
        adm_ch_id = _create_challenge(adm_cli, adm_csrf, "AdminActiveVisible")
        adm_dash = adm_cli.get("/api/v1/dashboard/summary").json()
        assert adm_dash["counts"]["total_challenges"] == 1
        assert adm_dash["counts"]["archived_challenges"] == 1
        assert adm_dash["counts"]["total_findings"] == 0
        assert adm_dash["counts"]["total_jobs"] == 0
        assert adm_dash["counts"]["confirmed_flags"] == 0
        assert adm_dash["recent_findings"] == []
        assert adm_dash["recent_jobs"] == []
        assert [c["id"] for c in adm_dash["recent_challenges"]] == [adm_ch_id]

        # Unarchive restores active counts & recent lists cleanly
        assert (
            solo_cli.patch(
                f"/api/v1/challenges/{ch_id}",
                json={"status": "investigating"},
                headers=solo_hdr,
            ).status_code
            == 200
        )
        restored = solo_cli.get("/api/v1/dashboard/summary").json()
        assert restored["counts"]["total_challenges"] == 1
        assert restored["counts"]["archived_challenges"] == 0
        assert restored["counts"]["total_findings"] == 1
        assert restored["counts"]["total_jobs"] == 1
        assert len(restored["recent_challenges"]) == 1


# ==============================================================================
# QA-F-01 — Flag Demotion / Rejection Remaining Confirmed Count & Revert UX
# ==============================================================================


def test_r23_qa_f_01_flag_demotion_returns_remaining_confirmed_count(
    member_client: tuple[TestClient, str],
) -> None:
    """Demoting or rejecting confirmed flags reports remaining_confirmed_flags & challenge_status."""
    cli, csrf = member_client
    hdr = {"X-CSRF-Token": csrf}
    ch_id = _create_challenge(cli, csrf, "R23F01FlagRevert")

    f1 = cli.post(
        f"/api/v1/challenges/{ch_id}/flags",
        json={"value": "CTF{first_confirmed}", "status": "confirmed", "mark_challenge_solved": True},
        headers=hdr,
    )
    assert f1.status_code == 201
    fid1 = str(f1.json()["id"])

    f2 = cli.post(
        f"/api/v1/challenges/{ch_id}/flags",
        json={"value": "CTF{second_confirmed}", "status": "confirmed", "mark_challenge_solved": True},
        headers=hdr,
    )
    assert f2.status_code == 201
    fid2 = str(f2.json()["id"])

    assert cli.get(f"/api/v1/challenges/{ch_id}").json()["status"] == "solved"

    # Demoting first flag still leaves 1 confirmed flag
    d1 = cli.patch(
        f"/api/v1/challenges/{ch_id}/flags/{fid1}",
        json={"status": "candidate", "mark_challenge_solved": False},
        headers=hdr,
    )
    assert d1.status_code == 200, d1.text
    assert d1.json()["remaining_confirmed_flags"] == 1
    assert d1.json()["challenge_status"] == "solved"

    # Rejecting second (last) confirmed flag leaves 0 confirmed flags on solved challenge
    d2 = cli.patch(
        f"/api/v1/challenges/{ch_id}/flags/{fid2}",
        json={"status": "rejected", "mark_challenge_solved": False},
        headers=hdr,
    )
    assert d2.status_code == 200, d2.text
    assert d2.json()["remaining_confirmed_flags"] == 0
    assert d2.json()["challenge_status"] == "solved"

    # Static check that Flag Vault UI wires the 1-click revert helper
    repo_root = Path(__file__).resolve().parents[3]
    ws_src = (
        repo_root / "frontend" / "src" / "features" / "challenges" / "ChallengeWorkspaceView.tsx"
    ).read_text(encoding="utf-8")
    assert "shouldOfferRevertSolvedChallenge" in ws_src
    assert "Revert to Investigating" in ws_src


# ==============================================================================
# QA-C-04 — Consistent Archive Event Path & Workspace Status Guard
# ==============================================================================


def test_r23_qa_c_04_patch_and_post_archive_emit_identical_events(
    app: FastAPI,
    member_client: tuple[TestClient, str],
) -> None:
    """Archiving via PATCH status='archived' matches POST /archive timeline & audit event names."""
    cli, csrf = member_client
    hdr = {"X-CSRF-Token": csrf}

    ch_post = _create_challenge(cli, csrf, "R23C04PostArchive")
    ch_patch = _create_challenge(cli, csrf, "R23C04PatchArchive")

    r1 = cli.post(f"/api/v1/challenges/{ch_post}/archive", headers=hdr)
    assert r1.status_code == 200
    assert r1.json()["status"] == "archived"
    assert r1.json()["archived_at"] is not None

    r2 = cli.patch(f"/api/v1/challenges/{ch_patch}", json={"status": "archived"}, headers=hdr)
    assert r2.status_code == 200
    assert r2.json()["status"] == "archived"
    assert r2.json()["archived_at"] is not None

    with app.state.session_factory() as db:
        for cid_str in (ch_post, ch_patch):
            cid = uuid.UUID(cid_str)
            tl_types = list(
                db.scalars(
                    select(TimelineEvent.event_type).where(TimelineEvent.challenge_id == cid)
                ).all()
            )
            aud_actions = list(
                db.scalars(
                    select(AuditLog.action).where(
                        AuditLog.target_type == "challenge",
                        AuditLog.target_id == cid_str,
                    )
                ).all()
            )
            assert "challenge.archived" in tl_types
            assert "challenge.archived" in aud_actions

    # Unarchiving clears archived_at and emits status_changed + challenge.updated
    r3 = cli.patch(f"/api/v1/challenges/{ch_patch}", json={"status": "investigating"}, headers=hdr)
    assert r3.status_code == 200
    assert r3.json()["status"] == "investigating"
    assert r3.json()["archived_at"] is None

    with app.state.session_factory() as db:
        cid = uuid.UUID(ch_patch)
        tl_types_after = list(
            db.scalars(
                select(TimelineEvent.event_type).where(TimelineEvent.challenge_id == cid)
            ).all()
        )
        assert "challenge.status_changed" in tl_types_after

    # Static check for workspace status selector guard & archiveChallenge route
    repo_root = Path(__file__).resolve().parents[3]
    ws_src = (
        repo_root / "frontend" / "src" / "features" / "challenges" / "ChallengeWorkspaceView.tsx"
    ).read_text(encoding="utf-8")
    assert "executeChallengeStatusTransition" in ws_src
    assert "disabled={statusUpdating}" in ws_src
    assert "api.archiveChallenge" in ws_src
