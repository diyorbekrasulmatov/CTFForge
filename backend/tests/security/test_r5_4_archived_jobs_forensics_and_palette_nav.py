"""Phase 8 Wave R5 (Batch R5.4) regression tests for NEW-AUDIT-03 & NEW-AUDIT-04:
- NEW-AUDIT-03: Archived challenges reject job submission (POST /api/v1/challenges/{id}/jobs)
  and job reruns (POST /api/v1/jobs/{id}/rerun) with HTTP 409 Conflict (preserving 401/403/404
  precedence, read-only job listing/detail/artifact-download/SSE replay, active-job cancellation,
  and post-unarchive recovery), while ChallengeWorkspaceView, JobsHistoryView, and ForensicsLabView
  disable blocked mutation and tool-job controls with explicit archived read-only notices.
- NEW-AUDIT-04: CommandPalette and cross-view top-level navigation reset stale workspace tab state
  (selectedChallengeInitialTab -> "overview") and stale challenge selection cleanly.
"""

from __future__ import annotations

from pathlib import Path
import uuid

from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from app.db.models import AuditLog, Job, TimelineEvent, User


def test_r54_new_audit_03_archived_challenge_blocks_job_submit_and_rerun_while_preserving_readonly_and_cancel(
    app: FastAPI,
    admin_client: tuple[TestClient, str],
    member_client: tuple[TestClient, str],
) -> None:
    """NEW-AUDIT-03: Archived challenges return 409 on job submit/rerun while preserving 401/403/404, read-only views, cancel, and unarchive recovery."""
    adm_cli, adm_csrf = admin_client
    mem_cli, mem_csrf = member_client
    adm_hdr = {"X-CSRF-Token": adm_csrf}
    mem_hdr = {"X-CSRF-Token": mem_csrf}

    # Member creates active challenge, uploads artifact, and completes an allowlisted 'file' job
    ch_mem = mem_cli.post(
        "/api/v1/challenges",
        json={"title": "R54ArchivedJobsPolicy", "category": "forensics"},
        headers=mem_hdr,
    )
    assert ch_mem.status_code == 201, ch_mem.text
    cid = str(ch_mem.json()["id"])
    ch_uuid = uuid.UUID(cid)

    up_resp = mem_cli.post(
        f"/api/v1/challenges/{cid}/files",
        files={"file": ("evidence.bin", b"R54_ARCHIVED_JOB_TEST_BYTES\n", "application/octet-stream")},
        headers=mem_hdr,
    )
    assert up_resp.status_code == 201, up_resp.text
    fid = str(up_resp.json()["id"])

    job_resp = mem_cli.post(
        f"/api/v1/challenges/{cid}/jobs",
        json={"tool_id": "file", "file_id": fid, "params": {"brief": True}},
        headers=mem_hdr,
    )
    assert job_resp.status_code == 201, job_resp.text
    term_job = job_resp.json()
    term_job_id = str(term_job["id"])
    assert term_job["status"] == "succeeded"
    assert len(term_job["artifacts"]) >= 1
    artifact_id = str(term_job["artifacts"][0]["id"])

    # Admin creates a foreign archived challenge + job to verify RBAC 403 precedence over 409
    ch_adm = adm_cli.post(
        "/api/v1/challenges",
        json={"title": "R54ForeignArchivedJobs", "category": "forensics"},
        headers=adm_hdr,
    )
    assert ch_adm.status_code == 201
    adm_cid = str(ch_adm.json()["id"])
    up_adm = adm_cli.post(
        f"/api/v1/challenges/{adm_cid}/files",
        files={"file": ("adm.bin", b"ADM_BYTES\n", "application/octet-stream")},
        headers=adm_hdr,
    )
    assert up_adm.status_code == 201
    adm_fid = str(up_adm.json()["id"])
    adm_job_resp = adm_cli.post(
        f"/api/v1/challenges/{adm_cid}/jobs",
        json={"tool_id": "file", "file_id": adm_fid, "params": {"brief": True}},
        headers=adm_hdr,
    )
    assert adm_job_resp.status_code == 201
    adm_job_id = str(adm_job_resp.json()["id"])
    assert adm_cli.post(f"/api/v1/challenges/{adm_cid}/archive", headers=adm_hdr).status_code == 200

    # Insert an active queued job on member's challenge prior to archiving so post-archive cancellation can be verified
    with app.state.session_factory() as db:
        member_id = db.scalar(select(User.id).where(User.username == "member"))
        assert member_id is not None
        queued_job = Job(
            challenge_id=ch_uuid,
            file_id=uuid.UUID(fid),
            created_by=member_id,
            tool_id="file",
            worker_profile="light",
            status="queued",
            params_json={"brief": True},
            equivalent_cli="file -b input",
        )
        db.add(queued_job)
        db.commit()
        queued_job_id = str(queued_job.id)

    # Archive member's challenge
    arch_resp = mem_cli.post(f"/api/v1/challenges/{cid}/archive", headers=mem_hdr)
    assert arch_resp.status_code == 200
    assert arch_resp.json()["status"] == "archived"

    # Precedence checks: 401 unauthenticated, 403 foreign RBAC, 404 missing UUID before 409
    with TestClient(app) as anon:
        assert (
            anon.post(
                f"/api/v1/challenges/{cid}/jobs",
                json={"tool_id": "file", "file_id": fid, "params": {"brief": True}},
            ).status_code
            == 401
        )
        assert anon.post(f"/api/v1/jobs/{term_job_id}/rerun").status_code == 401

    assert (
        mem_cli.post(
            f"/api/v1/challenges/{adm_cid}/jobs",
            json={"tool_id": "file", "file_id": adm_fid, "params": {"brief": True}},
            headers=mem_hdr,
        ).status_code
        == 403
    )
    assert mem_cli.post(f"/api/v1/jobs/{adm_job_id}/rerun", headers=mem_hdr).status_code == 403

    missing_uuid = str(uuid.uuid4())
    assert (
        mem_cli.post(
            f"/api/v1/challenges/{missing_uuid}/jobs",
            json={"tool_id": "file", "file_id": fid, "params": {"brief": True}},
            headers=mem_hdr,
        ).status_code
        == 404
    )
    assert mem_cli.post(f"/api/v1/jobs/{missing_uuid}/rerun", headers=mem_hdr).status_code == 404

    with app.state.session_factory() as db:
        jobs_before = int(
            db.scalar(select(func.count()).select_from(Job).where(Job.challenge_id == ch_uuid)) or 0
        )
        tl_before = int(
            db.scalar(
                select(func.count())
                .select_from(TimelineEvent)
                .where(TimelineEvent.challenge_id == ch_uuid)
            )
            or 0
        )
        aud_before = int(
            db.scalar(
                select(func.count())
                .select_from(AuditLog)
                .where(AuditLog.action == "job.queued")
            )
            or 0
        )

    # Blocked job submission & rerun on archived challenge -> uniform HTTP 409 Conflict, zero side effects
    sub_blocked = mem_cli.post(
        f"/api/v1/challenges/{cid}/jobs",
        json={"tool_id": "file", "file_id": fid, "params": {"brief": True}},
        headers=mem_hdr,
    )
    assert sub_blocked.status_code == 409, sub_blocked.text
    assert "archived" in sub_blocked.text.lower()

    rerun_blocked = mem_cli.post(f"/api/v1/jobs/{term_job_id}/rerun", headers=mem_hdr)
    assert rerun_blocked.status_code == 409, rerun_blocked.text
    assert "archived" in rerun_blocked.text.lower()

    with app.state.session_factory() as db:
        jobs_after = int(
            db.scalar(select(func.count()).select_from(Job).where(Job.challenge_id == ch_uuid)) or 0
        )
        tl_after = int(
            db.scalar(
                select(func.count())
                .select_from(TimelineEvent)
                .where(TimelineEvent.challenge_id == ch_uuid)
            )
            or 0
        )
        aud_after = int(
            db.scalar(
                select(func.count())
                .select_from(AuditLog)
                .where(AuditLog.action == "job.queued")
            )
            or 0
        )
    assert jobs_after == jobs_before
    assert tl_after == tl_before
    assert aud_after == aud_before

    # Permitted read-only job endpoints and active-job cancellation on archived challenge
    r_ch_jobs = mem_cli.get(f"/api/v1/challenges/{cid}/jobs")
    assert r_ch_jobs.status_code == 200
    assert len(r_ch_jobs.json()["items"]) == 2

    r_global_jobs = mem_cli.get(f"/api/v1/jobs?challenge_id={cid}")
    assert r_global_jobs.status_code == 200
    assert r_global_jobs.json()["meta"]["total"] == 2

    r_job_detail = mem_cli.get(f"/api/v1/jobs/{term_job_id}")
    assert r_job_detail.status_code == 200
    assert r_job_detail.json()["id"] == term_job_id

    r_art_dl = mem_cli.get(f"/api/v1/jobs/{term_job_id}/artifacts/{artifact_id}/download")
    assert r_art_dl.status_code == 200
    assert r_art_dl.headers.get("Cache-Control") == "no-store"

    r_sse = mem_cli.get(f"/api/v1/jobs/{term_job_id}/stream")
    assert r_sse.status_code == 200
    assert "event: status" in r_sse.text

    r_cancel = mem_cli.post(f"/api/v1/jobs/{queued_job_id}/cancel", headers=mem_hdr)
    assert r_cancel.status_code == 200, r_cancel.text
    assert r_cancel.json()["status"] == "cancelled"

    # Unarchiving restores both job submission and job rerun
    unarch = mem_cli.patch(
        f"/api/v1/challenges/{cid}",
        json={"status": "investigating"},
        headers=mem_hdr,
    )
    assert unarch.status_code == 200
    assert unarch.json()["status"] == "investigating"

    sub_ok = mem_cli.post(
        f"/api/v1/challenges/{cid}/jobs",
        json={"tool_id": "file", "file_id": fid, "params": {"brief": True}},
        headers=mem_hdr,
    )
    assert sub_ok.status_code == 201, sub_ok.text

    rerun_ok = mem_cli.post(f"/api/v1/jobs/{term_job_id}/rerun", headers=mem_hdr)
    assert rerun_ok.status_code == 201, rerun_ok.text


def test_r54_new_audit_03_and_04_frontend_and_security_doc_wiring() -> None:
    """NEW-AUDIT-03 & NEW-AUDIT-04: Verify archived job/Forensics UI guards, SECURITY.md policy, and CommandPalette tab reset wiring."""
    repo_root = Path(__file__).resolve().parents[3]
    fe_src = repo_root / "frontend" / "src"

    sec_md = (repo_root / "docs" / "SECURITY.md").read_text(encoding="utf-8")
    assert (
        "## 6. Archived-Challenge Read-Only Artifact & Job Execution Policy (`QA-D-03` / `NEW-AUDIT-03`)"
        in sec_md
    )
    assert "POST /api/v1/challenges/{challenge_id}/jobs" in sec_md
    assert "POST /api/v1/jobs/{job_id}/rerun" in sec_md

    art_state = (fe_src / "features" / "challenges" / "artifactLifecycleState.ts").read_text(
        encoding="utf-8"
    )
    assert "canRunJobs: boolean" in art_state
    assert "canRunJobs: false" in art_state

    ws_view = (fe_src / "features" / "challenges" / "ChallengeWorkspaceView.tsx").read_text(
        encoding="utf-8"
    )
    assert "disabled={runningJob || !artifactControls.canRunJobs}" in ws_view
    assert "!artifactControls.canRunJobs ||" in ws_view

    jobs_view = (fe_src / "features" / "jobs" / "JobsAndToolsViews.tsx").read_text(
        encoding="utf-8"
    )
    assert "selectedJobControls = deriveArchivedArtifactControls" in jobs_view
    assert "!selectedJobControls.canRunJobs" in jobs_view

    for_state = (fe_src / "features" / "labs" / "forensicsLabState.ts").read_text(encoding="utf-8")
    assert "export function deriveForensicsArchivedControls" in for_state
    for token in (
        "canUploadArtifact",
        "canPromoteChildren",
        "canExtractArchives",
        "canSubmitJobs",
    ):
        assert token in for_state

    for_view = (fe_src / "features" / "labs" / "ForensicsLabView.tsx").read_text(encoding="utf-8")
    assert "const forensicsArchived = deriveForensicsArchivedControls" in for_view
    assert "!forensicsArchived.canUploadArtifact" in for_view
    assert "disabled={busy || !forensicsArchived.canSubmitJobs}" in for_view
    assert "disabled={busy || !forensicsArchived.canPromoteChildren}" in for_view
    assert "disabled={busy || !forensicsArchived.canExtractArchives}" in for_view

    nav_state = (fe_src / "components" / "appNavigationState.ts").read_text(encoding="utf-8")
    assert "export function applyTopLevelSectionNavigation" in nav_state
    assert "export function applyOpenChallengeNavigation" in nav_state
    assert "export function applyWorkspaceLabHandoffNavigation" in nav_state
    assert 'selectedChallengeInitialTab: "overview"' in nav_state

    app_src = (fe_src / "App.tsx").read_text(encoding="utf-8")
    assert "selectedChallengeInitialTab" in app_src
    assert 'navigateToTopLevelSection("challenges", "palette")' in app_src
    assert 'navigateToTopLevelSection("lab-crypto", "palette")' in app_src
    assert 'navigateToTopLevelSection("lab-forensics", "palette")' in app_src
    assert "openChallengeWorkspace(" in app_src
    assert "onSelect: () => setActiveSection(" not in app_src
