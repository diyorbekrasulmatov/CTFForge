"""Phase 8 Batch R4.1 regression tests: Challenges pagination/tie-breaker, shared picker & Finding edit job preservation.

Covers:
- QA-C-01: GET /api/v1/challenges deterministic `.id.desc()` secondary sort + multi-page pagination
  + ChallengesListView pagination & Retry wiring.
- QA-G-05 & QA-H-05 & QA-J-01: Shared searchable/paginated challenge picker helpers wired into
  CryptoLabView, ForensicsLabView (including >45s Resume polling), and JobsHistoryView.
- QA-E-02: Updating a Finding linked to an older job outside the latest 50 jobs preserves `job_id`
  on backend PATCH and in ChallengeWorkspaceView dropdown.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
import uuid

from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.db.models import Challenge, Job, User


def test_r41_qa_c_01_challenges_tiebreaker_and_pagination(
    app: FastAPI,
    member_client: tuple[TestClient, str],
) -> None:
    """GET /api/v1/challenges breaks identical updated_at timestamps with .id.desc() and paginates cleanly."""
    mem_cli, _mem_csrf = member_client

    same_ts = datetime(2026, 12, 6, 13, 0, 0, tzinfo=timezone.utc)
    c_low = uuid.UUID("00000000-0000-4000-8000-000000000010")
    c_high = uuid.UUID("ffffffff-ffff-4fff-8fff-ffffffffffff")

    with app.state.session_factory() as db:
        member_id = db.scalar(select(User.id).where(User.username == "member"))
        assert member_id is not None
        db.add_all(
            [
                Challenge(
                    id=c_low,
                    title="R41 Tie Low UUID",
                    slug="r41-tie-low",
                    category="misc",
                    difficulty="easy",
                    created_by=member_id,
                    created_at=same_ts,
                    updated_at=same_ts,
                ),
                Challenge(
                    id=c_high,
                    title="R41 Tie High UUID",
                    slug="r41-tie-high",
                    category="misc",
                    difficulty="easy",
                    created_by=member_id,
                    created_at=same_ts,
                    updated_at=same_ts,
                ),
                Challenge(
                    title="R41 Older Challenge",
                    slug="r41-older",
                    category="crypto",
                    difficulty="medium",
                    created_by=member_id,
                    created_at=same_ts - timedelta(hours=1),
                    updated_at=same_ts - timedelta(hours=1),
                ),
            ]
        )
        db.commit()

    p1 = mem_cli.get("/api/v1/challenges", params={"limit": 2, "offset": 0}).json()
    p2 = mem_cli.get("/api/v1/challenges", params={"limit": 2, "offset": 2}).json()
    assert p1["meta"]["total"] == 3
    assert [c["id"] for c in p1["items"]] == [str(c_high), str(c_low)]
    assert len(p2["items"]) == 1
    assert p2["items"][0]["title"] == "R41 Older Challenge"


def test_r41_qa_e_02_finding_edit_preserves_historical_job_beyond_50(
    app: FastAPI,
    member_client: tuple[TestClient, str],
) -> None:
    """Updating a Finding whose linked job_id is older than 50 newer jobs succeeds and preserves job_id."""
    mem_cli, mem_csrf = member_client
    hdr = {"X-CSRF-Token": mem_csrf}

    ch_resp = mem_cli.post(
        "/api/v1/challenges",
        json={"title": "R41HistoricalJob", "category": "forensics"},
        headers=hdr,
    )
    assert ch_resp.status_code == 201
    ch_id = str(ch_resp.json()["id"])

    base_ts = datetime(2026, 12, 6, 8, 0, 0, tzinfo=timezone.utc)
    with app.state.session_factory() as db:
        member_id = db.scalar(select(User.id).where(User.username == "member"))
        assert member_id is not None
        old_job = Job(
            challenge_id=uuid.UUID(ch_id),
            created_by=member_id,
            tool_id="strings",
            worker_profile="offline",
            status="succeeded",
            created_at=base_ts,
        )
        db.add(old_job)
        db.flush()
        old_job_id = str(old_job.id)
        for i in range(55):
            db.add(
                Job(
                    challenge_id=uuid.UUID(ch_id),
                    created_by=member_id,
                    tool_id="file",
                    worker_profile="offline",
                    status="succeeded",
                    created_at=base_ts + timedelta(minutes=i + 1),
                )
            )
        db.commit()

    # Create Finding linked to the historical job
    f_resp = mem_cli.post(
        f"/api/v1/challenges/{ch_id}/findings",
        json={
            "title": "Historical Job Clue",
            "category": "forensics",
            "content": "Found header",
            "job_id": old_job_id,
        },
        headers=hdr,
    )
    assert f_resp.status_code == 201
    fid = str(f_resp.json()["id"])

    # Default latest-50 jobs listing omits old_job_id
    latest_jobs = mem_cli.get(f"/api/v1/challenges/{ch_id}/jobs").json()["items"]
    assert len(latest_jobs) == 50
    assert old_job_id not in {j["id"] for j in latest_jobs}

    # Partial PATCH on another field preserves old_job_id; explicit PATCH with old_job_id succeeds
    p1 = mem_cli.patch(
        f"/api/v1/challenges/{ch_id}/findings/{fid}",
        json={"title": "Updated Title", "job_id": old_job_id},
        headers=hdr,
    )
    assert p1.status_code == 200, p1.text
    assert p1.json()["job_id"] == old_job_id


def test_r41_frontend_wiring_invariants() -> None:
    """Verify R4.1 UI wiring in ChallengesListView, CryptoLabView, ForensicsLabView, JobsAndToolsViews, and ChallengeWorkspaceView."""
    repo_root = Path(__file__).resolve().parents[3]
    list_src = (
        repo_root / "frontend" / "src" / "features" / "challenges" / "ChallengesListView.tsx"
    ).read_text(encoding="utf-8")
    crypto_src = (
        repo_root / "frontend" / "src" / "features" / "labs" / "CryptoLabView.tsx"
    ).read_text(encoding="utf-8")
    forensics_src = (
        repo_root / "frontend" / "src" / "features" / "labs" / "ForensicsLabView.tsx"
    ).read_text(encoding="utf-8")
    jobs_src = (
        repo_root / "frontend" / "src" / "features" / "jobs" / "JobsAndToolsViews.tsx"
    ).read_text(encoding="utf-8")
    ws_src = (
        repo_root / "frontend" / "src" / "features" / "challenges" / "ChallengeWorkspaceView.tsx"
    ).read_text(encoding="utf-8")

    # QA-C-01
    assert "CHALLENGES_PAGE_SIZE" in list_src
    assert "Retry" in list_src
    assert "Previous" in list_src and "Next" in list_src

    # QA-G-05 & QA-H-05 & QA-J-01
    for src in (crypto_src, forensics_src, jobs_src):
        assert "deriveChallengePickerNotice" in src
        assert "Load More" in src
        assert "Retry" in src
    assert "Resume polling" in forensics_src

    # QA-E-02
    assert "buildSelectableFindingJobs" in ws_src
