"""Phase 8 Batch R4.2 regression tests: Dashboard tie-breakers and R4.2 UI state/race guards.

Covers:
- QA-B-03: GET /api/v1/dashboard/summary breaks identical timestamps with `.id.desc()` for
  `recent_challenges`, `recent_jobs`, and `recent_findings`, plus Dashboard Refresh control.
- QA-B-04: Dashboard recent-finding/recent-job navigation targets `"findings"`/`"jobs"` tab via App.tsx.
- QA-B-05: DashboardLoadController.reset() on user switch + `"danger"` tone for failed/rejected jobs.
- QA-H-03: ForensicsLabView slot tracking, single-flight Save Finding/Note/Flag, source_type='lab', and downloads.
- QA-I-02 & QA-I-03: ChallengeWorkspaceView single-flight Cancel/Rerun and clean toolLaunchError/toolParamFieldErrors reset.
- QA-J-02 & QA-L-04: JobsHistoryView rerun visibility notice across status filter & ToolsRegistryView error/empty separation.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import uuid

from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.db.models import Challenge, Finding, Job, User


def test_r42_qa_b_03_dashboard_summary_tiebreakers(
    app: FastAPI,
    member_client: tuple[TestClient, str],
) -> None:
    """GET /api/v1/dashboard/summary orders equal-timestamp challenges, jobs, and findings by .id.desc()."""
    mem_cli, _mem_csrf = member_client

    same_ts = datetime(2026, 12, 6, 14, 0, 0, tzinfo=timezone.utc)
    ch_low = uuid.UUID("00000000-0000-4000-8000-000000000101")
    ch_high = uuid.UUID("ffffffff-ffff-4fff-8fff-fffffffff102")
    job_low = uuid.UUID("00000000-0000-4000-8000-000000000201")
    job_high = uuid.UUID("ffffffff-ffff-4fff-8fff-fffffffff202")
    find_low = uuid.UUID("00000000-0000-4000-8000-000000000301")
    find_high = uuid.UUID("ffffffff-ffff-4fff-8fff-fffffffff302")

    with app.state.session_factory() as db:
        member_id = db.scalar(select(User.id).where(User.username == "member"))
        assert member_id is not None
        db.add_all(
            [
                Challenge(
                    id=ch_low,
                    title="R42 Tie Challenge Low",
                    slug="r42-tie-ch-low",
                    category="misc",
                    difficulty="easy",
                    created_by=member_id,
                    created_at=same_ts,
                    updated_at=same_ts,
                ),
                Challenge(
                    id=ch_high,
                    title="R42 Tie Challenge High",
                    slug="r42-tie-ch-high",
                    category="misc",
                    difficulty="easy",
                    created_by=member_id,
                    created_at=same_ts,
                    updated_at=same_ts,
                ),
            ]
        )
        db.flush()
        db.add_all(
            [
                Job(
                    id=job_low,
                    challenge_id=ch_high,
                    tool_id="strings",
                    status="succeeded",
                    created_by=member_id,
                    created_at=same_ts,
                ),
                Job(
                    id=job_high,
                    challenge_id=ch_high,
                    tool_id="binwalk",
                    status="failed",
                    created_by=member_id,
                    created_at=same_ts,
                ),
                Finding(
                    id=find_low,
                    challenge_id=ch_high,
                    title="R42 Tie Finding Low",
                    category="forensics",
                    severity="info",
                    confidence="info",
                    content="low",
                    created_by=member_id,
                    created_at=same_ts,
                    updated_at=same_ts,
                ),
                Finding(
                    id=find_high,
                    challenge_id=ch_high,
                    title="R42 Tie Finding High",
                    category="forensics",
                    severity="info",
                    confidence="info",
                    content="high",
                    created_by=member_id,
                    created_at=same_ts,
                    updated_at=same_ts,
                ),
            ]
        )
        db.commit()

    resp = mem_cli.get("/api/v1/dashboard/summary")
    assert resp.status_code == 200
    body = resp.json()

    assert [item["id"] for item in body["recent_challenges"][:2]] == [str(ch_high), str(ch_low)]
    assert [item["id"] for item in body["recent_jobs"][:2]] == [str(job_high), str(job_low)]
    assert [item["id"] for item in body["recent_findings"][:2]] == [str(find_high), str(find_low)]


def test_r42_static_ui_wiring_all_eight_findings() -> None:
    """Verify static wiring across ForensicsLabView, Workspace, Dashboard, App, JobsHistory, and ToolsRegistry."""
    repo_root = Path(__file__).resolve().parents[3]
    fe_src = repo_root / "frontend" / "src"

    forensics_view = (fe_src / "features" / "labs" / "ForensicsLabView.tsx").read_text(encoding="utf-8")
    forensics_state = (fe_src / "features" / "labs" / "forensicsLabState.ts").read_text(encoding="utf-8")
    for token in (
        "ForensicsSlotTracker",
        'slotTrackerRef.current.begin("pcap_follow")',
        "buildForensicsManualFlagPayload",
        "evaluateForensicsPollStep",
        "executeForensicsSingleFlightSave",
        "saveForensicsNote",
        "Save Note",
        "executeScopedArtifactDownload",
        "handleDownloadArtifact",
    ):
        assert token in forensics_view, f"Missing QA-H-03 token in ForensicsLabView: {token}"
    assert 'source_type: "lab"' in forensics_state

    workspace_view = (fe_src / "features" / "challenges" / "ChallengeWorkspaceView.tsx").read_text(
        encoding="utf-8"
    )
    workspace_state = (fe_src / "features" / "challenges" / "workspaceHexState.ts").read_text(
        encoding="utf-8"
    )
    for token in ("initialTab", "executeSingleFlightJobAction", "busyJobActionKey", "setToolLaunchError"):
        assert token in workspace_view, f"Missing R4.2 token in ChallengeWorkspaceView: {token}"
    assert "toolLaunchError: null" in workspace_state
    assert "toolParamFieldErrors: {}" in workspace_state

    app_src = (fe_src / "App.tsx").read_text(encoding="utf-8")
    dashboard_view = (fe_src / "features" / "dashboard" / "DashboardView.tsx").read_text(encoding="utf-8")
    dashboard_state = (fe_src / "features" / "dashboard" / "dashboardState.ts").read_text(encoding="utf-8")
    assert "selectedChallengeInitialTab" in app_src
    assert 'DashboardLoadController' in dashboard_view
    assert "controllerRef.current?.reset()" in dashboard_view
    assert "getDashboardJobBadgeTone" in dashboard_view
    assert '"findings"' in dashboard_view and '"jobs"' in dashboard_view
    assert "Refresh" in dashboard_view
    assert 'return "danger"' in dashboard_state

    jobs_and_tools = (fe_src / "features" / "jobs" / "JobsAndToolsViews.tsx").read_text(encoding="utf-8")
    tools_state = (fe_src / "features" / "jobs" / "toolsRegistryState.ts").read_text(encoding="utf-8")
    for token in (
        "actionGuardRef",
        "actionBusyKey",
        "pinnedRerunJobRef",
        "isJobHiddenByStatusFilter",
        "Show All Statuses",
        "deriveToolsRegistryViewState",
        "Retry",
        "Refresh",
    ):
        assert token in jobs_and_tools, f"Missing R4.2 token in JobsAndToolsViews: {token}"
    assert "deriveToolsRegistryViewState" in tools_state
