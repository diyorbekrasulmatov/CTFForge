"""P0-4 regression tests: job polling/lifecycle contracts, OutputDock error metadata, session expiry/CSRF, and Dashboard SQL states."""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path
from typing import Any
import uuid

from fastapi.testclient import TestClient
from sqlalchemy import select

from app.core.crypto import hash_password
from app.core.security import hash_session_token
from app.db.base import utc_now
from app.db.models import ChallengeFile, Job, SessionRecord, User


def test_p0_4_job_lifecycle_cancel_rerun_and_error_metadata_contracts(
    app: Any,
    member_client: tuple[TestClient, str],
) -> None:
    """Verify GET /jobs/{id}, POST /cancel, POST /rerun, error_message, exit_code, and redaction contracts."""
    cli, csrf = member_client
    hdr = {"X-CSRF-Token": csrf}

    ch_resp = cli.post(
        "/api/v1/challenges",
        json={"title": "P04JobLifecycleCheck", "category": "forensics"},
        headers=hdr,
    )
    assert ch_resp.status_code == 201
    ch_id = str(ch_resp.json()["id"])

    secret_token = "p0_4_job_redaction_secret_6101"
    artifact_bytes = f"HEADER_DATA\nCTF{{{secret_token}}}\nTRAILER_DATA\n".encode("utf-8")
    up_resp = cli.post(
        f"/api/v1/challenges/{ch_id}/files",
        files={"file": ("sample.bin", artifact_bytes, "application/octet-stream")},
        headers=hdr,
    )
    assert up_resp.status_code == 201
    file_id = str(up_resp.json()["id"])

    # Submit allowlisted 'strings' job -> inline test backend completes & populates redacted stdout_preview
    submit_resp = cli.post(
        f"/api/v1/challenges/{ch_id}/jobs",
        json={"tool_id": "strings", "file_id": file_id, "params": {"min_len": 4}},
        headers=hdr,
    )
    assert submit_resp.status_code == 201
    created_job = submit_resp.json()
    job_id = str(created_job["id"])

    polled = cli.get(f"/api/v1/jobs/{job_id}")
    assert polled.status_code == 200
    polled_json = polled.json()
    assert polled_json["id"] == job_id
    assert polled_json["challenge_id"] == ch_id
    assert polled_json["status"] == "succeeded"
    assert polled_json["exit_code"] == 0
    assert secret_token not in polled_json["stdout_preview"]
    assert "CTF{***REDACTED***}" in polled_json["stdout_preview"]

    # Rerun creates a distinct job that can also be fetched via GET /jobs/{id}
    rerun_resp = cli.post(f"/api/v1/jobs/{job_id}/rerun", headers=hdr)
    assert rerun_resp.status_code == 201
    rerun_json = rerun_resp.json()
    assert rerun_json["id"] != job_id
    assert rerun_json["challenge_id"] == ch_id
    assert rerun_json["status"] == "succeeded"

    # Queued job cancelled via POST /cancel records status='cancelled' and safe error_message
    with app.state.session_factory() as db:
        cf = db.get(ChallengeFile, uuid.UUID(file_id))
        assert cf is not None
        queued_job = Job(
            challenge_id=uuid.UUID(ch_id),
            file_id=cf.id,
            created_by=cf.uploaded_by,
            tool_id="strings",
            worker_profile="light",
            status="queued",
            params_json={"min_len": 4},
            equivalent_cli="strings -n 4 input",
        )
        db.add(queued_job)
        db.commit()
        queued_job_id = str(queued_job.id)

    cancel_resp = cli.post(f"/api/v1/jobs/{queued_job_id}/cancel", headers=hdr)
    assert cancel_resp.status_code == 200
    cancelled_json = cancel_resp.json()
    assert cancelled_json["status"] == "cancelled"
    assert cancelled_json["error_message"] == "Job cancelled by operator"

    # Timed-out / failed metadata returned cleanly on GET /jobs/{id} for OutputDock
    with app.state.session_factory() as db:
        j_row = db.get(Job, uuid.UUID(queued_job_id))
        assert j_row is not None
        j_row.status = "timed_out"
        j_row.exit_code = -9
        j_row.error_message = "Execution timed out after 30s"
        db.commit()

    timed_out_get = cli.get(f"/api/v1/jobs/{queued_job_id}").json()
    assert timed_out_get["status"] == "timed_out"
    assert timed_out_get["exit_code"] == -9
    assert timed_out_get["error_message"] == "Execution timed out after 30s"


def test_p0_4_session_expiry_invalid_login_csrf_403_and_relogin_backend_contracts(
    app: Any,
) -> None:
    """Verify bootstrap 401, invalid-login 401, CSRF 403 refresh, expired-session 401, and re-login recovery."""
    username = f"p04_sess_{uuid.uuid4().hex[:8]}"
    password = "StrongTestPassword!234"

    with app.state.session_factory() as db:
        user = User(
            username=username,
            email=f"{username}@example.local",
            password_hash=hash_password(password),
            role="member",
            is_active=True,
        )
        db.add(user)
        db.commit()

    with TestClient(app) as client:
        # 1. Unauthenticated bootstrap /auth/me returns 401
        assert client.get("/api/v1/auth/me").status_code == 401

        # 2. Invalid credentials on POST /auth/login returns 401 with credential message
        bad_login = client.post(
            "/api/v1/auth/login",
            json={"username": username, "password": "WrongPassword!999"},
        )
        assert bad_login.status_code == 401
        assert "Invalid username or password" in bad_login.json()["error"]["message"]

        # 3. Valid login sets HttpOnly cookie & returns CSRF token
        ok_login = client.post(
            "/api/v1/auth/login",
            json={"username": username, "password": password},
        )
        assert ok_login.status_code == 200
        csrf_1 = str(ok_login.json()["csrf_token"])
        assert client.get("/api/v1/auth/me").status_code == 200

        # 4. Stale/missing CSRF token on active session returns 403 (NOT 401), and /auth/csrf refreshes cleanly
        stale_csrf_post = client.post(
            "/api/v1/challenges",
            json={"title": "StaleCsrfCheck", "category": "crypto"},
            headers={"X-CSRF-Token": "stale-token"},
        )
        assert stale_csrf_post.status_code == 403
        refreshed_csrf = str(client.get("/api/v1/auth/csrf").json()["csrf_token"])
        assert refreshed_csrf == csrf_1
        retry_post = client.post(
            "/api/v1/challenges",
            json={"title": "FreshCsrfCheck", "category": "crypto"},
            headers={"X-CSRF-Token": refreshed_csrf},
        )
        assert retry_post.status_code == 201

        # 5. Expire session server-side -> protected GET and POST both return 401
        raw_cookie = client.cookies.get(app.state.settings.session_cookie_name)
        assert raw_cookie is not None
        tok_hash = hash_session_token(raw_cookie)
        with app.state.session_factory() as db:
            sess = db.scalar(select(SessionRecord).where(SessionRecord.token_hash == tok_hash))
            assert sess is not None
            sess.expires_at = utc_now() - timedelta(minutes=5)
            db.commit()

        assert client.get("/api/v1/dashboard/summary").status_code == 401
        assert (
            client.post(
                "/api/v1/challenges",
                json={"title": "ExpiredPost", "category": "crypto"},
                headers={"X-CSRF-Token": refreshed_csrf},
            ).status_code
            == 401
        )

        # 6. Re-login restores normal authenticated operation with new CSRF token
        relogin = client.post(
            "/api/v1/auth/login",
            json={"username": username, "password": password},
        )
        assert relogin.status_code == 200
        csrf_2 = str(relogin.json()["csrf_token"])
        assert csrf_2 != csrf_1
        assert client.get("/api/v1/dashboard/summary").status_code == 200
        assert (
            client.post(
                "/api/v1/challenges",
                json={"title": "AfterRelogin", "category": "crypto"},
                headers={"X-CSRF-Token": csrf_2},
            ).status_code
            == 201
        )


def test_p0_4_dashboard_summary_empty_vs_populated_sql_counts_and_ownership(
    app: Any,
    admin_client: tuple[TestClient, str],
) -> None:
    """Verify genuine empty-account SQL response vs populated SQL counts and strict ownership scoping."""
    adm_cli, adm_csrf = admin_client
    adm_hdr = {"X-CSRF-Token": adm_csrf}

    # Admin creates a private challenge that must NOT appear in a fresh member's dashboard
    adm_ch = adm_cli.post(
        "/api/v1/challenges",
        json={"title": "AdminOnlyDashboardChallenge", "category": "web"},
        headers=adm_hdr,
    )
    assert adm_ch.status_code == 201

    fresh_user = f"p04_dash_{uuid.uuid4().hex[:8]}"
    fresh_pw = "FreshMemberPassword!234"
    with app.state.session_factory() as db:
        db.add(
            User(
                username=fresh_user,
                email=f"{fresh_user}@example.local",
                password_hash=hash_password(fresh_pw),
                role="member",
                is_active=True,
            )
        )
        db.commit()

    with TestClient(app) as mem_cli:
        login = mem_cli.post(
            "/api/v1/auth/login",
            json={"username": fresh_user, "password": fresh_pw},
        )
        assert login.status_code == 200
        mem_csrf = str(login.json()["csrf_token"])
        mem_hdr = {"X-CSRF-Token": mem_csrf}

        # Genuine empty account state
        empty_dash = mem_cli.get("/api/v1/dashboard/summary")
        assert empty_dash.status_code == 200
        empty_json = empty_dash.json()
        assert empty_json["counts"]["total_challenges"] == 0
        assert empty_json["counts"]["active_challenges"] == 0
        assert empty_json["counts"]["solved_challenges"] == 0
        assert empty_json["counts"]["total_jobs"] == 0
        assert empty_json["counts"]["total_findings"] == 0
        assert empty_json["counts"]["tools_total"] >= 5
        assert empty_json["recent_challenges"] == []
        assert empty_json["recent_jobs"] == []
        assert empty_json["recent_findings"] == []

        # Populate member challenge + finding + candidate flag -> verify real SQL counts update
        ch_resp = mem_cli.post(
            "/api/v1/challenges",
            json={"title": "MemberPopulatedChallenge", "category": "crypto"},
            headers=mem_hdr,
        )
        assert ch_resp.status_code == 201
        ch_id = str(ch_resp.json()["id"])

        assert (
            mem_cli.post(
                f"/api/v1/challenges/{ch_id}/findings",
                json={"title": "Factorization clue", "category": "crypto", "content": "Close primes"},
                headers=mem_hdr,
            ).status_code
            == 201
        )
        assert (
            mem_cli.post(
                f"/api/v1/challenges/{ch_id}/flags",
                json={"value": "CTF{p04_cand_9012}", "status": "candidate", "mark_challenge_solved": False},
                headers=mem_hdr,
            ).status_code
            == 201
        )

        pop_dash = mem_cli.get("/api/v1/dashboard/summary").json()
        assert pop_dash["counts"]["total_challenges"] == 1
        assert pop_dash["counts"]["active_challenges"] == 1
        assert pop_dash["counts"]["total_findings"] == 1
        assert pop_dash["counts"]["flag_candidates"] == 1
        assert len(pop_dash["recent_challenges"]) == 1
        assert pop_dash["recent_challenges"][0]["id"] == ch_id
        assert len(pop_dash["recent_findings"]) == 1
        assert pop_dash["recent_findings"][0]["challenge_id"] == ch_id


def test_p0_4_frontend_wiring_and_security_invariants() -> None:
    """Verify P0-4A..P0-4D frontend source wiring and confirm zero localStorage/sessionStorage token storage."""
    repo_root = Path(__file__).resolve().parents[3]
    ws_src = (
        repo_root / "frontend" / "src" / "features" / "challenges" / "ChallengeWorkspaceView.tsx"
    ).read_text(encoding="utf-8")
    jobs_src = (
        repo_root / "frontend" / "src" / "features" / "jobs" / "JobsAndToolsViews.tsx"
    ).read_text(encoding="utf-8")
    dock_src = (
        repo_root / "frontend" / "src" / "components" / "OutputDock.tsx"
    ).read_text(encoding="utf-8")
    client_src = (repo_root / "frontend" / "src" / "api" / "client.ts").read_text(encoding="utf-8")
    app_src = (repo_root / "frontend" / "src" / "App.tsx").read_text(encoding="utf-8")
    login_src = (
        repo_root / "frontend" / "src" / "features" / "auth" / "LoginView.tsx"
    ).read_text(encoding="utf-8")
    dash_src = (
        repo_root / "frontend" / "src" / "features" / "dashboard" / "DashboardView.tsx"
    ).read_text(encoding="utf-8")

    # P0-4A: JobPollingCoordinator wired in both ChallengeWorkspaceView and JobsHistoryView; old 400ms timer removed
    assert "JobPollingCoordinator" in ws_src
    assert "scheduleChallengeRefresh" not in ws_src
    assert "JobPollingCoordinator" in jobs_src

    # P0-4B: OutputDock wires deriveOutputDockPresentation and no longer uses raw '(empty output)'
    assert "deriveOutputDockPresentation" in dock_src
    assert "presentation.banner" in dock_src
    assert "presentation.truncationNotice" in dock_src
    assert '"(empty output)"' not in dock_src

    # P0-4C: Global unauthorized handler registered without circular imports or Web Storage secrets
    assert "registerUnauthorizedHandler" in client_src
    assert "registerUnauthorizedHandler" in app_src
    assert "createSessionExpiredAppSnapshot" in app_src
    assert "sessionNotice" in login_src
    for auth_file_name, auth_src in (
        ("client.ts", client_src),
        ("App.tsx", app_src),
        ("LoginView.tsx", login_src),
    ):
        assert "localStorage" not in auth_src, f"Forbidden localStorage in {auth_file_name}"
        assert "sessionStorage" not in auth_src, f"Forbidden sessionStorage in {auth_file_name}"

    # P0-4D: DashboardView wires DashboardLoadController & Retry and removes silent setSummary(null) catch
    assert "DashboardLoadController" in dash_src
    assert "deriveDashboardViewState" in dash_src
    assert "Retry" in dash_src
    assert "setSummary(null)" not in dash_src
