"""Phase 8 Batch R1.2 security & reliability regression tests.

Covers:
- QA-I-01: Startup reconciliation of orphaned queued/running jobs on INLINE
  startup (unblocking file deletion, preserving terminal jobs and RQ backend),
  plus bounded SSE liveness (no-active-producer termination, mid-stream DB
  cancel/delete detection, and keepalive heartbeats for slow live producers).
- QA-I-04: POST /api/v1/jobs/{job_id}/rerun rejects active (queued/running)
  jobs with HTTP 409 Conflict while preserving RBAC/CSRF/404 and allowing
  terminal job reruns.
"""

from __future__ import annotations

import threading
import time
from typing import Any
import uuid

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select

from app import main as app_main
from app.api.v1 import jobs as jobs_api
from app.config import JobBackendType, Settings
from app.db.base import utc_now
from app.db.models import AuditLog, Job, TimelineEvent
from app.jobs.backend import ORPHANED_JOB_RESTART_ERROR, reconcile_orphaned_jobs
from tests.conftest import login_and_get_csrf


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
    filename: str = "sample.bin",
    payload: bytes = b"R12_SAMPLE_ARTIFACT_PAYLOAD\n",
) -> str:
    resp = cli.post(
        f"/api/v1/challenges/{challenge_id}/files",
        files={"file": (filename, payload, "application/octet-stream")},
        headers={"X-CSRF-Token": csrf},
    )
    assert resp.status_code == 201, resp.text
    return str(resp.json()["id"])


# ==============================================================================
# QA-I-01 (Part 1) — Startup Reconciliation of Orphaned Jobs
# ==============================================================================


def test_r12_qa_i_01_startup_reconciles_orphaned_jobs_unblocks_delete_and_preserves_terminal_and_rq(
    app: FastAPI,
    test_settings: Settings,
    member_client: tuple[TestClient, str],
    monkeypatch: Any,
) -> None:
    """Covers QA-I-01 startup reconciliation: fails orphaned queued/running jobs, unblocks delete, preserves terminal and RQ."""
    mem_cli, mem_csrf = member_client
    mem_hdr = {"X-CSRF-Token": mem_csrf}

    ch_id = _create_challenge(mem_cli, mem_csrf, "R12StartupReconcile")
    fid = _upload_sample(mem_cli, mem_csrf, ch_id, "orphan_target.bin")

    # Run a real terminal job first so we verify startup reconciliation leaves terminal rows untouched
    term_resp = mem_cli.post(
        f"/api/v1/challenges/{ch_id}/jobs",
        json={"tool_id": "file", "file_id": fid, "params": {"brief": True}},
        headers=mem_hdr,
    )
    assert term_resp.status_code == 201, term_resp.text
    term_id = uuid.UUID(term_resp.json()["id"])

    with app.state.session_factory() as db:
        term_row = db.get(Job, term_id)
        assert term_row is not None and term_row.status == "succeeded"
        orig_term_finished = term_row.finished_at
        orig_term_exit = term_row.exit_code

        queued_id = uuid.uuid4()
        running_id = uuid.uuid4()
        active_guard_id = uuid.uuid4()
        db.add_all(
            [
                Job(
                    id=queued_id,
                    challenge_id=uuid.UUID(ch_id),
                    file_id=uuid.UUID(fid),
                    created_by=term_row.created_by,
                    tool_id="strings",
                    worker_profile="offline",
                    status="queued",
                    params_json={"min_len": 4},
                    equivalent_cli="strings -n 4 orphan_target.bin",
                ),
                Job(
                    id=running_id,
                    challenge_id=uuid.UUID(ch_id),
                    file_id=uuid.UUID(fid),
                    created_by=term_row.created_by,
                    tool_id="exiftool",
                    worker_profile="offline",
                    status="running",
                    params_json={},
                    equivalent_cli="exiftool orphan_target.bin",
                    started_at=utc_now(),
                ),
                Job(
                    id=active_guard_id,
                    challenge_id=uuid.UUID(ch_id),
                    file_id=uuid.UUID(fid),
                    created_by=term_row.created_by,
                    tool_id="file",
                    worker_profile="offline",
                    status="running",
                    params_json={},
                    equivalent_cli="file orphan_target.bin",
                    started_at=utc_now(),
                ),
            ]
        )
        db.commit()

    # While queued/running jobs exist, artifact deletion is blocked (409)
    blocked_del = mem_cli.delete(f"/api/v1/challenges/{ch_id}/files/{fid}", headers=mem_hdr)
    assert blocked_del.status_code == 409

    # Direct reconcile_orphaned_jobs skips jobs marked active on JobEventBus
    bus = app.state.job_event_bus
    bus.mark_active(str(active_guard_id))
    try:
        reconciled_count = reconcile_orphaned_jobs(app.state.session_factory, event_bus=bus)
        assert reconciled_count == 2
        with app.state.session_factory() as db:
            guarded = db.get(Job, active_guard_id)
            assert guarded is not None and guarded.status == "running"
    finally:
        bus.mark_inactive(str(active_guard_id))

    # Simulate service restart with a brand-new app instance against the same SQLite DB
    restarted_app = app_main.create_app(test_settings)
    with TestClient(restarted_app) as restarted_cli:
        restarted_csrf = login_and_get_csrf(restarted_cli, "member", "MemberPass123!")
        restarted_hdr = {"X-CSRF-Token": restarted_csrf}

        with restarted_app.state.session_factory() as db:
            for jid in (queued_id, running_id, active_guard_id):
                row = db.get(Job, jid)
                assert row is not None
                assert row.status == "failed"
                assert row.error_message == ORPHANED_JOB_RESTART_ERROR
                assert row.finished_at is not None

            term_after = db.get(Job, term_id)
            assert term_after is not None
            assert term_after.status == "succeeded"
            assert term_after.exit_code == orig_term_exit
            assert term_after.finished_at == orig_term_finished

            tml_rows = db.scalars(
                select(TimelineEvent).where(
                    TimelineEvent.challenge_id == uuid.UUID(ch_id),
                    TimelineEvent.event_type == "job.failed",
                )
            ).all()
            reconciled_ids = {
                (ev.details_json or {}).get("job_id")
                for ev in tml_rows
                if (ev.details_json or {}).get("reason") == "service_restart"
            }
            assert reconciled_ids == {str(queued_id), str(running_id), str(active_guard_id)}

        # Reconciled job streams terminate immediately with failed status
        for jid in (queued_id, running_id):
            sse_resp = restarted_cli.get(f"/api/v1/jobs/{jid}/stream")
            assert sse_resp.status_code == 200
            assert sse_resp.headers.get("cache-control") == "no-store"
            assert "event: done" in sse_resp.text
            assert '"failed"' in sse_resp.text

        # Artifact deletion is now unblocked (200)
        unblocked_del = restarted_cli.delete(
            f"/api/v1/challenges/{ch_id}/files/{fid}",
            headers=restarted_hdr,
        )
        assert unblocked_del.status_code == 200, unblocked_del.text

    # RQ backend startup must NOT fail external queued/running jobs
    rq_job_id = uuid.uuid4()
    with restarted_app.state.session_factory() as db:
        db.add(
            Job(
                id=rq_job_id,
                challenge_id=uuid.UUID(ch_id),
                file_id=None,
                tool_id="file",
                worker_profile="offline",
                status="queued",
                params_json={},
                equivalent_cli="file external.bin",
            )
        )
        db.commit()

    class _DummyRQBackend:
        def enqueue(self, job_id: uuid.UUID) -> None:
            pass

        def request_cancel(self, job_id: uuid.UUID) -> None:
            pass

    monkeypatch.setattr(app_main, "create_job_backend", lambda *a, **kw: _DummyRQBackend())
    rq_settings = test_settings.model_copy(update={"job_backend": JobBackendType.RQ})
    with pytest.warns(RuntimeWarning, match=r"^Unsupported runtime configuration: CTFFORGE_JOB_BACKEND=rq selected"):
        rq_app = app_main.create_app(rq_settings)
    with TestClient(rq_app):
        with rq_app.state.session_factory() as db:
            rq_row = db.get(Job, rq_job_id)
            assert rq_row is not None
            assert rq_row.status == "queued"
            assert rq_row.error_message is None


# ==============================================================================
# QA-I-01 (Part 2) — SSE Liveness & Bounded Termination
# ==============================================================================


def test_r12_qa_i_01_sse_liveness_terminates_on_orphan_db_cancel_delete_and_emits_heartbeat(
    app: FastAPI,
    member_client: tuple[TestClient, str],
    monkeypatch: Any,
) -> None:
    """Covers QA-I-01 SSE liveness: orphan producer exit, mid-stream DB cancel/delete exit, and heartbeats."""
    mem_cli, mem_csrf = member_client
    ch_id = _create_challenge(mem_cli, mem_csrf, "R12SseLiveness")
    fid = _upload_sample(mem_cli, mem_csrf, ch_id, "sse_target.bin")

    monkeypatch.setattr(jobs_api, "_SSE_POLL_SLEEP_SECONDS", 0.02)
    monkeypatch.setattr(jobs_api, "_SSE_DB_RECHECK_INTERVAL_SECONDS", 0.05)
    monkeypatch.setattr(jobs_api, "_SSE_INACTIVE_GRACE_SECONDS", 0.15)
    monkeypatch.setattr(jobs_api, "_SSE_HEARTBEAT_INTERVAL_SECONDS", 0.05)

    with app.state.session_factory() as db:
        orphan_job_id = uuid.uuid4()
        cancel_job_id = uuid.uuid4()
        delete_job_id = uuid.uuid4()
        live_job_id = uuid.uuid4()
        db.add_all(
            [
                Job(
                    id=orphan_job_id,
                    challenge_id=uuid.UUID(ch_id),
                    file_id=uuid.UUID(fid),
                    tool_id="strings",
                    worker_profile="offline",
                    status="running",
                    params_json={"min_len": 4},
                    equivalent_cli="strings -n 4 sse_target.bin",
                ),
                Job(
                    id=cancel_job_id,
                    challenge_id=uuid.UUID(ch_id),
                    file_id=uuid.UUID(fid),
                    tool_id="strings",
                    worker_profile="offline",
                    status="queued",
                    params_json={"min_len": 4},
                    equivalent_cli="strings -n 4 sse_target.bin",
                ),
                Job(
                    id=delete_job_id,
                    challenge_id=uuid.UUID(ch_id),
                    file_id=uuid.UUID(fid),
                    tool_id="strings",
                    worker_profile="offline",
                    status="queued",
                    params_json={"min_len": 4},
                    equivalent_cli="strings -n 4 sse_target.bin",
                ),
                Job(
                    id=live_job_id,
                    challenge_id=uuid.UUID(ch_id),
                    file_id=uuid.UUID(fid),
                    tool_id="strings",
                    worker_profile="offline",
                    status="running",
                    params_json={"min_len": 4},
                    equivalent_cli="strings -n 4 sse_target.bin",
                ),
            ]
        )
        db.commit()

    bus = app.state.job_event_bus

    # Case A: Running job with no active producer exits promptly instead of hanging forever
    r_orphan = mem_cli.get(f"/api/v1/jobs/{orphan_job_id}/stream")
    assert r_orphan.status_code == 200
    assert r_orphan.headers.get("cache-control") == "no-store"
    assert r_orphan.headers.get("x-accel-buffering") == "no"
    assert "event: status" in r_orphan.text
    assert "event: done" in r_orphan.text
    assert "no_active_producer" in r_orphan.text
    assert str(orphan_job_id) not in bus._subscribers

    # Case B: Job transitions to 'cancelled' in DB mid-stream -> SSE detects and closes cleanly
    monkeypatch.setattr(jobs_api, "_SSE_INACTIVE_GRACE_SECONDS", 2.0)

    def _cancel_in_db_soon() -> None:
        time.sleep(0.08)
        with app.state.session_factory() as cdb:
            row = cdb.get(Job, cancel_job_id)
            assert row is not None
            row.status = "cancelled"
            row.stdout_preview = "MIDSTREAM_DB_CANCEL_OUT\n"
            row.finished_at = utc_now()
            cdb.commit()

    t_cancel = threading.Thread(target=_cancel_in_db_soon, daemon=True)
    t_cancel.start()
    r_cancel = mem_cli.get(f"/api/v1/jobs/{cancel_job_id}/stream")
    t_cancel.join(timeout=3.0)
    assert r_cancel.status_code == 200
    assert "event: done" in r_cancel.text
    assert '"cancelled"' in r_cancel.text
    assert "MIDSTREAM_DB_CANCEL_OUT" in r_cancel.text
    assert str(cancel_job_id) not in bus._subscribers

    # Case C: Job deleted from DB mid-stream -> SSE exits cleanly
    def _delete_in_db_soon() -> None:
        time.sleep(0.08)
        with app.state.session_factory() as ddb:
            row = ddb.get(Job, delete_job_id)
            if row is not None:
                ddb.delete(row)
                ddb.commit()

    t_del = threading.Thread(target=_delete_in_db_soon, daemon=True)
    t_del.start()
    r_del = mem_cli.get(f"/api/v1/jobs/{delete_job_id}/stream")
    t_del.join(timeout=3.0)
    assert r_del.status_code == 200
    assert "event: done" in r_del.text
    assert str(delete_job_id) not in bus._subscribers

    # Case D: Slow active producer receives keepalive heartbeats, then live output + done
    orig_subscribe = bus.subscribe
    live_subscribed = threading.Event()

    def _spy_subscribe(jid: str) -> Any:
        q = orig_subscribe(jid)
        if jid == str(live_job_id):
            live_subscribed.set()
        return q

    monkeypatch.setattr(bus, "subscribe", _spy_subscribe)
    bus.mark_active(str(live_job_id))

    def _slow_producer() -> None:
        assert live_subscribed.wait(timeout=3.0)
        time.sleep(0.14)
        bus.publish(str(live_job_id), {"type": "output", "stream": "stdout", "chunk": "LIVE_HEARTBEAT_OK\n"})
        with app.state.session_factory() as ldb:
            row = ldb.get(Job, live_job_id)
            assert row is not None
            row.status = "succeeded"
            row.exit_code = 0
            row.finished_at = utc_now()
            ldb.commit()
        bus.mark_inactive(str(live_job_id))
        bus.publish(str(live_job_id), {"type": "done", "status": "succeeded", "exit_code": 0})

    t_live = threading.Thread(target=_slow_producer, daemon=True)
    t_live.start()
    r_live = mem_cli.get(f"/api/v1/jobs/{live_job_id}/stream")
    t_live.join(timeout=5.0)
    assert r_live.status_code == 200
    assert ": heartbeat" in r_live.text
    assert "LIVE_HEARTBEAT_OK" in r_live.text
    assert "event: done" in r_live.text
    assert str(live_job_id) not in bus._subscribers


# ==============================================================================
# QA-I-04 — Reject Rerun on Active (queued/running) Jobs with 409 Conflict
# ==============================================================================


def test_r12_qa_i_04_rerun_rejects_active_jobs_with_409_and_allows_terminal_jobs(
    app: FastAPI,
    admin_client: tuple[TestClient, str],
    member_client: tuple[TestClient, str],
) -> None:
    """Covers QA-I-04: active queued/running rerun returns 409, RBAC/CSRF preserved, terminal jobs rerun."""
    adm_cli, adm_csrf = admin_client
    mem_cli, mem_csrf = member_client
    adm_hdr = {"X-CSRF-Token": adm_csrf}
    mem_hdr = {"X-CSRF-Token": mem_csrf}

    ch_mem = _create_challenge(mem_cli, mem_csrf, "R12RerunMember")
    fid_mem = _upload_sample(mem_cli, mem_csrf, ch_mem, "rerun_mem.bin")

    ch_adm = _create_challenge(adm_cli, adm_csrf, "R12RerunAdmin")
    fid_adm = _upload_sample(adm_cli, adm_csrf, ch_adm, "rerun_adm.bin")

    with app.state.session_factory() as db:
        queued_id = uuid.uuid4()
        running_id = uuid.uuid4()
        adm_running_id = uuid.uuid4()
        failed_id = uuid.uuid4()
        cancelled_id = uuid.uuid4()
        timed_out_id = uuid.uuid4()
        detached_id = uuid.uuid4()

        db.add_all(
            [
                Job(
                    id=queued_id,
                    challenge_id=uuid.UUID(ch_mem),
                    file_id=uuid.UUID(fid_mem),
                    tool_id="file",
                    worker_profile="offline",
                    status="queued",
                    params_json={"brief": True},
                    equivalent_cli="file -b rerun_mem.bin",
                ),
                Job(
                    id=running_id,
                    challenge_id=uuid.UUID(ch_mem),
                    file_id=uuid.UUID(fid_mem),
                    tool_id="strings",
                    worker_profile="offline",
                    status="running",
                    params_json={"min_len": 4},
                    equivalent_cli="strings -n 4 rerun_mem.bin",
                    started_at=utc_now(),
                ),
                Job(
                    id=adm_running_id,
                    challenge_id=uuid.UUID(ch_adm),
                    file_id=uuid.UUID(fid_adm),
                    tool_id="file",
                    worker_profile="offline",
                    status="running",
                    params_json={},
                    equivalent_cli="file rerun_adm.bin",
                    started_at=utc_now(),
                ),
                Job(
                    id=failed_id,
                    challenge_id=uuid.UUID(ch_mem),
                    file_id=uuid.UUID(fid_mem),
                    tool_id="file",
                    worker_profile="offline",
                    status="failed",
                    params_json={"brief": True},
                    equivalent_cli="file -b rerun_mem.bin",
                    finished_at=utc_now(),
                ),
                Job(
                    id=cancelled_id,
                    challenge_id=uuid.UUID(ch_mem),
                    file_id=uuid.UUID(fid_mem),
                    tool_id="file",
                    worker_profile="offline",
                    status="cancelled",
                    params_json={"brief": True},
                    equivalent_cli="file -b rerun_mem.bin",
                    finished_at=utc_now(),
                ),
                Job(
                    id=timed_out_id,
                    challenge_id=uuid.UUID(ch_mem),
                    file_id=uuid.UUID(fid_mem),
                    tool_id="file",
                    worker_profile="offline",
                    status="timed_out",
                    params_json={"brief": True},
                    equivalent_cli="file -b rerun_mem.bin",
                    finished_at=utc_now(),
                ),
                Job(
                    id=detached_id,
                    challenge_id=uuid.UUID(ch_mem),
                    file_id=None,
                    tool_id="file",
                    worker_profile="offline",
                    status="succeeded",
                    params_json={"brief": True},
                    equivalent_cli="file -b rerun_mem.bin",
                    finished_at=utc_now(),
                ),
            ]
        )
        db.commit()

        jobs_before = len(db.scalars(select(Job)).all())
        audits_before = len(db.scalars(select(AuditLog)).all())

    # Secondary TestClient entry on the same app must NOT reconcile mid-test active jobs
    with TestClient(app) as anon:
        assert anon.post(f"/api/v1/jobs/{queued_id}/rerun").status_code == 401

    # Missing CSRF -> 403 csrf_invalid
    no_csrf = mem_cli.post(f"/api/v1/jobs/{queued_id}/rerun")
    assert no_csrf.status_code == 403
    assert no_csrf.json()["error"]["code"] == "csrf_invalid"

    # Non-owner member on admin's active running job -> 403 (never leaks active status as 409)
    foreign_active = mem_cli.post(f"/api/v1/jobs/{adm_running_id}/rerun", headers=mem_hdr)
    assert foreign_active.status_code == 403

    # Nonexistent UUID -> 404
    assert mem_cli.post(f"/api/v1/jobs/{uuid.uuid4()}/rerun", headers=mem_hdr).status_code == 404

    # Active queued and running jobs rejected with 409 Conflict and create zero jobs/audits
    r_q = mem_cli.post(f"/api/v1/jobs/{queued_id}/rerun", headers=mem_hdr)
    assert r_q.status_code == 409, r_q.text
    assert "queued or running" in r_q.json()["error"]["message"]

    r_r = mem_cli.post(f"/api/v1/jobs/{running_id}/rerun", headers=mem_hdr)
    assert r_r.status_code == 409, r_r.text
    assert "queued or running" in r_r.json()["error"]["message"]

    with app.state.session_factory() as db:
        assert len(db.scalars(select(Job)).all()) == jobs_before
        assert len(db.scalars(select(AuditLog)).all()) == audits_before

    # Terminal jobs (failed, cancelled, timed_out, succeeded) rerun cleanly -> 201 Created
    for term_jid in (failed_id, cancelled_id, timed_out_id):
        r_ok = mem_cli.post(f"/api/v1/jobs/{term_jid}/rerun", headers=mem_hdr)
        assert r_ok.status_code == 201, r_ok.text
        assert r_ok.json()["id"] != str(term_jid)
        assert r_ok.json()["status"] == "succeeded"

    # Terminal job with missing target file still returns 400
    r_detached = mem_cli.post(f"/api/v1/jobs/{detached_id}/rerun", headers=mem_hdr)
    assert r_detached.status_code == 400

    # Admin can rerun their own terminal job (after finishing) normally
    with app.state.session_factory() as db:
        adm_row = db.get(Job, adm_running_id)
        assert adm_row is not None
        adm_row.status = "succeeded"
        adm_row.finished_at = utc_now()
        db.commit()
    r_adm_ok = adm_cli.post(f"/api/v1/jobs/{adm_running_id}/rerun", headers=adm_hdr)
    assert r_adm_ok.status_code == 201, r_adm_ok.text
