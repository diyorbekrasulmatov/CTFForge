"""Phase 8 Wave R10 (Batch R10.3) regression tests for SSE pooling, shutdown races, regex freshness, and enqueue recovery.

Covers:
- POST-R9-AUDIT-05: stream_job_output() closes its short-lived auth/replay session before StreamingResponse
  so QueuePool connections and SQLite WAL read snapshots are never pinned across open SSE lifetimes.
- POST-R9-AUDIT-08: InlineJobBackend.shutdown() prevents newly dequeued futures from launching run_tool_job()
  via shared _shutdown_event, blocks concurrent shutdown(wait=True) callers until retiring executors exit,
  publishes at most one SSE 'done' per cancelled future, and drains retiring executors cleanly on ensure_started().
- POST-R9-AUDIT-12: execute_persisted_job() reads fresh Challenge status & flag_format_regex under quota_lock
  before transitioning to 'running', preventing archived or updated regexes from regressing in-process state.
- POST-R9-AUDIT-15: submit_job() records job.failed timeline and recovers queued rows on both shutdown and
  non-shutdown enqueue() exceptions; commit failures emit exit_code=None on SSE 'done'; WAL read-audit routes
  release initial snapshots cleanly.
"""

from __future__ import annotations

import asyncio
import secrets
import threading
import time
import uuid
from pathlib import Path
from typing import Any

import httpx
import pytest
from cryptography.fernet import Fernet
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import QueuePool

from app.config import JobBackendType, RunMode, Settings
from app.core.crypto import hash_password
from app.core.logging import (
    clear_custom_flag_regexes,
    get_registered_custom_flag_pattern_count,
    unregister_custom_flag_regex,
)
from app.db.base import Base
from app.db.models import Challenge, ChallengeFile, Flag, Job, JobArtifact, TimelineEvent, User
from app.jobs import backend as jobs_backend
from app.jobs.backend import InlineJobBackend, JobBackendShutdownError, JobEventBus, reconcile_orphaned_jobs
from app.main import create_app
from runner.executor import ExecutionResult


def _create_challenge_and_file(member_client: tuple[TestClient, str]) -> tuple[str, str]:
    mem_cli, mem_csrf = member_client
    headers = {"X-CSRF-Token": mem_csrf}
    ch = mem_cli.post(
        "/api/v1/challenges",
        json={
            "title": f"R103Challenge-{uuid.uuid4().hex[:6]}",
            "category": "misc",
            "flag_format_regex": r"ALPHAX\{[A-Z0-9_]+\}",
        },
        headers=headers,
    )
    assert ch.status_code == 201
    cid = str(ch.json()["id"])
    up = mem_cli.post(
        f"/api/v1/challenges/{cid}/files",
        files={"file": ("input.bin", b"r103 payload", "application/octet-stream")},
        headers=headers,
    )
    assert up.status_code == 201
    return cid, str(up.json()["id"])


def _seed_queued_job(app: FastAPI, cid: str, fid: str) -> uuid.UUID:
    with app.state.session_factory() as db:
        owner_id = db.get(Challenge, uuid.UUID(cid)).created_by  # type: ignore[union-attr]
        job = Job(
            challenge_id=uuid.UUID(cid),
            file_id=uuid.UUID(fid),
            created_by=owner_id,
            tool_id="file",
            worker_profile="offline",
            status="queued",
            params_json={"brief": True, "mime": False},
            equivalent_cli="file -b -- ./target_artifact",
        )
        db.add(job)
        db.commit()
        return job.id


def test_r103_sse_stream_releases_db_pool_connections_before_streaming(
    test_settings: Settings,
    monkeypatch: Any,
) -> None:
    """POST-R9-AUDIT-05: Multiple open SSE streams must NOT exhaust a tiny QueuePool(size=1, max_overflow=0)."""
    app = create_app(test_settings)
    # Replace with a tiny QueuePool(size=1, max_overflow=0) on file-backed SQLite WAL
    old_engine = app.state.engine
    small_engine = create_engine(
        test_settings.database_url,
        poolclass=QueuePool,
        pool_size=1,
        max_overflow=0,
        pool_timeout=1.0,
        connect_args={"check_same_thread": False},
    )
    small_sf = sessionmaker(bind=small_engine, autoflush=False, autocommit=False, expire_on_commit=False)
    app.state.engine = small_engine
    app.state.session_factory = small_sf
    if hasattr(app.state.job_backend, "_session_factory"):
        app.state.job_backend._session_factory = small_sf
    old_engine.dispose()
    Base.metadata.create_all(bind=small_engine)
    with small_sf() as db:
        db.add(
            User(
                username="admin",
                email="admin@ctfforge.local",
                password_hash=hash_password("AdminPass123!"),
                role="admin",
                is_active=True,
            )
        )
        db.commit()

    try:
        with TestClient(app) as client:
            login = client.post(
                "/api/v1/auth/login",
                json={"username": "admin", "password": "AdminPass123!"},
            )
            assert login.status_code == 200
            csrf = login.json()["csrf_token"]
            headers = {"X-CSRF-Token": csrf}

            ch = client.post(
                "/api/v1/challenges",
                json={"title": "SSEPoolTest", "category": "misc"},
                headers=headers,
            ).json()
            cid = ch["id"]
            up = client.post(
                f"/api/v1/challenges/{cid}/files",
                files={"file": ("sample.bin", b"hello sse", "application/octet-stream")},
                headers=headers,
            ).json()
            fid = up["id"]
            jid = _seed_queued_job(app, cid, fid)

            # Mark job active so stream_job_output stays open streaming live events
            bus: JobEventBus = app.state.job_event_bus
            bus.mark_active(str(jid))
            session_cookie = client.cookies.get("ctfforge_session")
            assert session_cookie

            observed: dict[str, Any] = {}

            async def _exercise_concurrent_sse_and_db() -> None:
                # Invoke FastAPI ASGI app directly with asyncio queues so body chunks arrive in
                # real time while event_generator() stays suspended mid-stream (avoiding httpx ASGITransport buffering).
                out_q: asyncio.Queue[dict[str, Any]] = asyncio.Queue()

                async def _receive() -> dict[str, Any]:
                    await asyncio.sleep(60)
                    return {"type": "http.disconnect"}

                async def _send(msg: dict[str, Any]) -> None:
                    await out_q.put(msg)

                scope = {
                    "type": "http",
                    "asgi": {"version": "3.0"},
                    "http_version": "1.1",
                    "method": "GET",
                    "scheme": "http",
                    "path": f"/api/v1/jobs/{jid}/stream",
                    "raw_path": f"/api/v1/jobs/{jid}/stream".encode("ascii"),
                    "query_string": b"",
                    "headers": [(b"cookie", f"ctfforge_session={session_cookie}".encode("ascii"))],
                    "client": ("127.0.0.1", 12345),
                    "server": ("testserver", 80),
                    "app": app,
                }
                sse_task = asyncio.create_task(app(scope, _receive, _send))
                try:
                    start_msg = await asyncio.wait_for(out_q.get(), timeout=2.0)
                    observed["sse_status"] = start_msg["status"]
                    first_body = await asyncio.wait_for(out_q.get(), timeout=2.0)
                    observed["first_line"] = first_body.get("body", b"").decode("utf-8")

                    # While SSE stream is STILL open & suspended, the 1-connection QueuePool must be idle!
                    observed["checkedout_during_sse"] = small_engine.pool.checkedout()

                    transport = httpx.ASGITransport(app=app)
                    async with httpx.AsyncClient(
                        transport=transport,
                        base_url="http://testserver",
                        cookies=dict(client.cookies),
                    ) as acli:
                        api_res = await acli.get("/api/v1/challenges")
                        observed["api_status_during_sse"] = api_res.status_code

                    bus.publish(str(jid), {"type": "done", "status": "succeeded", "exit_code": 0})
                    bus.mark_inactive(str(jid))

                    body_chunks: list[str] = []
                    while True:
                        msg = await asyncio.wait_for(out_q.get(), timeout=2.0)
                        if msg["type"] == "http.response.body":
                            body_chunks.append(msg.get("body", b"").decode("utf-8"))
                            if not msg.get("more_body", False):
                                break
                    await asyncio.wait_for(sse_task, timeout=2.0)
                    observed["rest_lines"] = body_chunks
                finally:
                    if not sse_task.done():
                        sse_task.cancel()

            asyncio.run(_exercise_concurrent_sse_and_db())
            assert observed["sse_status"] == 200
            assert "event: status" in observed["first_line"]
            assert observed["checkedout_during_sse"] == 0
            assert observed["api_status_during_sse"] == 200
            assert any("succeeded" in ln for ln in observed["rest_lines"])
    finally:
        small_engine.dispose()


def test_r103_inline_backend_shutdown_blocks_dequeued_and_concurrent_waiters(
    app: FastAPI,
    member_client: tuple[TestClient, str],
    monkeypatch: Any,
) -> None:
    """POST-R9-AUDIT-08: Shared _shutdown_event stops dequeued jobs before spawn, concurrent shutdown(wait=True) waits, and done emits once."""
    cid, fid = _create_challenge_and_file(member_client)
    bus = JobEventBus()
    backend = InlineJobBackend(
        session_factory=app.state.session_factory,
        settings=app.state.settings,
        event_bus=bus,
        sync_mode=False,
        max_workers=1,
    )

    worker_entered = threading.Event()
    release_worker = threading.Event()
    called_jobs: list[str] = []

    def _slow_tool(**kw: Any) -> ExecutionResult:
        called_jobs.append(str(kw.get("blob_path")))
        worker_entered.set()
        release_worker.wait(timeout=2.0)
        return ExecutionResult(status="cancelled" if kw["cancel_check"]() else "succeeded", exit_code=0, stdout="", stderr="", is_truncated=False)

    monkeypatch.setattr(jobs_backend, "run_tool_job", _slow_tool)

    jid_running = _seed_queued_job(app, cid, fid)
    jid_queued = _seed_queued_job(app, cid, fid)
    sub_q_queued = bus.subscribe(str(jid_queued))

    backend.enqueue(jid_running)
    assert worker_entered.wait(timeout=2.0)
    backend.enqueue(jid_queued)

    # Concurrent shutdown(wait=True): Thread 2 must ALSO wait until worker exits!
    t2_finished_at: list[float] = []
    t1 = threading.Thread(target=lambda: backend.shutdown(wait=True))
    t2 = threading.Thread(target=lambda: (backend.shutdown(wait=True), t2_finished_at.append(time.monotonic())))
    t1.start()
    time.sleep(0.03)
    t2.start()
    time.sleep(0.15)
    assert t2.is_alive(), "Concurrent shutdown(wait=True) returned before active worker finished"
    release_time = time.monotonic()
    release_worker.set()
    t1.join(timeout=2.0)
    t2.join(timeout=2.0)
    assert t2_finished_at and t2_finished_at[0] >= release_time - 0.01

    # Queued job receives at most ONE 'done' event
    done_events = []
    while not sub_q_queued.empty():
        ev = sub_q_queued.get_nowait()
        if ev.get("type") == "done":
            done_events.append(ev)
    assert len(done_events) <= 1
    bus.unsubscribe(str(jid_queued), sub_q_queued)

    # Restart cleanly via ensure_started() and verify dequeued future seeing _shutdown_event NEVER spawns run_tool_job
    backend.ensure_started()
    called_before_dequeued = len(called_jobs)
    jid_dequeued = _seed_queued_job(app, cid, fid)
    shutdown_ev = threading.Event()
    shutdown_ev.set()
    jobs_backend.execute_persisted_job(
        jid_dequeued,
        session_factory=app.state.session_factory,
        settings=app.state.settings,
        event_bus=bus,
        cancel_flags={},
        cancel_lock=backend._cancel_lock,
        shutdown_event=shutdown_ev,
    )
    assert len(called_jobs) == called_before_dequeued
    with app.state.session_factory() as db:
        row = db.get(Job, jid_dequeued)
        assert row is not None and row.status == "cancelled"

    backend.shutdown(wait=True)


def test_r103_fresh_challenge_regex_and_archived_status_in_execute_job(
    app: FastAPI,
    member_client: tuple[TestClient, str],
    monkeypatch: Any,
) -> None:
    """POST-R9-AUDIT-12: execute_persisted_job must read fresh Challenge status/regex under quota_lock before 'running'."""
    mem_cli, mem_csrf = member_client
    headers = {"X-CSRF-Token": mem_csrf}
    cid, fid = _create_challenge_and_file(member_client)

    try:
        # Case A: Challenge updated to a new regex BEFORE execute_persisted_job reaches quota_lock/'running'
        jid_upd = _seed_queued_job(app, cid, fid)
        patch_resp = mem_cli.patch(
            f"/api/v1/challenges/{cid}",
            json={"flag_format_regex": r"BETAX\{[A-Z0-9_]+\}"},
            headers=headers,
        )
        assert patch_resp.status_code == 200

        monkeypatch.setattr(
            jobs_backend,
            "run_tool_job",
            lambda **_kw: ExecutionResult(
                status="succeeded",
                exit_code=0,
                stdout="BETAX{FRESH_SECRET_VALUE}\n",
                stderr="",
                is_truncated=False,
            ),
        )
        bus = JobEventBus()
        jobs_backend.execute_persisted_job(
            jid_upd,
            session_factory=app.state.session_factory,
            settings=app.state.settings,
            event_bus=bus,
            cancel_flags={},
            cancel_lock=threading.Lock(),
        )
        with app.state.session_factory() as db:
            row_upd = db.get(Job, jid_upd)
            assert row_upd is not None
            assert "FRESH_SECRET_VALUE" not in (row_upd.stdout_preview or "")
            assert "BETAX{***REDACTED***}" in (row_upd.stdout_preview or "")

        # Case B: Challenge archived concurrently before execute_persisted_job runs must NOT re-register quota!
        jid_arch = _seed_queued_job(app, cid, fid)
        arch_resp = mem_cli.post(f"/api/v1/challenges/{cid}/archive", headers=headers)
        assert arch_resp.status_code == 200
        clear_custom_flag_regexes()
        assert get_registered_custom_flag_pattern_count() == 0

        jobs_backend.execute_persisted_job(
            jid_arch,
            session_factory=app.state.session_factory,
            settings=app.state.settings,
            event_bus=bus,
            cancel_flags={},
            cancel_lock=threading.Lock(),
        )
        assert get_registered_custom_flag_pattern_count() == 0
    finally:
        unregister_custom_flag_regex(cid)
        clear_custom_flag_regexes()


def test_r103_submit_job_enqueue_failure_timeline_commit_exc_none_and_wal_audit_routes(
    app: FastAPI,
    member_client: tuple[TestClient, str],
    monkeypatch: Any,
) -> None:
    """POST-R9-AUDIT-15: submit_job recovers queued row & logs job.failed on shutdown AND generic enqueue errors."""
    mem_cli, mem_csrf = member_client
    headers = {"X-CSRF-Token": mem_csrf}
    cid, fid = _create_challenge_and_file(member_client)

    # 1. JobBackendShutdownError (HTTP 503) + non-shutdown RuntimeError (re-raised, still failed + timeline)
    def _fail_shutdown(_jid: uuid.UUID) -> None:
        raise JobBackendShutdownError("stopping")

    monkeypatch.setattr(app.state.job_backend, "enqueue", _fail_shutdown)
    resp_shut = mem_cli.post(
        f"/api/v1/challenges/{cid}/jobs",
        json={"tool_id": "file", "file_id": fid, "params": {"brief": True}},
        headers=headers,
    )
    assert resp_shut.status_code == 503
    assert resp_shut.json()["error"]["message"] == "Job runner is shutting down"

    def _fail_runtime(_jid: uuid.UUID) -> None:
        raise RuntimeError("redis offline")

    monkeypatch.setattr(app.state.job_backend, "enqueue", _fail_runtime)
    with pytest.raises(RuntimeError, match="redis offline"):
        mem_cli.post(
            f"/api/v1/challenges/{cid}/jobs",
            json={"tool_id": "file", "file_id": fid, "params": {"brief": True}},
            headers=headers,
        )

    with app.state.session_factory() as db:
        jobs = db.scalars(select(Job).where(Job.challenge_id == uuid.UUID(cid))).all()
        assert len(jobs) == 2
        assert all(j.status == "failed" for j in jobs)
        tl_failed = db.scalars(
            select(TimelineEvent).where(
                TimelineEvent.challenge_id == uuid.UUID(cid),
                TimelineEvent.event_type == "job.failed",
            )
        ).all()
        assert len(tl_failed) == 2

    # 2. commit_exc failure on execute_persisted_job must publish SSE 'done' with exit_code=None
    jid_commit_err = _seed_queued_job(app, cid, fid)
    monkeypatch.setattr(
        jobs_backend,
        "run_tool_job",
        lambda **_kw: ExecutionResult(status="succeeded", exit_code=42, stdout="ok", stderr="", is_truncated=False),
    )
    orig_sf = app.state.session_factory
    call_idx = {"n": 0}

    class _FailCommitSession:
        def __init__(self, inner: Any, idx: int) -> None:
            self._inner = inner
            self._idx = idx

        def __enter__(self) -> _FailCommitSession:
            self._inner.__enter__()
            return self

        def __exit__(self, *args: Any) -> Any:
            return self._inner.__exit__(*args)

        def commit(self) -> None:
            if self._idx == 2:
                raise RuntimeError("simulated commit error")
            return self._inner.commit()

        def __getattr__(self, item: str) -> Any:
            return getattr(self._inner, item)

    def _wrapped_sf() -> Any:
        call_idx["n"] += 1
        return _FailCommitSession(orig_sf(), call_idx["n"])

    bus2 = JobEventBus()
    sub2 = bus2.subscribe(str(jid_commit_err))
    with pytest.raises(RuntimeError, match="simulated commit error"):
        jobs_backend.execute_persisted_job(
            jid_commit_err,
            session_factory=_wrapped_sf,  # type: ignore[arg-type]
            settings=app.state.settings,
            event_bus=bus2,
            cancel_flags={},
            cancel_lock=threading.Lock(),
        )
    done_ev = None
    while not sub2.empty():
        ev = sub2.get_nowait()
        if ev.get("type") == "done":
            done_ev = ev
    assert done_ev is not None
    assert done_ev["status"] == "failed"
    assert done_ev["exit_code"] is None
    bus2.unsubscribe(str(jid_commit_err), sub2)

    # 3. Verify reconcile_orphaned_jobs & write-first SQL ordering in all 4 read-audit GET routes
    jid_orphan = _seed_queued_job(app, cid, fid)
    assert reconcile_orphaned_jobs(orig_sf) >= 1
    with orig_sf() as db:
        row_o = db.get(Job, jid_orphan)
        assert row_o is not None and row_o.status == "failed"

    # Seed a vaulted Flag & a JobArtifact for reveal_flag and download_job_artifact
    flag_resp = mem_cli.post(
        f"/api/v1/challenges/{cid}/flags",
        json={"value": "ALPHAX{WAL_AUDIT_SECRET}"},
        headers=headers,
    )
    assert flag_resp.status_code == 201
    flag_id = str(flag_resp.json()["id"])

    art_id = uuid.uuid4()
    art_rel = f"test_art_{art_id.hex}.txt"
    art_path = app.state.settings.storage_dir / art_rel
    art_path.parent.mkdir(parents=True, exist_ok=True)
    art_bytes = b"artifact content\n"
    art_path.write_bytes(art_bytes)
    with orig_sf() as db:
        art = JobArtifact(
            id=art_id,
            job_id=jid_orphan,
            challenge_id=uuid.UUID(cid),
            artifact_type="report",
            name="report.txt",
            sha256="0" * 64,
            size_bytes=len(art_bytes),
            storage_relpath=art_rel,
        )
        db.add(art)
        db.commit()

    tx_statements: list[list[str]] = []

    def _on_tx_begin(_conn: Any) -> None:
        tx_statements.append([])

    def _on_tx_sql(_conn: Any, _cursor: Any, statement: str, *_args: Any) -> None:
        first_tok = (statement.lstrip().split(None, 1) or [""])[0].upper()
        if first_tok in {"BEGIN", "PRAGMA", "SAVEPOINT", "RELEASE", "COMMIT", "ROLLBACK"}:
            return
        if not tx_statements:
            tx_statements.append([])
        tx_statements[-1].append(first_tok)

    for url in (
        f"/api/v1/challenges/{cid}/files/{fid}/download",
        f"/api/v1/jobs/{jid_orphan}/artifacts/{art_id}/download",
        f"/api/v1/challenges/{cid}/flags/{flag_id}/reveal",
        f"/api/v1/crypto/challenges/{cid}/files/{fid}/load",
    ):
        tx_statements.clear()
        event.listen(app.state.engine, "begin", _on_tx_begin)
        event.listen(app.state.engine, "before_cursor_execute", _on_tx_sql)
        try:
            route_res = mem_cli.get(url)
        finally:
            event.remove(app.state.engine, "before_cursor_execute", _on_tx_sql)
            event.remove(app.state.engine, "begin", _on_tx_begin)
        assert route_res.status_code == 200, f"{url} -> {route_res.status_code}: {route_res.text}"
        write_txs = [ops for ops in tx_statements if any(op in {"INSERT", "UPDATE", "DELETE"} for op in ops)]
        assert write_txs, f"Expected audit/timeline write tx for {url}, got {tx_statements}"
        for ops in write_txs:
            assert ops[0] in {"INSERT", "UPDATE", "DELETE"}, (
                f"Post-rollback write tx for {url} started with SELECT before DML: {ops}"
            )
