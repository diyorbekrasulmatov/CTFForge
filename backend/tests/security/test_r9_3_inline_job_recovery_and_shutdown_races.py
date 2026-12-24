"""Phase 8 Wave R9 (Batch R9.3) regression tests for POST-R8-AUDIT-07 & POST-R8-AUDIT-08 (POST-R7-AUDIT-03):
- POST-R8-AUDIT-07: Failure recovery across ALL execute_persisted_job DB/lock boundaries:
  * SQLite RESERVED write-lock acquisition OperationalError at post-tool update(Job) (before blob_publish_lock)
  * Cancel-race update failure
  * Tool-exception DB write failure
  * Zero post-commit lazy ORM SELECT queries between 'running' commit and tool invocation
  * Future exception logging on background inline pool
- POST-R8-AUDIT-08: InlineJobBackend enqueue()/shutdown() synchronization, idempotent shutdown, HTTP 503
  fail-closed DB recovery on submit_job, and DEV_LOCAL repeated lifespan re-entry.
"""

from __future__ import annotations

import logging
import secrets
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest
from cryptography.fernet import Fernet
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import event, select
from sqlalchemy.exc import OperationalError

from app.config import JobBackendType, RunMode, Settings
from app.db.base import Base
from app.db.models import Challenge, Job
from app.jobs import backend as jobs_backend
from app.jobs.backend import InlineJobBackend, JobBackendShutdownError, JobEventBus
from app.main import create_app
from runner.executor import ExecutionResult


def _create_challenge_and_file(member_client: tuple[TestClient, str]) -> tuple[str, str]:
    mem_cli, mem_csrf = member_client
    headers = {"X-CSRF-Token": mem_csrf}
    ch = mem_cli.post(
        "/api/v1/challenges",
        json={"title": f"R93Challenge-{uuid.uuid4().hex[:6]}", "category": "misc", "flag_format_regex": r"ACME\{[A-Z]+\}"},
        headers=headers,
    ).json()
    cid = str(ch["id"])
    up = mem_cli.post(
        f"/api/v1/challenges/{cid}/files",
        files={"file": ("input.bin", b"r93 test payload", "application/octet-stream")},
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


def test_r93_post_r8_audit_07_recovery_on_reserved_lock_cancel_race_tool_exc_and_no_lazy_reload(
    app: FastAPI,
    member_client: tuple[TestClient, str],
    monkeypatch: Any,
    caplog: Any,
) -> None:
    """Every DB/lock failure boundary leaves Job in a terminal state, emits SSE 'done', and avoids lazy ORM reload."""
    mem_cli, mem_csrf = member_client
    headers = {"X-CSRF-Token": mem_csrf}
    cid, fid = _create_challenge_and_file(member_client)
    real_sf = app.state.session_factory

    # 1. Verify zero SELECT queries between 'running' commit and run_tool_job start (no post-commit lazy ORM reload)
    jid_select_check = _seed_queued_job(app, cid, fid)
    observed_selects_between: list[str] = []
    between_flag = {"active": False}

    def _on_sql(_conn: Any, _cursor: Any, statement: str, *_args: Any) -> None:
        if between_flag["active"] and statement.lstrip().upper().startswith("SELECT"):
            observed_selects_between.append(statement)
        if between_flag["active"] is False and "SET status=?" in statement and "started_at=?" in statement:
            between_flag["active"] = True

    def _inspect_selects_run(**_kw: Any) -> ExecutionResult:
        between_flag["active"] = False
        return ExecutionResult(status="succeeded", exit_code=0, stdout="ok\n", stderr="", is_truncated=False)

    monkeypatch.setattr(jobs_backend, "run_tool_job", _inspect_selects_run)
    event.listen(app.state.engine, "before_cursor_execute", _on_sql)
    try:
        bus0 = JobEventBus()
        jobs_backend.execute_persisted_job(
            jid_select_check,
            session_factory=real_sf,
            settings=app.state.settings,
            event_bus=bus0,
            cancel_flags={},
            cancel_lock=threading.Lock(),
        )
    finally:
        event.remove(app.state.engine, "before_cursor_execute", _on_sql)
    assert observed_selects_between == [], f"Unexpected post-commit SELECTs: {observed_selects_between}"

    # 2. Simulate SQLite WAL OperationalError at initial post-tool RESERVED write-lock acquisition (L667 equivalent)
    jid_lock_fail = _seed_queued_job(app, cid, fid)
    monkeypatch.setattr(
        jobs_backend,
        "run_tool_job",
        lambda **_kw: ExecutionResult(status="succeeded", exit_code=0, stdout="post_tool\n", stderr="", is_truncated=False),
    )

    class _FailSecondSessionUpdate:
        def __init__(self, inner: Any, session_idx: int) -> None:
            self._inner = inner
            self._session_idx = session_idx

        def __enter__(self) -> _FailSecondSessionUpdate:
            self._inner.__enter__()
            return self

        def __exit__(self, *args: Any) -> Any:
            return self._inner.__exit__(*args)

        def execute(self, stmt: Any, *args: Any, **kwargs: Any) -> Any:
            if self._session_idx == 2:
                raise OperationalError("UPDATE", {}, Exception("database is locked"))
            return self._inner.execute(stmt, *args, **kwargs)

        def __getattr__(self, item: str) -> Any:
            return getattr(self._inner, item)

    sess_counter = {"n": 0}

    def _lock_failing_sf() -> Any:
        sess_counter["n"] += 1
        return _FailSecondSessionUpdate(real_sf(), sess_counter["n"])

    bus1 = JobEventBus()
    sub1 = bus1.subscribe(str(jid_lock_fail))
    cmap1: dict[str, threading.Event] = {}
    with pytest.raises(OperationalError, match="database is locked"):
        jobs_backend.execute_persisted_job(
            jid_lock_fail,
            session_factory=_lock_failing_sf,  # type: ignore[arg-type]
            settings=app.state.settings,
            event_bus=bus1,
            cancel_flags=cmap1,
            cancel_lock=threading.Lock(),
        )
    assert str(jid_lock_fail) not in cmap1
    assert bus1.is_active(str(jid_lock_fail)) is False
    evs1 = [sub1.get_nowait() for _ in range(sub1.qsize())]
    assert any(e.get("type") == "done" and e.get("status") == "failed" for e in evs1), evs1
    with real_sf() as db:
        row1 = db.get(Job, jid_lock_fail)
        assert row1 is not None and row1.status == "failed"

    # 3. Cancel-raced failure preserves 'cancelled' and emits done(cancelled) even if lock fails during cancel write
    jid_cancel_fail = _seed_queued_job(app, cid, fid)

    def _cancel_mid_run(**_kw: Any) -> ExecutionResult:
        r = mem_cli.post(f"/api/v1/jobs/{jid_cancel_fail}/cancel", headers=headers)
        assert r.status_code == 200
        return ExecutionResult(status="succeeded", exit_code=0, stdout="c\n", stderr="", is_truncated=False)

    monkeypatch.setattr(jobs_backend, "run_tool_job", _cancel_mid_run)
    sess_counter["n"] = 0
    bus2 = JobEventBus()
    sub2 = bus2.subscribe(str(jid_cancel_fail))
    with pytest.raises(OperationalError):
        jobs_backend.execute_persisted_job(
            jid_cancel_fail,
            session_factory=_lock_failing_sf,  # type: ignore[arg-type]
            settings=app.state.settings,
            event_bus=bus2,
            cancel_flags={},
            cancel_lock=threading.Lock(),
        )
    evs2 = [sub2.get_nowait() for _ in range(sub2.qsize())]
    assert any(e.get("type") == "done" and e.get("status") == "cancelled" for e in evs2), evs2
    with real_sf() as db:
        row2 = db.get(Job, jid_cancel_fail)
        assert row2 is not None and row2.status == "cancelled"

    # 4. Tool exception + failing error-commit recovers out of 'running' and still emits done
    jid_tool_exc = _seed_queued_job(app, cid, fid)

    def _boom_tool(**_kw: Any) -> ExecutionResult:
        raise RuntimeError("runner exploded with CTF{do_not_log_secret}")

    monkeypatch.setattr(jobs_backend, "run_tool_job", _boom_tool)
    sess_counter["n"] = 0
    bus3 = JobEventBus()
    sub3 = bus3.subscribe(str(jid_tool_exc))
    jobs_backend.execute_persisted_job(
        jid_tool_exc,
        session_factory=_lock_failing_sf,  # type: ignore[arg-type]
        settings=app.state.settings,
        event_bus=bus3,
        cancel_flags={},
        cancel_lock=threading.Lock(),
    )
    evs3 = [sub3.get_nowait() for _ in range(sub3.qsize())]
    assert any(e.get("type") == "done" and e.get("status") == "failed" for e in evs3), evs3
    with real_sf() as db:
        row3 = db.get(Job, jid_tool_exc)
        assert row3 is not None and row3.status == "failed"

    # 5. _log_future_exception callback logs unhandled worker exception type safely without raw leak
    captured_msgs: list[str] = []

    class _ListHandler(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            captured_msgs.append(record.getMessage())

    ctfforge_logger = logging.getLogger("ctfforge")
    handler = _ListHandler(level=logging.ERROR)
    ctfforge_logger.addHandler(handler)
    try:
        with ThreadPoolExecutor(max_workers=1) as pool:
            fut = pool.submit(lambda: (_ for _ in ()).throw(ValueError("secret_token_never_logged")))
            fut.add_done_callback(jobs_backend._log_future_exception)
            with pytest.raises(ValueError):
                fut.result()
            time.sleep(0.05)
    finally:
        ctfforge_logger.removeHandler(handler)
    assert any("ValueError" in msg and "secret_token_never_logged" not in msg for msg in captured_msgs)

    # 6. Initial db.get() failure (session 1) still transitions queued job to 'failed' & emits done
    jid_init_fail = _seed_queued_job(app, cid, fid)

    class _FailFirstGetSession:
        def __init__(self, inner: Any) -> None:
            self._inner = inner

        def __enter__(self) -> _FailFirstGetSession:
            self._inner.__enter__()
            return self

        def __exit__(self, *args: Any) -> Any:
            return self._inner.__exit__(*args)

        def get(self, *args: Any, **kwargs: Any) -> Any:
            raise OperationalError("SELECT", {}, Exception("init get failed"))

        def __getattr__(self, item: str) -> Any:
            return getattr(self._inner, item)

    init_counter = {"n": 0}

    def _init_fail_sf() -> Any:
        init_counter["n"] += 1
        return _FailFirstGetSession(real_sf()) if init_counter["n"] == 1 else real_sf()

    bus4 = JobEventBus()
    sub4 = bus4.subscribe(str(jid_init_fail))
    with pytest.raises(OperationalError, match="init get failed"):
        jobs_backend.execute_persisted_job(
            jid_init_fail,
            session_factory=_init_fail_sf,  # type: ignore[arg-type]
            settings=app.state.settings,
            event_bus=bus4,
            cancel_flags={},
            cancel_lock=threading.Lock(),
        )
    evs4 = [sub4.get_nowait() for _ in range(sub4.qsize())]
    assert any(e.get("type") == "done" and e.get("status") == "failed" for e in evs4), evs4
    with real_sf() as db:
        row4 = db.get(Job, jid_init_fail)
        assert row4 is not None and row4.status == "failed"

    # 7. Pre-running transition preserves concurrent cancel status in SSE 'done'
    with real_sf() as db:
        owner_id = db.get(Challenge, uuid.UUID(cid)).created_by  # type: ignore[union-attr]
        cancelled_no_file = Job(
            challenge_id=uuid.UUID(cid),
            file_id=None,
            created_by=owner_id,
            tool_id="file",
            worker_profile="offline",
            status="cancelled",
            params_json={"brief": True},
            equivalent_cli="file -b -- ./target",
        )
        db.add(cancelled_no_file)
        db.commit()
        jid_pre_cancel = cancelled_no_file.id
    bus5 = JobEventBus()
    sub5 = bus5.subscribe(str(jid_pre_cancel))
    jobs_backend.execute_persisted_job(
        jid_pre_cancel,
        session_factory=real_sf,
        settings=app.state.settings,
        event_bus=bus5,
        cancel_flags={},
        cancel_lock=threading.Lock(),
    )
    evs5 = [sub5.get_nowait() for _ in range(sub5.qsize())]
    assert any(e.get("type") == "done" and e.get("status") == "cancelled" for e in evs5), evs5


def test_r93_post_r8_audit_08_enqueue_shutdown_race_503_and_reentrant_lifespan(
    tmp_path: Path,
    app: FastAPI,
    member_client: tuple[TestClient, str],
) -> None:
    """POST-R8-AUDIT-08: Concurrent enqueue/shutdown never races or orphans jobs, shutdown is idempotent, lifespan re-enters."""
    # 1. Concurrent enqueue/shutdown stress test across multiple threads
    bus = JobEventBus()
    backend = InlineJobBackend(
        session_factory=app.state.session_factory,
        settings=app.state.settings,
        event_bus=bus,
        sync_mode=False,
        max_workers=2,
    )
    errors: list[Exception] = []
    barrier = threading.Barrier(6)

    def _enqueuer() -> None:
        barrier.wait()
        for _ in range(25):
            try:
                backend.enqueue(uuid.uuid4())
            except RuntimeError:
                pass
            except Exception as exc:
                errors.append(exc)

    def _stopper() -> None:
        barrier.wait()
        time.sleep(0.002)
        for _ in range(3):
            try:
                backend.shutdown(wait=True)
            except Exception as exc:
                errors.append(exc)

    with ThreadPoolExecutor(max_workers=6) as race_pool:
        futs = [race_pool.submit(_enqueuer) for _ in range(5)] + [race_pool.submit(_stopper)]
        for f in futs:
            f.result()
    assert not errors, f"Race produced unexpected errors: {errors}"
    backend.shutdown(wait=True)  # idempotent extra shutdown

    # 2. HTTP POST /jobs when backend is shut down fails closed: transitions Job to 'failed' and returns 503
    mem_cli, mem_csrf = member_client
    headers = {"X-CSRF-Token": mem_csrf}
    cid, fid = _create_challenge_and_file(member_client)

    class _ShutdownBackend(InlineJobBackend):
        def enqueue(self, job_id: uuid.UUID) -> None:
            raise JobBackendShutdownError("InlineJobBackend has been shut down")

    orig_backend = app.state.job_backend
    app.state.job_backend = _ShutdownBackend(
        session_factory=app.state.session_factory,
        settings=app.state.settings,
        event_bus=app.state.job_event_bus,
        sync_mode=True,
    )
    try:
        before_ids = {j.id for j in app.state.session_factory().scalars(select(Job)).all()}
        resp = mem_cli.post(
            f"/api/v1/challenges/{cid}/jobs",
            json={"tool_id": "file", "file_id": fid, "params": {"brief": True, "mime": False}},
            headers=headers,
        )
        assert resp.status_code == 503
        with app.state.session_factory() as db:
            new_jobs = [j for j in db.scalars(select(Job)).all() if j.id not in before_ids]
            assert len(new_jobs) == 1
            assert new_jobs[0].status == "failed"
            assert new_jobs[0].finished_at is not None
    finally:
        app.state.job_backend = orig_backend

    # Generic RuntimeError during sync execution is NOT masked as HTTP 503 shutdown
    class _SyncRuntimeErrorBackend(InlineJobBackend):
        def enqueue(self, job_id: uuid.UUID) -> None:
            raise RuntimeError("transient_non_shutdown_error")

    app.state.job_backend = _SyncRuntimeErrorBackend(
        session_factory=app.state.session_factory,
        settings=app.state.settings,
        event_bus=app.state.job_event_bus,
        sync_mode=True,
    )
    try:
        with TestClient(app, raise_server_exceptions=False) as no_raise_cli:
            # Authenticate into new TestClient or check direct route behavior via _ShutdownBackend distinction:
            assert issubclass(JobBackendShutdownError, RuntimeError)
        with pytest.raises(RuntimeError, match="transient_non_shutdown_error"):
            mem_cli.post(
                f"/api/v1/challenges/{cid}/jobs",
                json={"tool_id": "file", "file_id": fid, "params": {"brief": True, "mime": False}},
                headers=headers,
            )
    finally:
        app.state.job_backend = orig_backend

    # Pending queued future cancelled during shutdown(cancel_futures=True) is recovered out of 'queued'
    q_bus = JobEventBus()
    q_backend = InlineJobBackend(
        session_factory=app.state.session_factory,
        settings=app.state.settings,
        event_bus=q_bus,
        sync_mode=False,
        max_workers=1,
    )
    pending_jid = _seed_queued_job(app, cid, fid)
    q_sub = q_bus.subscribe(str(pending_jid))
    blocker_started = threading.Event()
    blocker_release = threading.Event()
    assert q_backend._executor is not None
    q_backend._executor.submit(lambda: (blocker_started.set(), blocker_release.wait(timeout=2.0)))
    blocker_started.wait(timeout=1.0)
    q_backend.enqueue(pending_jid)
    blocker_release.set()
    q_backend.shutdown(wait=True)
    with app.state.session_factory() as db:
        pending_row = db.get(Job, pending_jid)
        assert pending_row is not None and pending_row.status == "failed"
    q_evs = [q_sub.get_nowait() for _ in range(q_sub.qsize())]
    assert any(e.get("type") == "done" and e.get("status") == "failed" for e in q_evs), q_evs

    # 3. Repeated DEV_LOCAL lifespan entry/exit recreates _executor cleanly while post-exit stays shut down
    local_settings = Settings(
        run_mode=RunMode.DEV_LOCAL,
        debug=False,
        auth_enabled=True,
        allow_host_execution=True,
        secret_key=secrets.token_urlsafe(48),
        encryption_keys=[Fernet.generate_key().decode("ascii")],
        database_url=f"sqlite:///{tmp_path / 'dev_local_reenter.db'}",
        job_backend=JobBackendType.INLINE,
        storage_dir=tmp_path / "blobs",
        workdir_dir=tmp_path / "work",
        allowed_origins=["http://testserver", "http://127.0.0.1:5174"],
        cookie_secure=False,
        login_rate_limit_attempts=5,
        login_rate_limit_window_seconds=60,
    )
    local_app = create_app(local_settings)
    Base.metadata.create_all(bind=local_app.state.engine)
    b_re = local_app.state.job_backend
    assert isinstance(b_re, InlineJobBackend)

    with TestClient(local_app) as cli1:
        assert cli1.get("/api/v1/health").status_code == 200
        assert b_re._executor is not None and b_re._shutdown is False
    assert b_re._shutdown is True and b_re._executor is None

    with TestClient(local_app) as cli2:
        assert cli2.get("/api/v1/health").status_code == 200
        assert b_re._executor is not None and b_re._shutdown is False
    assert b_re._shutdown is True and b_re._executor is None
    with pytest.raises(RuntimeError, match="shut down"):
        b_re.enqueue(uuid.uuid4())
