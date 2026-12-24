"""Phase 8 Wave R8 (Batch R8.3) regression tests for POST-R7-AUDIT-03:
- Concurrent cancel_flags mutation and eviction strictly synchronized by _cancel_lock.
- Final DB commit failure transitions Job out of 'running' to 'failed' (or preserves concurrent
  'cancelled'), cleans orphaned JobArtifact blobs, marks event_bus inactive, pops cancel_flags,
  and delivers terminal SSE 'done' event.
- FastAPI lifespan exit shuts down InlineJobBackend._executor cleanly, signals active cancel flags,
  and rejects subsequent enqueue() calls.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import hashlib
from pathlib import Path
import queue
import secrets
import threading
from typing import Any
import uuid

from cryptography.fernet import Fernet
from fastapi import FastAPI
from fastapi.testclient import TestClient
import pytest
from sqlalchemy.exc import OperationalError

from app.config import JobBackendType, RunMode, Settings
from app.db.base import Base
from app.db.models import Challenge, Job
from app.jobs import backend as jobs_backend
from app.jobs.backend import (
    _MAX_CANCEL_FLAG_ENTRIES,
    InlineJobBackend,
    JobEventBus,
    _get_or_create_cancel_event,
    _pop_cancel_event,
)
from app.main import create_app
from runner.executor import ExecutionResult


def test_r83_post_r7_audit_03_cancel_flags_lock_synchronization_under_eviction_stress(
    app: FastAPI,
) -> None:
    """Concurrent cancel_flags setdefault/pop and eviction under _cancel_lock cause zero races."""
    bus = JobEventBus()
    backend = InlineJobBackend(
        session_factory=app.state.session_factory,
        settings=app.state.settings,
        event_bus=bus,
        sync_mode=True,
    )
    # Pre-seed near eviction threshold so request_cancel continuously evicts while workers mutate keys
    for _ in range(_MAX_CANCEL_FLAG_ENTRIES - 5):
        backend._cancel_flags[str(uuid.uuid4())] = threading.Event()

    errors: list[Exception] = []

    def _cancel_worker(batch_idx: int) -> None:
        try:
            for i in range(60):
                jid = uuid.uuid4()
                backend.request_cancel(jid)
                if i % 3 == 0:
                    key = f"shared-{(batch_idx * 10 + i) % 16}"
                    _pop_cancel_event(backend._cancel_flags, key, backend._cancel_lock)
        except Exception as exc:
            errors.append(exc)

    def _exec_flag_worker(batch_idx: int) -> None:
        try:
            for i in range(60):
                missing_id = uuid.uuid4()
                key = str(missing_id)
                _get_or_create_cancel_event(backend._cancel_flags, key, backend._cancel_lock)
                jobs_backend.execute_persisted_job(
                    missing_id,
                    session_factory=app.state.session_factory,
                    settings=app.state.settings,
                    event_bus=bus,
                    cancel_flags=backend._cancel_flags,
                    cancel_lock=backend._cancel_lock,
                )
                assert key not in backend._cancel_flags
                shared = f"shared-{(batch_idx * 10 + i) % 16}"
                _get_or_create_cancel_event(backend._cancel_flags, shared, backend._cancel_lock)
        except Exception as exc:
            errors.append(exc)

    with ThreadPoolExecutor(max_workers=8) as pool:
        futs = []
        for idx in range(4):
            futs.append(pool.submit(_cancel_worker, idx))
            futs.append(pool.submit(_exec_flag_worker, idx))
        for fut in futs:
            fut.result()

    assert not errors, f"Unexpected thread synchronization error: {errors}"
    # At most the 16 shared keys added outside request_cancel may remain above threshold before next eviction
    assert len(backend._cancel_flags) <= _MAX_CANCEL_FLAG_ENTRIES + 16
    backend.request_cancel(uuid.uuid4())
    assert len(backend._cancel_flags) <= _MAX_CANCEL_FLAG_ENTRIES


def test_r83_post_r7_audit_03_commit_failure_recovers_job_state_blob_and_sse_done(
    app: FastAPI,
    member_client: tuple[TestClient, str],
    monkeypatch: Any,
) -> None:
    """Final db.commit() failure cleans blob, fails job (no orphan 'running'), and emits terminal SSE 'done'."""
    mem_cli, mem_csrf = member_client
    headers = {"X-CSRF-Token": mem_csrf}

    ch = mem_cli.post(
        "/api/v1/challenges",
        json={"title": "R83CommitFailRecovery", "category": "misc"},
        headers=headers,
    ).json()
    cid = str(ch["id"])
    up = mem_cli.post(
        f"/api/v1/challenges/{cid}/files",
        files={"file": ("input.bin", b"r83 commit failure test", "application/octet-stream")},
        headers=headers,
    )
    assert up.status_code == 201
    fid = str(up.json()["id"])

    def _run_failing_commit_job(*, cancel_concurrently: bool) -> tuple[uuid.UUID, Path, dict[str, Any]]:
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
            jid = job.id

        unique_stdout = f"r83_orphan_blob_{uuid.uuid4().hex}\n"
        sha = hashlib.sha256(unique_stdout.encode("utf-8")).hexdigest()
        blob_path = app.state.settings.storage_dir / sha[:2] / sha

        def _fake_run(**_kw: Any) -> ExecutionResult:
            if cancel_concurrently:
                resp = mem_cli.post(f"/api/v1/jobs/{jid}/cancel", headers=headers)
                assert resp.status_code == 200
            return ExecutionResult(
                status="succeeded",
                exit_code=0,
                stdout=unique_stdout,
                stderr="",
                is_truncated=False,
            )

        monkeypatch.setattr(jobs_backend, "run_tool_job", _fake_run)

        bus = JobEventBus()
        sub_q = bus.subscribe(str(jid))
        cancel_map: dict[str, threading.Event] = {}
        cancel_lock = threading.Lock()
        real_sf = app.state.session_factory
        commit_calls = 0

        class _FailingSecondCommitSession:
            def __init__(self, inner: Any) -> None:
                self._inner = inner

            def __enter__(self) -> _FailingSecondCommitSession:
                self._inner.__enter__()
                return self

            def __exit__(self, *args: Any) -> Any:
                return self._inner.__exit__(*args)

            def commit(self) -> None:
                nonlocal commit_calls
                commit_calls += 1
                if commit_calls == 2:
                    raise OperationalError("COMMIT", {}, Exception("simulated commit failure"))
                return self._inner.commit()

            def __getattr__(self, item: str) -> Any:
                return getattr(self._inner, item)

        with pytest.raises(OperationalError):
            jobs_backend.execute_persisted_job(
                jid,
                session_factory=lambda: _FailingSecondCommitSession(real_sf()),  # type: ignore[arg-type]
                settings=app.state.settings,
                event_bus=bus,
                cancel_flags=cancel_map,
                cancel_lock=cancel_lock,
            )

        assert str(jid) not in cancel_map
        assert bus.is_active(str(jid)) is False

        events: list[dict[str, Any]] = []
        while not sub_q.empty():
            events.append(sub_q.get_nowait())
        done_events = [ev for ev in events if ev.get("type") == "done"]
        assert len(done_events) == 1, f"Expected terminal done event on commit failure, got {events}"
        bus.unsubscribe(str(jid), sub_q)
        return jid, blob_path, done_events[0]

    # Case 1: Normal run commit failure -> status='failed' (never orphaned in 'running'), blob removed
    jid_fail, blob_fail, done_fail = _run_failing_commit_job(cancel_concurrently=False)
    assert not blob_fail.exists()
    assert done_fail["status"] == "failed"
    with app.state.session_factory() as db:
        ref_fail = db.get(Job, jid_fail)
        assert ref_fail is not None
        assert ref_fail.status == "failed"
        assert ref_fail.error_message == "Failed to persist job results"
        assert ref_fail.finished_at is not None

    # Case 2: Cancel-raced run commit failure -> preserves 'cancelled' status and SSE emits 'cancelled'
    jid_cancel, blob_cancel, done_cancel = _run_failing_commit_job(cancel_concurrently=True)
    assert not blob_cancel.exists()
    assert done_cancel["status"] == "cancelled"
    with app.state.session_factory() as db:
        ref_cancel = db.get(Job, jid_cancel)
        assert ref_cancel is not None
        assert ref_cancel.status == "cancelled"


def test_r83_post_r7_audit_03_lifespan_shuts_down_inline_executor(tmp_path: Path) -> None:
    """FastAPI lifespan exit shuts down InlineJobBackend._executor, signals cancel events, and blocks new enqueues."""
    local_settings = Settings(
        run_mode=RunMode.DEV_LOCAL,
        debug=False,
        auth_enabled=True,
        allow_host_execution=True,
        secret_key=secrets.token_urlsafe(48),
        encryption_keys=[Fernet.generate_key().decode("ascii")],
        database_url=f"sqlite:///{tmp_path / 'dev_local_shutdown.db'}",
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
    backend = local_app.state.job_backend
    assert isinstance(backend, InlineJobBackend)
    assert backend._executor is not None

    pending_ev = threading.Event()
    backend._cancel_flags["in-flight-job"] = pending_ev

    with TestClient(local_app) as cli:
        health = cli.get("/api/v1/health")
        assert health.status_code == 200

    assert backend._shutdown is True
    assert backend._executor is None
    assert pending_ev.is_set() is True
    with pytest.raises(RuntimeError, match="shut down"):
        backend.enqueue(uuid.uuid4())
