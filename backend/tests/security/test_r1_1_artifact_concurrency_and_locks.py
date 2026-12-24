"""Phase 8 Batch R1.1 security & concurrency regression tests.

Covers:
- QA-D-01: POST /analyze returns safe 404 (never 500) on missing, symlinked,
  traversal, or mid-flight missing physical blobs without leaking paths.
- QA-D-02: Concurrent POST /analyze vs DELETE /files/{id} serializes safely
  under challenge quota lock and handles FK IntegrityError without 500s or
  orphan AnalysisRun rows.
- QA-D-05: Cancel-raced execute_persisted_job (upd.rowcount == 0) acquires
  SQLite RESERVED write lock via explicit UPDATE + db.flush() strictly before
  entering blob_publish_lock in all cases (non-empty and default-matching).
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import hashlib
from pathlib import Path
import threading
from typing import Any
import uuid

from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.db.base import utc_now
from app.db.models import AnalysisResult, AnalysisRun, ChallengeFile, Job, TimelineEvent
from app.jobs import backend as jobs_backend
from app.services import analyzer as analyzer_service
from runner.executor import INCOMPLETE_TERMINATION_NOTICE, ExecutionResult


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


# ==============================================================================
# QA-D-01 — Missing / Symlinked / Traversal / Mid-Flight Blob -> Safe 404
# ==============================================================================


def test_r11_qa_d_01_analyze_missing_symlink_traversal_and_midflight_blob_404(
    app: FastAPI,
    admin_client: tuple[TestClient, str],
    member_client: tuple[TestClient, str],
    tmp_path: Path,
    monkeypatch: Any,
) -> None:
    """Covers QA-D-01: missing/symlink/traversal/mid-flight blob errors return 404 with zero path disclosure."""
    adm_cli, adm_csrf = admin_client
    mem_cli, mem_csrf = member_client
    mem_hdr = {"X-CSRF-Token": mem_csrf}
    adm_hdr = {"X-CSRF-Token": adm_csrf}
    storage_dir = app.state.settings.storage_dir

    ch_mem = _create_challenge(mem_cli, mem_csrf, "R11D01Member")
    ch_other = _create_challenge(mem_cli, mem_csrf, "R11D01Other")
    ch_adm = _create_challenge(adm_cli, adm_csrf, "R11D01Admin")

    fid_valid = _upload_sample(mem_cli, mem_csrf, ch_mem, "valid.bin", b"VALID_R11_PAYLOAD_01")
    fid_adm = _upload_sample(adm_cli, adm_csrf, ch_adm, "adm.bin", b"ADMIN_R11_PAYLOAD_01")

    # Auth / RBAC / cross-challenge isolation remain intact
    with TestClient(app) as anon:
        assert anon.post(f"/api/v1/challenges/{ch_mem}/files/{fid_valid}/analyze").status_code == 401
    assert (
        mem_cli.post(
            f"/api/v1/challenges/{ch_adm}/files/{fid_adm}/analyze",
            headers=mem_hdr,
        ).status_code
        == 403
    )
    assert (
        mem_cli.post(
            f"/api/v1/challenges/{ch_other}/files/{fid_valid}/analyze",
            headers=mem_hdr,
        ).status_code
        == 404
    )

    # Valid baseline analysis succeeds (201)
    r_ok = mem_cli.post(
        f"/api/v1/challenges/{ch_mem}/files/{fid_valid}/analyze",
        headers=mem_hdr,
    )
    assert r_ok.status_code == 201, r_ok.text
    assert r_ok.json()["status"] == "completed"

    # 1. Missing physical blob on disk -> 404 "Stored artifact unavailable" (0 new AnalysisRuns, no paths)
    missing_payload = b"MISSING_BLOB_R11_D01_" + uuid.uuid4().bytes
    missing_sha = hashlib.sha256(missing_payload).hexdigest()
    fid_missing = _upload_sample(mem_cli, mem_csrf, ch_mem, "vanished.bin", missing_payload)
    missing_rel = f"{missing_sha[:2]}/{missing_sha}"
    (storage_dir / missing_rel).unlink()

    with app.state.session_factory() as db:
        runs_before_missing = len(
            db.scalars(select(AnalysisRun).where(AnalysisRun.file_id == uuid.UUID(fid_missing))).all()
        )
    r_missing = mem_cli.post(
        f"/api/v1/challenges/{ch_mem}/files/{fid_missing}/analyze",
        headers=mem_hdr,
    )
    assert r_missing.status_code == 404, r_missing.text
    assert r_missing.json()["error"]["message"] == "Stored artifact unavailable"
    assert str(storage_dir) not in r_missing.text
    assert missing_rel not in r_missing.text
    with app.state.session_factory() as db:
        runs_after_missing = len(
            db.scalars(select(AnalysisRun).where(AnalysisRun.file_id == uuid.UUID(fid_missing))).all()
        )
    assert runs_after_missing == runs_before_missing

    # 2. Symlinked blob path -> 404 "Stored artifact unavailable"
    outside_target = tmp_path / "outside_secret.txt"
    outside_target.write_text("SECRET_OUTSIDE_STORAGE", encoding="utf-8")
    sym_sha = "1" * 64
    sym_dir = storage_dir / sym_sha[:2]
    sym_dir.mkdir(parents=True, exist_ok=True)
    sym_blob = sym_dir / sym_sha
    sym_blob.symlink_to(outside_target)
    sym_fid = uuid.uuid4()
    with app.state.session_factory() as db:
        db.add(
            ChallengeFile(
                id=sym_fid,
                challenge_id=uuid.UUID(ch_mem),
                original_filename="sym.bin",
                sha256=sym_sha,
                md5="1" * 32,
                sha1="1" * 40,
                size_bytes=22,
                detected_mime="application/octet-stream",
                magic_description="data",
                storage_relpath=f"{sym_sha[:2]}/{sym_sha}",
            )
        )
        db.commit()

    r_sym = mem_cli.post(
        f"/api/v1/challenges/{ch_mem}/files/{sym_fid}/analyze",
        headers=mem_hdr,
    )
    assert r_sym.status_code == 404, r_sym.text
    assert r_sym.json()["error"]["message"] == "Stored artifact unavailable"
    assert str(outside_target) not in r_sym.text
    assert str(storage_dir) not in r_sym.text

    # 3. Traversal storage_relpath -> 404 "Stored artifact unavailable"
    trav_fid = uuid.uuid4()
    with app.state.session_factory() as db:
        db.add(
            ChallengeFile(
                id=trav_fid,
                challenge_id=uuid.UUID(ch_mem),
                original_filename="trav.bin",
                sha256="2" * 64,
                md5="2" * 32,
                sha1="2" * 40,
                size_bytes=16,
                detected_mime="application/octet-stream",
                magic_description="data",
                storage_relpath="../../etc/passwd",
            )
        )
        db.commit()

    r_trav = mem_cli.post(
        f"/api/v1/challenges/{ch_mem}/files/{trav_fid}/analyze",
        headers=mem_hdr,
    )
    assert r_trav.status_code == 404, r_trav.text
    assert r_trav.json()["error"]["message"] == "Stored artifact unavailable"
    assert "/etc/passwd" not in r_trav.text

    # 4. Mid-flight blob disappearance inside analyze_file_blob -> 404 (no path leak)
    def _raise_missing(*args: Any, **kwargs: Any) -> dict[str, Any]:
        raise FileNotFoundError(str(storage_dir / "ab" / ("a" * 64)))

    monkeypatch.setattr(analyzer_service, "analyze_file_blob", _raise_missing)
    r_mid = mem_cli.post(
        f"/api/v1/challenges/{ch_mem}/files/{fid_valid}/analyze",
        headers=mem_hdr,
    )
    assert r_mid.status_code == 404, r_mid.text
    assert r_mid.json()["error"]["message"] == "Stored artifact unavailable"
    assert str(storage_dir) not in r_mid.text

    # If the DB row was also deleted mid-flight -> 404 "File not found"
    def _delete_and_raise(*args: Any, **kwargs: Any) -> dict[str, Any]:
        with app.state.session_factory() as del_db:
            row = del_db.get(ChallengeFile, uuid.UUID(fid_valid))
            if row is not None:
                del_db.delete(row)
                del_db.commit()
        raise FileNotFoundError("gone")

    monkeypatch.setattr(analyzer_service, "analyze_file_blob", _delete_and_raise)
    r_mid_deleted = mem_cli.post(
        f"/api/v1/challenges/{ch_mem}/files/{fid_valid}/analyze",
        headers=mem_hdr,
    )
    assert r_mid_deleted.status_code == 404, r_mid_deleted.text
    assert r_mid_deleted.json()["error"]["message"] == "File not found"


# ==============================================================================
# QA-D-02 — Concurrent POST /analyze vs DELETE /files/{id} -> No 500 / No Orphans
# ==============================================================================


def test_r11_qa_d_02_concurrent_analyze_and_delete_no_500_and_no_orphans(
    app: FastAPI,
    member_client: tuple[TestClient, str],
    monkeypatch: Any,
) -> None:
    """Covers QA-D-02: barrier-gated race, multi-round unsynchronized races, and IntegrityError fallback."""
    mem_cli, mem_csrf = member_client
    mem_hdr = {"X-CSRF-Token": mem_csrf}
    cookie_jar = dict(mem_cli.cookies)

    ch_id = _create_challenge(mem_cli, mem_csrf, "R11D02Race")

    # 1. Deterministic barrier race: analyze enters analyze_file_blob, pauses while DELETE commits
    fid_barrier = _upload_sample(
        mem_cli, mem_csrf, ch_id, "barrier_target.bin", b"BARRIER_RACE_PAYLOAD_D02"
    )
    real_analyze = analyzer_service.analyze_file_blob
    entered_analyze = threading.Event()
    release_analyze = threading.Event()
    gate_enabled = True

    def _gated_analyze(*args: Any, **kwargs: Any) -> dict[str, Any]:
        if gate_enabled:
            entered_analyze.set()
            assert release_analyze.wait(timeout=10.0), "Barrier timed out"
        return real_analyze(*args, **kwargs)

    monkeypatch.setattr(analyzer_service, "analyze_file_blob", _gated_analyze)

    def _run_analyze(fid: str) -> int:
        with TestClient(app, cookies=cookie_jar) as worker_cli:
            r = worker_cli.post(
                f"/api/v1/challenges/{ch_id}/files/{fid}/analyze",
                headers=mem_hdr,
            )
            return r.status_code

    with ThreadPoolExecutor(max_workers=2) as pool:
        an_future = pool.submit(_run_analyze, fid_barrier)
        assert entered_analyze.wait(timeout=5.0), "analyze_file_blob was not entered"

        del_resp = mem_cli.delete(f"/api/v1/challenges/{ch_id}/files/{fid_barrier}", headers=mem_hdr)
        assert del_resp.status_code == 200, del_resp.text

        release_analyze.set()
        an_status = an_future.result(timeout=10.0)

    assert an_status == 404
    gate_enabled = False
    monkeypatch.setattr(analyzer_service, "analyze_file_blob", real_analyze)

    with app.state.session_factory() as db:
        assert (
            db.scalar(select(AnalysisRun).where(AnalysisRun.file_id == uuid.UUID(fid_barrier)))
            is None
        )
        all_runs = db.scalars(select(AnalysisRun).where(AnalysisRun.challenge_id == uuid.UUID(ch_id))).all()
        assert all_runs == []
        tml_events = db.scalars(
            select(TimelineEvent)
            .where(TimelineEvent.challenge_id == uuid.UUID(ch_id))
            .order_by(TimelineEvent.created_at.asc(), TimelineEvent.id.asc())
        ).all()
        event_types = [ev.event_type for ev in tml_events]
        assert "file.deleted" in event_types
        del_idx = event_types.index("file.deleted")
        assert "analysis.completed" not in event_types[del_idx + 1 :]

    # 2. Unsynchronized concurrent race rounds (5 rounds of simultaneous POST /analyze + DELETE)
    for round_idx in range(5):
        fid_race = _upload_sample(
            mem_cli,
            mem_csrf,
            ch_id,
            f"race_{round_idx}.bin",
            f"UNSYNC_RACE_ROUND_{round_idx}_".encode("utf-8") + (b"Z" * 1024),
        )

        def _fire_delete(target_fid: str = fid_race) -> int:
            with TestClient(app, cookies=cookie_jar) as worker_cli:
                return worker_cli.delete(
                    f"/api/v1/challenges/{ch_id}/files/{target_fid}",
                    headers=mem_hdr,
                ).status_code

        def _fire_analyze(target_fid: str = fid_race) -> int:
            with TestClient(app, cookies=cookie_jar) as worker_cli:
                return worker_cli.post(
                    f"/api/v1/challenges/{ch_id}/files/{target_fid}/analyze",
                    headers=mem_hdr,
                ).status_code

        with ThreadPoolExecutor(max_workers=2) as pool:
            f_an = pool.submit(_fire_analyze)
            f_del = pool.submit(_fire_delete)
            an_code = f_an.result(timeout=15.0)
            del_code = f_del.result(timeout=15.0)

        assert del_code == 200
        assert an_code in (201, 404), f"Unexpected analyze status {an_code} on round {round_idx}"

    with app.state.session_factory() as db:
        remaining_runs = db.scalars(
            select(AnalysisRun).where(AnalysisRun.challenge_id == uuid.UUID(ch_id))
        ).all()
        assert remaining_runs == []
        remaining_results = db.scalars(select(AnalysisResult)).all()
        valid_run_ids = {r.id for r in db.scalars(select(AnalysisRun)).all()}
        assert all(res.run_id in valid_run_ids for res in remaining_results)

    # 3. Direct IntegrityError fallback path (both deleted -> 404 and present -> 409)
    fid_ie = _upload_sample(mem_cli, mem_csrf, ch_id, "integrity_fallback.bin", b"IE_FALLBACK_DATA")

    def _raise_ie_with_delete(
        db_sess: Session,
        *,
        settings: Any,
        cipher: Any,
        challenge: Any,
        cf: Any,
        actor_user_id: uuid.UUID | None = None,
        precomputed_report: dict[str, Any] | None = None,
    ) -> AnalysisRun:
        cf_id = cf.id
        # Release db_sess's SQLite RESERVED lock so ext_db can commit a concurrent delete.
        db_sess.rollback()
        with app.state.session_factory() as ext_db:
            row = ext_db.get(ChallengeFile, cf_id)
            if row is not None:
                ext_db.delete(row)
                ext_db.commit()
        raise IntegrityError("INSERT INTO analysis_runs ...", {}, Exception("FOREIGN KEY constraint failed"))

    monkeypatch.setattr(analyzer_service, "run_file_analysis", _raise_ie_with_delete)
    r_ie_del = mem_cli.post(
        f"/api/v1/challenges/{ch_id}/files/{fid_ie}/analyze",
        headers=mem_hdr,
    )
    assert r_ie_del.status_code == 404
    assert r_ie_del.json()["error"]["message"] == "File not found"

    fid_ie_present = _upload_sample(
        mem_cli, mem_csrf, ch_id, "integrity_present.bin", b"IE_PRESENT_DATA"
    )

    def _raise_ie_present(*args: Any, **kwargs: Any) -> AnalysisRun:
        raise IntegrityError("INSERT INTO analysis_runs ...", {}, Exception("UNIQUE/FK race"))

    monkeypatch.setattr(analyzer_service, "run_file_analysis", _raise_ie_present)
    r_ie_conflict = mem_cli.post(
        f"/api/v1/challenges/{ch_id}/files/{fid_ie_present}/analyze",
        headers=mem_hdr,
    )
    assert r_ie_conflict.status_code == 409


# ==============================================================================
# QA-D-05 — Cancel-Raced execute_persisted_job Acquires Write Lock Before Blob Lock
# ==============================================================================


def test_r11_qa_d_05_cancel_race_acquires_sqlite_write_lock_and_flushes_before_blob_lock(
    app: FastAPI,
    member_client: tuple[TestClient, str],
    monkeypatch: Any,
) -> None:
    """Covers QA-D-05: upd.rowcount == 0 acquires SQLite RESERVED lock + flushes before blob_publish_lock."""
    mem_cli, mem_csrf = member_client
    mem_hdr = {"X-CSRF-Token": mem_csrf}
    ch_id = _create_challenge(mem_cli, mem_csrf, "R11D05CancelRace")
    fid = _upload_sample(mem_cli, mem_csrf, ch_id, "job_target.bin", b"TARGET_FOR_CANCEL_RACE")

    real_blob_lock = jobs_backend.blob_publish_lock
    real_execute = Session.execute
    real_flush = Session.flush
    real_commit = Session.commit
    real_rollback = Session.rollback

    def _run_cancel_race_case(
        *,
        stdout_text: str,
        stderr_text: str,
        exit_code: int | None,
    ) -> tuple[uuid.UUID, list[str]]:
        job_id = uuid.uuid4()
        with app.state.session_factory() as db:
            db.add(
                Job(
                    id=job_id,
                    challenge_id=uuid.UUID(ch_id),
                    file_id=uuid.UUID(fid),
                    tool_id="strings",
                    worker_profile="offline",
                    status="queued",
                    params_json={"min_len": 4},
                    equivalent_cli="strings -n 4 job_target.bin",
                    exit_code=None,
                    stdout_preview="",
                    stderr_preview="",
                    is_truncated=False,
                )
            )
            db.commit()

        events: list[str] = []
        tracking_active = False

        @contextmanager
        def _tracked_blob_lock(storage_dir: Path):
            if tracking_active:
                events.append("enter_blob_publish_lock")
            with real_blob_lock(storage_dir):
                yield
            if tracking_active:
                events.append("exit_blob_publish_lock")

        def _tracked_execute(self: Session, statement: Any, *args: Any, **kwargs: Any) -> Any:
            if tracking_active:
                stmt_sql = str(statement).upper()
                if "UPDATE JOBS" in stmt_sql:
                    events.append("execute_update_jobs")
            return real_execute(self, statement, *args, **kwargs)

        def _tracked_flush(self: Session, *args: Any, **kwargs: Any) -> Any:
            if tracking_active:
                events.append("session_flush")
            return real_flush(self, *args, **kwargs)

        def _tracked_commit(self: Session) -> None:
            if tracking_active:
                events.append("session_commit")
            return real_commit(self)

        def _tracked_rollback(self: Session) -> None:
            if tracking_active:
                events.append("session_rollback")
            return real_rollback(self)

        def _fake_run_tool_job(*args: Any, **kwargs: Any) -> ExecutionResult:
            nonlocal tracking_active
            # Simulate concurrent POST /cancel flipping job.status from 'running' -> 'cancelled'
            # right after the subprocess finishes (without setting cancel_ev before return).
            with app.state.session_factory() as cancel_db:
                row = cancel_db.get(Job, job_id)
                assert row is not None and row.status == "running"
                row.status = "cancelled"
                row.error_message = "Job cancelled by operator"
                row.finished_at = utc_now()
                cancel_db.commit()
            tracking_active = True
            return ExecutionResult(
                status="succeeded",
                exit_code=exit_code,
                stdout=stdout_text,
                stderr=stderr_text,
                is_truncated=False,
                error_message=None,
            )

        monkeypatch.setattr(jobs_backend, "blob_publish_lock", _tracked_blob_lock)
        monkeypatch.setattr(jobs_backend, "run_tool_job", _fake_run_tool_job)
        monkeypatch.setattr(Session, "execute", _tracked_execute)
        monkeypatch.setattr(Session, "flush", _tracked_flush)
        monkeypatch.setattr(Session, "commit", _tracked_commit)
        monkeypatch.setattr(Session, "rollback", _tracked_rollback)

        try:
            jobs_backend.execute_persisted_job(
                job_id,
                session_factory=app.state.session_factory,
                settings=app.state.settings,
                event_bus=app.state.job_event_bus,
                cancel_flags={},
            )
        finally:
            tracking_active = False

        return job_id, events

    # Case A: non-empty stdout with incomplete trailing line + exit_code=0
    job_a_id, events_a = _run_cancel_race_case(
        stdout_text="COMPLETE_LINE_1\nPARTIAL_TAIL_FRAGMENT",
        stderr_text="",
        exit_code=0,
    )
    assert "session_rollback" in events_a
    rb_idx_a = events_a.index("session_rollback")
    lock_idx_a = events_a.index("enter_blob_publish_lock")
    exit_lock_idx_a = events_a.index("exit_blob_publish_lock")
    update_after_rb_a = [
        i for i, ev in enumerate(events_a) if i > rb_idx_a and ev == "execute_update_jobs"
    ]
    flush_after_rb_a = [
        i for i, ev in enumerate(events_a) if i > rb_idx_a and ev == "session_flush"
    ]
    assert update_after_rb_a and update_after_rb_a[0] < lock_idx_a
    assert flush_after_rb_a and update_after_rb_a[0] < flush_after_rb_a[0] < lock_idx_a
    commit_inside_a = [
        i for i, ev in enumerate(events_a) if lock_idx_a < i < exit_lock_idx_a and ev == "session_commit"
    ]
    assert commit_inside_a, f"Expected commit inside blob_publish_lock, got {events_a}"

    with app.state.session_factory() as db:
        job_a = db.get(Job, job_a_id)
        assert job_a is not None
        assert job_a.status == "cancelled"
        assert job_a.error_message == "Job cancelled by operator"
        assert job_a.exit_code == 0
        assert "COMPLETE_LINE_1\n" in job_a.stdout_preview
        assert "PARTIAL_TAIL_FRAGMENT" not in job_a.stdout_preview
        assert INCOMPLETE_TERMINATION_NOTICE in job_a.stdout_preview

    # Case B: empty stdout/stderr and exit_code=None (identical to DB initial defaults)
    job_b_id, events_b = _run_cancel_race_case(
        stdout_text="",
        stderr_text="",
        exit_code=None,
    )
    rb_idx_b = events_b.index("session_rollback")
    lock_idx_b = events_b.index("enter_blob_publish_lock")
    update_after_rb_b = [
        i for i, ev in enumerate(events_b) if i > rb_idx_b and ev == "execute_update_jobs"
    ]
    flush_after_rb_b = [
        i for i, ev in enumerate(events_b) if i > rb_idx_b and ev == "session_flush"
    ]
    assert update_after_rb_b and update_after_rb_b[0] < lock_idx_b
    assert flush_after_rb_b and update_after_rb_b[0] < flush_after_rb_b[0] < lock_idx_b

    with app.state.session_factory() as db:
        job_b = db.get(Job, job_b_id)
        assert job_b is not None
        assert job_b.status == "cancelled"
        assert job_b.exit_code is None

    # Restore exact real methods before multi-threaded contention stress test
    monkeypatch.undo()

    # Case C: Multi-threaded SQLite contention test (cancel-raced jobs + concurrent uploads/deletes)
    stress_job_ids: list[uuid.UUID] = []
    with app.state.session_factory() as db:
        for idx in range(4):
            jid = uuid.uuid4()
            stress_job_ids.append(jid)
            db.add(
                Job(
                    id=jid,
                    challenge_id=uuid.UUID(ch_id),
                    file_id=uuid.UUID(fid),
                    tool_id="strings",
                    worker_profile="offline",
                    status="queued",
                    params_json={"min_len": 4},
                    equivalent_cli="strings -n 4 job_target.bin",
                )
            )
        db.commit()

    def _stress_run_tool_job(*args: Any, **kwargs: Any) -> ExecutionResult:
        workdir = kwargs.get("workdir")
        # Identify job deterministically? Cancel any currently 'running' stress job safely.
        with app.state.session_factory() as cdb:
            running = cdb.scalars(
                select(Job).where(Job.id.in_(stress_job_ids), Job.status == "running")
            ).all()
            for r in running:
                r.status = "cancelled"
                r.error_message = "Job cancelled by operator"
                r.finished_at = utc_now()
            cdb.commit()
        return ExecutionResult(
            status="succeeded",
            exit_code=0,
            stdout=f"STRESS_OUT_{workdir.name if workdir else 'x'}\n",
            stderr="",
            is_truncated=False,
            error_message=None,
        )

    monkeypatch.setattr(jobs_backend, "run_tool_job", _stress_run_tool_job)
    cookie_jar = dict(mem_cli.cookies)

    def _job_worker(jid: uuid.UUID) -> None:
        jobs_backend.execute_persisted_job(
            jid,
            session_factory=app.state.session_factory,
            settings=app.state.settings,
            event_bus=app.state.job_event_bus,
            cancel_flags={},
        )

    def _upload_delete_worker(idx: int) -> int:
        with TestClient(app, cookies=cookie_jar) as wcli:
            up_fid = _upload_sample(
                wcli,
                mem_csrf,
                ch_id,
                f"stress_{idx}.bin",
                f"STRESS_BLOB_{idx}".encode("utf-8"),
            )
            return wcli.delete(
                f"/api/v1/challenges/{ch_id}/files/{up_fid}",
                headers=mem_hdr,
            ).status_code

    with ThreadPoolExecutor(max_workers=6) as pool:
        job_futs = [pool.submit(_job_worker, jid) for jid in stress_job_ids]
        ud_futs = [pool.submit(_upload_delete_worker, i) for i in range(4)]
        for jf in job_futs:
            jf.result(timeout=20.0)
        for uf in ud_futs:
            assert uf.result(timeout=20.0) == 200

    with app.state.session_factory() as db:
        for jid in stress_job_ids:
            jrow = db.get(Job, jid)
            assert jrow is not None
            assert jrow.status == "cancelled"
