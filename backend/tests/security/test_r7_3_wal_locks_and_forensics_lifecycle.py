"""Phase 8 Wave R7 (Batch R7.3) regression tests for POST-R6-AUDIT-06 and POST-R6-AUDIT-07 / QA-H-05:
- POST-R6-AUDIT-06: Write-first SQLite WAL transactions (zero SELECT-before-UPDATE upgrade inside write
  transactions) across challenge archival/updates, artifact deletion, job cancellation, and cancel-raced
  execute_persisted_job, plus concurrent archive/update/delete stress with zero HTTP 500s.
- POST-R6-AUDIT-07 / QA-H-05: ForensicsLabView decouples mount-only catalog loading from search/archived
  effects and pins selected challenges strictly via selectedChallengeIdRef-guarded state.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import re
from types import SimpleNamespace
from typing import Any
import uuid

from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import event

from app.api.v1 import challenges as challenges_api
from app.db.models import Challenge, ChallengeFile, Job
from app.jobs import backend as jobs_backend
from runner.executor import ExecutionResult


def test_r73_post_r6_audit_06_write_first_wal_transactions_and_concurrent_archive_delete_update(
    app: FastAPI,
    member_client: tuple[TestClient, str],
) -> None:
    """POST-R6-AUDIT-06: Delete, archive, challenge update, and cancel acquire RESERVED write lock first."""
    mem_cli, mem_csrf = member_client
    headers = {"X-CSRF-Token": mem_csrf}

    ch = mem_cli.post(
        "/api/v1/challenges",
        json={"title": "R73WalWriteFirst", "category": "misc"},
        headers=headers,
    ).json()
    cid = str(ch["id"])
    ch_uuid = uuid.UUID(cid)

    up1 = mem_cli.post(
        f"/api/v1/challenges/{cid}/files",
        files={"file": ("one.txt", b"alpha_r73", "text/plain")},
        headers=headers,
    )
    assert up1.status_code == 201
    fid1 = str(up1.json()["id"])

    # 1. Verify _delete_challenge_file_locked issues UPDATE challenges as its VERY FIRST SQL statement
    executed_sql: list[str] = []

    def _capture_sql(_conn: Any, _cursor: Any, statement: str, *_args: Any) -> None:
        s = statement.strip().upper()
        if s.startswith(("SELECT", "UPDATE", "INSERT", "DELETE")):
            executed_sql.append(s)

    event.listen(app.state.engine, "before_cursor_execute", _capture_sql)
    try:
        executed_sql.clear()
        with app.state.session_factory() as db:
            owner_id = db.get(Challenge, ch_uuid).created_by  # type: ignore[union-attr]
        executed_sql.clear()
        del_res = challenges_api._delete_challenge_file_locked(
            request=SimpleNamespace(app=app, state=SimpleNamespace(), cookies=mem_cli.cookies),
            session_factory=app.state.session_factory,
            settings=app.state.settings,
            challenge_id=ch_uuid,
            file_id=uuid.UUID(fid1),
            user_id=owner_id,  # type: ignore[arg-type]
            client_ip="127.0.0.1",
        )
        assert del_res["deleted"] is True
        assert executed_sql, "Expected SQL statements during _delete_challenge_file_locked"
        assert executed_sql[0].startswith("UPDATE CHALLENGES"), (
            f"Expected write-first UPDATE CHALLENGES, got {executed_sql[:3]}"
        )
    finally:
        event.remove(app.state.engine, "before_cursor_execute", _capture_sql)

    # 2. Verify concurrent PATCH /challenges/{id}, POST /archive, and file upload/delete produce zero HTTP 500s
    up2 = mem_cli.post(
        f"/api/v1/challenges/{cid}/files",
        files={"file": ("two.txt", b"beta_r73", "text/plain")},
        headers=headers,
    )
    assert up2.status_code == 201
    fid2 = str(up2.json()["id"])

    def _do_patch() -> int:
        r = mem_cli.patch(
            f"/api/v1/challenges/{cid}",
            json={"description": "concurrent update r73"},
            headers=headers,
        )
        return r.status_code

    def _do_archive() -> int:
        r = mem_cli.post(f"/api/v1/challenges/{cid}/archive", headers=headers)
        return r.status_code

    def _do_delete() -> int:
        r = mem_cli.delete(f"/api/v1/challenges/{cid}/files/{fid2}", headers=headers)
        return r.status_code

    with ThreadPoolExecutor(max_workers=3) as pool:
        futs = [pool.submit(_do_patch), pool.submit(_do_archive), pool.submit(_do_delete)]
        codes = [f.result() for f in futs]

    assert all(c in (200, 409) for c in codes), f"Unexpected HTTP status under concurrent WAL writes: {codes}"
    assert 500 not in codes


def test_r73_post_r6_audit_06_cancel_raced_job_execution_is_write_first(
    app: FastAPI,
    member_client: tuple[TestClient, str],
    monkeypatch: Any,
) -> None:
    """POST-R6-AUDIT-06: Cancel-raced execute_persisted_job releases read snapshot before write-first UPDATE."""
    mem_cli, mem_csrf = member_client
    headers = {"X-CSRF-Token": mem_csrf}

    ch = mem_cli.post(
        "/api/v1/challenges",
        json={"title": "R73CancelRaceWal", "category": "misc"},
        headers=headers,
    ).json()
    cid = str(ch["id"])
    up = mem_cli.post(
        f"/api/v1/challenges/{cid}/files",
        files={"file": ("sample.bin", b"hello r73 cancel race\n", "application/octet-stream")},
        headers=headers,
    )
    assert up.status_code == 201
    fid = str(up.json()["id"])

    # Create a queued job row directly and cancel it mid-execution right as run_tool_job returns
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
        job_id = job.id

    def _fake_run_tool_job(**kwargs: Any) -> ExecutionResult:
        # Simulate concurrent POST /jobs/{id}/cancel committing while tool ran
        cancel_resp = mem_cli.post(f"/api/v1/jobs/{job_id}/cancel", headers=headers)
        assert cancel_resp.status_code == 200
        return ExecutionResult(
            status="succeeded",
            exit_code=0,
            stdout="ASCII text\npartial_unterminated_line",
            stderr="",
            is_truncated=False,
        )

    monkeypatch.setattr(jobs_backend, "run_tool_job", _fake_run_tool_job)

    tx_events: list[str] = []

    def _on_begin(_conn: Any) -> None:
        tx_events.append("BEGIN")

    def _on_sql(_conn: Any, _cursor: Any, statement: str, *_args: Any) -> None:
        s = statement.strip().upper()
        if s.startswith(("SELECT", "UPDATE")):
            tx_events.append(s.split()[0] + " " + s.split()[1])

    event.listen(app.state.engine, "begin", _on_begin)
    event.listen(app.state.engine, "before_cursor_execute", _on_sql)
    try:
        jobs_backend.execute_persisted_job(
            job_id,
            session_factory=app.state.session_factory,
            settings=app.state.settings,
            event_bus=app.state.job_event_bus,
            cancel_flags={},
        )
    finally:
        event.remove(app.state.engine, "begin", _on_begin)
        event.remove(app.state.engine, "before_cursor_execute", _on_sql)

    with app.state.session_factory() as db:
        refreshed = db.get(Job, job_id)
        assert refreshed is not None
        assert refreshed.status == "cancelled"
        assert "partial_unterminated_line" not in (refreshed.stdout_preview or "")
        assert "ASCII text" in (refreshed.stdout_preview or "")

    # Verify the cancel-race write transaction started with UPDATE JOBS (never SELECT -> UPDATE in one tx)
    tx_groups: list[list[str]] = []
    for item in tx_events:
        if item == "BEGIN":
            tx_groups.append([])
        elif tx_groups:
            tx_groups[-1].append(item)
    update_jobs_txs = [g for g in tx_groups if "UPDATE JOBS" in g]
    assert update_jobs_txs, f"Expected UPDATE JOBS transactions, got {tx_groups}"
    for g in update_jobs_txs:
        assert g[0] == "UPDATE JOBS", f"Transaction upgraded SELECT -> UPDATE JOBS: {g}"


def test_r73_post_r6_audit_07_forensics_lab_bootstrap_and_pinning_separation() -> None:
    """POST-R6-AUDIT-07 / QA-H-05: ForensicsLabView decouples mount-only catalog load from challenge search and pinning."""
    repo_root = Path(__file__).resolve().parents[3]
    for_src = (
        repo_root / "frontend" / "src" / "features" / "labs" / "ForensicsLabView.tsx"
    ).read_text(encoding="utf-8")

    # 1. loadForensicsCatalog runs in its own mount-only effect [loadForensicsCatalog], not tied to challengeSearch
    cat_effect = re.search(
        r"useEffect\(\(\)\s*=>\s*\{\s*void loadForensicsCatalog\(\);\s*\},\s*(\[[^\]]*\])\);",
        for_src,
    )
    assert cat_effect is not None, "Expected dedicated mount-only loadForensicsCatalog effect"
    assert "challengeSearch" not in cat_effect.group(1)
    assert "includeArchivedChallenges" not in cat_effect.group(1)

    # 2. Challenge search/archived effect calls loadForensicsChallenges only (never loadForensicsBootstrap / catalog)
    ch_effect = re.search(
        r"useEffect\(\(\)\s*=>\s*\{\s*void loadForensicsChallenges\([\s\S]*?\);\s*\},\s*(\[[^\]]*\])\);",
        for_src,
    )
    assert ch_effect is not None
    assert "challengeSearch" in ch_effect.group(1)
    assert "includeArchivedChallenges" in ch_effect.group(1)

    # 3. Unguarded api.getChallenge(initialChallengeId) inside bootstrap effect is gone
    assert "api\n        .getChallenge(initialChallengeId)" not in for_src
    assert "api.getChallenge(initialChallengeId)" not in for_src

    # 4. Separate catalogError & challengesError plus resolveForensicsPinnedChallenge wired
    assert "deriveForensicsBootstrapError(catalogError, challengesError)" in for_src
    assert "resolveForensicsPinnedChallenge(" in for_src
    assert "selectedChallengeIdRef.current === ch.id" in for_src
