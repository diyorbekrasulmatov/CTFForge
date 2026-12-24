"""Phase 8 Wave R7 (Batch R7.4) regression tests for POST-R6-AUDIT-08 through POST-R6-AUDIT-11, QA-K-01, and FINAL-AUDIT-10:
- POST-R6-AUDIT-08 / QA-K-01 / FINAL-AUDIT-10: Default Markdown export scrubs literal confirmed vaulted flag
  values from writeup/finding/note/timeline prose even when unstructured (no custom regex), and SECURITY.md /
  DATABASE.md / API.md match actual schema and endpoints.
- POST-R6-AUDIT-09: Validation 422 error 'loc' entries are length-capped, redacted, and count-bounded;
  explicit JSON null on non-nullable PATCH fields returns HTTP 422 (never unhandled HTTP 500).
- POST-R6-AUDIT-10: MAX_SKIPPED_ENTRIES enforced across all archive skip categories; compressed TAR probe
  is bounded; InlineJobBackend enforces bounded worker pool, cleans cancel_flags on early returns, and
  removes orphaned JobArtifact blobs on db.commit() failure; CryptoClassicalRequest.params strings are bounded.
- POST-R6-AUDIT-11: Frontend App.tsx stabilized onRbacForbidden, JobsHistoryView error empty-state suppression,
  and ForensicsLabView slot-scoped runOperation error/busy guard.
"""

from __future__ import annotations

import gzip
from pathlib import Path
import threading
import time
from typing import Any
import uuid
import zipfile

from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.exc import OperationalError

from app.db.models import Challenge, ChallengeFile, Job, JobArtifact
from app.jobs import backend as jobs_backend
from app.jobs.backend import InlineJobBackend, JobEventBus, _INLINE_MAX_WORKERS
from engines.forensics.archives import (
    MAX_SKIPPED_ENTRIES,
    _probe_compressed_tar,
    extract_forensics_archive,
)
from runner.executor import ExecutionResult


def test_r74_post_r6_audit_08_default_export_scrubs_unstructured_confirmed_flag_and_docs_parity(
    member_client: tuple[TestClient, str],
) -> None:
    """POST-R6-AUDIT-08 / QA-K-01: Default export scrubs literal confirmed vaulted flags from prose; docs aligned."""
    mem_cli, mem_csrf = member_client
    headers = {"X-CSRF-Token": mem_csrf}

    # Challenge with NO custom flag_format_regex and an unstructured confirmed flag token
    ch = mem_cli.post(
        "/api/v1/challenges",
        json={"title": "R74LiteralFlagExport", "category": "misc"},
        headers=headers,
    ).json()
    cid = str(ch["id"])
    unstructured_secret = "UNSTRUCTURED_SECRET_TOKEN_987654321"

    fl_resp = mem_cli.post(
        f"/api/v1/challenges/{cid}/flags",
        json={"value": unstructured_secret, "status": "confirmed", "mark_challenge_solved": True},
        headers=headers,
    )
    assert fl_resp.status_code == 201

    wu_resp = mem_cli.put(
        f"/api/v1/challenges/{cid}/writeup",
        json={
            "title": f"Writeup mentioning {unstructured_secret}",
            "content_markdown": f"Solution body leaked {unstructured_secret} in prose.",
            "lessons_learned": f"Lesson referencing {unstructured_secret}.",
        },
        headers=headers,
    )
    assert wu_resp.status_code == 200

    # Default export (include_flag=false) MUST scrub the literal confirmed flag from prose & title
    exp_default = mem_cli.post(
        f"/api/v1/challenges/{cid}/report/export",
        json={"include_flag": False},
        headers=headers,
    )
    assert exp_default.status_code == 200, exp_default.text
    md_default = exp_default.json()["markdown"]
    assert unstructured_secret not in md_default
    assert "***REDACTED***" in md_default

    # Explicit opt-in export (include_flag=true) preserves it
    exp_optin = mem_cli.post(
        f"/api/v1/challenges/{cid}/report/export",
        json={"include_flag": True},
        headers=headers,
    )
    assert exp_optin.status_code == 200
    assert unstructured_secret in exp_optin.json()["markdown"]

    # Documentation parity checks across SECURITY.md, DATABASE.md, API.md
    repo_root = Path(__file__).resolve().parents[3]
    sec_md = (repo_root / "docs" / "SECURITY.md").read_text(encoding="utf-8")
    db_md = (repo_root / "docs" / "DATABASE.md").read_text(encoding="utf-8")
    api_md = (repo_root / "docs" / "API.md").read_text(encoding="utf-8")

    assert "flags.value_encrypted" in sec_md
    assert "settings.value_encrypted" in sec_md
    assert "flags.encrypted_value" not in sec_md
    assert "app_settings" not in sec_md

    assert "value_hmac" in db_md
    assert "value_hash" not in db_md

    assert "actor_user_id" in api_md
    assert "/files/{file_id}/download" in api_md
    assert "/jobs/{job_id}/artifacts/{artifact_id}/download" in api_md
    assert "16 KiB" in api_md


def test_r74_post_r6_audit_09_validation_loc_sanitization_and_explicit_null_patch_422(
    admin_client: tuple[TestClient, str],
) -> None:
    """POST-R6-AUDIT-09: 422 loc parts are bounded/redacted; explicit null on NOT NULL PATCH fields returns 422."""
    adm_cli, adm_csrf = admin_client
    headers = {"X-CSRF-Token": adm_csrf}

    # 1. Extra forbidden key with flag + huge length is truncated and redacted in 422 loc
    huge_flag_key = "CTF{r74_loc_secret_token}_" + ("X" * 300)
    bad_setting = adm_cli.put(
        "/api/v1/settings",
        json={"key": "demo_key", "value": "ok", "is_secret": False, huge_flag_key: "boom"},
        headers=headers,
    )
    assert bad_setting.status_code == 422
    assert "CTF{r74_loc_secret_token}" not in bad_setting.text
    details = bad_setting.json()["error"]["details"]
    assert len(details) <= 50
    for err in details:
        for part in err["loc"]:
            if isinstance(part, str):
                assert len(part) <= 128

    # 2. Explicit JSON null on non-nullable PATCH fields returns 422 (never HTTP 500 IntegrityError)
    ch = adm_cli.post(
        "/api/v1/challenges",
        json={"title": "R74ExplicitNullPatch", "category": "misc"},
        headers=headers,
    ).json()
    cid = str(ch["id"])

    hint = adm_cli.post(
        f"/api/v1/challenges/{cid}/hints",
        json={"title": "H1", "content": "Hint body", "is_unlocked": False},
        headers=headers,
    ).json()
    hid = str(hint["id"])

    finding = adm_cli.post(
        f"/api/v1/challenges/{cid}/findings",
        json={"title": "F1", "content": "Finding body"},
        headers=headers,
    ).json()
    fid = str(finding["id"])

    note = adm_cli.post(
        f"/api/v1/challenges/{cid}/notes",
        json={"title": "N1", "content_markdown": "Note body"},
        headers=headers,
    ).json()
    nid = str(note["id"])

    for url, body in (
        (f"/api/v1/challenges/{cid}", {"title": None}),
        (f"/api/v1/challenges/{cid}", {"status": None}),
        (f"/api/v1/challenges/{cid}/hints/{hid}", {"content": None}),
        (f"/api/v1/challenges/{cid}/hints/{hid}", {"is_unlocked": None}),
        (f"/api/v1/challenges/{cid}/findings/{fid}", {"content": None}),
        (f"/api/v1/challenges/{cid}/notes/{nid}", {"pinned": None}),
    ):
        resp = adm_cli.patch(url, json=body, headers=headers)
        assert resp.status_code == 422, f"Expected 422 for {url} {body}, got {resp.status_code}: {resp.text}"

    # Nullable fields (e.g., points=null, cost_points=null, evidence_json=null) remain permitted
    assert adm_cli.patch(f"/api/v1/challenges/{cid}", json={"points": None}, headers=headers).status_code == 200
    assert adm_cli.patch(f"/api/v1/challenges/{cid}/hints/{hid}", json={"cost_points": None}, headers=headers).status_code == 200


def test_r74_post_r6_audit_10_archive_skips_probe_inline_jobs_and_classical_params(
    app: FastAPI,
    member_client: tuple[TestClient, str],
    tmp_path: Path,
    monkeypatch: Any,
) -> None:
    """POST-R6-AUDIT-10: Skip cap across all categories, probe bounds, InlineJobBackend pool/cleanup, classical param cap."""
    mem_cli, mem_csrf = member_client
    headers = {"X-CSRF-Token": mem_csrf}

    # 1. ZIP with 250 traversal/max-files entries caps skipped strictly at MAX_SKIPPED_ENTRIES (128)
    zpath = tmp_path / "many_skips.zip"
    with zipfile.ZipFile(zpath, "w") as zf:
        for i in range(250):
            zf.writestr(f"../escape_{i}.txt", b"bad")
    out = extract_forensics_archive(zpath, "many_skips.zip")
    assert len(out.skipped) == MAX_SKIPPED_ENTRIES

    zpath2 = tmp_path / "many_valid.zip"
    with zipfile.ZipFile(zpath2, "w") as zf:
        for i in range(250):
            zf.writestr(f"ok_{i}.txt", b"hello")
    out2 = extract_forensics_archive(zpath2, "many_valid.zip", max_files=4)
    assert len(out2.extracted) == 4
    assert len(out2.skipped) == MAX_SKIPPED_ENTRIES

    # 2. Compressed TAR probe bounds raw compressed read on concatenated empty GZIP members
    empty_gz_member = gzip.compress(b"")
    # > 300 KiB of empty gzip members (> _PROBE_MAX_RAW_BYTES = 262_144)
    probe_gz = tmp_path / "many_empty_members.gz"
    probe_gz.write_bytes(empty_gz_member * 16_000)
    t0 = time.monotonic()
    assert _probe_compressed_tar(probe_gz, "gz") is False
    assert time.monotonic() - t0 < 1.0

    # 3. InlineJobBackend uses bounded ThreadPoolExecutor in non-sync mode and cleans cancel_flags on early return
    bus = JobEventBus()
    async_backend = InlineJobBackend(
        session_factory=app.state.session_factory,
        settings=app.state.settings,
        event_bus=bus,
        sync_mode=False,
        max_workers=2,
    )
    assert async_backend._executor is not None
    assert async_backend._max_workers == 2
    assert _INLINE_MAX_WORKERS == 4
    async_backend._executor.shutdown(wait=False)

    # Early return (missing job_id) pops cancel_flags entry cleanly
    missing_id = uuid.uuid4()
    cancel_map: dict[str, threading.Event] = {str(missing_id): threading.Event()}
    jobs_backend.execute_persisted_job(
        missing_id,
        session_factory=app.state.session_factory,
        settings=app.state.settings,
        event_bus=bus,
        cancel_flags=cancel_map,
    )
    assert str(missing_id) not in cancel_map

    # 4. JobArtifact blob rollback cleanup on db.commit() failure
    ch = mem_cli.post(
        "/api/v1/challenges",
        json={"title": "R74BlobRollback", "category": "misc"},
        headers=headers,
    ).json()
    cid = str(ch["id"])
    up = mem_cli.post(
        f"/api/v1/challenges/{cid}/files",
        files={"file": ("input.bin", b"r74 blob rollback test", "application/octet-stream")},
        headers=headers,
    )
    assert up.status_code == 201
    fid = str(up.json()["id"])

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

    unique_stdout = f"r74_unique_orphan_output_{uuid.uuid4().hex}\n"
    import hashlib

    expected_sha = hashlib.sha256(unique_stdout.encode("utf-8")).hexdigest()
    expected_blob = app.state.settings.storage_dir / expected_sha[:2] / expected_sha

    monkeypatch.setattr(
        jobs_backend,
        "run_tool_job",
        lambda **_kw: ExecutionResult(
            status="succeeded", exit_code=0, stdout=unique_stdout, stderr="", is_truncated=False
        ),
    )

    real_session_factory = app.state.session_factory
    commit_calls = 0

    class _FailingCommitSession:
        def __init__(self, inner: Any) -> None:
            self._inner = inner

        def __enter__(self) -> _FailingCommitSession:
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

    try:
        jobs_backend.execute_persisted_job(
            job_id,
            session_factory=lambda: _FailingCommitSession(real_session_factory()),  # type: ignore[arg-type]
            settings=app.state.settings,
            event_bus=bus,
            cancel_flags={},
        )
    except OperationalError:
        pass
    assert not expected_blob.exists(), "Orphaned JobArtifact blob was not cleaned up after commit failure"

    # 5. CryptoClassicalRequest.params bounds string length and rejects nested structures
    oversized_param = mem_cli.post(
        "/api/v1/crypto/classical",
        json={
            "cipher": "vigenere",
            "mode": "decrypt",
            "text": "HELLO",
            "params": {"key": "K" * 5000},
        },
        headers=headers,
    )
    assert oversized_param.status_code == 422


def test_r74_post_r6_audit_11_frontend_stability_empty_state_and_pcap_slot_guard() -> None:
    """POST-R6-AUDIT-11: Stabilized onRbacForbidden, JobsHistoryView error empty-state, and slot-aware runOperation."""
    repo_root = Path(__file__).resolve().parents[3]
    fe_src = repo_root / "frontend" / "src"

    app_src = (fe_src / "App.tsx").read_text(encoding="utf-8")
    assert "const stableOnRbacForbidden = useCallback(" in app_src
    assert "onRbacForbidden={stableOnRbacForbidden}" in app_src
    assert "onRbacForbidden={() => void handleRbacForbidden()}" not in app_src

    jobs_src = (fe_src / "features" / "jobs" / "JobsAndToolsViews.tsx").read_text(encoding="utf-8")
    assert "jobs.length === 0 && !error ? (" in jobs_src
    assert "Background jobs could not be loaded. Use Retry above." in jobs_src

    for_src = (fe_src / "features" / "labs" / "ForensicsLabView.tsx").read_text(encoding="utf-8")
    assert "slot?: { name: string; seq: number }" in for_src
    assert '{ name: "pcap_follow", seq: followSeq }' in for_src
