"""Phase 8 Wave R5 (Batch R5.2) regression tests for QA-D-02 & NEW-AUDIT-01:
Post-commit upload and Forensics child-promotion auto-analysis concurrency,
delete races, archived-challenge races, locking, re-fetching, and IntegrityError handling.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import io
from pathlib import Path
import threading
from typing import Any
import uuid
import zipfile

from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.v1 import challenges as challenges_api
from app.db.models import AnalysisResult, AnalysisRun, ChallengeFile, Flag, TimelineEvent
from app.services import forensics as forensics_service


def _create_challenge(cli: TestClient, csrf: str, title: str) -> str:
    resp = cli.post(
        "/api/v1/challenges",
        json={"title": title, "category": "forensics"},
        headers={"X-CSRF-Token": csrf},
    )
    assert resp.status_code == 201, resp.text
    return str(resp.json()["id"])


def _zip_with_flag_child() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("child_note.txt", b"Child payload with CTF{r52_child_race_flag_01}\n")
    return buf.getvalue()


def test_r52_upload_auto_analysis_concurrent_delete_race_and_integrity_error_safety(
    app: FastAPI,
    member_client: tuple[TestClient, str],
    monkeypatch: Any,
) -> None:
    """QA-D-02 & NEW-AUDIT-01: Concurrent DELETE during post-commit upload auto-analysis returns 409 (never 500) with 0 orphan rows."""
    mem_cli, mem_csrf = member_client
    mem_hdr = {"X-CSRF-Token": mem_csrf}
    cookie_jar = dict(mem_cli.cookies)

    ch_id = _create_challenge(mem_cli, mem_csrf, "R52UploadDeleteRace")
    ch_uuid = uuid.UUID(ch_id)

    # 1. Deterministic barrier-gated upload vs concurrent DELETE during analyze_file_blob
    real_analyze = challenges_api.analyze_file_blob
    entered_analyze = threading.Event()
    release_analyze = threading.Event()
    gate_enabled = True

    def _gated_analyze(*args: Any, **kwargs: Any) -> dict[str, Any]:
        if gate_enabled:
            entered_analyze.set()
            assert release_analyze.wait(timeout=10.0), "Upload barrier timed out"
        return real_analyze(*args, **kwargs)

    monkeypatch.setattr(challenges_api, "analyze_file_blob", _gated_analyze)

    def _run_upload() -> tuple[int, dict[str, Any]]:
        with TestClient(app, cookies=cookie_jar) as wcli:
            r = wcli.post(
                f"/api/v1/challenges/{ch_id}/files",
                files={
                    "file": (
                        "race_upload.bin",
                        b"UPLOAD_RACE_CTF{r52_deleted_mid_upload_99}",
                        "application/octet-stream",
                    )
                },
                headers=mem_hdr,
            )
            return r.status_code, r.json()

    with ThreadPoolExecutor(max_workers=2) as pool:
        up_fut = pool.submit(_run_upload)
        assert entered_analyze.wait(timeout=5.0), "upload did not enter analyze_file_blob"

        # Verify ChallengeFile is already committed while analyze_file_blob runs off-lock
        with app.state.session_factory() as db:
            committed_cf = db.scalar(
                select(ChallengeFile).where(ChallengeFile.challenge_id == ch_uuid)
            )
            assert committed_cf is not None
            committed_fid = str(committed_cf.id)

        # Concurrently delete the newly uploaded artifact before auto-analysis persists
        del_resp = mem_cli.delete(
            f"/api/v1/challenges/{ch_id}/files/{committed_fid}",
            headers=mem_hdr,
        )
        assert del_resp.status_code == 200, del_resp.text

        release_analyze.set()
        up_code, up_body = up_fut.result(timeout=10.0)

    gate_enabled = False
    monkeypatch.setattr(challenges_api, "analyze_file_blob", real_analyze)

    assert up_code == 409, up_body
    assert "removed before initial analysis completed" in up_body["error"]["message"]

    with app.state.session_factory() as db:
        assert db.scalars(select(ChallengeFile).where(ChallengeFile.challenge_id == ch_uuid)).all() == []
        assert db.scalars(select(AnalysisRun).where(AnalysisRun.challenge_id == ch_uuid)).all() == []
        assert db.scalars(select(Flag).where(Flag.challenge_id == ch_uuid)).all() == []
        events = db.scalars(
            select(TimelineEvent)
            .where(TimelineEvent.challenge_id == ch_uuid)
            .order_by(TimelineEvent.created_at.asc(), TimelineEvent.id.asc())
        ).all()
        ev_types = [ev.event_type for ev in events]
        assert "file.uploaded" in ev_types
        assert "file.deleted" in ev_types
        assert "analysis.completed" not in ev_types
        assert "flag.candidate_detected" not in ev_types

    # 2. IntegrityError fallback inside persist_post_commit_auto_analysis_locked (both deleted & present -> 409, 0 orphans)
    def _ie_after_external_delete(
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
        db_sess.rollback()
        with app.state.session_factory() as ext_db:
            row = ext_db.get(ChallengeFile, cf_id)
            if row is not None:
                ext_db.delete(row)
                ext_db.commit()
        raise IntegrityError("INSERT INTO analysis_runs ...", {}, Exception("FOREIGN KEY constraint failed"))

    monkeypatch.setattr(challenges_api, "run_file_analysis", _ie_after_external_delete)
    r_ie_del = mem_cli.post(
        f"/api/v1/challenges/{ch_id}/files",
        files={"file": ("ie_del.bin", b"IE_DEL_PAYLOAD", "application/octet-stream")},
        headers=mem_hdr,
    )
    assert r_ie_del.status_code == 409
    assert "removed before initial analysis completed" in r_ie_del.json()["error"]["message"]

    def _ie_with_file_present(*args: Any, **kwargs: Any) -> AnalysisRun:
        raise IntegrityError("INSERT INTO analysis_runs ...", {}, Exception("UNIQUE/FK contention"))

    monkeypatch.setattr(challenges_api, "run_file_analysis", _ie_with_file_present)
    r_ie_pres = mem_cli.post(
        f"/api/v1/challenges/{ch_id}/files",
        files={"file": ("ie_pres.bin", b"IE_PRES_PAYLOAD", "application/octet-stream")},
        headers=mem_hdr,
    )
    assert r_ie_pres.status_code == 409
    assert "Concurrent artifact modification" in r_ie_pres.json()["error"]["message"]
    monkeypatch.undo()

    with app.state.session_factory() as db:
        assert db.scalars(select(AnalysisRun).where(AnalysisRun.challenge_id == ch_uuid)).all() == []
        all_results = db.scalars(select(AnalysisResult)).all()
        valid_runs = {r.id for r in db.scalars(select(AnalysisRun)).all()}
        assert all(res.run_id in valid_runs for res in all_results)


def test_r52_upload_and_forensics_promotion_concurrent_archive_race_skips_post_archive_mutations(
    app: FastAPI,
    member_client: tuple[TestClient, str],
    monkeypatch: Any,
) -> None:
    """QA-D-02 & NEW-AUDIT-01: Concurrent archive during post-commit auto-analysis preserves committed file with has_analysis=False and zero post-archive mutations."""
    mem_cli, mem_csrf = member_client
    mem_hdr = {"X-CSRF-Token": mem_csrf}
    cookie_jar = dict(mem_cli.cookies)

    # Part A: Upload + concurrent POST /archive during analyze_file_blob
    ch_up_id = _create_challenge(mem_cli, mem_csrf, "R52UploadArchiveRace")
    ch_up_uuid = uuid.UUID(ch_up_id)

    real_analyze = challenges_api.analyze_file_blob
    entered_up = threading.Event()
    release_up = threading.Event()
    gate_up = True

    def _gated_upload_analyze(*args: Any, **kwargs: Any) -> dict[str, Any]:
        if gate_up:
            entered_up.set()
            assert release_up.wait(timeout=10.0), "Archive race barrier timed out"
        return real_analyze(*args, **kwargs)

    monkeypatch.setattr(challenges_api, "analyze_file_blob", _gated_upload_analyze)

    def _upload_worker() -> tuple[int, dict[str, Any]]:
        with TestClient(app, cookies=cookie_jar) as wcli:
            r = wcli.post(
                f"/api/v1/challenges/{ch_up_id}/files",
                files={
                    "file": (
                        "before_archive.txt",
                        b"Flag inside CTF{r52_should_not_persist_after_archive}",
                        "text/plain",
                    )
                },
                headers=mem_hdr,
            )
            return r.status_code, r.json()

    with ThreadPoolExecutor(max_workers=2) as pool:
        fut = pool.submit(_upload_worker)
        assert entered_up.wait(timeout=5.0), "upload did not enter analyze_file_blob"

        arch_resp = mem_cli.post(f"/api/v1/challenges/{ch_up_id}/archive", headers=mem_hdr)
        assert arch_resp.status_code == 200
        assert arch_resp.json()["status"] == "archived"

        release_up.set()
        up_status, up_json = fut.result(timeout=10.0)

    gate_up = False
    monkeypatch.setattr(challenges_api, "analyze_file_blob", real_analyze)

    # File was validly committed prior to archive, while post-commit auto-analysis was skipped cleanly
    assert up_status == 201, up_json
    assert up_json["has_analysis"] is False

    with app.state.session_factory() as db:
        assert (
            db.scalar(
                select(func.count())
                .select_from(ChallengeFile)
                .where(ChallengeFile.challenge_id == ch_up_uuid)
            )
            == 1
        )
        assert (
            db.scalar(
                select(func.count())
                .select_from(AnalysisRun)
                .where(AnalysisRun.challenge_id == ch_up_uuid)
            )
            == 0
        )
        assert (
            db.scalar(
                select(func.count()).select_from(Flag).where(Flag.challenge_id == ch_up_uuid)
            )
            == 0
        )
        ev_types = list(
            db.scalars(
                select(TimelineEvent.event_type)
                .where(TimelineEvent.challenge_id == ch_up_uuid)
                .order_by(TimelineEvent.created_at.asc(), TimelineEvent.id.asc())
            ).all()
        )
        assert "challenge.archived" in ev_types
        assert "analysis.completed" not in ev_types
        assert "flag.candidate_detected" not in ev_types

    # Part B: Forensics archive extraction child promotion + concurrent POST /archive during child analyze_file_blob
    ch_for_id = _create_challenge(mem_cli, mem_csrf, "R52ForensicsChildArchiveRace")
    ch_for_uuid = uuid.UUID(ch_for_id)
    up_zip = mem_cli.post(
        f"/api/v1/challenges/{ch_for_id}/files",
        files={"file": ("bundle.zip", _zip_with_flag_child(), "application/zip")},
        headers=mem_hdr,
    )
    assert up_zip.status_code == 201
    zip_fid = str(up_zip.json()["id"])

    with app.state.session_factory() as db:
        runs_before_extract = int(
            db.scalar(
                select(func.count())
                .select_from(AnalysisRun)
                .where(AnalysisRun.challenge_id == ch_for_uuid)
            )
            or 0
        )

    real_for_analyze = forensics_service.analyze_file_blob
    entered_child = threading.Event()
    release_child = threading.Event()
    gate_child = True

    def _gated_child_analyze(*args: Any, **kwargs: Any) -> dict[str, Any]:
        if gate_child:
            entered_child.set()
            assert release_child.wait(timeout=10.0), "Child archive race barrier timed out"
        return real_for_analyze(*args, **kwargs)

    monkeypatch.setattr(forensics_service, "analyze_file_blob", _gated_child_analyze)

    def _extract_worker() -> tuple[int, dict[str, Any]]:
        with TestClient(app, cookies=cookie_jar) as wcli:
            r = wcli.post(
                f"/api/v1/forensics/challenges/{ch_for_id}/files/{zip_fid}/archive",
                json={"mode": "extract"},
                headers=mem_hdr,
            )
            return r.status_code, r.json()

    with ThreadPoolExecutor(max_workers=2) as pool:
        ext_fut = pool.submit(_extract_worker)
        assert entered_child.wait(timeout=5.0), "child promotion did not enter analyze_file_blob"

        arch_for = mem_cli.post(f"/api/v1/challenges/{ch_for_id}/archive", headers=mem_hdr)
        assert arch_for.status_code == 200

        release_child.set()
        ext_status, ext_json = ext_fut.result(timeout=10.0)

    gate_child = False
    monkeypatch.setattr(forensics_service, "analyze_file_blob", real_for_analyze)

    assert ext_status == 200, ext_json
    assert len(ext_json["extracted_files"]) == 1
    assert ext_json["extracted_files"][0]["auto_analyzed"] is False

    with app.state.session_factory() as db:
        runs_after_extract = int(
            db.scalar(
                select(func.count())
                .select_from(AnalysisRun)
                .where(AnalysisRun.challenge_id == ch_for_uuid)
            )
            or 0
        )
        assert runs_after_extract == runs_before_extract
