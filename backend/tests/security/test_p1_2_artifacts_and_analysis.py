"""P1-2 regression tests: ChallengeFile download (P1-2A), JobArtifact download (P1-2B), safe deletion (P1-2C), and AnalysisPanel (P1-2D)."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import hashlib
import io
from pathlib import Path
from typing import Any
import uuid
import zipfile

from fastapi.testclient import TestClient
from PIL import Image, PngImagePlugin
from sqlalchemy import select

from app.db.models import AuditLog, ChallengeFile, Finding, Flag, Job, JobArtifact, Note, TimelineEvent
from app.jobs.backend import _store_text_artifact
from app.uploads.storage import sanitize_download_filename


def _create_challenge(cli: TestClient, csrf: str, title: str) -> str:
    resp = cli.post(
        "/api/v1/challenges",
        json={"title": title, "category": "forensics"},
        headers={"X-CSRF-Token": csrf},
    )
    assert resp.status_code == 201
    return str(resp.json()["id"])


def test_p1_2a_challenge_file_download_auth_rbac_headers_sanitization_missing_and_streaming(
    app: Any,
    admin_client: tuple[TestClient, str],
    member_client: tuple[TestClient, str],
) -> None:
    """Covers P1-2A scenarios 1-9: owner download, 401/403, cross-challenge 404, exact bytes, CRLF/traversal sanitization, security headers, missing blob, and large streaming."""
    adm_cli, adm_csrf = admin_client
    mem_cli, mem_csrf = member_client
    mem_hdr = {"X-CSRF-Token": mem_csrf}
    adm_hdr = {"X-CSRF-Token": adm_csrf}

    ch_a = _create_challenge(mem_cli, mem_csrf, "P12AChallengeA")
    ch_b = _create_challenge(mem_cli, mem_csrf, "P12AChallengeB")
    adm_ch = _create_challenge(adm_cli, adm_csrf, "P12AAdminPrivate")

    # Upload artifact with path traversal & unsafe characters in original upload filename
    original_bytes = b"\x89PNG\r\n\x1a\n" + bytes(range(256)) * 16 + b"EXACT_TAIL_BYTES"
    up_resp = mem_cli.post(
        f"/api/v1/challenges/{ch_a}/files",
        files={"file": ("../../evil\r\nname;test.png", original_bytes, "image/png")},
        headers=mem_hdr,
    )
    assert up_resp.status_code == 201
    file_id = str(up_resp.json()["id"])

    adm_up = adm_cli.post(
        f"/api/v1/challenges/{adm_ch}/files",
        files={"file": ("admin_only.bin", b"ADMIN_PRIVATE_ARTIFACT", "application/octet-stream")},
        headers=adm_hdr,
    )
    assert adm_up.status_code == 201
    adm_file_id = str(adm_up.json()["id"])

    # 1, 4, 5, 7: Authenticated owner downloads exact original bytes with required security headers
    dl_resp = mem_cli.get(f"/api/v1/challenges/{ch_a}/files/{file_id}/download")
    assert dl_resp.status_code == 200
    assert dl_resp.content == original_bytes
    assert dl_resp.headers["content-type"].startswith("application/octet-stream")
    assert dl_resp.headers.get("x-content-type-options") == "nosniff"
    assert dl_resp.headers.get("cache-control") == "no-store"
    cd = dl_resp.headers.get("content-disposition", "")
    assert cd.startswith('attachment; filename="')
    assert ".." not in cd and "/" not in cd and "\\" not in cd and "\r" not in cd and "\n" not in cd

    # 2: Unauthenticated (401) and non-owner member (403) rejected with no-store
    with TestClient(app) as anon:
        unauth = anon.get(f"/api/v1/challenges/{ch_a}/files/{file_id}/download")
        assert unauth.status_code == 401
        assert unauth.headers.get("cache-control") == "no-store"

    forb = mem_cli.get(f"/api/v1/challenges/{adm_ch}/files/{adm_file_id}/download")
    assert forb.status_code == 403
    assert forb.headers.get("cache-control") == "no-store"

    # 3: Cross-challenge file ID rejected (404)
    cross = mem_cli.get(f"/api/v1/challenges/{ch_b}/files/{file_id}/download")
    assert cross.status_code == 404

    # 6: Even if DB row contained raw CRLF / header-injection filename, Content-Disposition is strictly sanitized
    with app.state.session_factory() as db:
        cf_row = db.get(ChallengeFile, uuid.UUID(file_id))
        assert cf_row is not None
        cf_row.original_filename = 'bad"\r\nX-Injected: pwn; ../../passwd'
        db.commit()

    injected_dl = mem_cli.get(f"/api/v1/challenges/{ch_a}/files/{file_id}/download")
    assert injected_dl.status_code == 200
    assert "x-injected" not in {k.lower() for k in injected_dl.headers.keys()}
    injected_cd = injected_dl.headers["content-disposition"]
    assert injected_cd == f'attachment; filename="{sanitize_download_filename(cf_row.original_filename)}"'
    assert ".." not in injected_cd and "/" not in injected_cd

    # 8: Missing blob returns safe 404 without leaking storage_dir or filesystem paths
    missing_cf_id = uuid.uuid4()
    missing_rel = f"ff/{'f' * 64}"
    with app.state.session_factory() as db:
        db.add(
            ChallengeFile(
                id=missing_cf_id,
                challenge_id=uuid.UUID(ch_a),
                original_filename="vanished.bin",
                sha256="f" * 64,
                md5="f" * 32,
                sha1="f" * 40,
                size_bytes=128,
                detected_mime="application/octet-stream",
                magic_description="data",
                storage_relpath=missing_rel,
            )
        )
        db.commit()

    miss_resp = mem_cli.get(f"/api/v1/challenges/{ch_a}/files/{missing_cf_id}/download")
    assert miss_resp.status_code == 404
    assert str(app.state.settings.storage_dir) not in miss_resp.text
    assert missing_rel not in miss_resp.text

    # 9: Multi-MiB file streamed accurately via chunked iteration without corruption
    large_chunk = b"STREAM_BLOCK_0123456789ABCDEF__" * 1024  # 32 KiB
    large_payload = large_chunk * 64  # 2 MiB
    expected_sha256 = hashlib.sha256(large_payload).hexdigest()
    large_up = mem_cli.post(
        f"/api/v1/challenges/{ch_a}/files",
        files={"file": ("large_capture.bin", large_payload, "application/octet-stream")},
        headers=mem_hdr,
    )
    assert large_up.status_code == 201
    large_fid = str(large_up.json()["id"])

    streamed_hash = hashlib.sha256()
    streamed_len = 0
    with mem_cli.stream("GET", f"/api/v1/challenges/{ch_a}/files/{large_fid}/download") as stream_resp:
        assert stream_resp.status_code == 200
        for chunk in stream_resp.iter_bytes():
            streamed_len += len(chunk)
            streamed_hash.update(chunk)
    assert streamed_len == len(large_payload)
    assert streamed_hash.hexdigest() == expected_sha256


def test_p1_2b_job_artifact_download_ownership_cross_job_headers_and_missing_blob(
    app: Any,
    admin_client: tuple[TestClient, str],
    member_client: tuple[TestClient, str],
) -> None:
    """Covers P1-2B scenarios 10-13: authorized owner download, cross-user/cross-job rejection, exact bytes + headers, and safe missing-blob errors."""
    adm_cli, adm_csrf = admin_client
    mem_cli, mem_csrf = member_client
    mem_hdr = {"X-CSRF-Token": mem_csrf}
    adm_hdr = {"X-CSRF-Token": adm_csrf}

    mem_ch = _create_challenge(mem_cli, mem_csrf, "P12BMemberChallenge")
    adm_ch = _create_challenge(adm_cli, adm_csrf, "P12BAdminChallenge")

    up_m = mem_cli.post(
        f"/api/v1/challenges/{mem_ch}/files",
        files={"file": ("sample.bin", b"A" * 64 + b"\nhello_stream\n", "application/octet-stream")},
        headers=mem_hdr,
    )
    assert up_m.status_code == 201
    mem_fid = str(up_m.json()["id"])

    up_a = adm_cli.post(
        f"/api/v1/challenges/{adm_ch}/files",
        files={"file": ("adm.bin", b"ADMIN_SAMPLE\n", "application/octet-stream")},
        headers=adm_hdr,
    )
    assert up_a.status_code == 201
    adm_fid = str(up_a.json()["id"])

    # Create two member jobs and one admin job with stored JobArtifacts
    full_stream_text = ("RECORDED_LINE_0123456789ABCDEF\n" * 4096) + "FINAL_RECORDED_MARKER\n"
    adm_stream_text = "ADMIN_PRIVATE_JOB_STREAM\n"
    with app.state.session_factory() as db:
        mem_job_1 = Job(
            challenge_id=uuid.UUID(mem_ch),
            file_id=uuid.UUID(mem_fid),
            tool_id="strings",
            worker_profile="light",
            status="succeeded",
            params_json={},
            equivalent_cli="strings sample.bin",
            exit_code=0,
            stdout_preview=full_stream_text[:65536],
            stderr_preview="",
            is_truncated=True,
        )
        mem_job_2 = Job(
            challenge_id=uuid.UUID(mem_ch),
            file_id=uuid.UUID(mem_fid),
            tool_id="file",
            worker_profile="light",
            status="succeeded",
            params_json={},
            equivalent_cli="file sample.bin",
            exit_code=0,
            stdout_preview="data\n",
            stderr_preview="",
            is_truncated=False,
        )
        adm_job = Job(
            challenge_id=uuid.UUID(adm_ch),
            file_id=uuid.UUID(adm_fid),
            tool_id="strings",
            worker_profile="light",
            status="succeeded",
            params_json={},
            equivalent_cli="strings adm.bin",
            exit_code=0,
            stdout_preview=adm_stream_text,
            stderr_preview="",
            is_truncated=False,
        )
        db.add_all([mem_job_1, mem_job_2, adm_job])
        db.flush()

        _store_text_artifact(
            db,
            settings=app.state.settings,
            job=mem_job_1,
            artifact_type="stdout",
            name='../../strings"\r\nX-Hdr:1.stdout.txt',
            content_text=full_stream_text,
        )
        _store_text_artifact(
            db,
            settings=app.state.settings,
            job=adm_job,
            artifact_type="stdout",
            name="strings.stdout.txt",
            content_text=adm_stream_text,
        )
        missing_art = JobArtifact(
            job_id=mem_job_2.id,
            challenge_id=mem_job_2.challenge_id,
            artifact_type="stdout",
            name="missing.stdout.txt",
            sha256="e" * 64,
            size_bytes=512,
            storage_relpath=f"ee/{'e' * 64}",
        )
        db.add(missing_art)
        db.commit()

        mem_job_1_id = str(mem_job_1.id)
        mem_job_2_id = str(mem_job_2.id)
        adm_job_id = str(adm_job.id)
        missing_art_id = str(missing_art.id)

    j1_meta = mem_cli.get(f"/api/v1/jobs/{mem_job_1_id}")
    assert j1_meta.status_code == 200
    mem_art_id = str(j1_meta.json()["artifacts"][0]["id"])

    adm_meta = adm_cli.get(f"/api/v1/jobs/{adm_job_id}")
    assert adm_meta.status_code == 200
    adm_art_id = str(adm_meta.json()["artifacts"][0]["id"])

    # 10 & 12: Authorized owner downloads exact recorded bytes with safe attachment headers
    dl = mem_cli.get(f"/api/v1/jobs/{mem_job_1_id}/artifacts/{mem_art_id}/download")
    assert dl.status_code == 200
    assert dl.content == full_stream_text.encode("utf-8")
    assert dl.headers["content-type"].startswith("application/octet-stream")
    assert dl.headers.get("x-content-type-options") == "nosniff"
    assert dl.headers.get("cache-control") == "no-store"
    cd = dl.headers.get("content-disposition", "")
    assert cd.startswith('attachment; filename="')
    assert ".." not in cd and "/" not in cd and "\r" not in cd and "\n" not in cd
    assert "x-hdr" not in {k.lower() for k in dl.headers.keys()}

    # 11: Unauthenticated (401), cross-user (403), and cross-job (404) rejected
    with TestClient(app) as anon:
        unauth = anon.get(f"/api/v1/jobs/{mem_job_1_id}/artifacts/{mem_art_id}/download")
        assert unauth.status_code == 401
        assert unauth.headers.get("cache-control") == "no-store"

    cross_user = mem_cli.get(f"/api/v1/jobs/{adm_job_id}/artifacts/{adm_art_id}/download")
    assert cross_user.status_code == 403
    assert cross_user.headers.get("cache-control") == "no-store"

    cross_job = mem_cli.get(f"/api/v1/jobs/{mem_job_2_id}/artifacts/{mem_art_id}/download")
    assert cross_job.status_code == 404

    # 13: Missing artifact ID or missing physical blob returns safe 404 without internal paths
    unknown_art = mem_cli.get(f"/api/v1/jobs/{mem_job_1_id}/artifacts/{uuid.uuid4()}/download")
    assert unknown_art.status_code == 404

    miss_blob = mem_cli.get(f"/api/v1/jobs/{mem_job_2_id}/artifacts/{missing_art_id}/download")
    assert miss_blob.status_code == 404
    assert str(app.state.settings.storage_dir) not in miss_blob.text
    assert "ee/" not in miss_blob.text


def test_p1_2c_file_deletion_reference_integrity_evidence_hierarchy_and_quota(
    app: Any,
    admin_client: tuple[TestClient, str],
    member_client: tuple[TestClient, str],
) -> None:
    """Covers P1-2C scenarios 14-21, 24-25: unreferenced delete, shared ChallengeFile/JobArtifact retention, last-ref unlink, evidence preservation, parent-child safety, quota, RBAC/CSRF, and safe audit/timeline."""
    adm_cli, adm_csrf = admin_client
    mem_cli, mem_csrf = member_client
    mem_hdr = {"X-CSRF-Token": mem_csrf}
    adm_hdr = {"X-CSRF-Token": adm_csrf}
    storage_dir = app.state.settings.storage_dir

    ch_a = _create_challenge(mem_cli, mem_csrf, "P12CDeleteA")
    ch_b = _create_challenge(mem_cli, mem_csrf, "P12CDeleteB")
    adm_ch = _create_challenge(adm_cli, adm_csrf, "P12CAdminOnly")

    # 14: Normal unreferenced ChallengeFile deleted safely and physical blob unlinked
    unique_bytes = b"UNIQUE_UNREFERENCED_BLOB_14_" + bytes(range(64))
    unique_sha = hashlib.sha256(unique_bytes).hexdigest()
    unique_blob_path = storage_dir / unique_sha[:2] / unique_sha
    up_unique = mem_cli.post(
        f"/api/v1/challenges/{ch_a}/files",
        files={"file": ("solo.bin", unique_bytes, "application/octet-stream")},
        headers=mem_hdr,
    )
    assert up_unique.status_code == 201
    solo_fid = str(up_unique.json()["id"])
    assert unique_blob_path.is_file()

    # 24: Unauthenticated (401), missing CSRF (403), cross-user (403), and cross-challenge (404) rejected
    with TestClient(app) as anon:
        assert anon.delete(f"/api/v1/challenges/{ch_a}/files/{solo_fid}").status_code == 401
    assert mem_cli.delete(f"/api/v1/challenges/{ch_a}/files/{solo_fid}").status_code == 403
    assert mem_cli.delete(f"/api/v1/challenges/{ch_b}/files/{solo_fid}", headers=mem_hdr).status_code == 404

    adm_up = adm_cli.post(
        f"/api/v1/challenges/{adm_ch}/files",
        files={"file": ("adm_secret.bin", b"ADMIN_ONLY_BLOB", "application/octet-stream")},
        headers=adm_hdr,
    )
    assert adm_up.status_code == 201
    adm_fid = str(adm_up.json()["id"])
    assert mem_cli.delete(f"/api/v1/challenges/{adm_ch}/files/{adm_fid}", headers=mem_hdr).status_code == 403

    # Perform authorized deletion of solo_fid
    del_solo = mem_cli.delete(f"/api/v1/challenges/{ch_a}/files/{solo_fid}", headers=mem_hdr)
    assert del_solo.status_code == 200
    assert del_solo.json()["deleted"] is True
    assert del_solo.json()["blob_removed"] is True
    assert not unique_blob_path.exists()
    assert mem_cli.get(f"/api/v1/challenges/{ch_a}/files/{solo_fid}/download").status_code == 404

    # 15 & 17: Shared blob across Challenge A and Challenge B retained until last reference is deleted
    shared_bytes = b"SHARED_ACROSS_CHALLENGES_15_17_PAYLOAD"
    shared_sha = hashlib.sha256(shared_bytes).hexdigest()
    shared_blob_path = storage_dir / shared_sha[:2] / shared_sha

    s_a = mem_cli.post(
        f"/api/v1/challenges/{ch_a}/files",
        files={"file": ("shared_a.bin", shared_bytes, "application/octet-stream")},
        headers=mem_hdr,
    ).json()["id"]
    s_b = mem_cli.post(
        f"/api/v1/challenges/{ch_b}/files",
        files={"file": ("shared_b.bin", shared_bytes, "application/octet-stream")},
        headers=mem_hdr,
    ).json()["id"]
    assert shared_blob_path.is_file()

    del_sa = mem_cli.delete(f"/api/v1/challenges/{ch_a}/files/{s_a}", headers=mem_hdr)
    assert del_sa.status_code == 200
    assert del_sa.json()["blob_removed"] is False
    assert shared_blob_path.is_file()
    dl_sb = mem_cli.get(f"/api/v1/challenges/{ch_b}/files/{s_b}/download")
    assert dl_sb.status_code == 200 and dl_sb.content == shared_bytes

    del_sb = mem_cli.delete(f"/api/v1/challenges/{ch_b}/files/{s_b}", headers=mem_hdr)
    assert del_sb.status_code == 200
    assert del_sb.json()["blob_removed"] is True
    assert not shared_blob_path.exists()

    # 16 & 18 & 25: Blob referenced by JobArtifact is retained; Findings, Notes, Flags, Timeline & terminal Jobs preserved; active Job blocks (409); audit/timeline scrub secrets & omit paths
    art_shared_text = "JOB_ARTIFACT_SHARED_CONTENT_16\n"
    art_shared_bytes = art_shared_text.encode("utf-8")
    art_shared_sha = hashlib.sha256(art_shared_bytes).hexdigest()
    art_shared_blob = storage_dir / art_shared_sha[:2] / art_shared_sha

    ev_up = mem_cli.post(
        f"/api/v1/challenges/{ch_a}/files",
        files={"file": ("evidence.txt", art_shared_bytes, "text/plain")},
        headers=mem_hdr,
    )
    assert ev_up.status_code == 201
    ev_fid = str(ev_up.json()["id"])

    # Create Finding, Note, Flag, active Job, and terminal Job + JobArtifact referencing the same blob
    fn_resp = mem_cli.post(
        f"/api/v1/challenges/{ch_a}/findings",
        json={
            "title": "Artifact header finding",
            "category": "forensics",
            "severity": "high",
            "confidence": "confirmed",
            "content": "Offset 0 contains marker",
            "file_id": ev_fid,
        },
        headers=mem_hdr,
    )
    assert fn_resp.status_code == 201
    finding_id = str(fn_resp.json()["id"])

    nt_resp = mem_cli.post(
        f"/api/v1/challenges/{ch_a}/notes",
        json={"title": "Keep note", "content_markdown": "Investigation note survives file deletion"},
        headers=mem_hdr,
    )
    assert nt_resp.status_code == 201
    note_id = str(nt_resp.json()["id"])

    fl_resp = mem_cli.post(
        f"/api/v1/challenges/{ch_a}/flags",
        json={"value": "CTF{preserved_vault_flag_18}", "status": "candidate", "mark_challenge_solved": False},
        headers=mem_hdr,
    )
    assert fl_resp.status_code == 201
    flag_id = str(fl_resp.json()["id"])

    with app.state.session_factory() as db:
        cf_ev = db.get(ChallengeFile, uuid.UUID(ev_fid))
        assert cf_ev is not None
        # Plant a flag-shaped filename in DB to prove timeline/audit redaction (#25)
        cf_ev.original_filename = "leak_CTF{filename_secret_25}.txt"
        running_job = Job(
            challenge_id=uuid.UUID(ch_a),
            file_id=uuid.UUID(ev_fid),
            tool_id="strings",
            worker_profile="light",
            status="running",
            params_json={},
            equivalent_cli="strings evidence.txt",
        )
        done_job = Job(
            challenge_id=uuid.UUID(ch_a),
            file_id=uuid.UUID(ev_fid),
            tool_id="file",
            worker_profile="light",
            status="succeeded",
            params_json={},
            equivalent_cli="file evidence.txt",
            exit_code=0,
            stdout_preview=art_shared_text,
            stderr_preview="",
        )
        db.add_all([running_job, done_job])
        db.flush()
        _store_text_artifact(
            db,
            settings=app.state.settings,
            job=done_job,
            artifact_type="stdout",
            name="file.stdout.txt",
            content_text=art_shared_text,
        )
        db.commit()
        running_job_id = running_job.id
        done_job_id = str(done_job.id)

    # Active running job blocks deletion with 409 Conflict
    blocked_active = mem_cli.delete(f"/api/v1/challenges/{ch_a}/files/{ev_fid}", headers=mem_hdr)
    assert blocked_active.status_code == 409

    # Transition running_job to cancelled -> deletion now detaches Finding + Jobs and retains JobArtifact-shared blob
    with app.state.session_factory() as db:
        rj = db.get(Job, running_job_id)
        assert rj is not None
        rj.status = "cancelled"
        db.commit()

    del_ev = mem_cli.delete(f"/api/v1/challenges/{ch_a}/files/{ev_fid}", headers=mem_hdr)
    assert del_ev.status_code == 200
    ev_body = del_ev.json()
    assert ev_body["blob_removed"] is False  # Retained because JobArtifact still references art_shared_sha!
    assert ev_body["detached_findings"] == 1
    assert ev_body["detached_jobs"] == 2
    assert art_shared_blob.is_file()

    # Verify Finding, Note, Flag, Jobs, and JobArtifact download ALL remain intact
    findings_after = mem_cli.get(f"/api/v1/challenges/{ch_a}/findings").json()["items"]
    matched_fn = [f for f in findings_after if f["id"] == finding_id]
    assert len(matched_fn) == 1 and matched_fn[0]["file_id"] is None

    notes_after = mem_cli.get(f"/api/v1/challenges/{ch_a}/notes").json()["items"]
    assert any(n["id"] == note_id for n in notes_after)

    flags_after = mem_cli.get(f"/api/v1/challenges/{ch_a}/flags").json()["items"]
    assert any(fl["id"] == flag_id for fl in flags_after)

    done_job_meta = mem_cli.get(f"/api/v1/jobs/{done_job_id}").json()
    assert done_job_meta["file_id"] is None
    ja_id = done_job_meta["artifacts"][0]["id"]
    ja_dl = mem_cli.get(f"/api/v1/jobs/{done_job_id}/artifacts/{ja_id}/download")
    assert ja_dl.status_code == 200 and ja_dl.content == art_shared_bytes

    # 25: Verify TimelineEvent and AuditLog contain zero secrets and zero filesystem/storage_relpath paths
    tml_items = mem_cli.get(f"/api/v1/challenges/{ch_a}/timeline").json()["items"]
    del_events = [ev for ev in tml_items if ev["event_type"] == "file.deleted"]
    assert len(del_events) >= 2
    for ev in del_events:
        raw_ev = str(ev)
        assert "filename_secret_25" not in raw_ev
        assert str(storage_dir) not in raw_ev
        assert f"{art_shared_sha[:2]}/{art_shared_sha}" not in raw_ev

    with app.state.session_factory() as db:
        audits = db.scalars(select(AuditLog).where(AuditLog.action == "file.deleted")).all()
        assert len(audits) >= 2
        for aud in audits:
            raw_meta = str(aud.metadata_json)
            assert "filename_secret_25" not in raw_meta
            assert str(storage_dir) not in raw_meta
            assert f"{art_shared_sha[:2]}/{art_shared_sha}" not in raw_meta

    # 19 & 20: Parent with extracted child returns 409; deleting child preserves parent; parent can then be deleted
    zip_buf = io.BytesIO()
    with zipfile.ZipFile(zip_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("inner_note.txt", b"CHILD_EXTRACTED_PAYLOAD_19_20")
    zip_bytes = zip_buf.getvalue()

    up_zip = mem_cli.post(
        f"/api/v1/challenges/{ch_a}/files",
        files={"file": ("bundle.zip", zip_bytes, "application/zip")},
        headers=mem_hdr,
    )
    assert up_zip.status_code == 201
    parent_fid = str(up_zip.json()["id"])

    ext_resp = mem_cli.post(
        f"/api/v1/forensics/challenges/{ch_a}/files/{parent_fid}/archive",
        json={"mode": "extract"},
        headers=mem_hdr,
    )
    assert ext_resp.status_code == 200
    child_fid = str(ext_resp.json()["extracted_files"][0]["challenge_file_id"])

    # 19: Deleting parent while child exists returns 409 Conflict
    parent_conflict = mem_cli.delete(f"/api/v1/challenges/{ch_a}/files/{parent_fid}", headers=mem_hdr)
    assert parent_conflict.status_code == 409
    assert mem_cli.get(f"/api/v1/challenges/{ch_a}/files/{parent_fid}/download").status_code == 200

    # 20: Deleting child succeeds and preserves parent
    del_child = mem_cli.delete(f"/api/v1/challenges/{ch_a}/files/{child_fid}", headers=mem_hdr)
    assert del_child.status_code == 200
    parent_dl = mem_cli.get(f"/api/v1/challenges/{ch_a}/files/{parent_fid}/download")
    assert parent_dl.status_code == 200 and parent_dl.content == zip_bytes

    # Now parent has zero children and deletes cleanly
    del_parent = mem_cli.delete(f"/api/v1/challenges/{ch_a}/files/{parent_fid}", headers=mem_hdr)
    assert del_parent.status_code == 200
    assert del_parent.json()["blob_removed"] is True

    # 21: Quota accounting updates immediately on deletion so blocked uploads succeed once space is freed
    ch_quota = _create_challenge(mem_cli, mem_csrf, "P12CQuotaReclaim")
    orig_quota = app.state.settings.max_challenge_size_bytes
    app.state.settings.max_challenge_size_bytes = 1024
    try:
        q1 = mem_cli.post(
            f"/api/v1/challenges/{ch_quota}/files",
            files={"file": ("chunk1.bin", b"Q" * 700, "application/octet-stream")},
            headers=mem_hdr,
        )
        assert q1.status_code == 201
        q1_id = str(q1.json()["id"])

        # Exceeds 1024-byte quota before deletion
        q_over = mem_cli.post(
            f"/api/v1/challenges/{ch_quota}/files",
            files={"file": ("chunk2.bin", b"R" * 700, "application/octet-stream")},
            headers=mem_hdr,
        )
        assert q_over.status_code == 413

        q_del = mem_cli.delete(f"/api/v1/challenges/{ch_quota}/files/{q1_id}", headers=mem_hdr)
        assert q_del.status_code == 200
        assert q_del.json()["used_challenge_bytes"] == 0
        assert q_del.json()["remaining_quota_bytes"] == 1024

        q2 = mem_cli.post(
            f"/api/v1/challenges/{ch_quota}/files",
            files={"file": ("chunk2.bin", b"R" * 700, "application/octet-stream")},
            headers=mem_hdr,
        )
        assert q2.status_code == 201
    finally:
        app.state.settings.max_challenge_size_bytes = orig_quota


def test_p1_2c_concurrent_duplicate_delete_and_upload_vs_delete_blob_safety(
    app: Any,
    member_client: tuple[TestClient, str],
) -> None:
    """Covers P1-2C scenarios 22-23: duplicate concurrent delete requests and concurrent upload vs delete on shared blob."""
    mem_cli, mem_csrf = member_client
    mem_hdr = {"X-CSRF-Token": mem_csrf}
    cookie_jar = dict(mem_cli.cookies)
    storage_dir = app.state.settings.storage_dir

    ch_dup = _create_challenge(mem_cli, mem_csrf, "P12CConcurrentDup")
    dup_bytes = b"CONCURRENT_DUP_DELETE_22_PAYLOAD"
    dup_sha = hashlib.sha256(dup_bytes).hexdigest()
    dup_fid = str(
        mem_cli.post(
            f"/api/v1/challenges/{ch_dup}/files",
            files={"file": ("dup.bin", dup_bytes, "application/octet-stream")},
            headers=mem_hdr,
        ).json()["id"]
    )

    # 22: Two concurrent DELETE requests for the exact same file_id
    def _fire_delete(cid: str, fid: str) -> int:
        with TestClient(app, cookies=cookie_jar) as worker_cli:
            r = worker_cli.delete(f"/api/v1/challenges/{cid}/files/{fid}", headers=mem_hdr)
            return r.status_code

    with ThreadPoolExecutor(max_workers=2) as pool:
        f1 = pool.submit(_fire_delete, ch_dup, dup_fid)
        f2 = pool.submit(_fire_delete, ch_dup, dup_fid)
        statuses = sorted([f1.result(), f2.result()])

    assert statuses == [200, 404]
    assert not (storage_dir / dup_sha[:2] / dup_sha).exists()

    # 23: Concurrent DELETE on Challenge A while uploading the exact same content to Challenge B
    ch_race_a = _create_challenge(mem_cli, mem_csrf, "P12CRaceDeleteA")
    ch_race_b = _create_challenge(mem_cli, mem_csrf, "P12CRaceUploadB")

    for idx in range(5):
        race_payload = f"CONCURRENT_SHARED_BLOB_23_ROUND_{idx}_".encode("utf-8") + (b"X" * 2048)
        race_sha = hashlib.sha256(race_payload).hexdigest()
        race_blob_path = storage_dir / race_sha[:2] / race_sha

        fid_a = str(
            mem_cli.post(
                f"/api/v1/challenges/{ch_race_a}/files",
                files={"file": (f"a_{idx}.bin", race_payload, "application/octet-stream")},
                headers=mem_hdr,
            ).json()["id"]
        )
        assert race_blob_path.is_file()

        def _upload_to_b(data: bytes = race_payload, i: int = idx) -> tuple[int, str]:
            with TestClient(app, cookies=cookie_jar) as worker_cli:
                up = worker_cli.post(
                    f"/api/v1/challenges/{ch_race_b}/files",
                    files={"file": (f"b_{i}.bin", data, "application/octet-stream")},
                    headers=mem_hdr,
                )
                return up.status_code, str(up.json().get("id", ""))

        with ThreadPoolExecutor(max_workers=2) as pool:
            del_fut = pool.submit(_fire_delete, ch_race_a, fid_a)
            up_fut = pool.submit(_upload_to_b)
            del_code = del_fut.result()
            up_code, fid_b = up_fut.result()

        assert del_code == 200
        assert up_code == 201
        assert race_blob_path.is_file(), f"Shared blob vanished on round {idx}!"
        dl_b = mem_cli.get(f"/api/v1/challenges/{ch_race_b}/files/{fid_b}/download")
        assert dl_b.status_code == 200 and dl_b.content == race_payload


def test_p1_2d_complete_analysis_contract_parent_child_has_analysis_and_frontend_invariants(
    app: Any,
    member_client: tuple[TestClient, str],
) -> None:
    """Covers P1-2D scenarios 26-34: real analyzer sections (mismatch, IOCs, metadata, embedded/EOF, archive), parent-child has_analysis & depth-1 preservation, and frontend safety invariants."""
    mem_cli, mem_csrf = member_client
    mem_hdr = {"X-CSRF-Token": mem_csrf}

    ch_id = _create_challenge(mem_cli, mem_csrf, "P12DCompleteAnalysis")

    # Craft a PNG disguised as .jpg containing Pillow text metadata, IOCs, a flag candidate, and trailing ZIP signature past IEND
    img = Image.new("RGBA", (16, 16), (12, 34, 56, 255))
    png_meta = PngImagePlugin.PngInfo()
    png_meta.add_text(
        "Comment",
        "Check https://intel.example.org/api 192.0.2.77 analyst@example.org "
        "-----BEGIN PUBLIC KEY----- eyJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJjdGYifQ.sig "
        "/opt/ctf/secret_key CTF{analysis_vaulted_secret_26}",
    )
    png_buf = io.BytesIO()
    img.save(png_buf, format="PNG", pnginfo=png_meta)

    inner_zip_buf = io.BytesIO()
    with zipfile.ZipFile(inner_zip_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("embedded_note.txt", b"EMBEDDED_ZIP_PAYLOAD")
    polyglot_bytes = png_buf.getvalue() + inner_zip_buf.getvalue()

    up = mem_cli.post(
        f"/api/v1/challenges/{ch_id}/files",
        files={"file": ("camouflage.jpg", polyglot_bytes, "image/jpeg")},
        headers=mem_hdr,
    )
    assert up.status_code == 201
    assert up.json()["has_analysis"] is True
    fid = str(up.json()["id"])

    an_resp = mem_cli.get(f"/api/v1/challenges/{ch_id}/files/{fid}/analysis")
    assert an_resp.status_code == 200
    an_data = an_resp.json()
    raw_an_str = str(an_data)
    assert "analysis_vaulted_secret_26" not in raw_an_str
    assert str(app.state.settings.storage_dir) not in raw_an_str

    by_sec = {r["section"]: r["payload_json"] for r in an_data["results"]}
    assert by_sec["magic"]["detected_kind"] == "png"
    assert by_sec["magic"]["extension_mismatch"] is True
    assert "does not match" in by_sec["magic"]["mismatch_reason"]
    assert by_sec["metadata"]["pillow"]["width"] == 16
    assert "Comment" in by_sec["metadata"]["pillow"]["info"]
    assert by_sec["embedded"]["trailing_data"]["format"] == "png"
    assert by_sec["embedded"]["trailing_data"]["trailing_bytes"] == len(inner_zip_buf.getvalue())
    assert len(by_sec["embedded"]["embedded_signatures"]) >= 1
    iocs = by_sec["strings"]["iocs"]
    assert "https://intel.example.org/api" in iocs["urls"]
    assert "192.0.2.77" in iocs["ipv4"]
    assert "analyst@example.org" in iocs["emails"]
    assert "-----BEGIN PUBLIC KEY-----" in iocs["pem_headers"]
    assert any(j.startswith("eyJhbGci") for j in iocs["jwts"])

    # 33: Parent-child archive extraction sets parent_file_id, reports has_analysis accurately, and preserves depth-1 restriction
    nested_zip_buf = io.BytesIO()
    with zipfile.ZipFile(nested_zip_buf, "w", compression=zipfile.ZIP_DEFLATED) as outer_zf:
        outer_zf.writestr("readme.txt", b"Hello extracted child")
        outer_zf.writestr("nested.zip", inner_zip_buf.getvalue())
    up_arch = mem_cli.post(
        f"/api/v1/challenges/{ch_id}/files",
        files={"file": ("outer_pack.zip", nested_zip_buf.getvalue(), "application/zip")},
        headers=mem_hdr,
    )
    assert up_arch.status_code == 201
    outer_fid = str(up_arch.json()["id"])

    ext = mem_cli.post(
        f"/api/v1/forensics/challenges/{ch_id}/files/{outer_fid}/archive",
        json={"mode": "extract"},
        headers=mem_hdr,
    )
    assert ext.status_code == 200
    extracted_list = ext.json()["extracted_files"]
    assert len(extracted_list) == 2

    files_listing = mem_cli.get(f"/api/v1/challenges/{ch_id}/files").json()["items"]
    by_fid = {f["id"]: f for f in files_listing}
    nested_child_id = next(
        rec["challenge_file_id"]
        for rec in extracted_list
        if rec["sanitized_filename"].endswith(".zip")
    )
    assert by_fid[nested_child_id]["parent_file_id"] == outer_fid
    assert by_fid[nested_child_id]["is_extracted_child"] is True
    assert by_fid[nested_child_id]["has_analysis"] is True

    # Depth-1 enforcement remains intact: attempting archive extraction on an extracted child is rejected (400)
    depth_violation = mem_cli.post(
        f"/api/v1/forensics/challenges/{ch_id}/files/{nested_child_id}/archive",
        json={"mode": "extract"},
        headers=mem_hdr,
    )
    assert depth_violation.status_code == 400

    # 34: Verify frontend source invariants (no dangerouslySetInnerHTML, wired download/delete/AnalysisPanel/OutputDock)
    repo_root = Path(__file__).resolve().parents[3]
    analysis_panel_src = (
        repo_root / "frontend/src/features/challenges/AnalysisPanel.tsx"
    ).read_text(encoding="utf-8")
    workspace_src = (
        repo_root / "frontend/src/features/challenges/ChallengeWorkspaceView.tsx"
    ).read_text(encoding="utf-8")
    output_dock_src = (repo_root / "frontend/src/components/OutputDock.tsx").read_text(
        encoding="utf-8"
    )

    for src in (analysis_panel_src, workspace_src, output_dock_src):
        assert "dangerouslySetInnerHTML" not in src

    assert "deriveCompleteAnalysisView" in analysis_panel_src
    assert "Extension / Magic Signature Mismatch" in analysis_panel_src
    assert "Indicators of Compromise (IOCs)" in analysis_panel_src
    assert "Metadata & Tool Headers" in analysis_panel_src
    assert "Embedded Signatures & Trailing EOF Data" in analysis_panel_src
    assert "Non-Extracting Archive Safety" in analysis_panel_src
    assert "handleDownloadChallengeFile" in workspace_src
    assert "handleDeleteChallengeFile" in workspace_src
    assert "buildArtifactListPresentation" in workspace_src
    assert "downloadJobArtifact" in output_dock_src
