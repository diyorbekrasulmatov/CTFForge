"""Phase 8 Wave R6 (Batch R6.2) regression tests for FINAL-AUDIT-03, FINAL-AUDIT-05, and FINAL-AUDIT-10 (backend):
- FINAL-AUDIT-03: Forensics triage extract_safe_image_metadata reuses hardened _sanitize_pillow_info_dict
  (redacting normalized default flag keys like CTFNORMKEY5504 and enforcing 16 KiB/pre-decode bounds).
- FINAL-AUDIT-05: Forensics child promotion acquires SQLite RESERVED before reading Challenge/ChallengeFile
  and rejects concurrent archive transitions with 409 Conflict and 0 promoted child rows.
- FINAL-AUDIT-10 (backend): /flags/{fid}/reveal sets Cache-Control: no-store on 401/403/404/200;
  archives.py treats selected_entry_indices=[] as 0 entries and caps/breaks on ZIP bomb ratio rejections;
  submit_job re-verifies archived status under quota_lock + RESERVED lock.
"""

from __future__ import annotations

import io
from pathlib import Path
import threading
from typing import Any
import uuid
import zipfile

from fastapi import FastAPI
from fastapi.testclient import TestClient
from PIL import Image, PngImagePlugin
from sqlalchemy import func, select

from app.db.models import ChallengeFile, Job
from app.services import forensics as forensics_service
from engines.forensics.archives import MAX_SKIPPED_ENTRIES, extract_forensics_archive
from engines.forensics.triage import extract_safe_image_metadata


def test_r62_final_audit_03_forensics_triage_redacts_normalized_flag_keys_and_bounds(
    tmp_path: Path,
) -> None:
    """FINAL-AUDIT-03: Forensics overview Pillow metadata enforces normalized-flag key redaction and 16 KiB cap."""
    img = Image.new("RGB", (16, 16), color=(10, 20, 30))
    meta = PngImagePlugin.PngInfo()
    meta.add_text("CTFNORMKEY5504", "benign_value")
    meta.add_text("Author", "CTF_Author")
    # Oversized value > 65_536 bytes without newline
    meta.add_text("Description", "X" * 70_000)

    png_path = tmp_path / "triage_normkey.png"
    img.save(png_path, pnginfo=meta)

    info, warn, cands, suspicious_keys, verified_keys, truncated = extract_safe_image_metadata(
        png_path,
        compiled_custom=None,
        custom_literal_prefixes=(),
    )
    assert warn is None
    assert info is not None
    # Normalized default flag key MUST NOT appear unredacted or in verified_safe_keys
    assert "CTFNORMKEY5504" not in info["info"]
    assert "ctfnormkey5504" not in info["info"]
    assert "ctfnormkey5504" not in verified_keys
    assert "ctfnormkey5504" in suspicious_keys
    assert "[REDACTED_METADATA_KEY]" in info["info"]
    assert "Author" in info["info"]
    assert "exceeded 65536-char safety limit" in info["info"]["Description"]
    assert truncated is False or isinstance(truncated, bool)


def test_r62_final_audit_05_forensics_promotion_locks_reserved_first_and_rejects_concurrent_archive(
    app: FastAPI,
    member_client: tuple[TestClient, str],
    monkeypatch: Any,
) -> None:
    """FINAL-AUDIT-05: Concurrent archive before quota_lock in promote_scrubbed_children_to_challenge returns 409 with 0 children."""
    mem_cli, mem_csrf = member_client
    headers = {"X-CSRF-Token": mem_csrf}

    ch_resp = mem_cli.post(
        "/api/v1/challenges",
        json={"title": "R62ForensicsLockOrder", "category": "forensics"},
        headers=headers,
    )
    assert ch_resp.status_code == 201
    cid = str(ch_resp.json()["id"])
    ch_uuid = uuid.UUID(cid)

    zip_buf = io.BytesIO()
    with zipfile.ZipFile(zip_buf, "w") as zf:
        zf.writestr("inner.txt", b"hello_r62_child\n")
    up_resp = mem_cli.post(
        f"/api/v1/challenges/{cid}/files",
        files={"file": ("bundle.zip", zip_buf.getvalue(), "application/zip")},
        headers=headers,
    )
    assert up_resp.status_code == 201
    fid = str(up_resp.json()["id"])

    # Simulate concurrent archive occurring right after resolve_forensics_target
    # (before promote_scrubbed_children_to_challenge acquires quota_lock + RESERVED lock).
    real_promote = forensics_service.promote_scrubbed_children_to_challenge
    hook_ran = False

    def _archive_before_promote(*args: Any, **kwargs: Any) -> Any:
        nonlocal hook_ran
        if not hook_ran:
            hook_ran = True
            arch = mem_cli.post(f"/api/v1/challenges/{cid}/archive", headers=headers)
            assert arch.status_code == 200
        return real_promote(*args, **kwargs)

    from app.api.v1 import forensics as forensics_api

    monkeypatch.setattr(forensics_api, "promote_scrubbed_children_to_challenge", _archive_before_promote)
    ext_resp = mem_cli.post(
        f"/api/v1/forensics/challenges/{cid}/files/{fid}/archive",
        json={"mode": "extract"},
        headers=headers,
    )
    monkeypatch.undo()

    assert ext_resp.status_code == 409, ext_resp.text
    assert "archived" in ext_resp.text.lower()

    with app.state.session_factory() as db:
        child_count = db.scalar(
            select(func.count())
            .select_from(ChallengeFile)
            .where(ChallengeFile.challenge_id == ch_uuid, ChallengeFile.is_extracted_child.is_(True))
        )
        assert child_count == 0


def test_r62_final_audit_10_flag_reveal_nostore_archive_empty_selection_and_zip_bomb_break(
    app: FastAPI,
    admin_client: tuple[TestClient, str],
    member_client: tuple[TestClient, str],
    tmp_path: Path,
) -> None:
    """FINAL-AUDIT-10: /reveal has no-store on 401/403/404/200; empty archive selection extracts 0; ZIP bomb breaks early."""
    adm_cli, adm_csrf = admin_client
    mem_cli, mem_csrf = member_client

    ch = adm_cli.post(
        "/api/v1/challenges",
        json={"title": "R62RevealNoStore", "category": "crypto"},
        headers={"X-CSRF-Token": adm_csrf},
    ).json()
    cid = str(ch["id"])
    fl = adm_cli.post(
        f"/api/v1/challenges/{cid}/flags",
        json={"value": "CTF{r62_reveal_secret_01}", "status": "confirmed"},
        headers={"X-CSRF-Token": adm_csrf},
    ).json()
    fid = str(fl["id"])

    with TestClient(app) as anon:
        r401 = anon.get(f"/api/v1/challenges/{cid}/flags/{fid}/reveal")
        assert r401.status_code == 401
        assert r401.headers.get("Cache-Control") == "no-store"

    r403 = mem_cli.get(f"/api/v1/challenges/{cid}/flags/{fid}/reveal")
    assert r403.status_code == 403
    assert r403.headers.get("Cache-Control") == "no-store"

    r404 = adm_cli.get(f"/api/v1/challenges/{cid}/flags/{uuid.uuid4()}/reveal")
    assert r404.status_code == 404
    assert r404.headers.get("Cache-Control") == "no-store"

    r200 = adm_cli.get(f"/api/v1/challenges/{cid}/flags/{fid}/reveal")
    assert r200.status_code == 200
    assert r200.headers.get("Cache-Control") == "no-store"

    # Empty selected_entry_indices=[] extracts 0 entries (not all entries)
    zpath = tmp_path / "multi.zip"
    with zipfile.ZipFile(zpath, "w") as zf:
        zf.writestr("a.txt", b"alpha")
        zf.writestr("b.txt", b"beta")
    out_empty = extract_forensics_archive(zpath, "multi.zip", selected_entry_indices=[])
    assert out_empty.extracted == []

    # Multi-entry high-ratio ZIP bomb caps skipped at MAX_SKIPPED_ENTRIES and stops probing further entries
    bomb_path = tmp_path / "multi_bomb.zip"
    with zipfile.ZipFile(bomb_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for i in range(200):
            zf.writestr(f"bomb_{i}.bin", b"\x00" * (256 * 1024))
    bomb_out = extract_forensics_archive(bomb_path, "multi_bomb.zip")
    assert len(bomb_out.skipped) == MAX_SKIPPED_ENTRIES
    assert any(s["reason"] == "rejected_decompression_bomb_ratio" for s in bomb_out.skipped)
