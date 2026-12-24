"""Adversarial security, RBAC, CSRF, bomb-containment, and redaction tests for Phase 6b Forensics Lab."""

from __future__ import annotations

import io
import stat
import struct
import tarfile
import zipfile
import zlib
from pathlib import Path

import numpy as np
from fastapi.testclient import TestClient
from PIL import Image, PngImagePlugin


def _create_challenge_and_upload(
    cli: TestClient,
    csrf: str,
    *,
    title: str = "ForensicsSec",
    flag_regex: str | None = None,
    filename: str = "artifact.bin",
    content: bytes = b"benign artifact bytes",
) -> tuple[str, str]:
    body: dict[str, object] = {"title": title, "category": "forensics"}
    if flag_regex is not None:
        body["flag_format_regex"] = flag_regex
    ch_resp = cli.post("/api/v1/challenges", json=body, headers={"X-CSRF-Token": csrf})
    assert ch_resp.status_code == 201, ch_resp.text
    ch_id = str(ch_resp.json()["id"])

    f_resp = cli.post(
        f"/api/v1/challenges/{ch_id}/files",
        files={"file": (filename, content, "application/octet-stream")},
        headers={"X-CSRF-Token": csrf},
    )
    assert f_resp.status_code == 201, f_resp.text
    return ch_id, str(f_resp.json()["id"])


def test_forensics_auth_csrf_rbac_and_cross_challenge_idor_blocked(
    app,
    admin_client: tuple[TestClient, str],
    member_client: tuple[TestClient, str],
) -> None:
    admin_cli, admin_csrf = admin_client
    mem_cli, mem_csrf = member_client

    admin_ch, admin_file = _create_challenge_and_upload(
        admin_cli, admin_csrf, title="AdminPrivateForensics", content=b"admin secret blob"
    )
    mem_ch, mem_file = _create_challenge_and_upload(
        mem_cli, mem_csrf, title="MemberOwnForensics", content=b"member own blob"
    )

    # 1. Unauthenticated access rejected
    with TestClient(app) as anon:
        assert anon.get("/api/v1/forensics/catalog").status_code == 401
        assert anon.get(f"/api/v1/forensics/challenges/{mem_ch}/files/{mem_file}/hex").status_code == 401

    # 2. Missing CSRF rejected on POST
    no_csrf = mem_cli.post(
        f"/api/v1/forensics/challenges/{mem_ch}/files/{mem_file}/strings",
        json={"min_len": 4},
    )
    assert no_csrf.status_code == 403

    # 3. Member cannot access admin's challenge
    forbidden = mem_cli.get(f"/api/v1/forensics/challenges/{admin_ch}/files/{admin_file}/overview")
    assert forbidden.status_code == 403

    # 4. Cross-challenge IDOR: member passes own challenge_id + admin's file_id -> 404
    idor = mem_cli.get(f"/api/v1/forensics/challenges/{mem_ch}/files/{admin_file}/hex")
    assert idor.status_code == 404

    # 5. Extra unapproved schema fields rejected (extra="forbid")
    extra_param = mem_cli.post(
        f"/api/v1/forensics/challenges/{mem_ch}/files/{mem_file}/strings",
        json={"min_len": 4, "shell_cmd": "id"},
        headers={"X-CSRF-Token": mem_csrf},
    )
    assert extra_param.status_code == 422


def test_forensics_audit_and_timeline_recorded_even_with_zero_flags(
    admin_client: tuple[TestClient, str],
) -> None:
    cli, csrf = admin_client
    ch_id, file_id = _create_challenge_and_upload(
        cli, csrf, title="ZeroFlagAuditCheck", filename="clean.bin", content=b"purely benign payload 12345"
    )

    ov = cli.get(f"/api/v1/forensics/challenges/{ch_id}/files/{file_id}/overview?run_exiftool=false")
    assert ov.status_code == 200
    assert ov.headers.get("cache-control") == "no-store"
    assert ov.json()["masked_flags"] == []

    hx = cli.get(f"/api/v1/forensics/challenges/{ch_id}/files/{file_id}/hex?offset=0&limit=64")
    assert hx.status_code == 200
    assert hx.headers.get("cache-control") == "no-store"

    st = cli.post(
        f"/api/v1/forensics/challenges/{ch_id}/files/{file_id}/strings",
        json={"min_len": 4},
        headers={"X-CSRF-Token": csrf},
    )
    assert st.status_code == 200

    tml = cli.get(f"/api/v1/challenges/{ch_id}/timeline").json()["items"]
    ev_types = {e["event_type"] for e in tml}
    assert {"forensics.overview", "forensics.hex", "forensics.strings"}.issubset(ev_types)

    aud = cli.get("/api/v1/audit").json()["items"]
    aud_actions = {a["action"] for a in aud}
    assert {"forensics.overview", "forensics.hex", "forensics.strings"}.issubset(aud_actions)


def test_archive_zip_slip_symlinks_hardlinks_fifos_and_bombs_rejected(
    member_client: tuple[TestClient, str],
) -> None:
    cli, csrf = member_client

    # Build malicious ZIP containing traversal, symlink, >100:1 bomb, nested zip, and 1 safe custom-flag file
    custom_rx = r"sec_[0-9]{2}_[a-z]{4}\{[A-Za-z0-9_]{4,16}\}"
    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("../../etc/shadow", b"evil")
        zf.writestr("C:\\Windows\\win.ini", b"evil_win")
        sym = zipfile.ZipInfo("sym_secret")
        sym.create_system = 3
        sym.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(sym, b"/etc/passwd")
        # Spoofed/high-ratio deflate bomb (2 MiB zeros -> ~2 KiB)
        zf.writestr("zeros_bomb.bin", b"\x00" * (2 * 1024 * 1024))
        # Nested zip (must stay depth=1, never auto-extracted)
        nbuf = io.BytesIO()
        with zipfile.ZipFile(nbuf, "w") as nzf:
            nzf.writestr("deep_nested.txt", b"should not become separate child")
        zf.writestr("layer1/inner.zip", nbuf.getvalue())
        # Safe text file with secret custom pre-brace flag in both name and body
        zf.writestr(
            "safe/sec_12_ward{fname_secret}.txt",
            b"Extracted note: sec_12_ward{body_secret_99} done.",
        )

    ch_id, file_id = _create_challenge_and_upload(
        cli,
        csrf,
        title="MaliciousZipTest",
        flag_regex=custom_rx,
        filename="evil_bundle.zip",
        content=zbuf.getvalue(),
    )

    ext_resp = cli.post(
        f"/api/v1/forensics/challenges/{ch_id}/files/{file_id}/archive",
        json={"mode": "extract", "max_files": 16},
        headers={"X-CSRF-Token": csrf},
    )
    assert ext_resp.status_code == 200, ext_resp.text
    data = ext_resp.json()

    skip_reasons = {s["reason"] for s in data["skipped_entries"]}
    assert "rejected_path_traversal" in skip_reasons
    assert "rejected_symlink" in skip_reasons
    assert "rejected_decompression_bomb_ratio" in skip_reasons

    # Exactly 2 safe top-level files promoted (inner.zip untouched at depth=1 + scrubbed .txt)
    assert len(data["extracted_files"]) == 2
    files_list = cli.get(f"/api/v1/challenges/{ch_id}/files").json()["items"]
    assert len(files_list) == 3  # original + 2 children
    children = [f for f in files_list if f["is_extracted_child"]]
    assert len(children) == 2
    assert all(c["parent_file_id"] == file_id for c in children)
    for c in children:
        assert "fname_secret" not in c["original_filename"]
        assert "sec_12_ward" not in c["original_filename"]

    txt_child = [c for c in children if c["original_filename"].endswith(".txt")][0]
    hex_child = cli.get(
        f"/api/v1/forensics/challenges/{ch_id}/files/{txt_child['id']}/hex?offset=0&limit=128"
    ).json()
    joined_ascii = "".join(ln["ascii"] for ln in hex_child["lines"])
    assert "body_secret_99" not in joined_ascii
    assert "sec_12_ward" not in joined_ascii

    # Both custom flags were vaulted encrypted in challenge flags!
    flags = cli.get(f"/api/v1/challenges/{ch_id}/flags").json()["items"]
    revealed = {
        cli.get(f"/api/v1/challenges/{ch_id}/flags/{fl['id']}/reveal").json()["value"]
        for fl in flags
    }
    assert {"sec_12_ward{fname_secret}", "sec_12_ward{body_secret_99}"}.issubset(revealed)

    # Exported Markdown report (include_flag=False) leaks zero custom flag pre-brace or inner text!
    rep = cli.post(
        f"/api/v1/challenges/{ch_id}/report/export",
        json={"include_flag": False},
        headers={"X-CSRF-Token": csrf},
    ).json()
    assert "fname_secret" not in rep["markdown"]
    assert "body_secret_99" not in rep["markdown"]
    assert "sec_12_ward" not in rep["markdown"]

    # TAR hardlink + FIFO rejection check
    tbuf = io.BytesIO()
    with tarfile.open(fileobj=tbuf, mode="w") as tf:
        hl = tarfile.TarInfo("hardlink_etc")
        hl.type = tarfile.LNKTYPE
        hl.linkname = "/etc/passwd"
        tf.addfile(hl)
        ff = tarfile.TarInfo("named_pipe")
        ff.type = tarfile.FIFOTYPE
        tf.addfile(ff)
    _, tar_fid = _create_challenge_and_upload(
        cli, csrf, title="TarSec", filename="bad.tar", content=tbuf.getvalue()
    )
    tar_ext = cli.post(
        f"/api/v1/forensics/challenges/{_}/files/{tar_fid}/archive" if False else f"/api/v1/forensics/challenges/{cli.get('/api/v1/challenges').json()['items'][0]['id']}/files/{tar_fid}/archive",
        json={"mode": "extract"},
        headers={"X-CSRF-Token": csrf},
    )
    assert tar_ext.status_code == 200
    assert {"rejected_hardlink", "rejected_special_file"}.issubset(
        {s["reason"] for s in tar_ext.json()["skipped_entries"]}
    )


def test_archived_challenge_and_200mb_quota_enforced(
    app,
    member_client: tuple[TestClient, str],
) -> None:
    cli, csrf = member_client
    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("payload.bin", b"A" * 4096)

    ch_id, file_id = _create_challenge_and_upload(
        cli, csrf, title="ArchiveLockAndQuota", filename="store.zip", content=zbuf.getvalue()
    )

    # 1. Archiving challenge blocks mutating archive extraction & carve promotion
    cli.post(f"/api/v1/challenges/{ch_id}/archive", headers={"X-CSRF-Token": csrf})
    blocked_ext = cli.post(
        f"/api/v1/forensics/challenges/{ch_id}/files/{file_id}/archive",
        json={"mode": "extract"},
        headers={"X-CSRF-Token": csrf},
    )
    assert blocked_ext.status_code == 409

    blocked_carve = cli.post(
        f"/api/v1/forensics/challenges/{ch_id}/files/{file_id}/carve",
        json={"mode": "extract_slice", "offset": 0, "length": 32, "promote_to_challenge_file": True},
        headers={"X-CSRF-Token": csrf},
    )
    assert blocked_carve.status_code == 409

    # Unarchive and verify tight challenge storage quota blocks child promotion cleanly (413)
    cli.patch(
        f"/api/v1/challenges/{ch_id}",
        json={"status": "investigating"},
        headers={"X-CSRF-Token": csrf},
    )
    orig_max = app.state.settings.max_challenge_size_bytes
    app.state.settings.max_challenge_size_bytes = len(zbuf.getvalue()) + 100
    try:
        quota_413 = cli.post(
            f"/api/v1/forensics/challenges/{ch_id}/files/{file_id}/archive",
            json={"mode": "extract"},
            headers={"X-CSRF-Token": csrf},
        )
        assert quota_413.status_code == 413
    finally:
        app.state.settings.max_challenge_size_bytes = orig_max


def test_png_pixel_bomb_ztxt_bomb_and_ephemeral_visualizations_not_persisted(
    app,
    member_client: tuple[TestClient, str],
) -> None:
    cli, csrf = member_client

    # 1. 9000x9000 pixel bomb rejected cleanly with HTTP 400
    ihdr_bomb = struct.pack(">IIBBBBB", 9000, 9000, 8, 2, 0, 0, 0)
    bomb_png = (
        b"\x89PNG\r\n\x1a\n"
        + struct.pack(">I4s", 13, b"IHDR")
        + ihdr_bomb
        + struct.pack(">I", zlib.crc32(b"IHDR" + ihdr_bomb) & 0xFFFFFFFF)
        + struct.pack(">I4sI", 0, b"IEND", zlib.crc32(b"IEND") & 0xFFFFFFFF)
    )
    ch_id, bomb_fid = _create_challenge_and_upload(
        cli, csrf, title="PngBombCheck", filename="bomb.png", content=bomb_png
    )
    r_bomb = cli.post(
        f"/api/v1/forensics/challenges/{ch_id}/files/{bomb_fid}/image",
        json={"mode": "bit_plane", "channel": "R", "bit_plane": 0},
        headers={"X-CSRF-Token": csrf},
    )
    assert r_bomb.status_code == 400

    # 2. PNG with 2 MiB zTXt inflate bomb + valid 16x16 image -> bounded at 64 KiB, bit-plane never persisted
    img = Image.fromarray(np.zeros((16, 16, 3), dtype=np.uint8), mode="RGB")
    pbuf = io.BytesIO()
    pinfo = PngImagePlugin.PngInfo()
    pinfo.add_text("Comment", "Z" * (2 * 1024 * 1024), zip=True)
    img.save(pbuf, format="PNG", pnginfo=pinfo)
    _, ztxt_fid = _create_challenge_and_upload(
        cli, csrf, title="ZtxtCheck", filename="ztxt.png", content=pbuf.getvalue()
    )
    ztxt_ch = cli.get("/api/v1/challenges").json()["items"][0]["id"]

    r_chunks = cli.post(
        f"/api/v1/forensics/challenges/{ztxt_ch}/files/{ztxt_fid}/image",
        json={"mode": "png_chunks"},
        headers={"X-CSRF-Token": csrf},
    )
    assert r_chunks.status_code == 200
    z_entry = [c for c in r_chunks.json()["chunks"] if c["type"] == "zTXt"][0]
    assert z_entry["text_truncated"] is True
    assert len(z_entry["text_value"]) <= 4096

    blobs_before = sorted(p.name for p in Path(app.state.settings.storage_dir).rglob("*") if p.is_file())
    r_bp = cli.post(
        f"/api/v1/forensics/challenges/{ztxt_ch}/files/{ztxt_fid}/image",
        json={"mode": "bit_plane", "channel": "G", "bit_plane": 0},
        headers={"X-CSRF-Token": csrf},
    )
    assert r_bp.status_code == 200
    assert r_bp.headers.get("cache-control") == "no-store"
    assert r_bp.json()["preview_data_url"].startswith("data:image/png;base64,")
    assert "ephemeral" in r_bp.json()["visual_redaction_limitation"]
    blobs_after = sorted(p.name for p in Path(app.state.settings.storage_dir).rglob("*") if p.is_file())
    assert blobs_before == blobs_after, "Visualization PNG must never be persisted to storage blobs!"


def test_tshark_job_injection_rejected_and_pcap_job_flag_redacted(
    member_client: tuple[TestClient, str],
) -> None:
    cli, csrf = member_client
    eth = b"\xff\xff\xff\xff\xff\xff\x00\x11\x22\x33\x44\x55\x08\x00"
    payload = b"GET /exfil?secret=CTF{tshark_sse_redacted_flag} HTTP/1.1\r\nHost: exfil.test\r\n\r\n"
    tcp = struct.pack("!HHIIBBHHH", 33333, 80, 1, 1, (5 << 4), 0x18, 4096, 0, 0) + payload
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 1, 0, 64, 6, 0, b"\x0a\x00\x00\x05", b"\x0a\x00\x00\x06")
    pkt = eth + ip + tcp
    pcap = (
        struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
        + struct.pack("<IIII", 1700000010, 0, len(pkt), len(pkt))
        + pkt
    )
    ch_id, file_id = _create_challenge_and_upload(
        cli, csrf, title="TsharkSecJob", filename="trace.pcap", content=pcap
    )

    # Reject display-filter / arbitrary flag injection
    bad_job = cli.post(
        f"/api/v1/challenges/{ch_id}/jobs",
        json={"tool_id": "tshark", "file_id": file_id, "params": {"mode": "http", "Y": "frame matches \".*\""}},
        headers={"X-CSRF-Token": csrf},
    )
    assert bad_job.status_code == 400

    # Valid allowlisted tshark job runs inside executor, vaults flag, and redacts stdout + SSE
    ok_job = cli.post(
        f"/api/v1/challenges/{ch_id}/jobs",
        json={"tool_id": "tshark", "file_id": file_id, "params": {"mode": "http", "max_packets": 20}},
        headers={"X-CSRF-Token": csrf},
    )
    assert ok_job.status_code == 201, ok_job.text
    jdata = ok_job.json()
    assert jdata["status"] == "succeeded"
    assert "tshark_sse_redacted_flag" not in jdata["stdout_preview"]
    assert "CTF{***REDACTED***}" in jdata["stdout_preview"]

    sse = cli.get(f"/api/v1/jobs/{jdata['id']}/stream")
    assert sse.status_code == 200
    assert "tshark_sse_redacted_flag" not in sse.text
    assert "CTF{***REDACTED***}" in sse.text
