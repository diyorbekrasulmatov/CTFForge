"""Integration tests for Phase 3 tool registry, background jobs, SSE stream, and rerun."""

from __future__ import annotations

import io
import struct
import zipfile
import zlib

from fastapi.testclient import TestClient


def _make_benign_png_with_zip() -> bytes:
    def chunk(ctype: bytes, data: bytes) -> bytes:
        return (
            struct.pack(">I", len(data))
            + ctype
            + data
            + struct.pack(">I", zlib.crc32(ctype + data) & 0xFFFFFFFF)
        )

    png = (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", 2, 2, 8, 2, 0, 0, 0))
        + chunk(b"tEXt", b"Comment\x00CTF{benign_exif_marker}")
        + chunk(b"IDAT", zlib.compress(b"\x00\x11\x22\x33\x44\x55\x66" * 2))
        + chunk(b"IEND", b"")
    )
    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w") as zf:
        zf.writestr("note.txt", b"hello_ctfforge_artifact")
    return png + zbuf.getvalue()


def test_tools_registry_and_real_job_execution(
    member_client: tuple[TestClient, str],
) -> None:
    cli, csrf = member_client

    tools_resp = cli.get("/api/v1/tools")
    assert tools_resp.status_code == 200
    tools = {t["tool_id"]: t for t in tools_resp.json()["items"]}
    for expected_id in ("file", "strings", "exiftool", "binwalk"):
        assert expected_id in tools
        assert tools[expected_id]["available"] is True

    ch_id = cli.post(
        "/api/v1/challenges",
        json={"title": "ToolRunnerCheck", "category": "forensics"},
        headers={"X-CSRF-Token": csrf},
    ).json()["id"]

    payload_bytes = _make_benign_png_with_zip()
    file_id = cli.post(
        f"/api/v1/challenges/{ch_id}/files",
        files={"file": ("sample.png", payload_bytes, "image/png")},
        headers={"X-CSRF-Token": csrf},
    ).json()["id"]

    # 1. file
    r_file = cli.post(
        f"/api/v1/challenges/{ch_id}/jobs",
        json={"tool_id": "file", "file_id": file_id, "params": {"brief": True}},
        headers={"X-CSRF-Token": csrf},
    )
    assert r_file.status_code == 201, r_file.text
    j_file = r_file.json()
    assert j_file["status"] == "succeeded"
    assert "PNG image data" in j_file["stdout_preview"]
    assert len(j_file["artifacts"]) >= 1

    # 2. strings (output masks flag candidates while recording them in encrypted vault)
    r_str = cli.post(
        f"/api/v1/challenges/{ch_id}/jobs",
        json={"tool_id": "strings", "file_id": file_id, "params": {"min_len": 6}},
        headers={"X-CSRF-Token": csrf},
    )
    assert r_str.status_code == 201
    assert r_str.json()["status"] == "succeeded"
    assert "hello_ctfforge_artifact" in r_str.json()["stdout_preview"]
    assert "CTF{***REDACTED***}" in r_str.json()["stdout_preview"]
    assert "benign_exif_marker" not in r_str.json()["stdout_preview"]

    flags_after = cli.get(f"/api/v1/challenges/{ch_id}/flags").json()["items"]
    assert len(flags_after) >= 1
    rev = cli.get(f"/api/v1/challenges/{ch_id}/flags/{flags_after[0]['id']}/reveal").json()
    assert rev["value"] == "CTF{benign_exif_marker}"

    # 3. exiftool
    r_exif = cli.post(
        f"/api/v1/challenges/{ch_id}/jobs",
        json={"tool_id": "exiftool", "file_id": file_id, "params": {}},
        headers={"X-CSRF-Token": csrf},
    )
    assert r_exif.status_code == 201
    assert r_exif.json()["status"] == "succeeded"
    assert "PNG" in r_exif.json()["stdout_preview"]

    # 4. binwalk
    r_bw = cli.post(
        f"/api/v1/challenges/{ch_id}/jobs",
        json={"tool_id": "binwalk", "file_id": file_id, "params": {}},
        headers={"X-CSRF-Token": csrf},
    )
    assert r_bw.status_code == 201
    assert r_bw.json()["status"] == "succeeded"
    assert "ZIP" in r_bw.json()["stdout_preview"] or "PNG" in r_bw.json()["stdout_preview"]

    # SSE stream on completed job
    sse = cli.get(f"/api/v1/jobs/{j_file['id']}/stream")
    assert sse.status_code == 200
    assert "text/event-stream" in sse.headers["content-type"]
    assert "event: done" in sse.text
    assert "PNG image data" in sse.text

    # Rerun
    rerun = cli.post(
        f"/api/v1/jobs/{j_file['id']}/rerun",
        headers={"X-CSRF-Token": csrf},
    )
    assert rerun.status_code == 201
    assert rerun.json()["id"] != j_file["id"]
    assert rerun.json()["status"] == "succeeded"

    # Cancel already finished job stays safe/idempotent
    cancel = cli.post(
        f"/api/v1/jobs/{j_file['id']}/cancel",
        headers={"X-CSRF-Token": csrf},
    )
    assert cancel.status_code == 200
