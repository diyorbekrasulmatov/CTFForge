"""End-to-end MVP integration test covering the complete Phase 1-5 workflow."""

from __future__ import annotations

import io
import struct
import zipfile
import zlib

from fastapi.testclient import TestClient


def _build_mvp_fixture() -> bytes:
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
        + chunk(b"tEXt", b"Comment\x00CTF{mvp_complete_verified_flag}")
        + chunk(b"IDAT", zlib.compress(b"\x00\x01\x02\x03\x04\x05\x06" * 2))
        + chunk(b"IEND", b"")
    )
    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w") as zf:
        zf.writestr("clue.txt", b"inspect_metadata")
    return png + zbuf.getvalue()


def test_complete_mvp_vertical_slice_workflow(
    member_client: tuple[TestClient, str],
) -> None:
    cli, csrf = member_client

    # 1. Create challenge
    ch_resp = cli.post(
        "/api/v1/challenges",
        json={
            "title": "MVP Polyglot Evidence",
            "category": "forensics",
            "difficulty": "medium",
            "points": 250,
            "event_name": "CTFForge MVP",
            "description": "Investigate uploaded PNG polyglot.",
            "tags": ["png", "polyglot"],
        },
        headers={"X-CSRF-Token": csrf},
    )
    assert ch_resp.status_code == 201
    ch_id = ch_resp.json()["id"]

    # 2. Upload file -> triggers automatic analysis + flag candidate detection
    file_resp = cli.post(
        f"/api/v1/challenges/{ch_id}/files",
        files={"file": ("evidence.png", _build_mvp_fixture(), "image/png")},
        headers={"X-CSRF-Token": csrf},
    )
    assert file_resp.status_code == 201
    file_id = file_resp.json()["id"]

    # 3. Verify automatic analysis results
    ana_resp = cli.get(f"/api/v1/challenges/{ch_id}/files/{file_id}/analysis")
    assert ana_resp.status_code == 200
    assert ana_resp.json()["summary_json"]["has_trailing_data"] is True

    # 4. Run allowlisted tools (file, strings, exiftool, binwalk)
    for tool_id in ("file", "strings", "exiftool", "binwalk"):
        j_resp = cli.post(
            f"/api/v1/challenges/{ch_id}/jobs",
            json={"tool_id": tool_id, "file_id": file_id, "params": {}},
            headers={"X-CSRF-Token": csrf},
        )
        assert j_resp.status_code == 201, f"{tool_id} failed: {j_resp.text}"
        assert j_resp.json()["status"] == "succeeded"

    # 5. Record finding and note
    fd_resp = cli.post(
        f"/api/v1/challenges/{ch_id}/findings",
        json={
            "title": "PNG tEXt chunk & appended ZIP discovered",
            "category": "forensics",
            "severity": "high",
            "confidence": "confirmed",
            "content": "Extracted embedded flag in PNG tEXt comment and trailing ZIP signature.",
            "file_id": file_id,
        },
        headers={"X-CSRF-Token": csrf},
    )
    assert fd_resp.status_code == 201

    note_resp = cli.post(
        f"/api/v1/challenges/{ch_id}/notes",
        json={
            "title": "Triage notes",
            "content_markdown": "Confirmed polyglot structure with binwalk and strings.",
            "pinned": True,
        },
        headers={"X-CSRF-Token": csrf},
    )
    assert note_resp.status_code == 201

    # 6. Confirm encrypted candidate flag
    flags = cli.get(f"/api/v1/challenges/{ch_id}/flags").json()["items"]
    assert len(flags) == 1
    flag_id = flags[0]["id"]
    assert flags[0]["status"] == "candidate"
    assert "mvp_complete_verified_flag" not in str(flags)

    confirm_resp = cli.patch(
        f"/api/v1/challenges/{ch_id}/flags/{flag_id}",
        json={"status": "confirmed", "mark_challenge_solved": True},
        headers={"X-CSRF-Token": csrf},
    )
    assert confirm_resp.status_code == 200
    assert confirm_resp.json()["status"] == "confirmed"

    # 7. Save writeup and generate Markdown report (default excludes flag)
    wu_resp = cli.put(
        f"/api/v1/challenges/{ch_id}/writeup",
        json={
            "title": "MVP Polyglot Evidence — Writeup",
            "content_markdown": "Used automatic analysis, strings, exiftool, and binwalk.",
            "lessons_learned": "Always inspect trailing bytes past PNG IEND.",
            "include_flag_explicit": False,
        },
        headers={"X-CSRF-Token": csrf},
    )
    assert wu_resp.status_code == 200
    assert wu_resp.json()["version"] == 1

    rep_default = cli.post(
        f"/api/v1/challenges/{ch_id}/report/export",
        json={"include_flag": False},
        headers={"X-CSRF-Token": csrf},
    )
    assert rep_default.status_code == 200
    md_default = rep_default.json()["markdown"]
    assert rep_default.json()["included_flag"] is False
    assert "# MVP Polyglot Evidence" in md_default
    assert "PNG tEXt chunk & appended ZIP discovered" in md_default
    assert "Always inspect trailing bytes past PNG IEND." in md_default
    assert "mvp_complete_verified_flag" not in md_default
    assert "CTF{***REDACTED***}" in md_default

    # 8. Explicit opt-in includes confirmed decrypted flag
    rep_with_flag = cli.post(
        f"/api/v1/challenges/{ch_id}/report/export",
        json={"include_flag": True},
        headers={"X-CSRF-Token": csrf},
    )
    assert rep_with_flag.status_code == 200
    assert rep_with_flag.json()["included_flag"] is True
    assert "CTF{mvp_complete_verified_flag}" in rep_with_flag.json()["markdown"]

    # 9. Combined solved export & dashboard summary
    solved_rep = cli.get("/api/v1/reports/export-solved")
    assert solved_rep.status_code == 200
    assert "mvp_complete_verified_flag" not in solved_rep.json()["markdown"]

    dash = cli.get("/api/v1/dashboard/summary")
    assert dash.status_code == 200
    counts = dash.json()["counts"]
    assert counts["solved_challenges"] == 1
    assert counts["confirmed_flags"] == 1
    assert counts["total_jobs"] >= 4
    assert counts["total_findings"] == 1
