"""Integration tests for Phase 4 automatic analysis on upload and re-analysis endpoints."""

from __future__ import annotations

import struct
import zlib

from fastapi.testclient import TestClient


def _png_with_flag_comment_and_trailer() -> bytes:
    def chunk(ctype: bytes, data: bytes) -> bytes:
        return (
            struct.pack(">I", len(data))
            + ctype
            + data
            + struct.pack(">I", zlib.crc32(ctype + data) & 0xFFFFFFFF)
        )

    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", 2, 2, 8, 2, 0, 0, 0))
        + chunk(b"tEXt", b"Comment\x00CTF{auto_analyzed_png_flag}")
        + chunk(b"IDAT", zlib.compress(b"\x00\x11\x22\x33\x44\x55\x66" * 2))
        + chunk(b"IEND", b"")
        + b"TRAILING_BYTES_HERE"
    )


def test_auto_analysis_on_upload_registers_notables_and_candidate_flag(
    member_client: tuple[TestClient, str],
) -> None:
    cli, csrf = member_client

    ch_id = cli.post(
        "/api/v1/challenges",
        json={"title": "AutoAnalyze", "category": "forensics"},
        headers={"X-CSRF-Token": csrf},
    ).json()["id"]

    up = cli.post(
        f"/api/v1/challenges/{ch_id}/files",
        files={"file": ("suspicious.jpg", _png_with_flag_comment_and_trailer(), "image/jpeg")},
        headers={"X-CSRF-Token": csrf},
    )
    assert up.status_code == 201, up.text
    file_obj = up.json()
    file_id = file_obj["id"]
    assert file_obj["is_notable"] is True

    # GET analysis immediately available
    analysis = cli.get(f"/api/v1/challenges/{ch_id}/files/{file_id}/analysis")
    assert analysis.status_code == 200
    body = analysis.json()
    assert body["status"] == "completed"
    assert body["summary_json"]["detected_kind"] == "png"
    assert body["summary_json"]["extension_mismatch"] is True
    assert body["summary_json"]["has_trailing_data"] is True
    assert body["notable_count"] >= 2
    sections = {r["section"] for r in body["results"]}
    assert {"hashes", "magic", "entropy", "strings", "metadata", "embedded", "notable", "suggestions"} <= sections

    # Candidate flag auto-recorded masked
    flags = cli.get(f"/api/v1/challenges/{ch_id}/flags").json()["items"]
    assert len(flags) == 1
    assert flags[0]["status"] == "candidate"
    assert flags[0]["value_masked"] == "CTF{***REDACTED***}"
    assert "auto_analyzed_png_flag" not in str(flags)

    # Explicit reveal verifies decrypted candidate value
    rev = cli.get(f"/api/v1/challenges/{ch_id}/flags/{flags[0]['id']}/reveal").json()
    assert rev["value"] == "CTF{auto_analyzed_png_flag}"

    # Re-analyze endpoint
    re_run = cli.post(
        f"/api/v1/challenges/{ch_id}/files/{file_id}/analyze",
        headers={"X-CSRF-Token": csrf},
    )
    assert re_run.status_code == 201
    assert re_run.json()["id"] != body["id"]
