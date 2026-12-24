"""Phase 8 Wave R7 (Batch R7.2) regression tests for POST-R6-AUDIT-03 / FINAL-AUDIT-04 and POST-R6-AUDIT-04 / FINAL-AUDIT-03:
- POST-R6-AUDIT-03 / FINAL-AUDIT-04: _BoundedXzReader handles valid standalone .xz streams < 8 KiB,
  empty and truncated inputs, stream boundaries, multi-stream concatenated .xz (with 4-byte NUL padding),
  and still blocks huge-dictionary streams (including in stream #2).
- POST-R6-AUDIT-04 / FINAL-AUDIT-03: forensics/triage.py imports _redact_untrusted_structure and returns
  non-null sanitized ExifTool JSON from Forensics Overview without silent NameError fallback.
"""

from __future__ import annotations

import io
import json
import lzma
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient
from PIL import Image, PngImagePlugin
import pytest

from engines.forensics import archives as forensics_archives
from engines.forensics import triage as forensics_triage
from engines.forensics.archives import _BoundedXzReader, extract_forensics_archive
from runner.executor import ExecutionResult


def test_r72_post_r6_audit_03_bounded_xz_reader_small_empty_truncated_and_multistream(
    tmp_path: Path,
    member_client: tuple[TestClient, str],
) -> None:
    """POST-R6-AUDIT-03: Valid small (<8 KiB) and multi-stream .xz extract cleanly; truncated/bomb streams fail closed."""
    # 1. Empty stream returns b"" cleanly
    empty_reader = _BoundedXzReader(io.BytesIO(b""))
    assert empty_reader.read(8192) == b""
    assert empty_reader.read(8192) == b""

    # 2. Truncated XZ header raises EOFError (and extract_forensics_archive maps to ValueError)
    trunc_bytes = b"\xfd7zXZ\x00\x00\x04\xe6\xd6\xb4\x46"
    trunc_reader = _BoundedXzReader(io.BytesIO(trunc_bytes))
    with pytest.raises((EOFError, lzma.LZMAError)):
        trunc_reader.read(8192)
    trunc_path = tmp_path / "truncated.xz"
    trunc_path.write_bytes(trunc_bytes)
    with pytest.raises(ValueError, match="XZ"):
        extract_forensics_archive(trunc_path, "truncated.xz")

    # 3. Standalone valid .xz streams smaller than 8 KiB (1 B, 24 B, 5000 B)
    for label, payload in (
        ("one.xz", b"X"),
        ("tiny_flag.xz", b"found CTF{r72_small_xz_secret} ok\n"),
        ("medium_5k.xz", b"ABCDE" * 1000),
    ):
        xz_data = lzma.compress(payload, format=lzma.FORMAT_XZ)
        p = tmp_path / label
        p.write_bytes(xz_data)
        out = extract_forensics_archive(p, label)
        assert len(out.extracted) == 1, f"{label} failed to extract"
        if b"CTF{" in payload:
            assert b"CTF{r72_small_xz_secret}" not in out.extracted[0].scrubbed_bytes
            assert "CTF{r72_small_xz_secret}" in out.raw_flag_candidates
        else:
            assert out.extracted[0].scrubbed_bytes == payload

    # 4. Concatenated multi-stream .xz (3 streams + 4-byte NUL padding + exact chunk boundary)
    s1 = lzma.compress(b"stream-one-", format=lzma.FORMAT_XZ)
    s2 = lzma.compress(b"stream-two-", format=lzma.FORMAT_XZ)
    s3 = lzma.compress(b"stream-three", format=lzma.FORMAT_XZ)
    multi_xz = s1 + b"\x00\x00\x00\x00" + s2 + s3 + b"\x00\x00\x00\x00"
    multi_path = tmp_path / "multi.xz"
    multi_path.write_bytes(multi_xz)
    multi_out = extract_forensics_archive(multi_path, "multi.xz")
    assert len(multi_out.extracted) == 1
    assert multi_out.extracted[0].scrubbed_bytes == b"stream-one-stream-two-stream-three"

    # Stream boundary crossing exact 8192-byte raw read boundary
    # Craft stream 1 compressed size to be large enough (> 8192 raw bytes) using random bytes
    import os

    big_s1_plain = os.urandom(9000)
    big_s1 = lzma.compress(big_s1_plain, format=lzma.FORMAT_XZ)
    assert len(big_s1) > 8192
    boundary_xz = big_s1 + s3
    r_bound = _BoundedXzReader(io.BytesIO(boundary_xz))
    chunks: list[bytes] = []
    while True:
        c = r_bound.read(8192)
        if not c:
            break
        chunks.append(c)
    assert b"".join(chunks) == big_s1_plain + b"stream-three"

    # 5. Huge 64 MiB dictionary hidden in stream #2 of concatenated .xz is still blocked by memlimit
    big_dict_s2 = lzma.compress(
        b"hidden dict bomb",
        format=lzma.FORMAT_XZ,
        filters=[{"id": lzma.FILTER_LZMA2, "dict_size": 64 * 1024 * 1024}],
    )
    concat_bomb = s1 + big_dict_s2
    with pytest.raises(lzma.LZMAError):
        r_bomb = _BoundedXzReader(io.BytesIO(concat_bomb))
        while r_bomb.read(8192):
            pass

    # 6. End-to-end API extraction of a small standalone .xz file succeeds (200) and redacts flags
    mem_cli, mem_csrf = member_client
    headers = {"X-CSRF-Token": mem_csrf}
    ch = mem_cli.post(
        "/api/v1/challenges",
        json={"title": "R72SmallXzApi", "category": "forensics"},
        headers=headers,
    ).json()
    cid = str(ch["id"])
    small_xz_bytes = lzma.compress(b"secret payload CTF{r72_api_xz_flag}", format=lzma.FORMAT_XZ)
    up = mem_cli.post(
        f"/api/v1/challenges/{cid}/files",
        files={"file": ("clue.txt.xz", small_xz_bytes, "application/x-xz")},
        headers=headers,
    )
    assert up.status_code == 201
    fid = str(up.json()["id"])

    ext_resp = mem_cli.post(
        f"/api/v1/forensics/challenges/{cid}/files/{fid}/archive",
        json={"mode": "extract"},
        headers=headers,
    )
    assert ext_resp.status_code == 200, ext_resp.text
    body = ext_resp.json()
    assert len(body["extracted_files"]) == 1
    assert "CTF{r72_api_xz_flag}" not in ext_resp.text
    assert len(body["masked_flags"]) >= 1


def test_r72_post_r6_audit_04_forensics_triage_returns_sanitized_exiftool_json(
    tmp_path: Path,
    member_client: tuple[TestClient, str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """POST-R6-AUDIT-04: Forensics Overview restores _redact_untrusted_structure and returns sanitized ExifTool JSON."""
    assert hasattr(forensics_triage, "_redact_untrusted_structure")

    img = Image.new("RGB", (16, 16), color=(5, 10, 15))
    meta = PngImagePlugin.PngInfo()
    meta.add_text("Author", "R72_Author")
    meta.add_text("CTFNORMKEY7712", "secret_in_key")
    meta.add_text("Comment", "Flag is CTF{r72_triage_exif_flag}")
    png_path = tmp_path / "r72_sample.png"
    img.save(png_path, pnginfo=meta)

    # 1. Deterministic unit verification with realistic ExifTool JSON output
    fake_exif_json = json.dumps(
        [
            {
                "SourceFile": "./target_artifact",
                "FileType": "PNG",
                "Author": "R72_Author",
                "Comment": "Flag is CTF{r72_triage_exif_flag}",
                "CTFNORMKEY7712": "secret_in_key",
            }
        ]
    )

    def _fake_run_tool_job(**kwargs: Any) -> ExecutionResult:
        return ExecutionResult(
            status="succeeded",
            exit_code=0,
            stdout=fake_exif_json,
            stderr="",
            is_truncated=False,
        )

    class _FakeSpec:
        def resolve_binary(self) -> str:
            return "/usr/bin/exiftool"

    monkeypatch.setattr(forensics_triage, "get_offline_tool", lambda _: _FakeSpec())
    monkeypatch.setattr(forensics_triage, "run_tool_job", _fake_run_tool_job)

    overview, raw_cands = forensics_triage.inspect_forensics_overview(
        png_path,
        "r72_sample.png",
        workdir_base=tmp_path,
        run_exiftool=True,
    )
    exif_out = overview["metadata"]["exiftool"]
    assert exif_out is not None, "Expected non-null sanitized ExifTool JSON (not silent NameError None)"
    assert isinstance(exif_out, list) and len(exif_out) == 1
    entry = exif_out[0]
    assert entry.get("FileType") == "PNG"
    assert entry.get("Author") == "R72_Author"
    assert "CTF{r72_triage_exif_flag}" not in json.dumps(overview)
    assert "CTFNORMKEY7712" not in json.dumps(overview)
    assert "CTF{r72_triage_exif_flag}" in raw_cands

    # 2. API endpoint verification (GET /api/v1/forensics/challenges/{cid}/files/{fid}/overview)
    mem_cli, mem_csrf = member_client
    headers = {"X-CSRF-Token": mem_csrf}
    ch = mem_cli.post(
        "/api/v1/challenges",
        json={"title": "R72TriageExif", "category": "forensics"},
        headers=headers,
    ).json()
    cid = str(ch["id"])
    up = mem_cli.post(
        f"/api/v1/challenges/{cid}/files",
        files={"file": ("r72_sample.png", png_path.read_bytes(), "image/png")},
        headers=headers,
    )
    assert up.status_code == 201
    fid = str(up.json()["id"])

    ov_resp = mem_cli.get(f"/api/v1/forensics/challenges/{cid}/files/{fid}/overview?run_exiftool=true")
    assert ov_resp.status_code == 200, ov_resp.text
    ov_json = ov_resp.json()
    assert ov_json["metadata"]["exiftool"] is not None
    assert "CTF{r72_triage_exif_flag}" not in ov_resp.text
    assert "CTFNORMKEY7712" not in ov_resp.text
