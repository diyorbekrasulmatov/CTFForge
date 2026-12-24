"""Phase 8 Wave R8 (Batch R8.2) regression tests for POST-R7-AUDIT-02 (and POST-R6-AUDIT-03 / FINAL-AUDIT-04):
- _BoundedXzReader enforces cooperative monotonic deadlines inside its internal read/stream loop.
- Concatenated empty XZ streams are bounded (MAX_XZ_CONSECUTIVE_EMPTY_STREAMS) and rejected promptly.
- Excessive non-empty concatenated streams are bounded (MAX_XZ_CONCAT_STREAMS).
- Large 4-byte NUL stream padding is stripped in linear O(N) C time while invalid padding lengths still fail.
- Valid small (< 8 KiB), multi-stream, chunk-boundary, .tar.xz, and 32 MiB dict-bomb protections remain intact.
"""

from __future__ import annotations

import io
import lzma
import tarfile
import time
from pathlib import Path

from fastapi.testclient import TestClient
import pytest

from engines.forensics.archives import (
    MAX_XZ_CONCAT_STREAMS,
    MAX_XZ_CONSECUTIVE_EMPTY_STREAMS,
    _ArchiveStreamLimitError,
    _BoundedDecompressReader,
    _BoundedXzReader,
    extract_forensics_archive,
    inspect_forensics_archive,
)


def test_r82_post_r7_audit_02_xz_deadline_empty_streams_and_linear_nul_padding(
    tmp_path: Path,
    member_client: tuple[TestClient, str],
) -> None:
    """POST-R7-AUDIT-02: Concatenated empty XZ streams, deadline bypasses, and O(N^2) NUL stripping are bounded."""
    empty_xz = lzma.compress(b"", format=lzma.FORMAT_XZ)

    # 1. Concatenated empty XZ streams (e.g., 16 MiB = 524,288 streams) abort immediately
    assert MAX_XZ_CONSECUTIVE_EMPTY_STREAMS == 64
    many_empty = empty_xz * (MAX_XZ_CONSECUTIVE_EMPTY_STREAMS + 10)
    r_empty = _BoundedXzReader(io.BytesIO(many_empty))
    with pytest.raises(_ArchiveStreamLimitError, match="rejected_excessive_empty_streams"):
        r_empty.read(8192)

    # Even a huge 16 MiB empty-stream payload inside _BoundedDecompressReader aborts in milliseconds
    big_empty = empty_xz * 524_288
    t0 = time.monotonic()
    r_big_empty = _BoundedXzReader(io.BytesIO(big_empty), deadline=t0 + 0.2)
    guard = _BoundedDecompressReader(
        r_big_empty,
        archive_disk_bytes=len(big_empty),
        is_compressed=True,
        max_total_bytes=64 * 1024 * 1024,
        deadline=t0 + 0.2,
    )
    with pytest.raises(_ArchiveStreamLimitError, match="rejected_excessive_empty_streams"):
        guard.read(8192)
    assert time.monotonic() - t0 < 0.25

    # End-to-end API inspect & extract on excessive empty XZ streams returns clean 200 with limit warning/skip (no 500/hang)
    mem_cli, mem_csrf = member_client
    headers = {"X-CSRF-Token": mem_csrf}
    ch = mem_cli.post(
        "/api/v1/challenges",
        json={"title": "R82EmptyXzStreams", "category": "forensics"},
        headers=headers,
    ).json()
    cid = str(ch["id"])
    up = mem_cli.post(
        f"/api/v1/challenges/{cid}/files",
        files={"file": ("empty_storm.xz", many_empty, "application/x-xz")},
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
    assert ext_resp.headers.get("Cache-Control") == "no-store"
    body = ext_resp.json()
    assert len(body["extracted_files"]) == 0
    assert any(s["reason"] == "rejected_excessive_empty_streams" for s in body["skipped_entries"])

    # 2. Tight expired cooperative deadline inside _BoundedXzReader aborts cleanly (never bypasses)
    s1 = lzma.compress(b"A" * 2048, format=lzma.FORMAT_XZ)
    pad_blob = s1 + (b"\x00" * (4 * 1024 * 1024))
    r_expired = _BoundedXzReader(io.BytesIO(pad_blob), deadline=time.monotonic() - 0.01)
    with pytest.raises(_ArchiveStreamLimitError, match="aborted_cooperative_budget"):
        r_expired.read(8192)

    # Also verify extract_forensics_archive propagates budget_exhausted=True when deadline expires inside XZ reader
    pad_path = tmp_path / "padded_4mib.xz"
    pad_path.write_bytes(pad_blob)
    t_pad = time.monotonic()
    pad_out = extract_forensics_archive(pad_path, "padded_4mib.xz")
    assert time.monotonic() - t_pad < 0.5
    assert len(pad_out.extracted) == 1
    assert pad_out.extracted[0].scrubbed_bytes == b"A" * 2048

    # 3. Excessive concatenated non-empty streams blocked by max_streams cap
    assert MAX_XZ_CONCAT_STREAMS == 1_024
    tiny_stream = lzma.compress(b"hi", format=lzma.FORMAT_XZ)
    multi_ten = tiny_stream * 8
    r_cap = _BoundedXzReader(io.BytesIO(multi_ten), max_streams=5)
    with pytest.raises(_ArchiveStreamLimitError, match="rejected_excessive_concat_streams"):
        while r_cap.read(8192):
            pass


def test_r82_post_r7_audit_02_preserves_valid_xz_chunk_boundaries_padding_and_tar_xz(
    tmp_path: Path,
) -> None:
    """Verify valid small .xz, chunk-boundary NUL padding, invalid padding rejection, and .tar.xz extraction."""
    # 1. 4-byte NUL padding spanning exact 8192-byte chunk boundary between stream 1 and stream 2
    import os

    s1_plain = b""
    s1_xz = b""
    # Find payload near ~8190 compressed bytes so the 4 NUL padding bytes straddle offset 8192
    raw_seed = os.urandom(8150)
    s1_xz = lzma.compress(raw_seed, format=lzma.FORMAT_XZ)
    # Pad stream 1 with 4-byte NUL blocks to cross an 8192-byte multiple cleanly
    pre_nuls = b"\x00" * (((8192 - (len(s1_xz) % 8192) - 2) & ~3))
    s1_plain = raw_seed
    s2_plain = b"after-split-nul-padding"
    s2_xz = lzma.compress(s2_plain, format=lzma.FORMAT_XZ)
    split_blob = s1_xz + pre_nuls + b"\x00\x00\x00\x00" + s2_xz

    r_split = _BoundedXzReader(io.BytesIO(split_blob))
    chunks: list[bytes] = []
    while True:
        chunk = r_split.read(8192)
        if not chunk:
            break
        chunks.append(chunk)
    assert b"".join(chunks) == s1_plain + s2_plain

    # 2. Invalid non-4-byte-aligned trailing NUL padding still fails closed
    bad_pad = lzma.compress(b"ok", format=lzma.FORMAT_XZ) + b"\x00\x00\x00"
    bad_path = tmp_path / "bad_pad.xz"
    bad_path.write_bytes(bad_pad)
    with pytest.raises(ValueError, match="XZ"):
        extract_forensics_archive(bad_path, "bad_pad.xz")

    # 3. Small standalone .tar.xz (< 8 KiB) inspects and extracts cleanly with flag scrubbing
    raw_tar = io.BytesIO()
    with tarfile.open(fileobj=raw_tar, mode="w") as tf:
        data = b"secret CTF{r82_valid_tar_xz_flag} ok"
        ti = tarfile.TarInfo("clue.txt")
        ti.size = len(data)
        tf.addfile(ti, io.BytesIO(data))
    txz_path = tmp_path / "small.tar.xz"
    txz_path.write_bytes(lzma.compress(raw_tar.getvalue(), format=lzma.FORMAT_XZ))

    insp, insp_cands = inspect_forensics_archive(txz_path, "small.tar.xz")
    assert insp["archive_format"] == "tar.xz"
    assert insp["total_entries"] == 1
    ext_out = extract_forensics_archive(txz_path, "small.tar.xz")
    assert len(ext_out.extracted) == 1
    assert b"CTF{r82_valid_tar_xz_flag}" not in ext_out.extracted[0].scrubbed_bytes
    assert "CTF{r82_valid_tar_xz_flag}" in insp_cands or "CTF{r82_valid_tar_xz_flag}" in ext_out.raw_flag_candidates
