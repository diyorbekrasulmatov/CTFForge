"""Phase 8 Wave R6 (Batch R6.1) regression tests for FINAL-AUDIT-01, FINAL-AUDIT-02, and FINAL-AUDIT-04:
- FINAL-AUDIT-01: Crafted .tar.gz/.tar.bz2/.tar.xz with 'ustar' at byte offset 257 cannot bypass
  compressed archive detection into raw TAR or tarfile.open(mode='r:*') unbounded decompression.
- FINAL-AUDIT-02: Base58 encode/decode enforces bounded input/output limits to prevent O(N^2) CPU DoS.
- FINAL-AUDIT-04: Forensics XZ/LZMA stream probing and extraction enforce a bounded dictionary memlimit.
"""

from __future__ import annotations

import gzip
import io
import lzma
from pathlib import Path
import struct
import tarfile
import time
import zlib

from fastapi.testclient import TestClient
import pytest

from engines.crypto.encodings import (
    _MAX_BASE58_ENCODED_CHARS,
    _MAX_BASE58_INPUT_BYTES,
    run_recipe,
)
from engines.file_analyzer.analyzer import (
    analyze_file_blob,
    detect_file_type_and_mismatch,
    inspect_archive_safety,
)
from engines.forensics import archives as forensics_archives
from engines.forensics.archives import (
    detect_archive_format,
    inspect_forensics_archive,
)


def _craft_gzip_with_ustar_at_257(inner_tar_bytes: bytes) -> bytes:
    """Build a valid RFC 1952 GZIP stream whose FCOMMENT field places b'ustar' at byte offset 257."""
    # Standard GZIP header is 10 bytes (ID1, ID2, CM, FLG, MTIME[4], XFL, OS)
    # Using FCOMMENT (bit 4 = 0x10), comment starts at byte 10.
    # Pad with 247 'A's -> offset 10 + 247 = 257, then 'ustar\x00'.
    header = bytes([0x1F, 0x8B, 0x08, 0x10]) + b"\x00" * 6
    comment = (b"A" * 247) + b"ustar\x00"
    assert len(header) + len(comment) == 263
    assert (header + comment)[257:262] == b"ustar"

    comp = zlib.compressobj(level=9, wbits=-zlib.MAX_WBITS)
    deflated = comp.compress(inner_tar_bytes) + comp.flush()
    crc = zlib.crc32(inner_tar_bytes) & 0xFFFFFFFF
    isize = len(inner_tar_bytes) & 0xFFFFFFFF
    return header + comment + deflated + struct.pack("<II", crc, isize)


def test_r61_final_audit_01_gzip_with_ustar_at_257_is_not_misclassified_as_tar(
    tmp_path: Path,
) -> None:
    """FINAL-AUDIT-01: GZIP/tar.gz with 'ustar' at offset 257 routes as gzip/tar.gz and never triggers tarfile mode='r:*'."""
    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w") as tf:
        payload = b"Z" * (512 * 1024)
        ti = tarfile.TarInfo("bomb_payload.bin")
        ti.size = len(payload)
        tf.addfile(ti, io.BytesIO(payload))
    crafted_gz = _craft_gzip_with_ustar_at_257(tar_buf.getvalue())

    gz_path = tmp_path / "crafted_ustar257.tar.gz"
    gz_path.write_bytes(crafted_gz)

    type_info = detect_file_type_and_mismatch(crafted_gz, "crafted_ustar257.tar.gz")
    assert type_info["detected_kind"] == "gzip"

    # Even if inspect_archive_safety is called directly with detected_kind='tar', mode='r:' refuses compressed streams.
    direct_tar_res = inspect_archive_safety(gz_path, "tar")
    assert direct_tar_res.get("error") is not None
    assert direct_tar_res["entries"] == []

    # Full analyze_file_blob completes fast without transparent tarfile decompression
    t0 = time.monotonic()
    report = analyze_file_blob(gz_path, "crafted_ustar257.tar.gz", run_external_tools=False)
    elapsed = time.monotonic() - t0
    assert elapsed < 2.0
    assert report["type_info"]["detected_kind"] == "gzip"

    # Forensics detect_archive_format also routes to tar.gz (bounded stream), never raw tar
    assert detect_archive_format(gz_path) == "tar.gz"


def test_r61_final_audit_02_base58_bounded_against_cpu_dos(
    member_client: tuple[TestClient, str],
) -> None:
    """FINAL-AUDIT-02: Base58 encode/decode rejects oversized payloads with ValueError/400 instead of O(N^2) hang."""
    mem_cli, mem_csrf = member_client
    headers = {"X-CSRF-Token": mem_csrf}

    # Normal bounded Base58 roundtrip succeeds quickly
    ok_enc = run_recipe("CTF{r61_base58_ok}", ["base58_encode"])
    assert ok_enc["success"] is True
    ok_dec = run_recipe(ok_enc["final_output"], ["base58_decode"])
    assert ok_dec["success"] is True
    assert ok_dec["final_output"] == "CTF{r61_base58_ok}"

    # Oversized encode (> _MAX_BASE58_INPUT_BYTES) fails fast cleanly
    t0 = time.monotonic()
    over_enc = run_recipe("A" * (_MAX_BASE58_INPUT_BYTES + 1), ["base58_encode"])
    assert time.monotonic() - t0 < 0.5
    assert over_enc["success"] is False
    assert "safety limit" in (over_enc["error"] or "")

    # Oversized decode (> _MAX_BASE58_ENCODED_CHARS) fails fast cleanly
    t1 = time.monotonic()
    over_dec = run_recipe("2" * (_MAX_BASE58_ENCODED_CHARS + 1), ["base58_decode"])
    assert time.monotonic() - t1 < 0.5
    assert over_dec["success"] is False
    assert "safety limit" in (over_dec["error"] or "")

    # API endpoint returns 200 with success=False (bounded, never 500 or hang) on oversized Base58 input
    resp = mem_cli.post(
        "/api/v1/crypto/recipe",
        json={"text": "B" * 20_000, "steps": ["base58_encode"]},
        headers=headers,
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["success"] is False
    assert "safety limit" in body["error"]


def test_r61_final_audit_04_xz_memlimit_blocks_huge_dictionary_header(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """FINAL-AUDIT-04: Forensics XZ reader enforces memlimit on LZMADecompressor for both probing and inspection."""
    # Valid small .tar.xz works normally under 32 MiB memlimit
    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w") as tf:
        data = b"hello r61 xz\n"
        ti = tarfile.TarInfo("note.txt")
        ti.size = len(data)
        tf.addfile(ti, io.BytesIO(data))

    xz_bytes = lzma.compress(tar_buf.getvalue(), format=lzma.FORMAT_XZ)
    xz_path = tmp_path / "valid.tar.xz"
    xz_path.write_bytes(xz_bytes)

    assert detect_archive_format(xz_path) == "tar.xz"
    ins, _cands = inspect_forensics_archive(xz_path, "valid.tar.xz")
    assert ins["archive_format"] == "tar.xz"
    assert ins["total_entries"] == 1

    # Craft an XZ stream with a 64 MiB LZMA2 dictionary (> 32 MiB MAX_XZ_DECOMPRESS_MEMLIMIT_BYTES)
    big_dict_xz = lzma.compress(
        b"tiny payload",
        format=lzma.FORMAT_XZ,
        filters=[{"id": lzma.FILTER_LZMA2, "dict_size": 64 * 1024 * 1024}],
    )
    big_dict_path = tmp_path / "huge_dict.xz"
    big_dict_path.write_bytes(big_dict_xz)

    # _probe_compressed_tar fails closed (returns False instead of allocating 64 MiB),
    # and _BoundedXzReader raises lzma.LZMAError when memlimit is exceeded.
    assert forensics_archives._probe_compressed_tar(big_dict_path, "xz") is False
    with open(big_dict_path, "rb") as fh:
        reader = forensics_archives._BoundedXzReader(fh)
        with pytest.raises(lzma.LZMAError):
            reader.read(512)
