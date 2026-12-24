"""Phase 8 Wave R9 (Batch R9.2) regression tests for archive decompression safety:
- POST-R8-AUDIT-05: GZIP and BZ2 concatenated empty-member deadline bypass & stream-count bounds, plus Zstd deadline.
- POST-R8-AUDIT-06: Strict lzma.FORMAT_XZ enforcement in _BoundedXzReader rejecting injected LZMA1 (FORMAT_ALONE) streams.
- Preserves valid GZIP, BZ2, XZ, TAR, .tar.gz, .tar.bz2, .tar.xz, and existing decompression/skip bounds.
"""

from __future__ import annotations

import bz2
import gzip
import io
import lzma
import os
import tarfile
import time
import zipfile
from pathlib import Path

import pytest
import zstandard as zstd
from fastapi.testclient import TestClient

from engines.forensics.archives import (
    MAX_CONCAT_STREAMS,
    MAX_CONSECUTIVE_EMPTY_STREAMS,
    MAX_ZSTD_DECOMPRESS_WINDOW_BYTES,
    _ArchiveStreamLimitError,
    _BoundedBz2Reader,
    _BoundedDecompressReader,
    _BoundedGzipReader,
    _BoundedXzReader,
    _DeadlineRawReadFile,
    detect_archive_format,
    extract_forensics_archive,
    inspect_forensics_archive,
)


def _make_tar_bytes(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, data in entries.items():
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def test_r92_post_r8_audit_05_gzip_bz2_empty_member_and_deadline_bounds(
    tmp_path: Path,
    member_client: tuple[TestClient, str],
) -> None:
    """POST-R8-AUDIT-05: 15,000 empty GZIP/BZ2 members & expired deadlines abort promptly across all codecs."""
    assert MAX_CONSECUTIVE_EMPTY_STREAMS == 64
    assert MAX_CONCAT_STREAMS == 1_024

    # 1. Exact post-R8 reproduction: 15,000 concatenated empty GZIP members (~300 KiB)
    payload_gz = gzip.compress(b"") * 15_000
    t0 = time.monotonic()
    gz_rdr = _BoundedGzipReader(_DeadlineRawReadFile(io.BytesIO(payload_gz), deadline=t0 + 0.01), deadline=t0 + 0.01)
    with pytest.raises(_ArchiveStreamLimitError, match="rejected_excessive_empty_streams"):
        gz_rdr.read(16)
    assert (time.monotonic() - t0) < 0.05

    # 2. Equivalent 15,000 concatenated empty BZ2 members (~210 KiB)
    payload_bz = bz2.compress(b"") * 15_000
    t0 = time.monotonic()
    bz_rdr = _BoundedBz2Reader(_DeadlineRawReadFile(io.BytesIO(payload_bz), deadline=t0 + 0.01), deadline=t0 + 0.01)
    with pytest.raises(_ArchiveStreamLimitError, match="rejected_excessive_empty_streams"):
        bz_rdr.read(16)
    assert (time.monotonic() - t0) < 0.05

    # 3. Expired cooperative deadline inside GZIP, BZ2, XZ, and Zstd readers raises aborted_cooperative_budget
    past_deadline = time.monotonic() - 0.01
    for name, raw, ctor in (
        ("gz", gzip.compress(b"A" * 1024), lambda fh: _BoundedGzipReader(fh, deadline=past_deadline)),
        ("bz2", bz2.compress(b"A" * 1024), lambda fh: _BoundedBz2Reader(fh, deadline=past_deadline)),
        ("xz", lzma.compress(b"A" * 1024, format=lzma.FORMAT_XZ), lambda fh: _BoundedXzReader(fh, deadline=past_deadline)),
        (
            "zst",
            zstd.ZstdCompressor().compress(b"A" * 1024),
            lambda fh: zstd.ZstdDecompressor(max_window_size=MAX_ZSTD_DECOMPRESS_WINDOW_BYTES).stream_reader(fh),
        ),
    ):
        wrapped = _DeadlineRawReadFile(io.BytesIO(raw), deadline=past_deadline)
        reader = ctor(wrapped)
        with pytest.raises(_ArchiveStreamLimitError, match="aborted_cooperative_budget"):
            reader.read(16)

    # 4. Concatenated non-empty stream count cap (>max_streams) rejected in GZIP and BZ2
    multi_gz = gzip.compress(b"x") * 8
    with pytest.raises(_ArchiveStreamLimitError, match="rejected_excessive_concat_streams"):
        r = _BoundedGzipReader(io.BytesIO(multi_gz), max_streams=5)
        while r.read(16):
            pass

    multi_bz = bz2.compress(b"x") * 8
    with pytest.raises(_ArchiveStreamLimitError, match="rejected_excessive_concat_streams"):
        r = _BoundedBz2Reader(io.BytesIO(multi_bz), max_streams=5)
        while r.read(16):
            pass

    # 5. End-to-end API extract on 15,000 empty GZIP & BZ2 members returns 200 (no-store) with skip reason
    mem_cli, mem_csrf = member_client
    headers = {"X-CSRF-Token": mem_csrf}
    ch = mem_cli.post(
        "/api/v1/challenges",
        json={"title": "R92EmptyStreamApi", "category": "forensics"},
        headers=headers,
    ).json()
    cid = str(ch["id"])
    for fname, data, mime in (
        ("empty_storm.gz", payload_gz, "application/gzip"),
        ("empty_storm.bz2", payload_bz, "application/x-bzip2"),
    ):
        up = mem_cli.post(
            f"/api/v1/challenges/{cid}/files",
            files={"file": (fname, data, mime)},
            headers=headers,
        )
        assert up.status_code == 201
        fid = str(up.json()["id"])
        ext = mem_cli.post(
            f"/api/v1/forensics/challenges/{cid}/files/{fid}/archive",
            json={"mode": "extract"},
            headers=headers,
        )
        assert ext.status_code == 200, ext.text
        assert ext.headers.get("Cache-Control") == "no-store"
        body = ext.json()
        assert body["extracted_files"] == []
        assert any(s["reason"] == "rejected_excessive_empty_streams" for s in body["skipped_entries"])


def test_r92_post_r8_audit_06_strict_xz_rejects_lzma1_and_preserves_valid_archives(
    tmp_path: Path,
    member_client: tuple[TestClient, str],
) -> None:
    """POST-R8-AUDIT-06: Strict FORMAT_XZ rejects trailing FORMAT_ALONE/LZMA1 while valid streams succeed."""
    # 1. Exact post-R8 reproduction: valid XZ followed by 0x00000001-headed FORMAT_ALONE LZMA1 stream
    xz_stream = lzma.compress(b"hello", format=lzma.FORMAT_XZ)
    lzma1_00 = lzma.compress(
        b"INJECTED",
        format=lzma.FORMAT_ALONE,
        filters=[{"id": lzma.FILTER_LZMA1, "lc": 0, "lp": 0, "pb": 0, "dict_size": 1 << 16}],
    )
    assert lzma1_00[:2] == b"\x00\x00"
    poly = xz_stream + lzma1_00
    with pytest.raises(lzma.LZMAError):
        rdr = _BoundedXzReader(io.BytesIO(poly))
        while rdr.read(1024):
            pass

    poly_path = tmp_path / "poly_xz_lzma1.xz"
    poly_path.write_bytes(poly)
    with pytest.raises(ValueError, match="XZ"):
        extract_forensics_archive(poly_path, "poly_xz_lzma1.xz")

    # Also test standard non-zero-headed LZMA1 stream (0x5d...) injected right after XZ stream or 4 NULs
    lzma1_std = lzma.compress(b"INJECTED2", format=lzma.FORMAT_ALONE)
    for injected_blob in (xz_stream + lzma1_std, xz_stream + b"\x00\x00\x00\x00" + lzma1_std):
        with pytest.raises(lzma.LZMAError):
            r_inj = _BoundedXzReader(io.BytesIO(injected_blob))
            while r_inj.read(1024):
                pass

    # API returns 400 cleanly with Cache-Control: no-store
    mem_cli, mem_csrf = member_client
    headers = {"X-CSRF-Token": mem_csrf}
    ch = mem_cli.post(
        "/api/v1/challenges",
        json={"title": "R92PolyXz", "category": "forensics"},
        headers=headers,
    ).json()
    cid = str(ch["id"])
    up = mem_cli.post(
        f"/api/v1/challenges/{cid}/files",
        files={"file": ("poly.xz", poly, "application/x-xz")},
        headers=headers,
    )
    assert up.status_code == 201
    fid = str(up.json()["id"])
    resp = mem_cli.post(
        f"/api/v1/forensics/challenges/{cid}/files/{fid}/archive",
        json={"mode": "extract"},
        headers=headers,
    )
    assert resp.status_code == 400
    assert resp.headers.get("Cache-Control") == "no-store"

    # 2. Valid multi-member GZIP (including trailing NULs & >8 KiB) + valid multi-member BZ2 + .tar.gz + .tar.bz2
    big_plain = os.urandom(12_000) + b" CTF{r92_concat_flag} " + os.urandom(12_000)
    multi_gz = (
        gzip.compress(big_plain[:5000])
        + gzip.compress(b"")
        + gzip.compress(big_plain[5000:])
        + b"\x00\x00\x00\x00\x00"
    )
    gz_path = tmp_path / "valid_concat.gz"
    gz_path.write_bytes(multi_gz)
    ext_gz = extract_forensics_archive(gz_path, "valid_concat.gz")
    assert len(ext_gz.extracted) == 1
    assert b"CTF{r92_concat_flag}" not in ext_gz.extracted[0].scrubbed_bytes
    assert "CTF{r92_concat_flag}" in ext_gz.raw_flag_candidates

    multi_bz = bz2.compress(big_plain[:7000]) + bz2.compress(b"") + bz2.compress(big_plain[7000:])
    bz_path = tmp_path / "valid_concat.bz2"
    bz_path.write_bytes(multi_bz)
    ext_bz = extract_forensics_archive(bz_path, "valid_concat.bz2")
    assert len(ext_bz.extracted) == 1
    assert b"CTF{r92_concat_flag}" not in ext_bz.extracted[0].scrubbed_bytes

    tar_payload = _make_tar_bytes({"notes/clue.txt": b"clue CTF{r92_tar_codec} end"})
    for ext, comp_fn, expected_fmt in (
        ("tar.gz", gzip.compress, "tar.gz"),
        ("tar.bz2", bz2.compress, "tar.bz2"),
        ("tar.xz", lambda d: lzma.compress(d, format=lzma.FORMAT_XZ), "tar.xz"),
    ):
        p = tmp_path / f"sample.{ext}"
        p.write_bytes(comp_fn(tar_payload))
        assert detect_archive_format(p) == expected_fmt
        insp, cands = inspect_forensics_archive(p, p.name)
        assert insp["archive_format"] == expected_fmt
        assert insp["total_entries"] == 1
        out = extract_forensics_archive(p, p.name)
        assert len(out.extracted) == 1
        assert b"CTF{r92_tar_codec}" not in out.extracted[0].scrubbed_bytes
        assert "CTF{r92_tar_codec}" in out.raw_flag_candidates

    # 3. Truncated / trailing-NUL-plus-garbage .gz and corrupt .bz2 fail closed
    bad_gz_garbage = tmp_path / "bad_nul_garbage.gz"
    bad_gz_garbage.write_bytes(gzip.compress(b"ok") + b"\x00\x00GARBAGE")
    with pytest.raises(ValueError, match="GZ"):
        extract_forensics_archive(bad_gz_garbage, "bad_nul_garbage.gz")

    bad_gz_trunc = tmp_path / "bad_trunc.gz"
    bad_gz_trunc.write_bytes(gzip.compress(b"hello")[:-4])
    with pytest.raises(ValueError, match="GZ"):
        extract_forensics_archive(bad_gz_trunc, "bad_trunc.gz")

    # 4. Corrupt deflate stream inside ZIP raises ValueError (400), never unhandled zlib.error (500)
    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("bad.txt", b"hello " * 100)
    raw_zip = bytearray(zbuf.getvalue())
    lfh_pos = raw_zip.find(b"bad.txt")
    assert lfh_pos != -1
    payload_pos = lfh_pos + len(b"bad.txt") + 2
    raw_zip[payload_pos : payload_pos + 6] = b"\xff\xff\xff\xff\xff\xff"
    bad_zip_path = tmp_path / "corrupt_deflate.zip"
    bad_zip_path.write_bytes(bytes(raw_zip))
    with pytest.raises(ValueError, match="ZIP"):
        extract_forensics_archive(bad_zip_path, "corrupt_deflate.zip")
