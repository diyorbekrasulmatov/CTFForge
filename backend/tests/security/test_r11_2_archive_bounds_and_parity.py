"""Wave R11.2 adversarial security regression tests: ZIP CD bounds, TAR UTF-8/PAX bounds, analyzer parity, multi-frame zst."""

from __future__ import annotations

import bz2
import gzip
import io
import json
import lzma
import struct
import tarfile
import time
import tracemalloc
import zipfile
import zlib
from pathlib import Path

import pytest

from engines.file_analyzer.analyzer import inspect_archive_safety
from engines.forensics.archives import (
    MAX_SCAN_HEADERS,
    extract_forensics_archive,
    inspect_forensics_archive,
)


def _build_many_entry_zip(count: int) -> bytes:
    """Build a valid ZIP with ``count`` Central Directory entries pointing to 1 shared local file header."""
    lfh = b"PK\x03\x04" + struct.pack("<HHHHHIIIHH", 20, 0, 0, 0, 0, 0, 0, 0, 1, 0) + b"a"
    cd_entry = (
        b"PK\x01\x02"
        + struct.pack("<HHHHHHIIIHHHHHII", 20, 20, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0)
        + b"a"
    )
    cd_block = cd_entry * count
    cd_off = len(lfh)
    eocd = b"PK\x05\x06" + struct.pack("<HHHHIIH", 0, 0, count & 0xFFFF, count & 0xFFFF, len(cd_block), cd_off, 0)
    return lfh + cd_block + eocd


def _raw_tar_member(name_bytes: bytes, payload: bytes, typeflag: bytes = b"0") -> bytes:
    hdr = bytearray(512)
    hdr[0 : len(name_bytes)] = name_bytes[:100]
    hdr[100:108] = b"0000644\x00"
    hdr[108:116] = b"0000000\x00"
    hdr[116:124] = b"0000000\x00"
    hdr[124:136] = f"{len(payload):011o}\x00".encode("ascii")
    hdr[136:148] = b"00000000000\x00"
    hdr[148:156] = b"        "
    hdr[156:157] = typeflag
    hdr[257:263] = b"ustar\x00"
    hdr[263:265] = b"00"
    chk = sum(hdr)
    hdr[148:156] = f"{chk:06o}\x00 ".encode("ascii")
    pad = (-len(payload)) % 512
    return bytes(hdr) + payload + (b"\x00" * pad)


def test_r112_zip_cd_bounded_cpu_and_memory(tmp_path: Path) -> None:
    """POST-R10-AUDIT-07: 50,000-entry ZIP Central Directory is bounded by MAX_SCAN_HEADERS without ZipFile.infolist() DoS."""
    p_zip = tmp_path / "many_cd.zip"
    p_zip.write_bytes(_build_many_entry_zip(50_000))

    tracemalloc.start()
    t0 = time.monotonic()
    ins, _ = inspect_forensics_archive(p_zip, "many_cd.zip", budget_seconds=1.0)
    dt = time.monotonic() - t0
    _cur, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    assert ins["truncated"] is True
    assert dt < 0.75
    assert peak < 25 * 1024 * 1024

    safety = inspect_archive_safety(p_zip, "zip")
    assert safety is not None
    assert safety["total_entry_count"] >= MAX_SCAN_HEADERS

    ext = extract_forensics_archive(p_zip, "many_cd.zip", budget_seconds=1.0)
    assert len(ext.extracted) == 0
    assert any(s["reason"] == "skipped_max_headers_limit" for s in ext.skipped)


def test_r112_tar_surrogate_normalization_no_unicode_encode_error(tmp_path: Path) -> None:
    """POST-R10-AUDIT-08: Non-UTF-8 TAR filenames normalize cleanly without lone-surrogate UnicodeEncodeError."""
    raw_tar = (
        _raw_tar_member(b"bad_\xff_name.txt", b"hello")
        + _raw_tar_member(b"CTF{leak_\xff_flag}.txt", b"world")
        + b"\x00" * 1024
    )
    p_tar = tmp_path / "surr.tar"
    p_tar.write_bytes(raw_tar)

    ins, ins_cands = inspect_forensics_archive(p_tar, "surr.tar")
    json.dumps(ins, ensure_ascii=False).encode("utf-8")
    for c in ins_cands:
        c.encode("utf-8")

    ext = extract_forensics_archive(p_tar, "surr.tar")
    json.dumps([(m.archive_entry, m.sanitized_filename) for m in ext.extracted], ensure_ascii=False).encode("utf-8")
    for c in ext.raw_flag_candidates:
        c.encode("utf-8")

    safety = inspect_archive_safety(p_tar, "tar")
    assert safety is not None
    json.dumps(safety, ensure_ascii=False).encode("utf-8")


def test_r112_tar_xgltype_xhdtype_pax_memory_bounds(tmp_path: Path) -> None:
    """POST-R10-AUDIT-09: XGLTYPE ('g') + XHDTYPE ('x') PAX key storm is rejected cleanly and stream=True bounds RAM."""
    pax_lines = "".join(f"12 k{i}=v\n" for i in range(2_000)).encode("utf-8")
    raw_tar = (
        _raw_tar_member(b"PaxHeaders.0/global", pax_lines, typeflag=b"g")
        + _raw_tar_member(b"PaxHeaders.0/file", b"12 a=b\n", typeflag=b"x")
        + _raw_tar_member(b"file.txt", b"ok")
        + b"\x00" * 1024
    )
    p_tar = tmp_path / "pax_storm.tar"
    p_tar.write_bytes(raw_tar)

    with pytest.raises(ValueError, match="Malformed or corrupted TAR archive"):
        inspect_forensics_archive(p_tar, "pax_storm.tar")
    with pytest.raises(ValueError, match="Malformed or corrupted TAR archive"):
        extract_forensics_archive(p_tar, "pax_storm.tar")
    safety = inspect_archive_safety(p_tar, "tar")
    assert safety is not None and "error" in safety


def test_r112_analyzer_inspect_archive_safety_parity(tmp_path: Path) -> None:
    """POST-R10-AUDIT-18: analyzer.py detects backslash traversal, 16 KiB bomb threshold, method 93, and hides raw exc."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("foo\\..\\evil.txt", b"bad")
        zf.writestr("bomb32k.bin", b"\x00" * 32_768)

    safety = inspect_archive_safety(buf.getvalue(), "zip")
    assert safety is not None
    assert "foo\\..\\evil.txt" in safety["zip_slip_paths"]
    assert safety["zip_bomb_indicator"] is True

    # Unsupported method 93 (ZIP_ZSTANDARD) flagged
    p_zstd_zip = tmp_path / "m93.zip"
    fname = b"z.bin"
    lfh = b"PK\x03\x04" + struct.pack("<HHHHHIIIHH", 20, 0, 93, 0, 0, 0, 4, 4, len(fname), 0) + fname + b"abcd"
    cd = b"PK\x01\x02" + struct.pack("<HHHHHHIIIHHHHHII", 20, 20, 0, 93, 0, 0, 0, 4, 4, len(fname), 0, 0, 0, 0, 0, 0) + fname
    eocd = b"PK\x05\x06" + struct.pack("<HHHHIIH", 0, 0, 1, 1, len(cd), len(lfh), 0)
    p_zstd_zip.write_bytes(lfh + cd + eocd)
    s93 = inspect_archive_safety(p_zstd_zip, "zip")
    assert s93 is not None and any("compression" in w.lower() for w in s93["warnings"])

    # Corrupt ZIP never leaks raw Python exception details
    bad = inspect_archive_safety(b"PK\x03\x04corrupt", "zip")
    assert bad is not None and bad["error"] == "Malformed or corrupted ZIP archive"


def test_r112_standalone_multiframe_zst(tmp_path: Path) -> None:
    """POST-R10-AUDIT-24: Standalone multi-frame .zst decompresses all frames rather than truncating after frame 1."""
    import zstandard as zstd

    cctx = zstd.ZstdCompressor()
    frame1 = cctx.compress(b"hello ")
    frame2 = cctx.compress(b"world!")
    p_zst = tmp_path / "multi.zst"
    p_zst.write_bytes(frame1 + frame2)

    ext = extract_forensics_archive(p_zst, "multi.zst")
    assert len(ext.extracted) == 1
    assert ext.extracted[0].scrubbed_bytes == b"hello world!"


def test_r112_reviewer_adversarial_archive_bypasses(tmp_path: Path) -> None:
    """Adversarial regressions: EOCD comment smuggling, 0x7075 Unicode path, TAR >=256KiB, bytes ZIP_LZMA, >120 flag, 20x10KiB ratio, zst empty-frame storm."""
    import zstandard as zstd

    # 1. EOCD comment smuggling (trailing bytes after inner EOCD) rejected fail-closed
    inner_many = _build_many_entry_zip(10)
    smuggled_eocd = inner_many + b"XYZ"
    p_smug = tmp_path / "smug.zip"
    p_smug.write_bytes(smuggled_eocd)
    with pytest.raises(ValueError, match="Malformed or corrupted ZIP"):
        inspect_forensics_archive(p_smug, "smug.zip")
    with pytest.raises(ValueError, match="Malformed or corrupted ZIP"):
        extract_forensics_archive(p_smug, "smug.zip")

    # 2. Info-ZIP 0x7075 Unicode path traversal + flag candidate matches across inspect & extract
    raw_name = b"safe.txt"
    u_path = b"../../evil_CTF{u7075_secret}.txt"
    ex_7075 = struct.pack("<HHBI", 0x7075, 5 + len(u_path), 1, zlib.crc32(raw_name) & 0xFFFFFFFF) + u_path
    lfh = b"PK\x03\x04" + struct.pack("<HHHHHIIIHH", 20, 0, 0, 0, 0, zlib.crc32(b"hi") & 0xFFFFFFFF, 2, 2, len(raw_name), 0) + raw_name + b"hi"
    cd = b"PK\x01\x02" + struct.pack("<HHHHHHIIIHHHHHII", 20, 20, 0, 0, 0, 0, zlib.crc32(b"hi") & 0xFFFFFFFF, 2, 2, len(raw_name), len(ex_7075), 0, 0, 0, 0, 0) + raw_name + ex_7075
    eocd = b"PK\x05\x06" + struct.pack("<HHHHIIH", 0, 0, 1, 1, len(cd), len(lfh), 0)
    p_7075 = tmp_path / "u7075.zip"
    p_7075.write_bytes(lfh + cd + eocd)
    ins_7075, cands_7075 = inspect_forensics_archive(p_7075, "u7075.zip")
    assert ins_7075["entries"][0]["is_traversal"] is True
    assert any("u7075_secret" in c for c in cands_7075)
    saf_7075 = inspect_archive_safety(p_7075, "zip")
    assert saf_7075 is not None and any("evil_" in p for p in saf_7075["zip_slip_paths"])

    # 3. Valid 300 KiB uncompressed TAR must NOT trigger false-positive zip_bomb_indicator
    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w") as tf:
        ti = tarfile.TarInfo("normal_300k.bin")
        ti.size = 300 * 1024
        tf.addfile(ti, io.BytesIO(b"A" * (300 * 1024)))
    tar_safety = inspect_archive_safety(tar_buf.getvalue(), "tar")
    assert tar_safety is not None and tar_safety["zip_bomb_indicator"] is False

    # 4. ZIP_LZMA 1 GiB dict passed as raw bytes to inspect_archive_safety
    lzma_payload = struct.pack("<BBH", 19, 0, 5) + b"\x5d\x00\x00\x00\x40" + b"\x00" * 8
    lfh_l = b"PK\x03\x04" + struct.pack("<HHHHHIIIHH", 63, 0, 14, 0, 0, 0, len(lzma_payload), 100, 5, 0) + b"a.bin" + lzma_payload
    cd_l = b"PK\x01\x02" + struct.pack("<HHHHHHIIIHHHHHII", 63, 63, 0, 14, 0, 0, 0, len(lzma_payload), 100, 5, 0, 0, 0, 0, 0, 0) + b"a.bin"
    eocd_l = b"PK\x05\x06" + struct.pack("<HHHHIIH", 0, 0, 1, 1, len(cd_l), len(lfh_l), 0)
    lzma_safety = inspect_archive_safety(lfh_l + cd_l + eocd_l, "zip")
    assert lzma_safety is not None and lzma_safety["zip_bomb_indicator"] is True

    # 5. Special file warning does not truncate >120-char flag pre-redaction
    fifo_buf = io.BytesIO()
    with zipfile.ZipFile(fifo_buf, "w") as zf:
        zi = zipfile.ZipInfo("CTF{" + ("S" * 130) + "}")
        zi.external_attr = (0o010000 | 0o644) << 16
        zf.writestr(zi, b"")
    fifo_safety = inspect_archive_safety(fifo_buf.getvalue(), "zip")
    assert fifo_safety is not None and any(("S" * 130) in w for w in fifo_safety["warnings"])

    # 6. Aggregate ratio 20x10KiB (204,800 B -> ~540 B) flagged at >16 KiB threshold
    agg_buf = io.BytesIO()
    with zipfile.ZipFile(agg_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for i in range(20):
            zf.writestr(f"z_{i}.bin", b"\x00" * 10_240)
    agg_safety = inspect_archive_safety(agg_buf.getvalue(), "zip")
    assert agg_safety is not None and agg_safety["zip_bomb_indicator"] is True

    # 7. .zst consecutive empty-frame storm (>64 empty frames) rejected fail-closed
    empty_frame = zstd.ZstdCompressor().compress(b"")
    p_empty_zst = tmp_path / "empty_storm.zst"
    p_empty_zst.write_bytes(empty_frame * 80)
    ext_empty = extract_forensics_archive(p_empty_zst, "empty_storm.zst")
    assert len(ext_empty.extracted) == 0
    assert any(s["reason"] == "rejected_excessive_empty_streams" for s in ext_empty.skipped)


def _assert_rejected(path: Path, kind: str) -> None:
    for operation in (inspect_forensics_archive, extract_forensics_archive):
        with pytest.raises(ValueError, match=f"Malformed or corrupted {kind.upper()} archive"):
            operation(path, path.name)
    for source in (path, path.read_bytes()):
        result = inspect_archive_safety(source, kind)
        assert result is not None and result["error"] == f"Malformed or corrupted {kind.upper()} archive"


def test_zip_metadata_and_local_header_integrity(tmp_path: Path) -> None:
    p = tmp_path / "metadata.zip"
    with zipfile.ZipFile(p, "w") as zf:
        for i in range(42):
            zf.writestr(f"{i}_" + "n" * 52_000, b"ok")
    _assert_rejected(p, "zip")
    with zipfile.ZipFile(p, "w") as zf:
        zf.writestr("file", b"sample")
    raw = p.read_bytes()
    for offset in (6, 8, 30):  # local flags, method, filename vs central directory
        mismatch = bytearray(raw)
        mismatch[offset] ^= 1
        p.write_bytes(mismatch)
        _assert_rejected(p, "zip")
    shortened = bytearray(raw)
    struct.pack_into("<H", shortened, len(raw) - 12, 0)
    p.write_bytes(shortened)
    _assert_rejected(p, "zip")


def test_tar_valid_global_pax_bounds(tmp_path: Path) -> None:
    p = tmp_path / "global.tar"
    for pax, count in (({f"k{i}": "v" for i in range(1025)}, 1), ({"path": "a" * 48_000}, 46)):
        with tarfile.open(p, "w", format=tarfile.PAX_FORMAT, pax_headers=pax) as tf:
            for i in range(count):
                tf.addfile(tarfile.TarInfo(f"name{i}"))
        _assert_rejected(p, "tar")


def test_compressed_tar_analysis_has_the_same_path_guards(tmp_path: Path) -> None:
    import zstandard as zstd

    tar = _raw_tar_member(b"..\\bad.txt", b"example") + bytes(1024)
    for kind, compress in (("gzip", gzip.compress), ("bzip2", bz2.compress),
                           ("xz", lzma.compress), ("zstd", zstd.ZstdCompressor().compress)):
        p = tmp_path / kind
        p.write_bytes(compress(tar))
        for source in (p, p.read_bytes()):
            result = inspect_archive_safety(source, kind)
            assert result is not None and result["entries"][0]["is_traversal"]
        inspection, _ = inspect_forensics_archive(p, p.name)
        assert inspection["entries"][0]["is_traversal"]
        assert not extract_forensics_archive(p, p.name).extracted


@pytest.mark.parametrize("legacy", (False, True))
def test_zstd_output_bounded_before_ratio_check(
    tmp_path: Path, legacy: bool, monkeypatch: pytest.MonkeyPatch,
) -> None:
    import zstandard as zstd
    from engines.forensics import archives

    if legacy:
        monkeypatch.setattr(archives, "_stdlib_zstd", None)
    p = tmp_path / "ratio.zst"
    p.write_bytes(zstd.ZstdCompressor().compress(bytes(8 << 20)))
    tracemalloc.start()
    try:
        ext = extract_forensics_archive(p, p.name)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert not ext.extracted and ext.skipped[0]["reason"] == "rejected_decompression_bomb_ratio"
    assert peak < 2 << 20

    frame = zstd.ZstdCompressor().compress(b"data")
    p.write_bytes(frame * 3)
    assert extract_forensics_archive(p, p.name).extracted[0].scrubbed_bytes == b"data" * 3
    p.write_bytes(frame + frame[:-1])
    with pytest.raises(ValueError, match="Malformed or corrupted ZST"):
        extract_forensics_archive(p, p.name)


def test_zip_overlap_and_surplus_compressed_data_rejected(tmp_path: Path) -> None:
    p = tmp_path / "overlap.zip"
    p.write_bytes(_build_many_entry_zip(2))
    _assert_rejected(p, "zip")

    with zipfile.ZipFile(p, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("demo.txt", b"text")
    data = bytearray(p.read_bytes())
    start = data.index(b"PK\x01\x02")
    size = struct.unpack_from("<I", data, 18)[0]
    struct.pack_into("<I", data, 18, size + 1)
    struct.pack_into("<I", data, start + 20, size + 1)
    struct.pack_into("<I", data, len(data) - 6, start + 1)
    p.write_bytes(data[:start] + b"x" + data[start:])
    with pytest.raises(ValueError, match="Malformed or corrupted ZIP"):
        extract_forensics_archive(p, p.name)


def test_archive_analysis_flags_oversized_tar_before_skip() -> None:
    ti = tarfile.TarInfo("large")
    ti.size = (16 << 20) + 1
    safety = inspect_archive_safety(ti.tobuf(), "tar")
    assert safety and safety["zip_bomb_indicator"] and safety["truncated"]


def test_zip_filename_candidate_budget(tmp_path: Path) -> None:
    p = tmp_path / "names.zip"
    with zipfile.ZipFile(p, "w") as zf:
        for i in range(60):
            zf.writestr(f"SYNTHETIC_{i:04d}", b"ok")
    result, candidates = inspect_forensics_archive(p, p.name, flag_regex=r"SYNTHETIC_[0-9]{4}")
    assert len(candidates) == 50
    assert len(result["entries"]) == 60
    assert all("SYNTHETIC_" not in entry["name"] for entry in result["entries"])


def test_zip_unicode_alias_cannot_hide_original_traversal(tmp_path: Path) -> None:
    path = tmp_path / "alias.zip"
    entry = zipfile.ZipInfo("../invalid.txt")
    alias = b"example.txt"
    entry.extra = struct.pack("<HHBI", 0x7075, 5 + len(alias), 1, zlib.crc32(entry.filename.encode())) + alias
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr(entry, b"benign")
    report, _ = inspect_forensics_archive(path, path.name)
    assert report["entries"][0]["is_traversal"]
    assert inspect_archive_safety(path, "zip")["zip_slip_paths"]
    assert not extract_forensics_archive(path, path.name).extracted
