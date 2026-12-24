"""Phase 8 Wave R10 (Batch R10.2) regression tests for TAR PAX/GNU/sparse bounds & ZIP codec safety.

Covers:
- POST-R9-AUDIT-02 (POST-R8-AUDIT-05, FINAL-AUDIT-04):
  Chained TAR PAX (XHDTYPE) and GNU longname headers capped cleanly without RecursionError (HTTP 400 vs 500).
- POST-R9-AUDIT-03:
  Unsupported ZIP compress_type (Deflate64=9), Python 3.14 ZIP_ZSTANDARD (method 93) corrupt / >window,
  and truncated GNUTYPE_SPARSE TAR headers handled without unhandled 500 exceptions.
- POST-R9-AUDIT-06 (POST-R8-AUDIT-05, FINAL-AUDIT-04):
  Large TAR PAX record storms ("5 x=\\n") aborted quickly under block-size and cooperative deadline caps.
- POST-R9-AUDIT-07 (POST-R6-AUDIT-05, FINAL-AUDIT-04):
  ZIP_ZSTANDARD (method 93) 128 MiB window bypass and ZIP_LZMA 1 GiB dict bypass blocked while valid ZIP_LZMA <=32 MiB succeeds.
"""

from __future__ import annotations

import gzip
import io
import os
import struct
import tarfile
import time
import zipfile
from pathlib import Path

import pytest
import zstandard as zstd

from engines.file_analyzer.analyzer import inspect_archive_safety
from engines.forensics.archives import (
    extract_forensics_archive,
    inspect_forensics_archive,
)


def _raw_tar_header(name: bytes, size: int, typeflag: bytes, *, extra_flags: dict[int, int] | None = None) -> bytes:
    hdr = bytearray(512)
    hdr[0 : len(name)] = name[:100]
    hdr[100:108] = b"0000644\x00"
    hdr[108:116] = b"0000000\x00"
    hdr[116:124] = b"0000000\x00"
    hdr[124:136] = f"{size:011o}\x00".encode("ascii")
    hdr[136:148] = b"00000000000\x00"
    hdr[148:156] = b"        "
    hdr[156:157] = typeflag
    hdr[257:263] = b"ustar\x00"
    hdr[263:265] = b"00"
    if extra_flags:
        for off, val in extra_flags.items():
            hdr[off] = val
    chk = sum(hdr)
    hdr[148:156] = f"{chk:06o}\x00 ".encode("ascii")
    return bytes(hdr)


def _build_raw_zip_entry(
    fname: bytes,
    compressed_payload: bytes,
    *,
    compress_type: int,
    uncompressed_size: int,
    crc32_val: int,
    flag_bits: int = 0,
) -> bytes:
    lh = (
        struct.pack(
            "<4sHHHHHIIIHH",
            b"PK\x03\x04",
            63,
            flag_bits,
            compress_type,
            0,
            0,
            crc32_val,
            len(compressed_payload),
            uncompressed_size,
            len(fname),
            0,
        )
        + fname
        + compressed_payload
    )
    cd = (
        struct.pack(
            "<4sHHHHHHIIIHHHHHII",
            b"PK\x01\x02",
            63,
            63,
            flag_bits,
            compress_type,
            0,
            0,
            crc32_val,
            len(compressed_payload),
            uncompressed_size,
            len(fname),
            0,
            0,
            0,
            0,
            0,
            0,
        )
        + fname
    )
    eocd = struct.pack("<4sHHHHIIH", b"PK\x05\x06", 0, 0, 1, 1, len(cd), len(lh), 0)
    return lh + cd + eocd


def test_r102_chained_tar_pax_gnulong_and_pax_record_storm_bounded(tmp_path: Path) -> None:
    """POST-R9-AUDIT-02 & POST-R9-AUDIT-06: Block chained PAX/GNULONG recursion and 5 MiB PAX record storms."""
    # 600 chained XHDTYPE ('x') headers inside tiny ~7 KiB .tar.gz
    pax_blocks = []
    for i in range(600):
        ti = tarfile.TarInfo(f"p{i:04d}_" + os.urandom(3).hex())
        ti.type = tarfile.XHDTYPE
        ti.size = 0
        pax_blocks.append(ti.tobuf(tarfile.PAX_FORMAT))
    raw_chain_tar = b"".join(pax_blocks) + b"\x00" * 1024

    p_tar = tmp_path / "pax_chain.tar"
    p_tar.write_bytes(raw_chain_tar)
    with pytest.raises(ValueError, match="Malformed or corrupted TAR archive"):
        inspect_forensics_archive(p_tar, "pax_chain.tar")
    with pytest.raises(ValueError, match="Malformed or corrupted TAR archive"):
        extract_forensics_archive(p_tar, "pax_chain.tar")
    safety = inspect_archive_safety(p_tar, "tar")
    assert "error" in safety

    p_tgz = tmp_path / "pax_chain.tar.gz"
    p_tgz.write_bytes(gzip.compress(raw_chain_tar))
    with pytest.raises(ValueError, match="Malformed or corrupted TAR archive"):
        inspect_forensics_archive(p_tgz, "pax_chain.tar.gz")
    with pytest.raises(ValueError, match="Malformed or corrupted TAR archive"):
        extract_forensics_archive(p_tgz, "pax_chain.tar.gz")

    # 600 chained GNUTYPE_LONGNAME ('L') headers
    gnulong_tar = _raw_tar_header(b"longname", 0, tarfile.GNUTYPE_LONGNAME) * 600 + b"\x00" * 1024
    p_gnu = tmp_path / "gnulong_chain.tar"
    p_gnu.write_bytes(gnulong_tar)
    with pytest.raises(ValueError, match="Malformed or corrupted TAR archive"):
        inspect_forensics_archive(p_gnu, "gnulong_chain.tar")

    # 5 MiB PAX "5 x=\n" storm must reject in milliseconds instead of spinning >1s in TarInfo._proc_pax
    storm_payload = b"5 x=\n" * 1_000_000
    pad_len = (-len(storm_payload)) % 512
    storm_tar = _raw_tar_header(b"PaxHeader", len(storm_payload), tarfile.XHDTYPE) + storm_payload + (b"\x00" * pad_len) + b"\x00" * 1024
    p_storm = tmp_path / "pax_storm.tar"
    p_storm.write_bytes(storm_tar)
    t0 = time.monotonic()
    with pytest.raises(ValueError, match="Malformed or corrupted TAR archive"):
        inspect_forensics_archive(p_storm, "pax_storm.tar", budget_seconds=1.5)
    assert time.monotonic() - t0 < 0.25

    t0 = time.monotonic()
    storm_safety = inspect_archive_safety(p_storm, "tar")
    assert time.monotonic() - t0 < 0.25
    assert "error" in storm_safety

    # Valid PAX archive with long filename and small PAX attributes must continue to inspect/extract
    p_valid = tmp_path / "valid_pax.tar.gz"
    long_name = "subdir/" + ("long_component_" * 8) + "notes.txt"
    with tarfile.open(p_valid, "w:gz", format=tarfile.PAX_FORMAT) as tf:
        info = tarfile.TarInfo(long_name)
        body = b"clean content without flags\n"
        info.size = len(body)
        tf.addfile(info, io.BytesIO(body))
    ins_ok, _ = inspect_forensics_archive(p_valid, "valid_pax.tar.gz")
    assert ins_ok["total_entries"] == 1 and ins_ok["entries"][0]["extractable"] is True
    ext_ok = extract_forensics_archive(p_valid, "valid_pax.tar.gz")
    assert len(ext_ok.extracted) == 1 and ext_ok.extracted[0].scrubbed_bytes == b"clean content without flags\n"


def test_r102_sparse_tar_truncation_and_zip_compression_bounds(tmp_path: Path) -> None:
    """POST-R9-AUDIT-03 & POST-R9-AUDIT-07: Normalize sparse TAR IndexError, ZIP unsupported methods, Zstd/LZMA bounds."""
    # Truncated GNUTYPE_SPARSE ('S') with isextended=1 at byte 482 + 100 trailing bytes (previously IndexError)
    sparse_hdr = _raw_tar_header(b"sparse.bin", 0, b"S", extra_flags={482: 1})
    p_sparse = tmp_path / "trunc_sparse.tar"
    p_sparse.write_bytes(sparse_hdr + b"\x00" * 100)
    with pytest.raises(ValueError, match="Malformed or corrupted TAR archive"):
        inspect_forensics_archive(p_sparse, "trunc_sparse.tar")
    with pytest.raises(ValueError, match="Malformed or corrupted TAR archive"):
        extract_forensics_archive(p_sparse, "trunc_sparse.tar")
    assert "error" in inspect_archive_safety(p_sparse, "tar")

    # Unsupported ZIP compress_type=9 (Deflate64) must be blocked cleanly (never NotImplementedError)
    p_m9 = tmp_path / "method9.zip"
    p_m9.write_bytes(
        _build_raw_zip_entry(b"a.txt", b"hello", compress_type=9, uncompressed_size=5, crc32_val=0)
    )
    ins_m9, _ = inspect_forensics_archive(p_m9, "method9.zip")
    assert ins_m9["entries"][0]["extractable"] is False
    ext_m9 = extract_forensics_archive(p_m9, "method9.zip")
    assert len(ext_m9.extracted) == 0
    assert ext_m9.skipped == [{"archive_entry": "a.txt", "reason": "rejected_unsupported_compression"}]

    # ZIP_ZSTANDARD (method 93): 128 MiB window (window_log=27), 256 MiB window (window_log=28), and corrupt payload
    params_128 = zstd.ZstdCompressionParameters.from_level(1, window_log=27)
    comp_128 = zstd.ZstdCompressor(compression_params=params_128).compress(b"hello zstd 128m in zip")
    crc_128 = zipfile.zlib.crc32(b"hello zstd 128m in zip") & 0xFFFFFFFF
    p_z128 = tmp_path / "zstd128m.zip"
    p_z128.write_bytes(
        _build_raw_zip_entry(b"z128.txt", comp_128, compress_type=93, uncompressed_size=22, crc32_val=crc_128)
    )
    ins_z128, _ = inspect_forensics_archive(p_z128, "zstd128m.zip")
    assert ins_z128["entries"][0]["extractable"] is False
    ext_z128 = extract_forensics_archive(p_z128, "zstd128m.zip")
    assert len(ext_z128.extracted) == 0
    assert ext_z128.skipped[0]["reason"] == "rejected_unsupported_compression"

    p_zcorrupt = tmp_path / "zstd_corrupt.zip"
    p_zcorrupt.write_bytes(
        _build_raw_zip_entry(b"bad.txt", b"\xff\xff\xff\xff", compress_type=93, uncompressed_size=10, crc32_val=0)
    )
    ext_zcorrupt = extract_forensics_archive(p_zcorrupt, "zstd_corrupt.zip")
    assert len(ext_zcorrupt.extracted) == 0
    assert ext_zcorrupt.skipped[0]["reason"] == "rejected_unsupported_compression"

    # ZIP_LZMA (method 14): 1 GiB dict_size rejected while standard <=32 MiB ZIP_LZMA succeeds + encrypted ZIP_LZMA inspects safely
    p_lzma_ok = tmp_path / "lzma_ok.zip"
    with zipfile.ZipFile(p_lzma_ok, "w", compression=zipfile.ZIP_LZMA) as zf:
        zf.writestr("safe.txt", b"safe lzma content")
    ins_lz_ok, _ = inspect_forensics_archive(p_lzma_ok, "lzma_ok.zip")
    assert ins_lz_ok["entries"][0]["extractable"] is True
    ext_lz_ok = extract_forensics_archive(p_lzma_ok, "lzma_ok.zip")
    assert len(ext_lz_ok.extracted) == 1 and ext_lz_ok.extracted[0].scrubbed_bytes == b"safe lzma content"

    raw_lz = bytearray(p_lzma_ok.read_bytes())
    with zipfile.ZipFile(io.BytesIO(raw_lz), "r") as zf:
        zi = zf.getinfo("safe.txt")
        off = zi.header_offset
        fn_len, ex_len = struct.unpack_from("<HH", raw_lz, off + 26)
        props_off = off + 30 + fn_len + ex_len + 4
        # Patch 4-byte LZMA dict_size to 1 GiB
        struct.pack_into("<I", raw_lz, props_off + 1, 1024 * 1024 * 1024)
    p_lzma_bomb = tmp_path / "lzma_1g.zip"
    p_lzma_bomb.write_bytes(bytes(raw_lz))
    ins_lz_bomb, _ = inspect_forensics_archive(p_lzma_bomb, "lzma_1g.zip")
    assert ins_lz_bomb["entries"][0]["extractable"] is False and ins_lz_bomb["entries"][0]["bomb_indicator"] is True
    ext_lz_bomb = extract_forensics_archive(p_lzma_bomb, "lzma_1g.zip")
    assert len(ext_lz_bomb.extracted) == 0
    assert ext_lz_bomb.skipped == [{"archive_entry": "safe.txt", "reason": "rejected_decompression_memory_limit"}]

    # Encrypted ZIP_LZMA must not attempt to parse ciphertext as plaintext LZMA header
    p_lz_enc = tmp_path / "lzma_enc.zip"
    p_lz_enc.write_bytes(
        _build_raw_zip_entry(
            b"enc.txt",
            b"\x01\x02",
            compress_type=zipfile.ZIP_LZMA,
            uncompressed_size=10,
            crc32_val=0,
            flag_bits=0x1,
        )
    )
    ins_enc, _ = inspect_forensics_archive(p_lz_enc, "lzma_enc.zip")
    assert ins_enc["entries"][0]["encrypted"] is True and ins_enc["entries"][0]["extractable"] is False
    ext_enc = extract_forensics_archive(p_lz_enc, "lzma_enc.zip")
    assert ext_enc.skipped == [{"archive_entry": "enc.txt", "reason": "rejected_encrypted_entry"}]


def test_r102_pax_huge_size_no_overflow_and_subsequent_header_propagation(tmp_path: Path) -> None:
    """Blocking #1 & Non-Blocking #4: Huge PAX size (>1e308) must not raise OverflowError, and invalid headers after offset>0 must not be swallowed."""
    # Valid entry first (offset > 0), then PAX header with size="9"*400 (int > sys.float_info.max)
    buf = bytearray()
    first = tarfile.TarInfo("first.txt")
    first_data = b"hello\n"
    first.size = len(first_data)
    buf.extend(first.tobuf(tarfile.PAX_FORMAT))
    buf.extend(first_data + b"\x00" * ((-len(first_data)) % 512))

    pax_body = b"size=" + (b"9" * 400) + b"\n"
    pax_line = f"{len(pax_body) + 4} ".encode("ascii") + pax_body
    assert len(pax_line) == 410
    buf.extend(_raw_tar_header(b"PaxHeader/huge", len(pax_line), tarfile.XHDTYPE))
    buf.extend(pax_line + b"\x00" * ((-len(pax_line)) % 512))
    buf.extend(_raw_tar_header(b"huge.bin", 0, tarfile.REGTYPE))
    buf.extend(b"\x00" * 1024)

    p_huge = tmp_path / "huge_pax_size.tar"
    p_huge.write_bytes(bytes(buf))
    with pytest.raises(ValueError, match="Malformed or corrupted TAR archive"):
        inspect_forensics_archive(p_huge, "huge_pax_size.tar")
    with pytest.raises(ValueError, match="Malformed or corrupted TAR archive"):
        extract_forensics_archive(p_huge, "huge_pax_size.tar")
    safety = inspect_archive_safety(p_huge, "tar")
    assert "error" in safety

    # Oversized XHDTYPE after a valid member (offset > 0): SubsequentHeaderError must propagate, not be swallowed
    bad_chain = bytearray()
    bad_chain.extend(first.tobuf(tarfile.PAX_FORMAT))
    bad_chain.extend(first_data + b"\x00" * ((-len(first_data)) % 512))
    bad_chain.extend(_raw_tar_header(b"PaxHeader/big", 300_000, tarfile.XHDTYPE))
    bad_chain.extend(b"\x00" * 1024)
    p_sub = tmp_path / "subsequent_big_pax.tar"
    p_sub.write_bytes(bytes(bad_chain))
    with pytest.raises(ValueError, match="Malformed or corrupted TAR archive"):
        inspect_forensics_archive(p_sub, "subsequent_big_pax.tar")
    assert "error" in inspect_archive_safety(p_sub, "tar")


def test_r102_pax_gnu_sparse_01_and_10_bounds(tmp_path: Path) -> None:
    """Blocking #2: GNU.sparse.major=1/0 and 0/1 maps must reject excessive extent/field counts cleanly without hangs/OOM."""
    # GNU.sparse 1.0 with huge declared fields count (10_000_000) and truncated map data
    pax_rec = b""
    for kv in (b"GNU.sparse.major=1\n", b"GNU.sparse.minor=0\n", b"GNU.sparse.realsize=1024\n"):
        rec_len = len(kv) + len(str(len(kv))) + 1
        line = f"{rec_len} ".encode("ascii") + kv
        if len(line) != rec_len:
            line = f"{len(line) + (len(str(len(line))) - len(str(rec_len)))} ".encode("ascii") + kv
        pax_rec += line

    tar_10 = bytearray()
    tar_10.extend(_raw_tar_header(b"PaxHeader/sp10", len(pax_rec), tarfile.XHDTYPE))
    tar_10.extend(pax_rec + b"\x00" * ((-len(pax_rec)) % 512))
    map_hdr = b"10000000\n" + (b"0\n512\n" * 50)
    map_pad = (-len(map_hdr)) % 512
    tar_10.extend(_raw_tar_header(b"sparse10.bin", len(map_hdr), tarfile.REGTYPE))
    tar_10.extend(map_hdr + b"\x00" * map_pad + b"\x00" * 1024)

    p_sp10 = tmp_path / "sparse10.tar"
    p_sp10.write_bytes(bytes(tar_10))
    t0 = time.monotonic()
    with pytest.raises(ValueError, match="Malformed or corrupted TAR archive"):
        inspect_forensics_archive(p_sp10, "sparse10.tar")
    assert time.monotonic() - t0 < 0.25
    with pytest.raises(ValueError, match="Malformed or corrupted TAR archive"):
        extract_forensics_archive(p_sp10, "sparse10.tar")
    assert "error" in inspect_archive_safety(p_sp10, "tar")

    # GNU.sparse 0.1 with huge comma-separated map (> MAX_TAR_SPARSE_EXTENTS)
    big_map = ",".join(["0", "512"] * 2000).encode("ascii")
    kv_entries = [b"GNU.sparse.size=1024\n", b"GNU.sparse.numbytes=512\n", b"GNU.sparse.map=" + big_map + b"\n"]
    pax_01 = bytearray()
    for kv in kv_entries:
        total = len(kv) + 2
        while len(f"{total} ".encode("ascii") + kv) != total:
            total = len(f"{total} ".encode("ascii") + kv)
        pax_01.extend(f"{total} ".encode("ascii") + kv)
    tar_01 = bytearray()
    tar_01.extend(_raw_tar_header(b"PaxHeader/sp01", len(pax_01), tarfile.XHDTYPE))
    tar_01.extend(pax_01 + b"\x00" * ((-len(pax_01)) % 512))
    tar_01.extend(_raw_tar_header(b"sparse01.bin", 512, tarfile.REGTYPE))
    tar_01.extend(b"A" * 512 + b"\x00" * 1024)

    p_sp01 = tmp_path / "sparse01.tar"
    p_sp01.write_bytes(bytes(tar_01))
    with pytest.raises(ValueError, match="Malformed or corrupted TAR archive"):
        inspect_forensics_archive(p_sp01, "sparse01.tar")
    assert "error" in inspect_archive_safety(p_sp01, "tar")


def test_r102_zip_bzip2_and_lzma_bombs_bounded_memory_and_precheck(tmp_path: Path) -> None:
    """Blocking #3: ZIP_BZIP2/ZIP_LZMA bombs (declared or spoofed file_size) must stream chunked without OOM, while valid ZIP_BZIP2 succeeds."""
    import bz2
    import lzma
    import tracemalloc

    # Valid ZIP_BZIP2 round-trip must extract normally
    p_bz_ok = tmp_path / "bzip2_ok.zip"
    with zipfile.ZipFile(p_bz_ok, "w", compression=zipfile.ZIP_BZIP2) as zf:
        zf.writestr("ok_bz.txt", b"normal bzip2 member payload\n")
    ext_bz_ok = extract_forensics_archive(p_bz_ok, "bzip2_ok.zip")
    assert len(ext_bz_ok.extracted) == 1
    assert ext_bz_ok.extracted[0].scrubbed_bytes == b"normal bzip2 member payload\n"

    # Compress 50 MiB of zeros with bz2 -> tiny compressed stream, then spoof file_size=100 in ZIP header
    raw_50m = b"\x00" * (50 * 1024 * 1024)
    bz_bomb_payload = bz2.compress(raw_50m, compresslevel=9)
    crc_50m = zipfile.zlib.crc32(raw_50m) & 0xFFFFFFFF
    p_bz_spoof = tmp_path / "bz2_spoof_bomb.zip"
    p_bz_spoof.write_bytes(
        _build_raw_zip_entry(
            b"bomb_bz.bin",
            bz_bomb_payload,
            compress_type=zipfile.ZIP_BZIP2,
            uncompressed_size=100,
            crc32_val=crc_50m,
        )
    )
    tracemalloc.start()
    tracemalloc.reset_peak()
    ext_bz_spoof = extract_forensics_archive(p_bz_spoof, "bz2_spoof_bomb.zip")
    _, peak_bz = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert len(ext_bz_spoof.extracted) == 0
    assert ext_bz_spoof.skipped == [
        {"archive_entry": "bomb_bz.bin", "reason": "rejected_decompression_bomb_ratio"}
    ]
    assert peak_bz < 2 * 1024 * 1024

    # Same spoofed-size bomb check for ZIP_LZMA
    props = lzma._encode_filter_properties({"id": lzma.FILTER_LZMA1, "dict_size": 1 << 20})
    comp_lz = lzma.LZMACompressor(
        lzma.FORMAT_RAW, filters=[lzma._decode_filter_properties(lzma.FILTER_LZMA1, props)]
    )
    lz_raw = struct.pack("<BBH", 9, 4, len(props)) + props + comp_lz.compress(raw_50m) + comp_lz.flush()
    del raw_50m
    p_lz_spoof = tmp_path / "lzma_spoof_bomb.zip"
    p_lz_spoof.write_bytes(
        _build_raw_zip_entry(
            b"bomb_lz.bin",
            lz_raw,
            compress_type=zipfile.ZIP_LZMA,
            uncompressed_size=100,
            crc32_val=crc_50m,
        )
    )
    tracemalloc.start()
    tracemalloc.reset_peak()
    ext_lz_spoof = extract_forensics_archive(p_lz_spoof, "lzma_spoof_bomb.zip")
    _, peak_lz = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert len(ext_lz_spoof.extracted) == 0
    assert ext_lz_spoof.skipped == [
        {"archive_entry": "bomb_lz.bin", "reason": "rejected_decompression_bomb_ratio"}
    ]
    assert peak_lz < 4 * 1024 * 1024

    # Declared 50 MiB ZIP_BZIP2 bomb pre-rejected before opening decompressor
    p_bz_decl = tmp_path / "bz2_decl_bomb.zip"
    p_bz_decl.write_bytes(
        _build_raw_zip_entry(
            b"decl_bz.bin",
            bz_bomb_payload,
            compress_type=zipfile.ZIP_BZIP2,
            uncompressed_size=50 * 1024 * 1024,
            crc32_val=crc_50m,
        )
    )
    ext_bz_decl = extract_forensics_archive(p_bz_decl, "bz2_decl_bomb.zip")
    assert len(ext_bz_decl.extracted) == 0
    assert ext_bz_decl.skipped == [
        {"archive_entry": "decl_bz.bin", "reason": "rejected_entry_size_limit"}
    ]

    # flag_bits 0x40 (strong encryption) and 0x20 (compressed patched data) rejected safely
    p_flags = tmp_path / "zip_flag_bits.zip"
    p_flags.write_bytes(
        _build_raw_zip_entry(
            b"strong.txt", b"xx", compress_type=zipfile.ZIP_STORED, uncompressed_size=2, crc32_val=0, flag_bits=0x40
        )
    )
    ins_fl, _ = inspect_forensics_archive(p_flags, "zip_flag_bits.zip")
    assert ins_fl["entries"][0]["encrypted"] is True and ins_fl["entries"][0]["extractable"] is False
    ext_fl = extract_forensics_archive(p_flags, "zip_flag_bits.zip")
    assert ext_fl.skipped == [{"archive_entry": "strong.txt", "reason": "rejected_encrypted_entry"}]


def test_r102_valid_large_pax_and_gnu_longname_tar_in_analyzer(tmp_path: Path) -> None:
    """Ensure _DeadlineRawReadFile handles >8 KiB valid PAX and GNU longname metadata without short reads."""
    long_component = ("subdir_" + "a" * 90 + "/") * 160  # >15 KiB path (requires >16 KiB metadata block)
    long_path = f"{long_component}notes.txt"
    payload = b"valid large metadata tar payload\n"

    for fmt_name, tar_fmt in (("pax", tarfile.PAX_FORMAT), ("gnu", tarfile.GNU_FORMAT)):
        p_tar = tmp_path / f"valid_long_{fmt_name}.tar"
        with tarfile.open(p_tar, "w", format=tar_fmt) as tf:
            ti = tarfile.TarInfo(long_path)
            ti.size = len(payload)
            tf.addfile(ti, io.BytesIO(payload))

        safety = inspect_archive_safety(p_tar, "tar")
        assert "error" not in safety
        assert safety["entry_count"] == 1

        ins_ok, _ = inspect_forensics_archive(p_tar, p_tar.name)
        assert ins_ok["total_entries"] == 1
        assert ins_ok["entries"][0]["extractable"] is True

        ext_ok = extract_forensics_archive(p_tar, p_tar.name)
        assert len(ext_ok.extracted) == 1
        assert ext_ok.extracted[0].scrubbed_bytes == payload
