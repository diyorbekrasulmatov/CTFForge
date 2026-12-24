"""Unit tests for Phase 6b clean-room Forensics & Steganography Lab engines."""

from __future__ import annotations

import base64
import io
import math
import struct
import wave
import zipfile
import zlib
from pathlib import Path

import numpy as np
import pytest
import zstandard
from PIL import Image, PngImagePlugin

from engines.forensics import (
    UnsupportedArchiveFormatError,
    UnsupportedAudioFormatError,
    UnsupportedPcapFormatError,
    extract_carved_slice,
    extract_forensics_archive,
    format_hex_lines,
    inspect_forensics_archive,
    inspect_forensics_overview,
    read_redacted_blob_slice,
    redact_flags_in_bytes,
    run_audio_forensics,
    run_image_forensics,
    run_pcap_forensics,
    sanitize_forensics_filename,
    scan_carvable_objects,
    search_forensics_strings,
)


def _mk_eth_ipv4(src_ip: bytes, dst_ip: bytes, proto: int, trans: bytes) -> bytes:
    eth = b"\xaa\xbb\xcc\xdd\xee\xff\x11\x22\x33\x44\x55\x66\x08\x00"
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(trans), 1, 0, 64, proto, 0, src_ip, dst_ip)
    return eth + ip + trans


def test_byte_redaction_ascii_utf16_and_custom_prebrace() -> None:
    custom_rx = r"sec_[0-9]{2}_[a-z]{4}\{[A-Za-z0-9_]{4,16}\}"
    payload = (
        b"PRE:"
        + b"CTF{ascii_flag_01}"
        + b"\xff"  # odd alignment
        + "FLAG{utf16le_flag_02}".encode("utf-16-le")
        + b"\xfe"
        + "sec_77_demo{custom_be_03}".encode("utf-16-be")
        + b":POST"
    )
    res = redact_flags_in_bytes(payload, custom_regex=custom_rx)
    assert len(res.redacted_bytes) == len(payload)
    assert res.redacted_spans_count == 3
    assert set(res.flag_candidates) == {
        "CTF{ascii_flag_01}",
        "FLAG{utf16le_flag_02}",
        "sec_77_demo{custom_be_03}",
    }
    assert b"ascii_flag_01" not in res.redacted_bytes
    assert "utf16le_flag_02".encode("utf-16-le") not in res.redacted_bytes
    assert "custom_be_03".encode("utf-16-be") not in res.redacted_bytes

    safe_name = sanitize_forensics_filename(
        "../sub/sec_77_demo{custom_be_03}_CTF{leak}.bin",
        custom_regex=custom_rx,
        flatten_relpath=True,
    )
    assert "custom_be_03" not in safe_name
    assert "leak" not in safe_name
    assert ".." not in safe_name


def test_blob_slice_boundary_straddling_flag_redaction(tmp_path: Path) -> None:
    blob = tmp_path / "straddle.bin"
    pad = 1_048_570  # straddles 1 MiB scan window boundary as well
    flag = b"CTF{boundary_straddle_secret_99}"
    raw = (b"X" * pad) + flag + (b"Y" * 128)
    blob.write_bytes(raw)

    # Cut slice right through the middle of the flag ('CTF{bound')
    chunk, total_sz, cands, spans = read_redacted_blob_slice(blob, offset=pad - 6, limit=15)
    assert total_sz == len(raw)
    assert spans == 1
    assert cands == ["CTF{boundary_straddle_secret_99}"]
    assert chunk == b"XXXXXX*********"
    lines = format_hex_lines(chunk, base_offset=pad - 6)
    assert lines[0]["ascii"] == "XXXXXX*********"


def test_triage_carving_and_post_redaction_strings_filter(tmp_path: Path) -> None:
    img = Image.fromarray(np.zeros((8, 8, 3), dtype=np.uint8), mode="RGB")
    p_buf = io.BytesIO()
    meta = PngImagePlugin.PngInfo()
    meta.add_text("Comment", "Author note CTF{triage_secret_11}")
    img.save(p_buf, format="PNG", pnginfo=meta)

    z_buf = io.BytesIO()
    with zipfile.ZipFile(z_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("evidence/inner.txt", b"carved zip content CTF{zip_inner_22}")

    poly_path = tmp_path / "poly.png"
    poly_path.write_bytes(p_buf.getvalue() + z_buf.getvalue())

    overview, ov_cands = inspect_forensics_overview(
        poly_path, "poly.png", workdir_base=tmp_path / "work", run_exiftool=False
    )
    assert overview["structural_header"]["container"] == "PNG"
    assert overview["embedded"]["trailing_data"]["trailing_bytes"] == len(z_buf.getvalue())
    assert "CTF{triage_secret_11}" in ov_cands
    assert "triage_secret_11" not in str(overview)

    # Query filter runs AFTER redaction so secret substrings cannot be probed
    s_miss, s_cands = search_forensics_strings(poly_path, query="triage_secret_11")
    assert "CTF{triage_secret_11}" in s_cands
    assert s_miss["returned_count"] == 0

    s_hit, _ = search_forensics_strings(poly_path, query="Author note")
    assert s_hit["returned_count"] == 1
    assert "REDACTED" in s_hit["entries"][0]["value"]

    carve_scan = scan_carvable_objects(poly_path)
    assert any(c["kind"] in ("trailing_data", "zip") for c in carve_scan["candidates"])
    carved = extract_carved_slice(
        poly_path, offset=len(p_buf.getvalue()), length=len(z_buf.getvalue()), label="tail.zip"
    )
    assert carved.length == len(z_buf.getvalue())


def test_archive_extract_zstd_and_unsupported_formats(tmp_path: Path) -> None:
    zst_path = tmp_path / "note.txt.zst"
    zst_path.write_bytes(zstandard.ZstdCompressor().compress(b"zstd body CTF{zst_secret_44}"))
    ins, _ = inspect_forensics_archive(zst_path, "note.txt.zst")
    assert ins["archive_format"] == "zst"

    out = extract_forensics_archive(zst_path, "note.txt.zst")
    assert len(out.extracted) == 1
    assert b"zst_secret_44" not in out.extracted[0].scrubbed_bytes
    assert "CTF{zst_secret_44}" in out.raw_flag_candidates

    rar_path = tmp_path / "sample.rar"
    rar_path.write_bytes(b"Rar!\x1a\x07\x00dummy")
    with pytest.raises(UnsupportedArchiveFormatError):
        inspect_forensics_archive(rar_path, "sample.rar")


def test_image_stego_png_chunks_ihdr_repair_lsb_palette_and_gif(tmp_path: Path) -> None:
    rgb = np.zeros((24, 24, 3), dtype=np.uint8)
    secret = b"LSB_MSG:CTF{image_lsb_flag_55}:END"
    bits = np.unpackbits(np.frombuffer(secret, dtype=np.uint8))
    flat = rgb.reshape(-1)
    flat[: len(bits)] = (flat[: len(bits)] & 0xFE) | bits

    png_path = tmp_path / "lsb.png"
    pinfo = PngImagePlugin.PngInfo()
    pinfo.add_text("Description", "ztxt CTF{png_ztxt_66}", zip=True)
    Image.fromarray(rgb, mode="RGB").save(png_path, format="PNG", pnginfo=pinfo)

    chunks_res, chunk_cands = run_image_forensics(png_path, mode="png_chunks")
    assert "CTF{png_ztxt_66}" in chunk_cands
    assert "png_ztxt_66" not in str(chunks_res)

    lsb_res, lsb_cands = run_image_forensics(png_path, mode="lsb_extract", channels="RGB", bit_plane=0)
    assert "CTF{image_lsb_flag_55}" in lsb_cands
    assert "image_lsb_flag_55" not in lsb_res["utf8_preview"]

    # Corrupt height in IHDR without updating CRC -> non-destructive CRC32 repair
    corrupted = bytearray(png_path.read_bytes())
    corrupted[20:24] = struct.pack(">I", 2)
    corrupted_path = tmp_path / "corrupt.png"
    corrupted_path.write_bytes(bytes(corrupted))
    rep, _ = run_image_forensics(corrupted_path, mode="ihdr_repair")
    assert rep["repair_succeeded"] is True
    assert (rep["recovered_width"], rep["recovered_height"]) == (24, 24)
    assert rep["preview_data_url"].startswith("data:image/png;base64,")

    # Indexed palette with ASCII flag bytes inside PLTE
    pal_img = Image.new("P", (8, 8))
    pal_data = bytearray(768)
    pal_flag = b"CTF{plte_secret_77}"
    pal_data[: len(pal_flag)] = pal_flag
    pal_img.putpalette(bytes(pal_data))
    pal_path = tmp_path / "pal.png"
    pal_img.save(pal_path, format="PNG")
    pal_res, pal_cands = run_image_forensics(pal_path, mode="palette")
    assert pal_res["has_palette"] is True
    assert "CTF{plte_secret_77}" in pal_cands
    assert pal_res["redacted_spans_count"] == 1

    # Animated GIF frames
    gif_path = tmp_path / "frames.gif"
    f0 = Image.fromarray(np.zeros((12, 12, 3), dtype=np.uint8), mode="RGB")
    f1 = Image.fromarray(np.full((12, 12, 3), 128, dtype=np.uint8), mode="RGB")
    f0.save(gif_path, format="GIF", save_all=True, append_images=[f1], duration=60)
    gif_res, _ = run_image_forensics(gif_path, mode="gif_frames")
    assert gif_res["returned_frames"] == 2


def test_audio_wav_inspect_spectrogram_and_unsupported_codec(tmp_path: Path) -> None:
    wav_path = tmp_path / "signal.wav"
    sr = 8000
    t = np.linspace(0, 0.4, int(sr * 0.4), endpoint=False)
    samples = (np.sin(2 * math.pi * 880 * t) * 18000).astype("<i2")
    with wave.open(str(wav_path), "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(sr)
        wf.writeframes(samples.tobytes())
    wav_path.write_bytes(wav_path.read_bytes() + b"EOF_CTF{wav_eof_88}")

    ins, cands = run_audio_forensics(wav_path, mode="inspect")
    assert ins["wav_meta"]["sample_rate_hz"] == 8000
    assert "CTF{wav_eof_88}" in cands

    spec, _ = run_audio_forensics(wav_path, mode="spectrogram", nperseg=256, colormap="magma")
    raw_png = base64.b64decode(spec["preview_data_url"].split(",", 1)[1])
    with Image.open(io.BytesIO(raw_png)) as im:
        assert im.size == (800, 320)
        assert im.info == {}

    bad_audio = tmp_path / "clip.ogg"
    bad_audio.write_bytes(b"OggS\x00\x02" + b"\x00" * 64)
    with pytest.raises(UnsupportedAudioFormatError):
        run_audio_forensics(bad_audio, mode="inspect")


def test_pcap_and_pcapng_summary_and_stream_redaction(tmp_path: Path) -> None:
    tcp_hdr = struct.pack("!HHIIBBHHH", 44444, 80, 1, 1, (5 << 4), 0x18, 4096, 0, 0)
    pkt = _mk_eth_ipv4(
        b"\x0a\x01\x01\x01",
        b"\x0a\x01\x01\x02",
        6,
        tcp_hdr + b"POST /auth HTTP/1.1\r\nHost: internal\r\n\r\nkey=CTF{pcap_post_flag}",
    )
    pcap_bytes = (
        struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
        + struct.pack("<IIII", 1700000001, 0, len(pkt), len(pkt))
        + pkt
    )
    pcap_path = tmp_path / "net.pcap"
    pcap_path.write_bytes(pcap_bytes)

    summary, cands = run_pcap_forensics(pcap_path, mode="summary")
    assert summary["packets_scanned"] == 1
    assert summary["protocol_counts"]["HTTP"] == 1
    assert "CTF{pcap_post_flag}" in cands
    assert "pcap_post_flag" not in str(summary)

    stream, _ = run_pcap_forensics(pcap_path, mode="stream", stream_index=0)
    assert "pcap_post_flag" not in stream["ascii_preview"]
    assert "POST /auth" in stream["ascii_preview"]

    not_pcap = tmp_path / "plain.txt"
    not_pcap.write_bytes(b"not a packet capture file at all!")
    with pytest.raises(UnsupportedPcapFormatError):
        run_pcap_forensics(not_pcap, mode="summary")
