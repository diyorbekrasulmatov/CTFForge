"""Unit tests for Phase 4 intelligent file analyzer engine (benign synthetic fixtures)."""

from __future__ import annotations

import os
import struct
import zlib

from engines.file_analyzer.analyzer import (
    build_notable_and_suggestions,
    compute_entropy_profile,
    detect_embedded_and_trailing,
    detect_file_type_and_mismatch,
    extract_strings_and_iocs,
    shannon_entropy,
)


def _minimal_png() -> bytes:
    def chunk(ctype: bytes, data: bytes) -> bytes:
        return (
            struct.pack(">I", len(data))
            + ctype
            + data
            + struct.pack(">I", zlib.crc32(ctype + data) & 0xFFFFFFFF)
        )

    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress(b"\x00\x00\x00\x00"))
        + chunk(b"IEND", b"")
    )


def test_entropy_calculations() -> None:
    assert shannon_entropy(b"\x00" * 1024) == 0.0
    high = compute_entropy_profile(os.urandom(8192))
    assert high["overall"] > 7.5
    assert high["high_entropy"] is True
    assert len(high["blocks"]) >= 1


def test_extension_mismatch_detection() -> None:
    fake_elf = b"\x7fELF" + b"\x00" * 64
    res = detect_file_type_and_mismatch(fake_elf, "avatar.png")
    assert res["detected_kind"] == "elf"
    assert res["extension_mismatch"] is True
    assert ".png" in res["mismatch_reason"]


def test_strings_utf16le_iocs_and_flags() -> None:
    ascii_part = (
        b"Contact admin@example.org at https://ctf.example.local/api "
        b"from 10.20.30.40 with -----BEGIN PUBLIC KEY----- "
        b"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.sig "
        b"CTF{unit_ascii_flag}"
    )
    utf16_part = "HIDDEN_UTF16_STRING".encode("utf-16-le")
    res = extract_strings_and_iocs(ascii_part + b"\x00\x00" + utf16_part)

    assert any(e["encoding"] == "utf-16le" and "HIDDEN_UTF16_STRING" in e["value"] for e in res["entries"])
    assert "https://ctf.example.local/api" in res["iocs"]["urls"]
    assert "10.20.30.40" in res["iocs"]["ipv4"]
    assert "admin@example.org" in res["iocs"]["emails"]
    assert "-----BEGIN PUBLIC KEY-----" in res["iocs"]["pem_headers"]
    assert len(res["iocs"]["jwts"]) == 1
    assert "CTF{unit_ascii_flag}" in res["iocs"]["flag_candidates"]


def test_trailing_data_and_suggestions() -> None:
    blob = _minimal_png() + b"SECRET_TRAILER_DATA"
    emb = detect_embedded_and_trailing(blob)
    assert emb["trailing_data"] is not None
    assert emb["trailing_data"]["trailing_bytes"] == len(b"SECRET_TRAILER_DATA")

    notables, suggestions = build_notable_and_suggestions(
        type_info=detect_file_type_and_mismatch(blob, "chal.png"),
        entropy_info=compute_entropy_profile(blob),
        strings_info=extract_strings_and_iocs(blob),
        embedded_info=emb,
        archive_info=None,
        metadata_info={"pillow": None},
    )
    assert any(n["id"] == "trailing_data" for n in notables)
    assert suggestions[0]["category"] in ("forensics", "stego")
    assert len(suggestions[0]["next_steps"]) >= 1
