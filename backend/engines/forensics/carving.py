"""Deterministic embedded-object scanner and safe bounded slice carver."""

from __future__ import annotations

import hashlib
import re
import struct
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from app.uploads.storage import detect_magic
from engines.forensics.redaction import (
    format_hex_lines,
    read_redacted_blob_slice,
    sanitize_forensics_filename,
)

MAX_CARVE_SCAN_BYTES = 16_777_216   # 16 MiB scan ceiling
MAX_CARVE_SLICE_BYTES = 16_777_216  # 16 MiB max carved slice
MAX_CARVE_HITS = 64

_CARVE_SIGNATURES: tuple[tuple[bytes, str, str, str], ...] = (
    (b"\x89PNG\r\n\x1a\n", "png", "PNG image", ".png"),
    (b"\xff\xd8\xff\xe0", "jpeg", "JPEG JFIF image", ".jpg"),
    (b"\xff\xd8\xff\xe1", "jpeg", "JPEG EXIF image", ".jpg"),
    (b"\xff\xd8\xff\xdb", "jpeg", "JPEG raw image", ".jpg"),
    (b"GIF89a", "gif", "GIF89a image", ".gif"),
    (b"GIF87a", "gif", "GIF87a image", ".gif"),
    (b"PK\x03\x04", "zip", "ZIP archive / OOXML container", ".zip"),
    (b"\x1f\x8b\x08", "gzip", "GZIP compressed stream", ".gz"),
    (b"BZh", "bzip2", "BZIP2 compressed stream", ".bz2"),
    (b"\xfd7zXZ\x00", "xz", "XZ compressed stream", ".xz"),
    (b"\x28\xb5\x2f\xfd", "zstd", "Zstandard compressed stream", ".zst"),
    (b"%PDF-", "pdf", "PDF document", ".pdf"),
    (b"7z\xbc\xaf\x27\x1c", "7z", "7-Zip archive", ".7z"),
    (b"Rar!\x1a\x07", "rar", "RAR archive", ".rar"),
    (b"SQLite format 3\x00", "sqlite", "SQLite 3 database", ".sqlite"),
    (b"\x7fELF", "elf", "ELF binary", ".elf"),
)


@dataclass(frozen=True)
class CarvedSliceResult:
    sanitized_filename: str
    offset: int
    length: int
    scrubbed_bytes: bytes
    sha256: str
    md5: str
    sha1: str
    detected_mime: str
    magic_description: str
    redacted_spans_count: int
    raw_flag_candidates: list[str]
    preview_hex_lines: list[dict[str, Any]]


def _estimate_object_length(buf: bytes, start: int, kind: str, remaining_total: int) -> tuple[int, bool]:
    """Estimate bounded byte length and whether an explicit container EOF marker was verified."""
    avail = len(buf) - start
    cap = min(remaining_total, MAX_CARVE_SLICE_BYTES)

    if kind == "png" and avail >= 20:
        pos = start + 8
        chunks_walked = 0
        while pos + 12 <= len(buf) and chunks_walked < 1024:
            chunks_walked += 1
            c_len = struct.unpack(">I", buf[pos : pos + 4])[0]
            c_type = buf[pos + 4 : pos + 8]
            next_pos = pos + 12 + c_len
            if next_pos > len(buf) or (next_pos - start) > cap:
                break
            pos = next_pos
            if c_type == b"IEND":
                return min(cap, pos - start), True

    elif kind == "jpeg":
        eoi = buf.find(b"\xff\xd9", start + 4)
        if eoi != -1 and (eoi + 2 - start) <= cap:
            return eoi + 2 - start, True

    elif kind == "pdf":
        eof_idx = buf.find(b"%%EOF", start + 5)
        if eof_idx != -1:
            end_pos = eof_idx + 5
            while end_pos < len(buf) and buf[end_pos : end_pos + 1] in (b"\r", b"\n"):
                end_pos += 1
            if (end_pos - start) <= cap:
                return end_pos - start, True

    elif kind == "zip":
        eocd = buf.find(b"PK\x05\x06", start + 4)
        if eocd != -1 and eocd + 22 <= len(buf):
            comment_len = struct.unpack("<H", buf[eocd + 20 : eocd + 22])[0]
            end_pos = eocd + 22 + comment_len
            if (end_pos - start) <= cap:
                return min(len(buf) - start, end_pos - start), True

    return max(1, min(avail, cap)), False


def scan_carvable_objects(
    blob_path: Path,
    *,
    max_scan_bytes: int = MAX_CARVE_SCAN_BYTES,
    max_hits: int = MAX_CARVE_HITS,
    budget_seconds: float = 1.5,
) -> dict[str, Any]:
    """Scan bounded file window for embedded headers and trailing-EOF data without executing tools.

    Uses a cooperative monotonic inter-signature budget (1.5s).
    """
    total_size = blob_path.stat().st_size
    scan_limit = max(4096, min(max_scan_bytes, MAX_CARVE_SCAN_BYTES))
    deadline = time.monotonic() + max(0.05, budget_seconds)
    budget_exhausted = False

    with open(blob_path, "rb") as fh:
        buf = fh.read(scan_limit)

    raw_hits: list[dict[str, Any]] = []
    # Track embedded signature offsets separately from container-EOF trailing_data so a signature
    # starting immediately at primary EOF (e.g., PNG IEND -> PK\x03\x04) is never suppressed.
    seen_signature_offsets: set[int] = set()

    # Check primary header at offset 0 for trailing data detection
    primary_kind: str | None = None
    for sig, kind, _desc, _ext in _CARVE_SIGNATURES:
        if buf.startswith(sig):
            primary_kind = kind
            break
    if primary_kind is None and buf[:4] == b"RIFF" and buf[8:12] == b"WAVE":
        primary_kind = "wav"

    if primary_kind in ("png", "jpeg", "pdf", "zip") and len(buf) >= 16:
        est_len, exact_eof = _estimate_object_length(buf, 0, primary_kind, total_size)
        if exact_eof and est_len < total_size:
            trailing_len = total_size - est_len
            slice_len = min(trailing_len, MAX_CARVE_SLICE_BYTES)
            raw_hits.append(
                {
                    "offset": est_len,
                    "offset_hex": f"0x{est_len:08x}",
                    "length": slice_len,
                    "exact_bounds": trailing_len <= MAX_CARVE_SLICE_BYTES,
                    "kind": "trailing_data",
                    "description": f"Trailing bytes appended after primary {primary_kind.upper()} EOF ({trailing_len} B)",
                    "suggested_filename": f"trailing_{est_len:x}.bin",
                    "extractable": slice_len > 0,
                }
            )
    elif primary_kind == "wav" and len(buf) >= 12:
        riff_end = 8 + struct.unpack("<I", buf[4:8])[0]
        if 12 <= riff_end < total_size:
            trailing_len = total_size - riff_end
            slice_len = min(trailing_len, MAX_CARVE_SLICE_BYTES)
            raw_hits.append(
                {
                    "offset": riff_end,
                    "offset_hex": f"0x{riff_end:08x}",
                    "length": slice_len,
                    "exact_bounds": trailing_len <= MAX_CARVE_SLICE_BYTES,
                    "kind": "trailing_data",
                    "description": f"Trailing bytes appended after RIFF/WAVE declared end ({trailing_len} B)",
                    "suggested_filename": f"wav_trailing_{riff_end:x}.bin",
                    "extractable": slice_len > 0,
                }
            )

    for sig, kind, desc, ext in _CARVE_SIGNATURES:
        if time.monotonic() >= deadline:
            budget_exhausted = True
            break
        pos = 1  # Strictly embedded (non-zero) offsets
        while len(raw_hits) < max_hits:
            idx = buf.find(sig, pos)
            if idx == -1:
                break
            pos = idx + len(sig)
            if idx in seen_signature_offsets:
                continue
            if kind == "bzip2" and buf[idx + 3 : idx + 10] and not (
                49 <= buf[idx + 3] <= 57 and buf[idx + 4 : idx + 10] == b"1AY&SY"
            ):
                continue
            seen_signature_offsets.add(idx)
            est_len, exact = _estimate_object_length(buf, idx, kind, total_size - idx)
            raw_hits.append(
                {
                    "offset": idx,
                    "offset_hex": f"0x{idx:08x}",
                    "length": est_len,
                    "exact_bounds": exact,
                    "kind": kind,
                    "description": desc,
                    "suggested_filename": f"carved_{idx:08x}{ext}",
                    "extractable": 1 <= est_len <= MAX_CARVE_SLICE_BYTES,
                }
            )

    # Also detect embedded RIFF/WAVE headers at non-zero offsets
    riff_pos = 1
    while not budget_exhausted and len(raw_hits) < max_hits:
        idx = buf.find(b"RIFF", riff_pos)
        if idx == -1 or idx + 12 > len(buf):
            break
        riff_pos = idx + 4
        if buf[idx + 8 : idx + 12] == b"WAVE" and idx not in seen_signature_offsets:
            seen_signature_offsets.add(idx)
            declared = 8 + struct.unpack("<I", buf[idx + 4 : idx + 8])[0]
            est = max(12, min(declared, total_size - idx, MAX_CARVE_SLICE_BYTES))
            raw_hits.append(
                {
                    "offset": idx,
                    "offset_hex": f"0x{idx:08x}",
                    "length": est,
                    "exact_bounds": declared <= (total_size - idx) and declared <= MAX_CARVE_SLICE_BYTES,
                    "kind": "wav",
                    "description": "RIFF/WAVE audio stream",
                    "suggested_filename": f"carved_{idx:08x}.wav",
                    "extractable": 1 <= est <= MAX_CARVE_SLICE_BYTES,
                }
            )

    raw_hits.sort(
        key=lambda item: (int(item["offset"]), 0 if item["kind"] != "trailing_data" else 1)
    )
    for i, item in enumerate(raw_hits):
        item["index"] = i

    return {
        "total_size": total_size,
        "bytes_scanned": len(buf),
        "scan_truncated": len(buf) < total_size or len(raw_hits) >= max_hits,
        "budget_exhausted": budget_exhausted,
        "candidates": raw_hits[:max_hits],
        "limitations": (
            "Pure-Python embedded signature & EOF scanner inspects up to 16 MiB (max 64 candidates, "
            "<= 16 MiB per carved slice, cooperative 1.5s inter-signature budget). Never invokes binwalk -e."
        ),
    }


def extract_carved_slice(
    blob_path: Path,
    *,
    offset: int,
    length: int,
    label: str = "carved_slice.bin",
    custom_regex: str | None = None,
    compiled_custom: re.Pattern[str] | None = None,
) -> CarvedSliceResult:
    """Extract a bounded [offset : offset+length] slice, scrubbing flag byte spans before promotion."""
    total_size = blob_path.stat().st_size
    if offset < 0 or offset >= total_size:
        raise ValueError(f"Carve offset {offset} is outside artifact bounds (0..{max(0, total_size - 1)})")
    if length < 1 or length > MAX_CARVE_SLICE_BYTES:
        raise ValueError(f"Carve length must be between 1 and {MAX_CARVE_SLICE_BYTES} bytes")

    scrubbed, _total, raw_cands, spans = read_redacted_blob_slice(
        blob_path,
        offset=offset,
        limit=length,
        custom_regex=custom_regex,
        compiled_custom=compiled_custom,
    )
    if not scrubbed:
        raise ValueError("Requested carve slice is empty")

    safe_name = sanitize_forensics_filename(
        label,
        custom_regex=custom_regex,
        compiled_custom=compiled_custom,
        flatten_relpath=True,
    )
    mime, desc = detect_magic(scrubbed[:8192], custom_regex=custom_regex)

    return CarvedSliceResult(
        sanitized_filename=safe_name,
        offset=offset,
        length=len(scrubbed),
        scrubbed_bytes=scrubbed,
        sha256=hashlib.sha256(scrubbed).hexdigest(),
        md5=hashlib.md5(scrubbed).hexdigest(),
        sha1=hashlib.sha1(scrubbed).hexdigest(),
        detected_mime=mime,
        magic_description=desc,
        redacted_spans_count=spans,
        raw_flag_candidates=raw_cands,
        preview_hex_lines=format_hex_lines(scrubbed[:256], base_offset=0),
    )
