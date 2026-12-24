"""Forensics structural triage, safe metadata inspection, and bounded strings search."""

from __future__ import annotations

import json
import re
import struct
import time
from pathlib import Path
from typing import Any

from PIL import Image

from engines.file_analyzer.analyzer import (
    _pillow_image_header,
    _redact_untrusted_structure,
    _sanitize_pillow_info_dict,
    _stream_hashes_and_entropy,
    detect_embedded_and_trailing,
    detect_file_type_and_mismatch,
    sanitize_exiftool_stderr,
)
from engines.forensics.redaction import (
    _build_custom_profile,
    _file_extend_unbounded_left,
    _file_extend_unbounded_right,
    _find_unclosed_flag_prefix_ex,
    find_cross_run_flag_spans,
    redact_forensics_text,
    scrub_cross_run_flag_overlap,
)
from engines.flags import (
    compile_safe_flag_regex,
    extract_custom_literal_prefixes,
    extract_flag_candidates,
    redact_flags_in_structure,
    redact_flags_in_text,
)
from runner.executor import run_tool_job
from runner.validators import get_offline_tool

Image.MAX_IMAGE_PIXELS = 16_000_000

_ASCII_RUN_RE = re.compile(rb"[ -~]{3,}")
_UTF16LE_RUN_RE = re.compile(rb"(?:[ -~]\x00){3,}")
_UTF16BE_RUN_RE = re.compile(rb"(?:\x00[ -~]){3,}")

MAX_STRINGS_WINDOW_BYTES = 4_194_304
_STRINGS_BOUNDARY_OVERLAP = 8_192
MAX_SAFE_IMAGE_INFO_KEYS = 64
MAX_SAFE_IMAGE_INFO_AGGREGATE_BYTES = 16_384


def _parse_structural_header(head: bytes, detected_kind: str, total_size: int) -> dict[str, Any]:
    """Extract deterministic format-specific structural fields from bounded header bytes."""
    summary: dict[str, Any] = {"detected_kind": detected_kind, "size_bytes": total_size}
    if not head:
        return summary

    if head.startswith(b"\x89PNG\r\n\x1a\n") and len(head) >= 33 and head[12:16] == b"IHDR":
        w, h, bit_depth, color_type, comp, flt, interlace = struct.unpack(">IIBBBBB", head[16:29])
        summary.update(
            {
                "container": "PNG",
                "width": w,
                "height": h,
                "bit_depth": bit_depth,
                "color_type": color_type,
                "compression_method": comp,
                "filter_method": flt,
                "interlace": interlace,
            }
        )
    elif head.startswith((b"GIF87a", b"GIF89a")) and len(head) >= 13:
        w, h, packed, bg_idx, aspect = struct.unpack("<HHBBB", head[6:13])
        summary.update(
            {
                "container": head[:6].decode("ascii"),
                "width": w,
                "height": h,
                "has_global_color_table": bool(packed & 0x80),
                "background_color_index": bg_idx,
                "pixel_aspect_ratio": aspect,
            }
        )
    elif head[:4] == b"RIFF" and len(head) >= 36 and head[8:12] == b"WAVE":
        riff_size = struct.unpack("<I", head[4:8])[0]
        summary.update({"container": "RIFF/WAVE", "declared_riff_bytes": riff_size + 8})
        if head[12:16] == b"fmt " and len(head) >= 36:
            audio_fmt, channels, sample_rate, byte_rate, block_align, bits = struct.unpack(
                "<HHIIHH", head[20:36]
            )
            summary.update(
                {
                    "audio_format_code": audio_fmt,
                    "channels": channels,
                    "sample_rate_hz": sample_rate,
                    "byte_rate": byte_rate,
                    "block_align": block_align,
                    "bits_per_sample": bits,
                }
            )
    elif len(head) >= 24 and head[:4] in (
        b"\xd4\xc3\xb2\xa1",
        b"\xa1\xb2\xc3\xd4",
        b"\x4d\x3c\xb2\xa1",
        b"\xa1\xb2\x3c\x4d",
    ):
        endian = "<" if head[:4] in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
        _magic, v_maj, v_min, _tz, _sig, snaplen, network = struct.unpack(f"{endian}IHHiIII", head[:24])
        summary.update(
            {
                "container": "PCAP",
                "version": f"{v_maj}.{v_min}",
                "endianness": "little" if endian == "<" else "big",
                "timestamp_precision": "nanosecond" if head[:4] in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d") else "microsecond",
                "snaplen": snaplen,
                "link_type": network,
            }
        )
    elif head.startswith(b"\x0a\x0d\x0d\x0a") and len(head) >= 28:
        bom = head[8:12]
        endian = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">"
        v_maj, v_min = struct.unpack(f"{endian}HH", head[12:16])
        summary.update(
            {
                "container": "PCAPNG",
                "version": f"{v_maj}.{v_min}",
                "endianness": "little" if endian == "<" else "big",
            }
        )
    elif head.startswith(b"%PDF-"):
        first_line = head.splitlines()[0][:32].decode("latin-1", errors="replace")
        summary.update(
            {
                "container": "PDF",
                "pdf_header": first_line,
                "has_encrypt_marker": b"/Encrypt" in head,
                "has_javascript_marker": (b"/JavaScript" in head or b"/JS" in head),
                "has_embedded_file_marker": b"/EmbeddedFile" in head,
            }
        )
    elif head.startswith(b"\x7fELF") and len(head) >= 20:
        elf_class = {1: "ELF32", 2: "ELF64"}.get(head[4], "unknown")
        elf_endian = {1: "little", 2: "big"}.get(head[5], "unknown")
        summary.update({"container": "ELF", "elf_class": elf_class, "endianness": elf_endian})
    return summary


def extract_safe_image_metadata(
    blob_path: Path,
    *,
    compiled_custom: re.Pattern[str] | None,
    custom_literal_prefixes: tuple[str, ...],
) -> tuple[dict[str, Any] | None, str | None, list[str], set[str], set[str], bool]:
    """Bounded Pillow metadata reader enforcing strict entry/byte caps and fail-closed key redaction."""
    candidates: list[str] = []
    suspicious_norm_keys: set[str] = set()
    verified_safe_keys: set[str] = set()
    info_truncated = False

    def _collect(text: str) -> None:
        if len(candidates) >= 50:
            return
        for cand in extract_flag_candidates(text, compiled_custom=compiled_custom):
            if cand not in candidates:
                candidates.append(cand)
                if len(candidates) >= 50:
                    break

    try:
        with Image.open(blob_path) as img:
            safe_info, info_truncated, _omitted, saw_oversized_key = _sanitize_pillow_info_dict(
                img.info or {},
                resolved_custom=compiled_custom,
                custom_literal_prefixes=custom_literal_prefixes,
                collect_flags_fn=_collect,
                suspicious_norm_keys=suspicious_norm_keys,
                verified_safe_custom_keys=verified_safe_keys,
            )
            if saw_oversized_key:
                info_truncated = True

            header = _pillow_image_header(img)
            return (
                {
                    **header,
                    "info": safe_info,
                    "info_truncated": info_truncated,
                },
                "GIF frame count is a lower bound." if header.get("frames_is_lower_bound") else None,
                candidates,
                suspicious_norm_keys,
                verified_safe_keys,
                info_truncated,
            )
    except (Image.DecompressionBombError, Image.DecompressionBombWarning):
        return (
            None,
            "Image dimensions exceed 16,000,000-pixel safety limit (potential decompression bomb)",
            candidates,
            suspicious_norm_keys,
            verified_safe_keys,
            True,
        )
    except ValueError as exc:
        if "Decompressed Data Too Large" in str(exc):
            return (
                None,
                "PNG ancillary compressed text chunk exceeded safe inflate limit; inspect bounded chunks in Image & Stego",
                candidates,
                suspicious_norm_keys,
                verified_safe_keys,
                True,
            )
        return None, None, candidates, suspicious_norm_keys, verified_safe_keys, False
    except Exception:
        return None, None, candidates, suspicious_norm_keys, verified_safe_keys, False


def inspect_forensics_overview(
    blob_path: Path,
    original_filename: str,
    *,
    flag_regex: str | None = None,
    compiled_custom: re.Pattern[str] | None = None,
    workdir_base: Path | None = None,
    run_exiftool: bool = True,
) -> tuple[dict[str, Any], list[str]]:
    """Run bounded structural triage and sanitized metadata extraction.

    Returns ``(redacted_overview, raw_flag_candidates)``.
    """
    resolved_custom = (
        compiled_custom
        if compiled_custom is not None
        else (compile_safe_flag_regex(flag_regex) if flag_regex and flag_regex.strip() else None)
    )
    custom_prefixes = extract_custom_literal_prefixes(flag_regex)
    hashes, entropy = _stream_hashes_and_entropy(blob_path)
    total_size = int(hashes["size_bytes"])

    with open(blob_path, "rb") as fh:
        head_4mb = fh.read(4_000_000)
    head_8kb = head_4mb[:8192]

    type_info = detect_file_type_and_mismatch(head_8kb, original_filename)
    structural = _parse_structural_header(head_8kb, type_info["detected_kind"], total_size)
    embedded = detect_embedded_and_trailing(blob_path, head_sample=head_4mb, total_size=total_size)

    raw_candidates: list[str] = []

    def _collect(text: str) -> None:
        for cand in extract_flag_candidates(text, compiled_custom=resolved_custom):
            if len(raw_candidates) >= 50:
                break
            if cand not in raw_candidates:
                raw_candidates.append(cand)

    _collect(type_info.get("libmagic_description", ""))

    pillow_meta: dict[str, Any] | None = None
    pillow_warn: str | None = None
    suspicious_keys: set[str] = set()
    verified_keys: set[str] = set()
    info_truncated = False
    if type_info["detected_kind"] in ("png", "jpeg", "gif", "bmp"):
        (
            pillow_meta,
            pillow_warn,
            img_cands,
            suspicious_keys,
            verified_keys,
            info_truncated,
        ) = extract_safe_image_metadata(
            blob_path,
            compiled_custom=resolved_custom,
            custom_literal_prefixes=custom_prefixes,
        )
        for cand in img_cands:
            if len(raw_candidates) >= 50:
                break
            if cand not in raw_candidates:
                raw_candidates.append(cand)

    exiftool_spec = get_offline_tool("exiftool")
    exiftool_available = bool(exiftool_spec and exiftool_spec.resolve_binary())
    exiftool_data: Any = None
    exiftool_stderr: str = ""
    if run_exiftool and exiftool_available and workdir_base is not None:
        try:
            exif_res = run_tool_job(
                tool_id="exiftool",
                params={"json_output": True},
                blob_path=blob_path,
                workdir_base=workdir_base,
            )
            if exif_res.stderr:
                exiftool_stderr = sanitize_exiftool_stderr(
                    exif_res.stderr,
                    compiled_custom=resolved_custom,
                    custom_literal_prefixes=custom_prefixes,
                )
            if exif_res.status == "succeeded" and exif_res.stdout.strip():
                _collect(exif_res.stdout)
                parsed = json.loads(exif_res.stdout)
                _collect(json.dumps(parsed))
                exiftool_data = _redact_untrusted_structure(
                    parsed,
                    compiled_custom=resolved_custom,
                    collect_flags_fn=_collect,
                    custom_literal_prefixes=custom_prefixes,
                    suspicious_norm_keys=suspicious_keys,
                    verified_safe_custom_keys=verified_keys if (pillow_meta is not None and not info_truncated) else None,
                    fail_closed_nonstandard_keys=(pillow_meta is None or info_truncated),
                )
        except Exception:
            exiftool_data = None

    overview = redact_flags_in_structure(
        {
            "filename": original_filename,
            "hashes": hashes,
            "type_info": type_info,
            "structural_header": structural,
            "entropy": entropy,
            "embedded": embedded,
            "metadata": {
                "pillow": pillow_meta,
                "pillow_warning": pillow_warn,
                "exiftool_available": exiftool_available,
                "exiftool": exiftool_data,
                "exiftool_stderr": exiftool_stderr,
            },
            "limitations": (
                "Header and metadata triage scans bounded file windows (4 MB embedded scan, 64 image info keys / "
                "16 KiB cap). External ExifTool execution runs inside runner/executor.py with hard POSIX rlimits."
            ),
        },
        compiled_custom=resolved_custom,
    )
    return overview, raw_candidates


def search_forensics_strings(
    blob_path: Path,
    *,
    offset_start: int = 0,
    max_scan_bytes: int = MAX_STRINGS_WINDOW_BYTES,
    min_len: int = 4,
    encoding: str = "both",
    query: str | None = None,
    max_results: int = 200,
    flag_regex: str | None = None,
    compiled_custom: re.Pattern[str] | None = None,
    budget_seconds: float = 1.5,
) -> tuple[dict[str, Any], list[str]]:
    """Extract and filter complete printable strings with fail-closed boundary cuts.

    ``query`` filtering runs strictly AFTER flag redaction so callers cannot probe
    redacted secret flag substrings via filter side channels.
    A shared deadline bounds extraction, matching and preview rendering across all encodings.
    """
    if min_len < 3 or min_len > 64:
        raise ValueError("min_len must be between 3 and 64")
    if encoding not in ("ascii", "utf16le", "utf16be", "both"):
        raise ValueError("Unsupported strings encoding filter")
    if offset_start < 0:
        raise ValueError("offset_start must be >= 0")

    deadline = time.monotonic() + max(0.05, budget_seconds)
    budget_exhausted = False
    resolved_custom = (
        compiled_custom
        if compiled_custom is not None
        else (compile_safe_flag_regex(flag_regex) if flag_regex and flag_regex.strip() else None)
    )

    total_size = blob_path.stat().st_size
    bounded_window = max(4096, min(max_scan_bytes, MAX_STRINGS_WINDOW_BYTES))
    if offset_start >= total_size or total_size == 0:
        return (
            {
                "offset_start": offset_start,
                "bytes_scanned": 0,
                "total_size": total_size,
                "total_matched": 0,
                "returned_count": 0,
                "scan_truncated": False,
                "omitted_boundary_runs": 0,
                "budget_exhausted": False,
                "entries": [],
                "limitations": "Cooperative scan deadline and 4 MiB window.",
            },
            [],
        )

    profile = _build_custom_profile(flag_regex, resolved_custom)
    read_start = max(0, offset_start - _STRINGS_BOUNDARY_OVERLAP)
    target_end = min(total_size, offset_start + bounded_window)
    read_end = min(total_size, target_end + _STRINGS_BOUNDARY_OVERLAP)

    with open(blob_path, "rb") as fh:
        if profile is not None and profile.is_unbounded:
            min_left = max(0, read_start - 2_097_152)
            read_start = _file_extend_unbounded_left(fh, read_start, min_left, total_size, profile)

            max_right = min(total_size, read_end + 2_097_152)
            read_end = _file_extend_unbounded_right(fh, read_end, max_right, total_size, profile)

        fh.seek(read_start)
        buf = fh.read(read_end - read_start)

    has_more_before = read_start > 0
    has_more_after = read_end < total_size
    active_limit = target_end - offset_start

    specs: list[tuple[str, re.Pattern[bytes], int]] = []
    if encoding in ("ascii", "both"):
        specs.append(("ascii", re.compile(rb"[\t -~]{" + str(min_len).encode("ascii") + rb",}"), 0))
    if encoding in ("utf16le", "both"):
        specs.append(("utf16le", re.compile(rb"(?:[\t -~]\x00){" + str(min_len).encode("ascii") + rb",}"), 1))
    if encoding in ("utf16be", "both"):
        specs.append(("utf16be", re.compile(rb"(?:\x00[\t -~]){" + str(min_len).encode("ascii") + rb",}"), 1))

    entries: list[dict[str, Any]] = []
    raw_candidates: list[str] = []
    cand_seen: set[str] = set()
    omitted_boundary_runs = 0
    total_matched = 0
    q_norm = query.strip().lower() if query and query.strip() else None

    cross_spans, cross_cands = find_cross_run_flag_spans(
        buf,
        compiled_custom=resolved_custom,
        trailing_truncated=has_more_after,
        deadline=deadline,
    )
    for cand in cross_cands:
        if len(raw_candidates) >= 50:
            break
        if cand not in cand_seen:
            cand_seen.add(cand)
            raw_candidates.append(cand)

    def collect_batch_candidates(text: str) -> None:
        nonlocal omitted_boundary_runs, budget_exhausted
        pos = 0
        while pos < len(text) and len(raw_candidates) < 50:
            if time.monotonic() >= deadline:
                budget_exhausted = True
                return
            chunk = text[pos : pos + 1_800_000]
            last = pos + len(chunk) == len(text)
            if not last and profile is not None and profile.is_unbounded:
                # A fixed overlap alone can split an unbounded custom candidate.
                # Re-scan the entire live suffix from its first possible start.
                cut, expired = _find_unclosed_flag_prefix_ex(
                    chunk, compiled_custom=resolved_custom, deadline=deadline, include_default=False,
                )
                if expired or (cut is not None and cut <= 1024):
                    omitted_boundary_runs += 1
                    budget_exhausted |= expired
                    return
                if cut is not None:
                    chunk = chunk[:cut]
            for cand in extract_flag_candidates(chunk, compiled_custom=resolved_custom, limit=50):
                if cand not in cand_seen:
                    cand_seen.add(cand)
                    raw_candidates.append(cand)
                    if len(raw_candidates) >= 50:
                        return
            if last:
                break
            pos += len(chunk) - 1024

    def flush_batch(runs: list[str], offsets: list[int], encoding_name: str) -> None:
        nonlocal total_matched, budget_exhausted
        if not runs or budget_exhausted:
            return
        joined = "\n".join(runs)
        collect_batch_candidates(joined)
        if time.monotonic() >= deadline or budget_exhausted:
            budget_exhausted = True
            return
        safe_runs = redact_flags_in_text(joined, compiled_custom=resolved_custom).split("\n")
        if len(safe_runs) != len(runs):
            # A fail-closed aggregate replacement has no per-run alignment.
            # Never replay the raw batch through one regex call per string.
            safe_runs = ["***REDACTED***"] * len(runs)
        for idx, (abs_off, safe_val) in enumerate(zip(offsets, safe_runs)):
            if idx % 256 == 0 and time.monotonic() >= deadline:
                budget_exhausted = True
                return
            if len(safe_val) > 512:
                safe_val = redact_forensics_text(
                    safe_val, compiled_custom=resolved_custom, max_output_chars=512
                )
            if q_norm and q_norm not in safe_val.lower():
                continue
            total_matched += 1
            if len(entries) < max_results:
                entries.append({
                    "encoding": encoding_name,
                    "offset": abs_off,
                    "offset_hex": f"0x{abs_off:08x}",
                    "length": len(safe_val),
                    "value": safe_val,
                })

    for enc_name, pat, tail_guard in specs:
        if budget_exhausted or time.monotonic() >= deadline:
            budget_exhausted = True
            break
        batch: list[str] = []
        offsets: list[int] = []
        batch_chars = 0
        stride = 1 if enc_name == "ascii" else 2
        for idx, m in enumerate(pat.finditer(buf)):
            if idx % 256 == 0 and time.monotonic() >= deadline:
                budget_exhausted = True
                break
            abs_start = read_start + m.start()
            abs_end = read_start + m.end()
            if abs_end <= offset_start:
                continue
            if abs_start >= target_end:
                break
            if has_more_before and m.start() <= tail_guard:
                # Fail closed: run touched left lookbehind boundary; true prefix before read_start is unknown.
                omitted_boundary_runs += 1
                continue
            if has_more_after and m.end() >= (len(buf) - tail_guard):
                # Fail closed: run touched right lookahead boundary; true suffix after read_end is unknown.
                omitted_boundary_runs += 1
                continue
            raw_bytes = m.group(0)
            if enc_name == "ascii":
                s = raw_bytes.decode("ascii", errors="ignore")
            elif enc_name == "utf16le":
                s = raw_bytes[::2].decode("ascii", errors="ignore")
            else:
                s = raw_bytes[1::2].decode("ascii", errors="ignore")
            if cross_spans:
                s = scrub_cross_run_flag_overlap(
                    s,
                    match_start=m.start(),
                    match_end=m.end(),
                    cross_spans=cross_spans,
                    stride=stride,
                )
            if batch and (batch_chars + len(s) + 1 > 1_800_000 or len(batch) >= 16_384):
                flush_batch(batch, offsets, enc_name)
                if budget_exhausted:
                    break
                batch.clear()
                offsets.clear()
                batch_chars = 0
            batch.append(s)
            offsets.append(abs_start)
            batch_chars += len(s) + 1
        flush_batch(batch, offsets, enc_name)
        if time.monotonic() >= deadline:
            budget_exhausted = True

    entries.sort(key=lambda item: int(item["offset"]))
    entries = entries[:max_results]
    scan_truncated = (
        budget_exhausted or target_end < total_size or omitted_boundary_runs > 0 or total_matched > len(entries)
    )

    return (
        {
            "offset_start": offset_start,
            "bytes_scanned": active_limit,
            "total_size": total_size,
            "total_matched": total_matched,
            "returned_count": len(entries),
            "scan_truncated": scan_truncated,
            "omitted_boundary_runs": omitted_boundary_runs,
            "budget_exhausted": budget_exhausted,
            "entries": entries,
            "limitations": (
                "Scans up to 4 MiB per window with fail-closed withholding of incomplete boundary runs; "
                "query filtering applies strictly after flag redaction; cooperative deadline across all batches."
            ),
        },
        raw_candidates,
    )
