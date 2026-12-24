"""Phase 6b Forensics & Steganography Lab REST API endpoints."""

from __future__ import annotations

import importlib.util
import re
import uuid
from typing import Any, NoReturn

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status

from app.config import Settings
from app.db.models import User
from app.deps import get_app_settings, get_current_user
from app.schemas.forensics import (
    ForensicsArchiveRequest,
    ForensicsAudioRequest,
    ForensicsCarveRequest,
    ForensicsImageRequest,
    ForensicsPcapRequest,
    ForensicsStringsRequest,
)
from app.services.forensics import (
    PendingChildBlob,
    promote_scrubbed_children_to_challenge,
    record_forensics_inspection,
    resolve_forensics_target,
)
from engines.forensics import (
    VISUAL_REDACTION_LIMITATION,
    UnsupportedArchiveFormatError,
    UnsupportedAudioFormatError,
    UnsupportedPcapFormatError,
    extract_carved_slice,
    extract_forensics_archive,
    format_hex_lines,
    inspect_forensics_archive,
    inspect_forensics_overview,
    read_redacted_blob_slice,
    redact_forensics_text,
    run_audio_forensics,
    run_image_forensics,
    run_pcap_forensics,
    scan_carvable_objects,
    search_forensics_strings,
)
from runner.validators import offline_tools

router = APIRouter(prefix="/forensics", tags=["forensics"])

_ABS_PATH_LEAK_RE = re.compile(r"(?:/[A-Za-z0-9._\-]+){2,}")
_SHA256_HEX_LEAK_RE = re.compile(r"\b[0-9a-fA-F]{64}\b")


def _set_nostore(response: Response) -> None:
    response.headers["Cache-Control"] = "no-store"


def _raise_safe_forensics_error(
    status_code: int,
    raw_msg: str,
    *,
    flag_regex: str | None = None,
) -> NoReturn:
    """Sanitize any validation error to strip filesystem paths, blob hashes, and flags with no-store."""
    cleaned = _ABS_PATH_LEAK_RE.sub("[path]", raw_msg or "Invalid forensics request")
    cleaned = _SHA256_HEX_LEAK_RE.sub("[hash]", cleaned)
    cleaned = redact_forensics_text(
        cleaned,
        custom_regex=flag_regex,
        trailing_truncated=True,
        max_output_chars=240,
    )
    raise HTTPException(
        status_code=status_code,
        detail=cleaned,
        headers={"Cache-Control": "no-store"},
    )


@router.get("/catalog")
def get_forensics_catalog(
    response: Response,
    user: User = Depends(get_current_user),
) -> dict[str, Any]:
    """Return Phase 6b Forensics Lab capabilities, resource bounds, and live tool availability."""
    _ = user
    _set_nostore(response)

    cli_availability = {spec.tool_id: bool(spec.resolve_binary()) for spec in offline_tools()}
    python_caps = {
        "pillow": importlib.util.find_spec("PIL") is not None,
        "numpy": importlib.util.find_spec("numpy") is not None,
        "scipy": importlib.util.find_spec("scipy") is not None,
        "zstandard": importlib.util.find_spec("zstandard") is not None,
    }

    return {
        "modules": [
            {
                "id": "triage",
                "title": "Structural Triage & Metadata",
                "description": "Magic/MIME mismatch detection, container headers, block entropy, bounded Pillow metadata, and sanitized ExifTool inspection.",
                "limitations": "Pillow info capped at 64 keys / 16 KiB; ExifTool runs inside runner/executor.py with hard OS rlimits.",
            },
            {
                "id": "hex_strings",
                "title": "Redacted Hex & Strings",
                "description": "Offset-preserving flag-redacted hex slices (+/-1 KiB lookaround) and post-redaction ASCII/UTF-16 strings filtering.",
                "limitations": "Hex slices <= 4 KiB per page; strings scan <= 4 MiB window with a cooperative 1.5s inter-pass monotonic budget.",
            },
            {
                "id": "carving",
                "title": "Embedded Signatures & Safe Carving",
                "description": "Pure-Python magic/EOF offset detection, trailing-byte discovery, and bounded slice promotion to child ChallengeFiles.",
                "limitations": "Scans <= 16 MiB (max 64 candidates, <= 16 MiB carved slice, cooperative 1.5s budget); never invokes binwalk -e.",
            },
            {
                "id": "archives",
                "title": "Controlled Archive Extraction",
                "description": "Non-extracting inspection and chunk-counted extraction for ZIP, TAR, GZIP, BZIP2, XZ, and Zstandard.",
                "limitations": "Depth=1 (non-recursive), <= 32 files, <= 16 MiB/entry, <= 64 MiB total, <= 100:1 ratio, shared 200 MB challenge quota; 7z/RAR extraction unsupported.",
            },
            {
                "id": "image_stego",
                "title": "Image Steganography & PNG Repair",
                "description": "PNG chunk/CRC validator, non-destructive IHDR dimension recovery, bit-plane viewer, LSB extractor, palette inspector, and GIF frame splitter.",
                "limitations": f"Images capped at 4096x4096 (16 MP), GIF <= 32 frames, cooperative 1.0s IHDR/GIF budgets. {VISUAL_REDACTION_LIMITATION}",
            },
            {
                "id": "audio_stego",
                "title": "Audio WAV, PCM LSB & Spectrogram",
                "description": "RIFF/WAVE chunk & INFO metadata inspector, waveform envelope, bounded integer-PCM LSB bitstream extractor, and ephemeral STFT spectrogram generator.",
                "limitations": "Supports uncompressed RIFF/WAVE <= 25 MiB (<= 60s waveform/spectrogram window; integer PCM LSB <= 16 KiB — IEEE-float PCM unsupported for LSB, MP3/FLAC/OGG unsupported without ffmpeg).",
            },
            {
                "id": "pcap",
                "title": "Offline PCAP / PCAPNG & TShark",
                "description": "Pure-Python packet/protocol/conversation summary, DNS/HTTP/TLS SNI inspection, bounded TCP/UDP stream reassembly, plus allowlisted offline TShark jobs.",
                "limitations": "Pure-Python engine capped at 25 MiB, 10,000 packets, 256 streams (64 KiB/stream, cooperative 1.5s budget). Hard OS timeouts apply to TShark jobs in runner/executor.py.",
            },
        ],
        "tool_availability": cli_availability,
        "python_capabilities": python_caps,
        "timeout_semantics": (
            "In-process pure-Python forensics engines enforce cooperative monotonic budgets between chunks/passes "
            "(cancelling an HTTP request does not forcibly kill an active Python thread), whereas external CLI tools "
            "(file, strings, exiftool, binwalk, tshark) run exclusively inside backend/runner/executor.py with hard "
            "POSIX RLIMIT_CPU/AS/FSIZE/CORE=0/NOFILE=512 caps and process-group SIGKILL wall timeouts."
        ),
    }


@router.get("/challenges/{challenge_id}/files/{file_id}/overview")
def get_file_forensics_overview(
    challenge_id: uuid.UUID,
    file_id: uuid.UUID,
    request: Request,
    response: Response,
    run_exiftool: bool = Query(default=True),
    settings: Settings = Depends(get_app_settings),
) -> dict[str, Any]:
    """Run structural header, magic, entropy, and sanitized metadata triage on a challenge file."""
    _set_nostore(response)
    target = resolve_forensics_target(request, challenge_id=challenge_id, file_id=file_id)

    overview, raw_cands = inspect_forensics_overview(
        target.blob_path,
        target.original_filename,
        flag_regex=target.flag_format_regex,
        workdir_base=settings.workdir_dir,
        run_exiftool=run_exiftool,
    )
    masked = record_forensics_inspection(
        request,
        target=target,
        action="forensics.overview",
        summary=f"Forensics structural triage on '{target.original_filename}'",
        metadata={
            "detected_kind": overview["type_info"]["detected_kind"],
            "run_exiftool": run_exiftool,
        },
        raw_flag_candidates=raw_cands,
    )
    return {**overview, "masked_flags": masked}


@router.get("/challenges/{challenge_id}/files/{file_id}/hex")
def get_redacted_forensics_hex(
    challenge_id: uuid.UUID,
    file_id: uuid.UUID,
    request: Request,
    response: Response,
    offset: int = Query(default=0, ge=0, le=52_428_800),
    limit: int = Query(default=512, ge=64, le=4096),
) -> dict[str, Any]:
    """Return an offset-preserving, flag-redacted hex/ASCII slice (+/-1 KiB boundary lookaround)."""
    _set_nostore(response)
    target = resolve_forensics_target(request, challenge_id=challenge_id, file_id=file_id)

    try:
        chunk, total_size, raw_cands, spans = read_redacted_blob_slice(
            target.blob_path,
            offset=offset,
            limit=limit,
            custom_regex=target.flag_format_regex,
        )
    except ValueError as exc:
        _raise_safe_forensics_error(
            status.HTTP_400_BAD_REQUEST, str(exc), flag_regex=target.flag_format_regex
        )

    masked = record_forensics_inspection(
        request,
        target=target,
        action="forensics.hex",
        summary=f"Forensics hex slice inspected on '{target.original_filename}' (offset=0x{offset:x}, limit={limit})",
        metadata={"offset": offset, "limit": limit, "redacted_spans": spans},
        raw_flag_candidates=raw_cands,
    )
    return {
        "offset": offset,
        "limit": limit,
        "total_size": total_size,
        "bytes_returned": len(chunk),
        "redacted_spans_count": spans,
        "masked_flags": masked,
        "lines": format_hex_lines(chunk, base_offset=offset),
    }


@router.post("/challenges/{challenge_id}/files/{file_id}/strings")
def execute_forensics_strings(
    challenge_id: uuid.UUID,
    file_id: uuid.UUID,
    payload: ForensicsStringsRequest,
    request: Request,
    response: Response,
) -> dict[str, Any]:
    """Search bounded ASCII/UTF-16 strings with fail-closed boundary cuts and post-redaction filtering."""
    _set_nostore(response)
    target = resolve_forensics_target(request, challenge_id=challenge_id, file_id=file_id)

    try:
        result, raw_cands = search_forensics_strings(
            target.blob_path,
            offset_start=payload.offset_start,
            min_len=payload.min_len,
            encoding=payload.encoding,
            query=payload.query,
            max_results=payload.max_results,
            flag_regex=target.flag_format_regex,
        )
    except ValueError as exc:
        _raise_safe_forensics_error(
            status.HTTP_400_BAD_REQUEST, str(exc), flag_regex=target.flag_format_regex
        )

    masked = record_forensics_inspection(
        request,
        target=target,
        action="forensics.strings",
        summary=f"Forensics strings search on '{target.original_filename}' (encoding={payload.encoding}, min_len={payload.min_len})",
        metadata={
            "encoding": payload.encoding,
            "min_len": payload.min_len,
            "offset_start": payload.offset_start,
            "returned_count": result["returned_count"],
        },
        raw_flag_candidates=raw_cands,
    )
    return {**result, "masked_flags": masked}


@router.post("/challenges/{challenge_id}/files/{file_id}/carve")
def execute_forensics_carve(
    challenge_id: uuid.UUID,
    file_id: uuid.UUID,
    payload: ForensicsCarveRequest,
    request: Request,
    response: Response,
) -> dict[str, Any]:
    """Scan for embedded magic/EOF objects or carve/promote a flag-scrubbed byte slice."""
    _set_nostore(response)
    is_promoting = payload.mode == "extract_slice" and payload.promote_to_challenge_file
    target = resolve_forensics_target(
        request,
        challenge_id=challenge_id,
        file_id=file_id,
        require_unarchived_for_mutation=is_promoting,
    )

    if payload.mode == "scan":
        scan_res = scan_carvable_objects(target.blob_path)
        masked = record_forensics_inspection(
            request,
            target=target,
            action="forensics.carve.scan",
            summary=f"Scanned '{target.original_filename}' for embedded headers/EOF data ({len(scan_res['candidates'])} hit(s))",
            metadata={"candidate_count": len(scan_res["candidates"])},
            raw_flag_candidates=[],
        )
        return {"mode": "scan", **scan_res, "masked_flags": masked}

    try:
        slice_res = extract_carved_slice(
            target.blob_path,
            offset=payload.offset,
            length=payload.length,
            label=payload.label,
            custom_regex=target.flag_format_regex,
        )
    except ValueError as exc:
        _raise_safe_forensics_error(
            status.HTTP_400_BAD_REQUEST, str(exc), flag_regex=target.flag_format_regex
        )

    if payload.promote_to_challenge_file:
        promoted, rem_quota, masked = promote_scrubbed_children_to_challenge(
            request,
            target=target,
            children=[
                PendingChildBlob(
                    archive_entry=f"slice@0x{slice_res.offset:x}+{slice_res.length}",
                    sanitized_filename=slice_res.sanitized_filename,
                    scrubbed_bytes=slice_res.scrubbed_bytes,
                    sha256=slice_res.sha256,
                    md5=slice_res.md5,
                    sha1=slice_res.sha1,
                    detected_mime=slice_res.detected_mime,
                    magic_description=slice_res.magic_description,
                    redacted_flag_spans=slice_res.redacted_spans_count,
                )
            ],
            action="forensics.carve.promote",
            summary_prefix=f"Carved slice 0x{slice_res.offset:x}+{slice_res.length} from '{target.original_filename}'",
            raw_flag_candidates=slice_res.raw_flag_candidates,
        )
        return {
            "mode": "extract_slice",
            "promoted": True,
            "promoted_file": promoted[0] if promoted else None,
            "challenge_quota_remaining_bytes": rem_quota,
            "offset": slice_res.offset,
            "length": slice_res.length,
            "detected_mime": slice_res.detected_mime,
            "magic_description": slice_res.magic_description,
            "redacted_spans_count": slice_res.redacted_spans_count,
            "preview_hex_lines": slice_res.preview_hex_lines,
            "masked_flags": masked,
        }

    masked = record_forensics_inspection(
        request,
        target=target,
        action="forensics.carve.preview",
        summary=f"Previewed carved slice 0x{slice_res.offset:x}+{slice_res.length} on '{target.original_filename}'",
        metadata={
            "offset": slice_res.offset,
            "length": slice_res.length,
            "redacted_spans": slice_res.redacted_spans_count,
        },
        raw_flag_candidates=slice_res.raw_flag_candidates,
    )
    return {
        "mode": "extract_slice",
        "promoted": False,
        "promoted_file": None,
        "offset": slice_res.offset,
        "length": slice_res.length,
        "sanitized_filename": slice_res.sanitized_filename,
        "sha256": slice_res.sha256,
        "detected_mime": slice_res.detected_mime,
        "magic_description": slice_res.magic_description,
        "redacted_spans_count": slice_res.redacted_spans_count,
        "preview_hex_lines": slice_res.preview_hex_lines,
        "masked_flags": masked,
    }


@router.post("/challenges/{challenge_id}/files/{file_id}/archive")
def execute_forensics_archive(
    challenge_id: uuid.UUID,
    file_id: uuid.UUID,
    payload: ForensicsArchiveRequest,
    request: Request,
    response: Response,
) -> dict[str, Any]:
    """Inspect archive headers safely or stream-extract safe members into child ChallengeFile rows."""
    _set_nostore(response)
    target = resolve_forensics_target(
        request,
        challenge_id=challenge_id,
        file_id=file_id,
        require_unarchived_for_mutation=(payload.mode == "extract"),
    )

    try:
        if payload.mode == "inspect":
            ins_res, raw_cands = inspect_forensics_archive(
                target.blob_path,
                target.original_filename,
                flag_regex=target.flag_format_regex,
            )
            masked = record_forensics_inspection(
                request,
                target=target,
                action="forensics.archive.inspect",
                summary=f"Inspected archive '{target.original_filename}' ({ins_res['archive_format']}, {ins_res['total_entries']} entries)",
                metadata={
                    "archive_format": ins_res["archive_format"],
                    "total_entries": ins_res["total_entries"],
                    "warning_count": len(ins_res["warnings"]),
                },
                raw_flag_candidates=raw_cands,
            )
            return {**ins_res, "masked_flags": masked}

        outcome = extract_forensics_archive(
            target.blob_path,
            target.original_filename,
            selected_entries=payload.selected_entries,
            selected_entry_indices=payload.selected_entry_indices,
            max_files=payload.max_files,
            flag_regex=target.flag_format_regex,
        )
    except UnsupportedArchiveFormatError as exc:
        _raise_safe_forensics_error(
            status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc), flag_regex=target.flag_format_regex
        )
    except UnsupportedAudioFormatError as exc:
        _raise_safe_forensics_error(
            status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc), flag_regex=target.flag_format_regex
        )
    except UnsupportedPcapFormatError as exc:
        _raise_safe_forensics_error(
            status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc), flag_regex=target.flag_format_regex
        )
    except ValueError as exc:
        _raise_safe_forensics_error(
            status.HTTP_400_BAD_REQUEST, str(exc), flag_regex=target.flag_format_regex
        )

    pending = [
        PendingChildBlob(
            archive_entry=m.archive_entry,
            sanitized_filename=m.sanitized_filename,
            scrubbed_bytes=m.scrubbed_bytes,
            sha256=m.sha256,
            md5=m.md5,
            sha1=m.sha1,
            detected_mime=m.detected_mime,
            magic_description=m.magic_description,
            redacted_flag_spans=m.redacted_flag_spans,
            is_nested_archive=m.is_nested_archive,
        )
        for m in outcome.extracted
    ]
    promoted, rem_quota, masked = promote_scrubbed_children_to_challenge(
        request,
        target=target,
        children=pending,
        action="forensics.archive.extract",
        summary_prefix=f"Extracted safe members from '{target.original_filename}' ({outcome.archive_format})",
        raw_flag_candidates=outcome.raw_flag_candidates,
    )

    return {
        "mode": "extract",
        "archive_format": outcome.archive_format,
        "extracted_files": promoted,
        "skipped_entries": outcome.skipped,
        "total_extracted_bytes": outcome.total_extracted_bytes,
        "challenge_quota_remaining_bytes": rem_quota,
        "budget_exhausted": outcome.budget_exhausted,
        "masked_flags": masked,
        "limitations": (
            "Extracted child files have ASCII/UTF-16 flag byte spans scrubbed before blob promotion "
            "(original flags vaulted in Challenge Flags). Depth=1: nested archives are never auto-extracted."
        ),
    }


@router.post("/challenges/{challenge_id}/files/{file_id}/image")
def execute_forensics_image(
    challenge_id: uuid.UUID,
    file_id: uuid.UUID,
    payload: ForensicsImageRequest,
    request: Request,
    response: Response,
) -> dict[str, Any]:
    """Run PNG chunk/CRC inspection, IHDR repair, bit-plane rendering, LSB extraction, palette, or GIF splitting."""
    _set_nostore(response)
    target = resolve_forensics_target(request, challenge_id=challenge_id, file_id=file_id)

    try:
        img_res, raw_cands = run_image_forensics(
            target.blob_path,
            mode=payload.mode,
            channel=payload.channel,
            channels=payload.channels,
            bit_plane=payload.bit_plane,
            bit_order=payload.bit_order,
            pixel_order=payload.pixel_order,
            max_output_bytes=payload.max_output_bytes,
            max_frames=payload.max_frames,
            flag_regex=target.flag_format_regex,
        )
    except ValueError as exc:
        _raise_safe_forensics_error(
            status.HTTP_400_BAD_REQUEST, str(exc), flag_regex=target.flag_format_regex
        )

    masked = record_forensics_inspection(
        request,
        target=target,
        action=f"forensics.image.{payload.mode}",
        summary=f"Forensics image inspection ({payload.mode}) on '{target.original_filename}'",
        metadata={
            "mode": payload.mode,
            "channel": payload.channel if payload.mode == "bit_plane" else payload.channels,
            "bit_plane": payload.bit_plane,
        },
        raw_flag_candidates=raw_cands,
    )
    return {**img_res, "masked_flags": masked}


@router.post("/challenges/{challenge_id}/files/{file_id}/audio")
def execute_forensics_audio(
    challenge_id: uuid.UUID,
    file_id: uuid.UUID,
    payload: ForensicsAudioRequest,
    request: Request,
    response: Response,
) -> dict[str, Any]:
    """Inspect RIFF/WAV chunks & waveform envelope or generate an ephemeral STFT spectrogram PNG."""
    _set_nostore(response)
    target = resolve_forensics_target(request, challenge_id=challenge_id, file_id=file_id)

    try:
        aud_res, raw_cands = run_audio_forensics(
            target.blob_path,
            mode=payload.mode,
            channel=payload.channel,
            start_sec=payload.start_sec,
            duration_sec=payload.duration_sec,
            nperseg=payload.nperseg,
            colormap=payload.colormap,
            bit_plane=payload.bit_plane,
            bit_order=payload.bit_order,
            max_output_bytes=payload.max_output_bytes,
            flag_regex=target.flag_format_regex,
        )
    except UnsupportedAudioFormatError as exc:
        _raise_safe_forensics_error(
            status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc), flag_regex=target.flag_format_regex
        )
    except ValueError as exc:
        _raise_safe_forensics_error(
            status.HTTP_400_BAD_REQUEST, str(exc), flag_regex=target.flag_format_regex
        )

    masked = record_forensics_inspection(
        request,
        target=target,
        action=f"forensics.audio.{payload.mode}",
        summary=f"Forensics audio inspection ({payload.mode}) on '{target.original_filename}'",
        metadata={
            "mode": payload.mode,
            "channel": payload.channel,
            "start_sec": payload.start_sec,
            "duration_sec": payload.duration_sec,
        },
        raw_flag_candidates=raw_cands,
    )
    return {**aud_res, "masked_flags": masked}


@router.post("/challenges/{challenge_id}/files/{file_id}/pcap")
def execute_forensics_pcap(
    challenge_id: uuid.UUID,
    file_id: uuid.UUID,
    payload: ForensicsPcapRequest,
    request: Request,
    response: Response,
) -> dict[str, Any]:
    """Run offline pure-Python PCAP/PCAPNG summary or TCP/UDP stream payload inspection."""
    _set_nostore(response)
    target = resolve_forensics_target(request, challenge_id=challenge_id, file_id=file_id)

    try:
        pcap_res, raw_cands = run_pcap_forensics(
            target.blob_path,
            mode=payload.mode,
            max_packets=payload.max_packets,
            stream_index=payload.stream_index,
            direction=payload.direction,
            flag_regex=target.flag_format_regex,
        )
    except UnsupportedPcapFormatError as exc:
        _raise_safe_forensics_error(
            status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc), flag_regex=target.flag_format_regex
        )
    except ValueError as exc:
        _raise_safe_forensics_error(
            status.HTTP_400_BAD_REQUEST, str(exc), flag_regex=target.flag_format_regex
        )

    masked = record_forensics_inspection(
        request,
        target=target,
        action=f"forensics.pcap.{payload.mode}",
        summary=f"Forensics PCAP inspection ({payload.mode}) on '{target.original_filename}'",
        metadata={
            "mode": payload.mode,
            "max_packets": payload.max_packets,
            "stream_index": payload.stream_index if payload.mode == "stream" else None,
        },
        raw_flag_candidates=raw_cands,
    )
    return {**pcap_res, "masked_flags": masked}
