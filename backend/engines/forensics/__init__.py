"""Phase 6b clean-room Forensics & Steganography Lab engines."""

from __future__ import annotations

from engines.forensics.archives import (
    ArchiveExtractionOutcome,
    ScrubbedArchiveMember,
    UnsupportedArchiveFormatError,
    extract_forensics_archive,
    inspect_forensics_archive,
)
from engines.forensics.audio_stego import UnsupportedAudioFormatError, run_audio_forensics
from engines.forensics.carving import CarvedSliceResult, extract_carved_slice, scan_carvable_objects
from engines.forensics.image_stego import VISUAL_REDACTION_LIMITATION, run_image_forensics
from engines.forensics.pcap import UnsupportedPcapFormatError, run_pcap_forensics
from engines.forensics.redaction import (
    ByteRedactionResult,
    format_hex_lines,
    read_redacted_blob_slice,
    redact_flags_in_bytes,
    redact_forensics_text,
    sanitize_forensics_filename,
)
from engines.forensics.triage import inspect_forensics_overview, search_forensics_strings

__all__ = [
    "ArchiveExtractionOutcome",
    "ByteRedactionResult",
    "CarvedSliceResult",
    "ScrubbedArchiveMember",
    "UnsupportedArchiveFormatError",
    "UnsupportedAudioFormatError",
    "UnsupportedPcapFormatError",
    "VISUAL_REDACTION_LIMITATION",
    "extract_carved_slice",
    "extract_forensics_archive",
    "format_hex_lines",
    "inspect_forensics_archive",
    "inspect_forensics_overview",
    "read_redacted_blob_slice",
    "redact_flags_in_bytes",
    "redact_forensics_text",
    "run_audio_forensics",
    "run_image_forensics",
    "run_pcap_forensics",
    "sanitize_forensics_filename",
    "scan_carvable_objects",
    "search_forensics_strings",
]
